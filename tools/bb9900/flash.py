"""CFP / RTAS flasher driver for the 9900 loader (stage-2 tier).

Recovered from RIM's own host stack — `Loader-2012.exe fcn.005d9b00` (VA 0x5d9b00) and
`BBCFPCOM.dll` — and mapped onto the 9900 loader's own dispatch. Full evidence:
`research/cfp-sequence.md` and notes/vdmkenny-protocol-reference.md §2.23/§2.24/§2.27.

One logical command set, two wire encodings:

  F-frame (COM/serial)   [u32 ~crc][u32 total][u16 seq][u16 cmd]  cmd = 0xF000|enum / 0xFF00|enum
  RTAS (USB, stage-2)    [u16 total][u8 cmd][u8 seq][payload][u32 ~crc]
                         the cmd byte IS the device loader tag

This module speaks the RTAS encoding, which is the tier proven live end-to-end
(hello 0xB0 -> reply 0xD0, 2026-11-17).

Ordered sequence (host side, `fcn.005d9b00`):

    0  rate lead           F007            (transport rate-set; no device tag)
    1  setup               F009  -> tag 0xF1/F2/F6   host (address,size) descriptor
    2  program data        F004  -> tag 0xFD         {addr,len,data}, repeated
    3  verify              F00A  -> tag 0xDC         {addr,len} -> reply 0xCC + CRC
    4  execute/complete    F005  -> tag 0xC0         flags 0x40 = flush + readback verify
       erase (own path)           tag 0xEE          {addr,len} -> reply 0xDE
       exit                       tag 0xEF          -> reply 0xC7

PROVENANCE — do not blur these:
  proven both sides : 0xB0->0xD0, 0xEF->0xC7, 0xDC->0xCC, the 0xB1/B2/B4/D1/D2/D3/D8/D9/E1
                      metrics family, the 0xE4/E5/E6 read tags, 0xDA, 0xB3
  inferred          : 0xFD (FLASH_DATA), 0xEE (erase), 0xF1/F2/F6 (descriptor setup) — the
                      device-side tags are proven from the loader decompile, but the host's
                      cmd byte for them was passed in a register and not read directly
  flagged           : 0xC0 has two readings — reset/abort (device decompile) vs COMPLETE/flush
                      with flags=0x40 (host code). Host reading is primary here.

SAFETY: this module builds and (optionally) sends flash-mutating commands. `dry_run=True` is
the default everywhere; a real run must be asked for explicitly.
"""
from __future__ import annotations

import struct

from .crc import crc32 as crc32_reflected
from .rtas import tag, build_s2

# ---------------------------------------------------------------- command tags
# metrics / info family (proven both sides)
T_HELLO = 0xB0
T_HELLO_REPLY = 0xD0
T_METRICS_SVN = 0xB1
T_METRICS_INSTALLER = 0xB2
T_HANDOFF = 0xDA
T_LAL = 0xB3
T_DESCRIPTOR_SETUP = 0xF1          # inferred pairing; device: FUN_0001db2c (TLV parser)
T_DESCRIPTOR_SETUP_2 = 0xF2
T_DESCRIPTOR_SETUP_3 = 0xF6
T_ERASE = 0xEE                     # inferred pairing; device: begin/erase -> reply 0xDE
T_ERASE_REPLY = 0xDE
T_PROGRAM = 0xFD                   # inferred pairing; device: stage -> 0x40071e00 -> flush
T_COMPLETE = 0xC0                  # host-verified: COMPLETE/flush, flags 0x40
T_COMPLETE_REPLY = 0x06
T_VERIFY = 0xDC                    # proven; device: checksum range -> reply 0xCC + CRC
T_VERIFY_REPLY = 0xCC
T_EXIT = 0xEF                      # proven; device: end -> reply 0xC7
T_EXIT_REPLY = 0xC7
T_READ = (0xE4, 0xE5, 0xE6, 0xEB)  # proven (E4/E5/E6); validated-range read

# descriptor TLV types the loader's parser reads as (address,size) pairs (§2.19)
TLV_ADDR_RANGE = (0x1C, 0x22, 0x1B, 0x1F, 0x24)
TLV_CRC = 0x09
TLV_END = 0xFF
DATA_MAGIC = 0x92BE564A


# ---------------------------------------------------------------- frame builders
DESCRIPTOR_HEADER = 0x0001001A


def tlv(t: int, payload: bytes) -> bytes:
    """A TLV as the loader's walker reads it: {type u8}{len u8}{2 ignored bytes}{value}.

    ARM-verified against FUN_0001db2c's walker: the loader reads the VALUE at +4 and ignores
    bytes +2/+3, and the length byte counts the WHOLE TLV including its 4-byte header. So a
    4-byte value yields an 8-byte TLV, and a range pair yields 12 bytes.
    """
    if len(payload) > 0xFB:
        raise ValueError("TLV value too long for a single length byte")
    return bytes([t & 0xFF, len(payload) + 4]) + b"\x00\x00" + payload


def descriptor_frame(ranges, tlv_type: int = 0x1C) -> bytes:
    """Data-tier frame carrying the host (address,limit) table the flasher must declare.

    `ranges` = iterable of (address, size). The loader parses these into a 50-entry table
    (FUN_0001db2c, the SOLE writer of the region table) and every later range check validates
    against it - so this frame decides which addresses erase/verify/program may touch.

    Two things the loader requires, both ARM-verified, and both previously wrong here:

    1. **The header word must be DESCRIPTOR_HEADER (0x0001001A).** FUN_000117fc rejects any
       frame whose `frame[4] >> 16 > 1`. Carrying the range count there (our old
       `len(ranges) << 16` = 0x00020000) gets the frame dropped BEFORE any TLV is read, which
       leaves the region table empty and makes every range command answer 0xCE with 0x03.
    2. **The validator has NO base term.** Its bound is `(field2 + 1) * unit`, so field2 must be
       an address-like LIMIT - `address + size` - and not a byte size.

    Layout: {u32 magic}{u32 header}{12-byte range TLV...}{8-byte CRC TLV}. Verified byte-for-byte
    against a live 2-range case.
    """
    ranges = list(ranges)
    body = b"".join(tlv(tlv_type, struct.pack("<II", a, a + s)) for a, s in ranges)
    head = struct.pack("<II", DATA_MAGIC, DESCRIPTOR_HEADER)
    pre = head + body
    return pre + tlv(TLV_CRC, struct.pack("<I", crc32_reflected(pre)))


def erase_payload(addr: int, size: int) -> bytes:
    """0xEE {addr u32, size u32} — inferred layout (device reads addr at msg+2 and a
    length from msg+0x12 x a sector multiplier when *msg >= 0x24)."""
    return struct.pack("<II", addr, size)


def program_payload(addr: int, data: bytes) -> bytes:
    """0xFD {addr u32, len u32, data} — inferred layout; the device records the target in
    DAT_000136fc, copies into staging 0x40071e00 with (offset+len) < 0x80001, then flushes."""
    return struct.pack("<II", addr, len(data)) + data


def verify_payload(addr: int, size: int) -> bytes:
    """0xDC {addr u32, size u32} — device walks the range and replies 0xCC + 4-byte CRC."""
    return struct.pack("<II", addr, size)


def complete_payload(flags: int = 0x40) -> bytes:
    """0xC0 — flags 0x40 = flush + readback verify (host-verified)."""
    return bytes([flags & 0xFF])


# ---------------------------------------------------------------- the sequence
class FlashPlan:
    """The ordered command list for one region. Building it touches nothing.

    Every step is (tag, payload, note). Provenance is carried per step so a caller can see
    exactly which steps are host-verified and which are inferred pairings.
    """

    def __init__(self, ranges, region=None, chunk: int = 0x100):
        self.ranges = list(ranges)
        self.region = region          # (addr, size) to program, or None for setup-only
        self.chunk = chunk

    def steps(self, image: bytes = b""):
        out = [(T_DESCRIPTOR_SETUP, descriptor_frame(self.ranges),
                "0xF1 setup — host (address,size) table; pairing inferred")]
        if self.region:
            addr, size = self.region
            out.append((T_ERASE, erase_payload(addr, size),
                        "0xEE erase — device tag proven, host byte inferred"))
            for off in range(0, len(image), self.chunk):
                blk = image[off:off + self.chunk]
                out.append((T_PROGRAM, program_payload(addr + off, blk),
                            "0xFD program — device tag proven, host byte inferred"))
            out.append((T_COMPLETE, complete_payload(0x40),
                        "0xC0 COMPLETE flags=0x40 — host-verified"))
            out.append((T_VERIFY, verify_payload(addr, size),
                        "0xDC verify — proven, replies 0xCC + CRC"))
        out.append((T_EXIT, b"", "0xEF exit — proven, replies 0xC7"))
        return out

    def frames(self, image: bytes = b""):
        """The wire frames (stage-2), without sending anything."""
        return [(t, build_s2(tag(t), p), n) for t, p, n in self.steps(image)]

    @classmethod
    def from_sfi(cls, path: str, expect_hwid: int | None = None, region=None,
                 chunk: int = 0x100, require_verified: bool = True):
        """Build a plan from an SFI image, VERIFYING it first.

        The image's own record stream supplies the (address,size) ranges, so the descriptor
        we declare is the image's own declaration. A file that fails verification raises
        unless require_verified=False — the point is that flashing an unverified image takes
        a deliberate act.

        Returns (plan, verification_report).
        """
        from . import sfi as _sfi
        rep = _sfi.verify(path, expect_hwid=expect_hwid)
        if require_verified and rep["verdict"] == "fail":
            raise ValueError("SFI failed verification: " + "; ".join(rep["errors"]))
        return cls(rep["ranges"], region=region, chunk=chunk), rep


def run(session, plan: FlashPlan, image: bytes = b"", dry_run: bool = True, verbose: bool = True):
    """Drive the plan over an open RTAS session.

    `session` = bb9900.rtas.RTASSession. dry_run=True (default) only prints the frames.
    Returns a list of (tag, reply_or_None, note).
    """
    results = []
    for t, payload, note in plan.steps(image):
        frame = build_s2(tag(t), payload)
        if dry_run:
            if verbose:
                print(f"  [dry] tag={t:#04x} len={len(frame):5d}  {note}")
            results.append((t, None, note))
            continue
        r = session.send(t, payload)
        if verbose:
            print(f"  [sent] tag={t:#04x} -> {r}")
        results.append((t, r, note))
    return results
