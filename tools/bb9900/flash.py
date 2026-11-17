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
    1  setup               F009  -> tag 0xF1/F2/F6   host (address,limit) descriptor
    2  program data        F004  -> tag 0xFD         {addr,pad,data}, repeated
    3  verify              F00A  -> tag 0xDC         {addr,len} -> reply 0xCC + CRC
    4  execute/complete    F005  -> tag 0xC0         THE durability commit -> reply 0x06
       erase (own path)           tag 0xEE          {addr,len} -> reply 0xDE (short form)
       exit                       tag 0xEF          -> reply 0xC7

PROVENANCE — do not blur these:
  proven both sides : 0xB0->0xD0, 0xEF->0xC7, 0xDC->0xCC, the 0xB1/B2/B4/D1/D2/D3/D8/D9/E1
                      metrics family, the 0xE4/E5/E6 read tags, 0xDA, 0xB3
  inferred          : 0xFD (program), 0xEE (erase), 0xF1/F2/F6 (descriptor setup) — the
                      device-side tags are proven from the loader decompile, but the host's
                      cmd byte for them was passed in a register and not read directly
  ARM-verified      : the object layout (frame+4; obj+2 cmd, obj+3 direction, obj+4 addr,
                      obj+8 count), 0xFD data at frame+0x10 with COUNT = 0xFF pad bytes,
                      0xEE short form, and the 0xC0 commit testing bit 6 of obj+3 (§2.30/§2.37)

SAFETY: this module builds and (optionally) sends flash-mutating commands. `dry_run=True` is
the default everywhere; a real run must be asked for explicitly.
"""
from __future__ import annotations

import struct

from .crc import crc32 as crc32_reflected
from .rtas import (tag, build_s2, request_tag, DIR_HOST, DIR_DEV,
                   reply_tag, reply_payload)

# ---------------------------------------------------------------- command tags
# metrics / info family (proven both sides)
T_HELLO = 0xB0
T_METRICS_SVN = 0xB1
T_METRICS_INSTALLER = 0xB2
T_HANDOFF = 0xDA
T_LAL = 0xB3
T_DESCRIPTOR_SETUP = 0xF1          # inferred pairing; device: FUN_0001db2c (TLV parser)
T_DESCRIPTOR_SETUP_2 = 0xF2
T_DESCRIPTOR_SETUP_3 = 0xF6
T_ERASE = 0xEE                     # inferred pairing; device: begin/erase -> reply 0xDE
T_PROGRAM = 0xFD                   # inferred pairing; device: stage -> 0x40071e00 -> program
T_COMPLETE = 0xC0                  # THE durability commit -> reply 0x06
T_VERIFY = 0xDC                    # proven; device: checksum range -> reply 0xCC + CRC
T_READ = 0xE5                      # proven; validated-range read -> reply 0xE9
T_READ_ALT = (0xE4, 0xE6, 0xEB)    # the same read family (§2.23)
T_EXIT = 0xEF                      # proven; device: end -> reply 0xC7

# ---------------------------------------------------------------- reply tags
# ARM-verified request -> reply mapping; use these instead of bare numbers in output.
R_HELLO = 0xD0                     # 0xB0 -> 0xD0, 4-byte RAM payload
R_DESCRIPTOR = 0xF6                # 0xF1 -> 0xF6, payload 01 00 00 00 (does NOT prove the table filled)
R_VERIFY = 0xCC                    # 0xDC -> 0xCC success, + 4-byte CRC
R_RANGE_INVALID = 0xCE             # 0xDC/0xE5 (and the writers) -> 1-byte payload
R_RANGE_INVALID_STATUS = 0x03      # ... the validator's own rejection status (FUN_0001da14 @0x4001DAA0)
R_READ = 0xE9                      # 0xE5 -> 0xE9, payload {u32 cap}{data}
R_READ_CAP = 0x3FE8                # read cap / header word; the request bound is count <= 0x3FE8
R_READ_SIZE_ERROR = 0x11           # read size/length error tag
R_PROGRAM = 0xDF                   # 0xFD -> 0xDF success
R_PROGRAM_OVERFLOW = 0x11          # 0xFD overflow/error 0x11
R_COMMIT_FAIL = 0x15               # 0xFD/0xC0 commit failure (also the generic 0x15 ack)
R_ERROR = 0xD4                     # device error tag
R_ERASE = 0xDE                     # 0xEE -> 0xDE, payload 01 00 00 00
R_ERASE_STATUS = 0x01
R_COMPLETE = 0x06                  # 0xC0 -> 0x06
R_EXIT = 0xC7                      # 0xEF -> 0xC7

REPLY_NAMES = {
    R_HELLO: "hello reply (0xD0)",
    R_DESCRIPTOR: "descriptor ack (0xF6) — the frame parsed; does NOT prove the table filled",
    R_VERIFY: "verify ok (0xCC) + CRC",
    R_RANGE_INVALID: "RANGE-INVALID (0xCE) — the descriptor/partition table does not cover it",
    R_READ: "read reply (0xE9) — {u32 cap}{data}",
    R_READ_SIZE_ERROR: "size/length error (0x11)",
    R_PROGRAM: "program ok (0xDF)",
    R_PROGRAM_OVERFLOW: "program overflow (0x11)",
    R_COMMIT_FAIL: "commit failure (0x15)",
    R_ERROR: "device error (0xD4)",
    R_ERASE: "erase ok (0xDE) — 01 00 00 00",
    R_COMPLETE: "COMMIT ok (0x06)",
    R_EXIT: "exit ack (0xC7)",
}


def reply_name(t: int | None) -> str:
    """Human name for a reply tag, with the raw byte when unmapped."""
    if t is None:
        return "no reply"
    return REPLY_NAMES.get(t & 0xFF, f"unmapped reply tag {t & 0xFF:#04x}")


def verify_reply_crc(reply) -> int | None:
    """The 4-byte device CRC32 from a 0xCC verify reply (None if not a verify reply)."""
    import struct as _s
    p = reply_payload(reply)
    if reply_tag(reply) == R_VERIFY and len(p) >= 4:
        return _s.unpack_from("<I", p, 0)[0]
    return None


def read_reply_data(reply) -> tuple:
    """0xE9 read reply -> (header_word, data).

    The success payload is `{u32 header}{data}`; the header is stripped before use. A
    non-0xE9 reply, or the 1-byte 0xCE/0x03 error, yields (None, b"")/data-less values so the
    caller reports the error instead of checksumming garbage.
    """
    import struct as _s
    t = reply_tag(reply)
    p = reply_payload(reply)
    if t != R_READ or len(p) < 4:
        return (None, b"")
    return (_s.unpack_from("<I", p, 0)[0], p[4:])


def range_reply_error(reply):
    """Describe a 0xCE RANGE-INVALID reply, else None."""
    if reply_tag(reply) == R_RANGE_INVALID:
        p = reply_payload(reply)
        st = p[0] if p else None
        return (st, "RANGE-INVALID 0xCE" + (f" status {st:#04x}" if st == R_RANGE_INVALID_STATUS else
                                             (f" status {st:#04x}" if st is not None else "")))
    return None

# descriptor TLV types the loader's parser reads as (address,size) pairs (§2.19)
TLV_ADDR_RANGE = (0x1C, 0x22, 0x1B, 0x1F, 0x24)
TLV_CRC = 0x09
TLV_END = 0xFF
DATA_MAGIC = 0x92BE564A

# loader RAM facts relevant to the write path (ARM-verified)
STAGING_BASE = 0x40071E00          # 0xFD staging buffer; RUNNING offset, not address-derived
STAGING_BOUND = 0x80000            # 512 KiB bound on the staging offset
TARGET_SLOT = 0x40030078           # the 0xFD frame's declared address is recorded here
FLASH_BASE = 0x41100000            # RAM scratch read buffer the read-back verify uses - NOT MMIO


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
    """0xEE SHORT form {addr u32, size u32}.

    body_len = 0x10 < 0x24, so the device takes the length from COUNT (obj+8) and erases the
    plain range (ARM §2.37). Use this form for a range erase; the long form (an alternate
    length at obj+0x24 scaled by an unlocatable runtime global) is not the plain path.
    """
    return struct.pack("<II", addr, size)


def program_payload(addr: int, data: bytes, pad: int = 0) -> bytes:
    """0xFD {addr u32}{pad u32}{data}.

    ARM-verified payload (§2.37): data lands at frame+0x10 and runs to the frame's trailing
    CRC32 (the device copies body_len - 0x10 bytes; the trailing 4 are the frame CRC and are
    NOT programmed). COUNT (obj+8) is the number of 0xFF PAD bytes appended after the data —
    NOT the data length — so it is 0 for a plain program. The declared address IS the flash
    address (taken from the frame's offset 8); there is NO RAM->flash translation.
    """
    return struct.pack("<II", addr, pad & 0xFFFFFFFF) + data


def range_payload(addr: int, count: int) -> bytes:
    """{addr u32}{count u32} — the IDENTICAL payload both 0xDC (checksum) and 0xE5 (read)
    take (ARM §2.30: obj+4 = ADDRESS, obj+8 = COUNT)."""
    return struct.pack("<II", addr, count)


def verify_payload(addr: int, size: int) -> bytes:
    """0xDC {addr u32, size u32} — device walks the range and replies 0xCC + 4-byte CRC."""
    return range_payload(addr, size)


def read_payload(addr: int, size: int) -> bytes:
    """0xE5 {addr u32, size u32} — same payload as 0xDC; replies 0xE9 with {u32 cap}{data}."""
    return range_payload(addr, size)


def complete_payload() -> bytes:
    """0xC0 — the commit carries NO payload.

    The 'flags 0x40' of the earlier decompile reading is really the DIRECTION byte obj+3
    (ARM §2.30/§2.37): the case tests `tst obj+3, #0x40`, then program -> read-back verify ->
    clear -> reply 0x06 -> reset. So the commit frame is
    `build_s2(request_tag(0xC0, DIR_HOST), b"")` — a zero-length payload with direction 0xF0.
    """
    return b""


def complete_direction(direction: int | None = None) -> int:
    """The direction byte the 0xC0 commit needs: bit 6 set (0xF0 host) or the case no-ops."""
    return DIR_HOST if direction is None else direction


# ---------------------------------------------------------------- the sequence
class FlashPlan:
    """The ordered command list for one region. Building it touches nothing.

    Every step is (tag, payload, note, direction). Provenance is carried per step so a caller
    can see exactly which steps are host-verified and which are inferred pairings.
    """

    def __init__(self, ranges, region=None, chunk: int = 0x1000):
        self.ranges = list(ranges)
        self.region = region          # (addr, size) to program, or None for setup-only
        self.chunk = chunk

    def steps(self, image: bytes = b""):
        out = [(T_DESCRIPTOR_SETUP, descriptor_frame(self.ranges),
                "0xF1 setup — host (address,limit) descriptor; TLV type is a knob", DIR_HOST)]
        if self.region:
            addr, size = self.region
            out.append((T_ERASE, erase_payload(addr, size),
                        "0xEE erase (short form) — device tag proven, host byte inferred", DIR_HOST))
            for off in range(0, len(image), self.chunk):
                blk = image[off:off + self.chunk]
                out.append((T_PROGRAM, program_payload(addr + off, blk),
                            "0xFD program — COUNT = 0xFF pad bytes; declared addr IS the flash addr", DIR_HOST))
            out.append((T_COMPLETE, complete_payload(),
                        "0xC0 COMMIT — durability commit; direction bit 6 must be set", DIR_HOST))
            out.append((T_VERIFY, verify_payload(addr, size),
                        "0xDC verify — replies 0xCC + CRC, or 0xCE/0x03 if the range is invalid", DIR_HOST))
        out.append((T_EXIT, b"", "0xEF exit — proven, replies 0xC7; send LAST", DIR_HOST))
        return out

    def frames(self, image: bytes = b""):
        """The wire frames (stage-2), without sending anything."""
        return [(t, build_s2(request_tag(t, d), p), n, d) for t, p, n, d in self.steps(image)]

    @classmethod
    def from_sfi(cls, path: str, expect_hwid: int | None = None, region=None,
                 chunk: int = 0x1000, require_verified: bool = True):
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

    `session` = bb9900.rtas.RTASSession (unused when dry_run=True, so pass None).
    dry_run=True (default) only prints the exact wire frames — nothing is sent.
    Returns a list of (tag, reply_or_None, note).
    """
    results = []
    for t, payload, note, dirn in plan.steps(image):
        frame = build_s2(request_tag(t, dirn), payload)
        if dry_run:
            if verbose:
                print(f"  [dry] tag={t:#04x} dir={dirn:#04x} len={len(frame):6d}  {note}")
                print(f"        {_hex_short(frame)}")
            results.append((t, None, note))
            continue
        r = session.send(t, payload, direction=dirn)
        if verbose:
            print(f"  [sent] tag={t:#04x} -> {reply_name(reply_tag(r))}")
        results.append((t, r, note))
    return results


def _hex_short(frame: bytes, head: int = 48, tail: int = 16) -> str:
    """Hex of a frame, truncated in the middle when long (display helper)."""
    n = len(frame)
    if n <= head + tail:
        return frame.hex()
    return f"{frame[:head].hex()} … [{n} B] … {frame[-tail:].hex()}"
