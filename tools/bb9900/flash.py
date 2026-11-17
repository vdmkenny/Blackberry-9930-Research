"""CFP / RTAS flasher driver for the 9900 loader (stage-2 tier).

Recovered from RIM's own host stack - `Loader-2012.exe fcn.005d9b00` (VA 0x5d9b00) and
`BBCFPCOM.dll` - and mapped onto the 9900 loader's own dispatch. Full evidence:
`research/cfp-sequence.md` and notes/vdmkenny-protocol-reference.md §5.6/§5.7/§7.7.

One logical command set, two wire encodings:

  F-frame (COM/serial)   [u32 ~crc][u32 total][u16 seq][u16 cmd]  cmd = 0xF000|enum / 0xFF00|enum
  RTAS (USB, stage-2)    [u16 total][u8 cmd][u8 seq][payload][u32 ~crc]
                         the cmd byte IS the device loader tag

This module speaks the RTAS encoding, which is the tier proven live end-to-end
(hello 0xB0 -> reply 0xD0).

BOOTSTRAP ORDERING (§7.2) - THE DESCRIPTOR IS FLASH-BACKED, read this before building a plan:

    * The loader's (address,size) descriptor lives in a FLASH BLOCK - not in host RAM and not in
      any stage-2 frame. RAM 0x400304C0 is a flash-backed descriptor BUFFER: it is read lazily via
      FUN_00000354 -> FUN_00000318(mode 1, 0x400304C0, 0x1000) and written back by
      FUN_000007f4/FUN_000007fc, which re-encode the descriptor and PROGRAM 0x1000 B to the flash
      descriptor block.
    * EVERY descriptor-path reader goes through that flash read - the gate FUN_00000804, the walker
      FUN_000004e8, the header gate FUN_000117fc, the parser FUN_0001db2c and the synths
      FUN_00000c7c/FUN_00000e7c/FUN_00000870. **The host stage-2 payload is NEVER consulted.**
    * 0xF1 / 0xF2 / 0xF6 are therefore FLASH-WRITING commands, NOT RAM-only: an accepted one makes
      FUN_000007f4 program 0x1000 B to the flash descriptor block. `descriptor_frame()` below builds
      a byte-exact frame the loader IGNORES - it delivers nothing.
    * The REAL delivery is a flash write of the descriptor BLOCK with the normal write path
      (erase -> 0xFD -> 0xC0), and it MUST come BEFORE any 0xF1. Only then can 0xEE/0xFD/0xDC reach
      addresses the resident entry does not already cover.
    * The resident descriptor currently holds the single entry {0x181, 0x200f} with unit 0x80000
      (see regions.py), so the accepted-address ceiling is ~0x200f. There is NO writable scratch
      range until the descriptor block is rewritten - the descriptor write IS the bootstrap - and
      that write is boot-critical (the descriptor is read at boot), so this module deliberately
      does NOT invent or automate it: the block address and the re-encoded bytes are
      device-resident and must be supplied by the caller.

Ordered sequence (host side, `fcn.005d9b00`):

    0  rate lead           F007            (transport rate-set; no device tag)
    1  DESCRIPTOR WRITE    tag 0xEE/0xFD/0xC0  THE REAL DELIVERY: erase -> 0xFD -> 0xC0 on the
                                               flash descriptor BLOCK, BEFORE any 0xF1 (§7.2)
    2  descriptor parse    F009  -> tag 0xF1/F2/F6  re-parse the FLASH-BACKED descriptor;
                                               FLASH-WRITING (an accepted one programs 0x1000 B to
                                               the descriptor block). The host payload is IGNORED.
    3  program data        F004  -> tag 0xFD         {addr,pad,data}, repeated
    4  verify              F00A  -> tag 0xDC         {addr,len} -> reply 0xCC + CRC
    5  execute/complete    F005  -> tag 0xC0         THE durability commit -> reply 0x06
       erase (own path)           tag 0xEE          {addr,len} -> reply 0xDE (short form)
       exit                       tag 0xEF          -> reply 0xC7

PROVENANCE - do not blur these:
  proven both sides : 0xB0->0xD0, 0xEF->0xC7, 0xDC->0xCC, the 0xB1/B2/B4/D1/D2/D3/D8/D9/E1
                      metrics family, the 0xE4/E5/E6 read tags, 0xDA, 0xB3
  inferred          : 0xFD (program), 0xEE (erase), 0xF1/F2/F6 (descriptor PARSE - FLASH-WRITING,
                      not a RAM install) - the device-side tags are proven from the loader
                      decompile, but the host's cmd byte for them was passed in a register and
                      not read directly
  ARM-verified      : the object layout (frame+4; obj+2 cmd, obj+3 direction, obj+4 addr,
                      obj+8 count), 0xFD data at frame+0x10 with COUNT = 0xFF pad bytes,
                      0xEE short form, and the 0xC0 commit testing bit 6 of obj+3 (§5.2/§7.4)

SAFETY: this module builds and (optionally) sends flash-mutating commands - including 0xF1/F2/F6,
which program 0x1000 B to the flash descriptor block. `dry_run=True` is the default everywhere; a
real run must be asked for explicitly.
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
T_DESCRIPTOR_SETUP = 0xF1          # FLASH-WRITING parse trigger; device: FUN_0001db2c reads the
                                   # FLASH-BACKED descriptor buffer 0x400304C0 - not the host
                                   # payload (§7.2). Accepted -> programs 0x1000 B to the block.
T_DESCRIPTOR_SETUP_2 = 0xF2        # same family; FLASH-WRITING (§7.2)
T_DESCRIPTOR_SETUP_3 = 0xF6        # same family; FLASH-WRITING (§7.2)
T_ERASE = 0xEE                     # inferred pairing; device: begin/erase -> reply 0xDE
T_PROGRAM = 0xFD                   # inferred pairing; device: stage -> 0x40071e00 -> program
T_COMPLETE = 0xC0                  # THE durability commit -> reply 0x06
T_VERIFY = 0xDC                    # proven; device: checksum range -> reply 0xCC + CRC
T_READ = 0xE5                      # proven; validated-range read -> reply 0xE9
T_READ_ALT = (0xE4, 0xE6, 0xEB)    # the same read family (§5.6)
T_EXIT = 0xEF                      # proven; device: end -> reply 0xC7

# ---------------------------------------------------------------- reply tags
# ARM-verified request -> reply mapping; use these instead of bare numbers in output.
R_HELLO = 0xD0                     # 0xB0 -> 0xD0, 4-byte RAM payload
R_DESCRIPTOR = 0xF6                # 0xF1 -> 0xF6; FLASH-WRITING tag - payload 01 00 00 00 does
                                   # NOT prove the region table filled (§7.2)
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
    R_DESCRIPTOR: "descriptor ack (0xF6) - FLASH-WRITING tag; the frame parsed, but that does NOT "
                  "prove the region table filled and the host payload was never read",
    R_VERIFY: "verify ok (0xCC) + CRC",
    R_RANGE_INVALID: "RANGE-INVALID (0xCE) - the descriptor/partition table does not cover it",
    R_READ: "read reply (0xE9) - {u32 cap}{data}",
    R_READ_SIZE_ERROR: "size/length error (0x11)",
    R_PROGRAM: "program ok (0xDF)",
    R_PROGRAM_OVERFLOW: "program overflow (0x11)",
    R_COMMIT_FAIL: "commit failure (0x15)",
    R_ERROR: "device error (0xD4)",
    R_ERASE: "erase ok (0xDE) - 01 00 00 00",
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

# descriptor TLV types the loader's parser reads as (address,size) pairs (§7.5)
TLV_ADDR_RANGE = (0x1C, 0x22, 0x1B, 0x1F, 0x24)
TLV_CRC = 0x09
TLV_END = 0xFF
DATA_MAGIC = 0x92BE564A

# loader RAM facts relevant to the write path (ARM-verified)
STAGING_BASE = 0x40071E00          # 0xFD staging buffer; RUNNING offset, not address-derived
STAGING_BOUND = 0x80000            # 512 KiB bound on the staging offset
TARGET_SLOT = 0x40030078           # the 0xFD frame's declared address is recorded here
FLASH_BASE = 0x41100000            # RAM scratch read buffer the read-back verify uses - NOT MMIO
DESCRIPTOR_BUFFER = 0x400304C0     # the FLASH-BACKED descriptor buffer (lazy read FUN_00000354 ->
                                   # FUN_00000318(mode 1,...)); NOT the RX buffer (0x40101F34) and
                                   # NEVER fed by a host stage-2 payload (§7.2)
DESCRIPTOR_BLOCK_SIZE = 0x1000     # bytes an accepted 0xF1/F2/F6 programs to the flash descriptor
                                   # block (FUN_000007f4 -> FUN_00000318(mode 2))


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


# A descriptor range is a FLASH BLOCK INDEX, not a byte address. The device multiplies both the
# frame ADDRESS and the validator's table bounds by unit = *0x40030054 (block bytes); the wire
# ADDRESS is small (a live RIM session sends 0x181 for the descriptor's own region) while LENGTH is
# bytes. The SFI's record ranges are IMAGE/RAM LOAD addresses (parse_sfi restricts them to
# 0x40000000..0x50000000 and 0xFFFE0000.., where the loader itself runs) and must never be passed
# here: 0x467071f1 would declare block 0x467071f1, be multiplied by the block size, and be rejected
# with 0xCE/0x03.
LOAD_ADDR_LO = 0x40000000
LOAD_ADDR_HI = 0x50000000
LOAD_ADDR_BOOTROM = 0xFFFE0000


def _check_block_indices(ranges) -> None:
    for a, s in ranges:
        for lo, hi in ((LOAD_ADDR_LO, LOAD_ADDR_HI), (LOAD_ADDR_BOOTROM, 0x100000000)):
            if lo <= a < hi:
                raise ValueError(
                    "descriptor range %#x is an image/RAM LOAD address, not a flash block index; "
                    "the frame ADDRESS field is in block units (see frame-address-units.md)" % a)


def descriptor_frame(ranges, tlv_type: int = 0x1C, gate_set: bool = False) -> bytes:
    """The byte-exact loader descriptor frame - BUT THE LOADER IGNORES THIS HOST PAYLOAD (§7.2).

    `ranges` = iterable of (address, size). The BYTES below are correct and verified, but sending
    them does NOT deliver a table: the loader's descriptor is FLASH-BACKED and it never consults the
    host stage-2 payload. This builder therefore produces a frame the loader parses NOTHING from -
    do not treat it as an install.

    **The real delivery is a flash write of the descriptor FLASH BLOCK**, using the normal write path
    - erase (0xEE) -> stage (0xFD) -> commit (0xC0) - performed BEFORE any 0xF1. 0xF1/0xF2/0xF6 are
    FLASH-WRITING commands: an accepted one makes FUN_000007f4 program 0x1000 B to the flash
    descriptor block, and the loader then re-parses that block (its RAM buffer 0x400304C0 is a
    flash-backed cache, read lazily via FUN_00000354). That block's address and its re-encoded bytes
    are device-resident; this module does not invent them.

    Facts about the ENCODING below, all ARM-verified:

    1. **The header word must be DESCRIPTOR_HEADER (0x0001001A).** FUN_000117fc rejects any frame
       whose `frame[4] >> 16 > 1`. Carrying the range count there (e.g. `len(ranges) << 16`) gets
       the frame dropped BEFORE any TLV is read.
    2. **The validator has NO base term.** Its bound is `(field2 + 1) * unit`, so field2 must be an
       address-like LIMIT - `address + size` - and not a byte size.
    3. **The install gate needs the 0x1b + 0x24 + 0x1c TLV set** (reference §5.4). FUN_00000804()
       requires those types present AND the parser's synth satisfied; a 0x1c-only frame takes the
       SKIP branch and installs nothing. `descriptor_frame` must therefore be able to emit the full
       0x1b/0x24/0x1c set.

    Layout: {u32 magic}{u32 header}{12-byte range TLV...}{8-byte CRC TLV}. Verified byte-for-byte
    against a live 2-range case.
    """
    ranges = list(ranges)
    _check_block_indices(ranges)
    if gate_set:
        # The install gate (FUN_00000804) requires types 0x1b AND 0x24 AND 0x1c present. In the
        # minimal whole-image form each carries the same covering range: the lowest address and
        # the highest address+size across `ranges`. Verified byte-for-byte against the host's
        # frame extracted from Loader-2012.exe VA 0x5D0D50.
        lo = min(a for a, _ in ranges)
        hi = max(a + s for a, s in ranges)
        body = b"".join(tlv(t, struct.pack("<II", lo, hi)) for t in (0x1B, 0x24, 0x1C))
    else:
        body = b"".join(tlv(tlv_type, struct.pack("<II", a, a + s)) for a, s in ranges)
    head = struct.pack("<II", DATA_MAGIC, DESCRIPTOR_HEADER)
    pre = head + body
    frame = pre + tlv(TLV_CRC, struct.pack("<I", crc32_reflected(pre)))
    if gate_set:
        # The host's frame ends with 4 bytes of 0xFF after the CRC TLV (total = body + 20).
        # Verified byte-for-byte against the frame extracted from Loader-2012.exe VA 0x5D0D50.
        frame += b"\xff" * 4
    return frame


def descriptor_frame_from_table(table: bytes, gate: bool = True, dynamic=None) -> bytes:
    """Build a 0xF1 descriptor frame that CARRIES A WHOLE TABLE, not just a gate set.

    `table` is an MCT block (tools/bb9900/mct.py). Its chunks are re-emitted verbatim as TLVs in
    order, then - when `gate` - the three types the install gate requires (0x1b, 0x24, 0x1c) are
    appended over the table's own span. An accepted 0xF1 programs what this frame describes, so a frame carrying only the gate types
    replaces the table's region chunks with the minimal gate set.

    `dynamic=(base, end)` OVERRIDES the two chunks the install actually consumes. The device derives
    the installed fixed ranges from 0x19/0x1a (see mct.DERIVED_RANGE_SOURCES), giving
    (base,base), (base+1,base+1), (base+2,end). Since the validator requires a request to fit inside
    ONE entry, a span written at `PART` needs base = PART - 2 so the third entry starts at PART - so
    install with dynamic=(PART - 2, PART_END). Without the override the table's own 0x19/0x1a decide,
    and a table carrying 0x19=PART splits the partition into three entries that no single erase fits.

    Layout matches the host builder: {magic}{header 0x0001001A}{TLVs}{09 08 00 00 <crc>}{FF FF FF FF}.
    """
    from . import mct as _mct
    m = _mct.parse(table)
    body = b""
    for c in m["chunks"]:
        if c["type"] in (0x09,):          # CRC is rebuilt
            continue
        if dynamic is not None and c["type"] in _mct.DERIVED_RANGE_SOURCES:
            continue                      # replaced below
        body += tlv(c["type"], table[c["offset"] + 4:c["offset"] + c["len"]])
    if dynamic is not None:
        base, end = dynamic
        body += b"".join(tlv(t, struct.pack("<I", v))
                         for t, v in ((0x19, base), (0x1A, end)))
    if gate:
        pairs = _mct.ranges(m)
        if pairs:
            lo = min(a for a, _ in pairs)
            hi = max(b for _, b in pairs)
            for t in (0x1B, 0x24, 0x1C):
                body += tlv(t, struct.pack("<II", lo, hi))
    pre = struct.pack("<II", DATA_MAGIC, DESCRIPTOR_HEADER) + body
    return pre + tlv(TLV_CRC, struct.pack("<I", crc32_reflected(pre))) + b"\xff" * 4


def descriptor_frame_dynamic(base: int, end: int) -> bytes:
    """A 0xF1 frame that makes the device install the span base..end, deliberately.

    The install does NOT read 0x1b/0x24/0x1c off the wire - it DERIVES them from the two dynamic
    chunks (mct.DERIVED_RANGE_SOURCES, and see the note there). So the range that ends up installed is
    decided by 0x19 (base) and 0x1a (end), with end >= base + 2; the gate types only have to be
    present to satisfy FUN_00000804, and the device overwrites their values.

    This is therefore the deliberate form of the install, as opposed to descriptor_frame_from_table,
    which re-emits a whole table and lets its own 0x19/0x1a decide. Passing a base/end pair that spans
    the flash window is what grants erase and program across it.
    """
    if end < base + 2:
        raise ValueError(f"end {end:#x} must be >= base+2 ({base + 2:#x}) for the derivation")
    body = b"".join(tlv(t, struct.pack("<I", v)) for t, v in ((0x19, base), (0x1A, end)))
    body += b"".join(tlv(t, struct.pack("<II", a, b))
                     for t, a, b in ((0x1B, base, base), (0x24, base + 1, base + 1), (0x1C, base + 2, end)))
    pre = struct.pack("<II", DATA_MAGIC, DESCRIPTOR_HEADER) + body
    return pre + tlv(TLV_CRC, struct.pack("<I", crc32_reflected(pre))) + b"\xff" * 4


def erase_payload(addr: int, length: int) -> bytes:
    """0xEE SHORT form: {start u32, length u32}, 8 bytes, body_len 0x10 so the device uses it as given.

    `addr` is a BLOCK index and `length` is in the descriptor table's SCALED units, i.e. BLOCKS x unit
    (unit = *0x40030054 = 0x80000), NOT a byte count and NOT a bare block count. Read from the
    decompiled handler FUN_000132c4, where param_2 is a ushort* so param_2 + N sits at byte 2N:

        if (*param_2 < 0x24)  iVar5 = *(int *)(param_2 + 4);                    // byte +8  = payload+4
        else                  iVar5 = *(int *)(param_2 + 0x12) * *DAT_0001370c; // byte +0x24 = payload+0x20
        FUN_0001dacc(*(undefined4 *)(param_2 + 2), 0, iVar5, 0, mode, ...);     // byte +4  = payload+0

    and DAT_0001370c resolves to 0x40030054, the unit register - so the long branch is exactly
    blocks x unit, the same quantity the short branch takes literally. Use erase_payload_long for the
    host's own form, which makes the device do that multiply.
    """
    return struct.pack("<II", addr, length)


def erase_payload_long(start: int, end: int, blocks: int = 0, mode: int = 0,
                       extra=(0, 0, 0, 0, 0)) -> bytes:
    """0xEE LONG form: 36 bytes, block count at +0x20. THIS is the form the host sends, and it is the
    one to use: the device computes length = blocks * *0x40030054, the same scaled quantity the range
    validator compares against (FUN_0001da14 adds param_3 to param_1 * unit). A 36-byte payload makes
    body_len 0x2C, so the device takes the LONG branch.

    Whether the erase is ACCEPTED depends on the installed table, not on this payload: the whole
    request [start, start + blocks*unit) must fit inside ONE table entry. A table whose entries split
    the partition (e.g. 385/385, 386/386, 387/8207) cannot cover it, and the device replies 0xCE.

    Layout, read from that function's payload construction (device record offsets 0x24..0x44):

        +0x00 u32 start     a byte address, or a BLOCK INDEX when the block-mode flag is set
                            (the host divides by the block size in that case)
        +0x04 u32 end
        +0x08 u32 a         zero unless a second table is supplied with mode == 2
        +0x0c u32 b
        +0x10 u32 c
        +0x14 u32 d
        +0x18 u32 e
        +0x1c u32 mode
        +0x20 u32 blocks

    `start` and `end` must be in the SAME units as the descriptor's range table, which is what the
    device range-checks them against. For the OS partition that is (0x181, 0x200F) in block-index
    units, not a byte address and a byte length.
    """
    a, b, c, d, e = (list(extra) + [0] * 5)[:5]
    return struct.pack("<IIIIIIIII", start, end, a, b, c, d, e, mode, blocks)


def program_payload(addr: int, data: bytes, pad: int = 0) -> bytes:
    """0xFD {addr u32}{pad u32}{data}.

    ARM-verified payload (§7.4): data lands at frame+0x10 and runs to the frame's trailing
    CRC32 (the device copies body_len - 0x10 bytes; the trailing 4 are the frame CRC and are
    NOT programmed). COUNT (obj+8) is the number of 0xFF PAD bytes appended after the data -
    NOT the data length - so it is 0 for a plain program. The declared address IS the flash
    address (taken from the frame's offset 8); there is NO RAM->flash translation.
    """
    return struct.pack("<II", addr, pad & 0xFFFFFFFF) + data


def range_payload(addr: int, count: int) -> bytes:
    """{addr u32}{count u32} - the IDENTICAL payload both 0xDC (checksum) and 0xE5 (read)
    take (ARM §5.2: obj+4 = ADDRESS, obj+8 = COUNT)."""
    return struct.pack("<II", addr, count)


def verify_payload(addr: int, size: int) -> bytes:
    """0xDC {addr u32, size u32} - device walks the range and replies 0xCC + 4-byte CRC."""
    return range_payload(addr, size)


def read_payload(addr: int, size: int) -> bytes:
    """0xE5 {addr u32, size u32} - same payload as 0xDC; replies 0xE9 with {u32 cap}{data}."""
    return range_payload(addr, size)


# The MCT / flash-descriptor BLOCK is 0x1000 bytes: an accepted descriptor command programs
# 0x1000 B to it. This is distinct from the flash BLOCK SIZE (the erase/address geometry unit,
# 0x10000 for the captured 9900 table).
MCT_BLOCK_SIZE = 0x1000


def mct_repair_plan(mct_block: bytes, index: int, block_size: int = MCT_BLOCK_SIZE):
    """(plan, steps) to rewrite the MCT/descriptor flash block.

    The write itself is FlashPlan's descriptor-block path, which already emits the erase -> 0xFD
    program -> 0xC0 commit order. This only prepends 0xF3, the host's ERASE_ALL_MCT: on the device
    it is FUN_00011b74 -> FUN_00012cd8(*0x40030070), so it erases the MCT block itself and needs no
    address. `index` is the block index the loader derives from the resident table's chunk 0x32
    (0x10 for the captured 9900 table). Addresses in the frames are BLOCK indices; sizes are bytes.

    `mct_block` is the table's bytes (tools/bb9900/mct.py or a device dump), padded to block_size.
    """
    body = mct_block[:block_size]
    if len(body) < block_size:
        body = body + b"\xff" * (block_size - len(body))
    plan = FlashPlan([], region=None, descriptor_block=(index, block_size),
                     descriptor_bytes=body)
    return plan, [(0xF3, b"", "0xF3 ERASE_ALL_MCT (device: FUN_00012cd8(*0x40030070))", 0xF0)] \
        + plan.steps()


def complete_payload() -> bytes:
    """0xC0 - the commit carries NO payload.

    The 0x40 bit tested by the 0xC0 case is the DIRECTION byte obj+3
    (ARM §5.2/§7.4): the case tests `tst obj+3, #0x40`, then program -> read-back verify ->
    clear -> reply 0x06 -> reset. So the commit frame is
    `build_s2(request_tag(0xC0, DIR_HOST), b"")` - a zero-length payload with direction 0xF0.
    """
    return b""


def complete_direction(direction: int | None = None) -> int:
    """The direction byte the 0xC0 commit needs: bit 6 set (0xF0 host) or the case no-ops."""
    return DIR_HOST if direction is None else direction


# ---------------------------------------------------------------- the sequence
MAX_FRAME_CHUNK = 0xFF00

# The device's own chunk limit is *0x40030050, seeded 0x1000, and the program guard accepts a chunk
# <= it or a power-of-two divisor of it. The frame-ADDRESS unit is *0x40030054 (0x80000), and the
# program scales the address by << *0x40030058. So one frame ADDRESS covers unit/chunk frames, all
# appending into the 0x80000-byte staging buffer.
DEVICE_CHUNK_LIMIT = 0x1000
DEVICE_UNIT = 0x80000


class FlashPlan:
    """The ordered command list for one region. Building it touches nothing.

    Every step is (tag, payload, note, direction). Provenance is carried per step so a caller
    can see exactly which steps are host-verified and which are inferred pairings.

    BOOTSTRAP (§7.2). The descriptor is FLASH-BACKED and 0xF1/F2/F6 never consult the host payload,
    so the plan does NOT (and cannot) install a descriptor by sending a 0xF1 frame. The real
    sequence puts the DESCRIPTOR-BLOCK WRITE first:

        erase(descriptor block) -> 0xFD program(descriptor block) -> 0xC0 commit   [real delivery]
        then 0xF1 to re-parse the flash-backed descriptor
        then erase region -> 0xFD program image -> 0xC0 commit -> 0xDC verify

    The descriptor block's address and its re-encoded bytes are device-resident, so pass
    `descriptor_block=(addr, size)` and `descriptor_bytes=<image>` to emit that bootstrap write; this
    class will NOT invent either. With no `descriptor_block` the plan emits only the 0xF1 parse step
    (which re-parses whatever is already resident) with an explicit note that the block write is a
    prerequisite.
    """

    def __init__(self, ranges, region=None, chunk: int = 0x1000,
                 descriptor_block=None, descriptor_bytes: bytes = b"",
                 unit: int = DEVICE_UNIT, descriptor_table: bytes | None = None):
        self.ranges = list(ranges)
        self.region = region          # (addr, size) to program, or None for setup-only
        self.chunk = chunk
        self.descriptor_block = descriptor_block      # (addr, size) of the flash descriptor block
        self.descriptor_bytes = descriptor_bytes      # the loader's re-encoded descriptor image
        self.unit = unit                              # flash block size: bytes per frame ADDRESS
        self.descriptor_table = descriptor_table      # an MCT block the 0xF1 frame is built from

    def steps(self, image: bytes = b""):
        out = []
        if self.descriptor_block:
            # The REAL delivery, and it comes FIRST: write the flash descriptor block, then 0xF1.
            daddr, dsize = self.descriptor_block
            out.append((T_ERASE, erase_payload_long(daddr, daddr + dsize - 1, blocks=dsize),
                        "0xEE erase the FLASH descriptor block (BOOTSTRAP - the real delivery, FIRST)",
                        DIR_HOST))
            for off in range(0, len(self.descriptor_bytes), self.chunk):
                blk = self.descriptor_bytes[off:off + self.chunk]
                out.append((T_PROGRAM, program_payload(daddr + off // self.unit, blk),
                            "0xFD stage descriptor-block bytes (BOOTSTRAP; the loader's re-encoded "
                            "descriptor, supplied by the caller)", DIR_HOST))
            out.append((T_COMPLETE, complete_payload(),
                        "0xC0 COMMIT the descriptor block (BOOTSTRAP; durability commit)", DIR_HOST))
        else:
            # An accepted 0xF1 programs what the frame describes, so a frame carrying only the gate
            # types replaces the table's region chunks. Build it from the table when one is given.
            frame = (descriptor_frame_from_table(self.descriptor_table) if self.descriptor_table
                     else descriptor_frame(self.ranges))
            out.append((T_DESCRIPTOR_SETUP, frame,
                        "0xF1 re-parse the FLASH-BACKED descriptor - the host payload is IGNORED and "
                        "0xF1 is FLASH-WRITING (programs 0x1000 B to the descriptor block). The "
                        "descriptor BLOCK must already be written; pass descriptor_block=(addr,size) "
                        "to emit that bootstrap write FIRST.", DIR_HOST))
        if self.region:
            addr, size = self.region
            # The erase range must be in the SAME units as the descriptor's range table, which is
            # what the device range-checks it against. `addr` is a block index and `size` is the
            # block count, so the range is [addr, addr + size - 1]; sending a byte count here is
            # what produced 0xCE (see erase_payload's warning). The host's own sender uses this
            # 36-byte long form (Loader-2012.exe FUN_005db960).
            out.append((T_ERASE, erase_payload_long(addr, addr + size - 1, blocks=size),
                        "0xEE erase: the host's own 36-byte form, block count at +0x20. The device "
                        "computes length = blocks x *0x40030054, the unit the validator also uses",
                        DIR_HOST))
            for off in range(0, len(image), self.chunk):
                blk = image[off:off + self.chunk]
                out.append((T_PROGRAM, program_payload(addr + off // self.unit, blk),
                            "0xFD program - COUNT = 0xFF pad bytes; declared addr IS the flash addr", DIR_HOST))
            out.append((T_COMPLETE, complete_payload(),
                        "0xC0 COMMIT - durability commit; direction bit 6 must be set", DIR_HOST))
            out.append((T_VERIFY, verify_payload(addr, size),
                        "0xDC verify - replies 0xCC + CRC, or 0xCE/0x03 if the range is invalid", DIR_HOST))
        out.append((T_EXIT, b"", "0xEF exit - proven, replies 0xC7; send LAST", DIR_HOST))
        return out

    def frames(self, image: bytes = b""):
        """The wire frames (stage-2), without sending anything."""
        return [(t, build_s2(request_tag(t, d), p), n, d) for t, p, n, d in self.steps(image)]

    @classmethod
    def from_sfi(cls, path: str, expect_hwid: int | None = None, region=None,
                 chunk: int = 0x1000, require_verified: bool = True,
                 descriptor_table: bytes | None = None):
        """Build a plan from an SFI image, VERIFYING it first.

        A file that fails verification raises unless require_verified=False. Flashing an
        unverified image takes a deliberate act.

        `descriptor_table` supplies the (address,size) ranges the descriptor declares. Pass an MCT
        block (tools/bb9900/mct.py); its ranges are BLOCK indices, which is what the loader
        validates against.

        With no `descriptor_table` the image's own record ranges are used. Those are IMAGE LOAD
        addresses: parse_sfi restricts them to 0x40000000..0x50000000 and 0xFFFE0000.., where the
        loader itself runs. They are not flash regions, and a descriptor declaring them is rejected
        with 0xCE. Pass a table for any real write.

        Returns (plan, verification_report).
        """
        from . import sfi as _sfi
        rep = _sfi.verify(path, expect_hwid=expect_hwid)
        if require_verified and rep["verdict"] == "fail":
            raise ValueError("SFI failed verification: " + "; ".join(rep["errors"]))
        if descriptor_table is not None:
            from . import mct as _mct
            pairs = _mct.ranges(_mct.parse(descriptor_table))
            if not pairs:
                raise ValueError("descriptor_table carries no range chunks")
            return cls([(a, b - a + 1) for a, b in pairs], region=region, chunk=chunk), rep
        return cls(rep["ranges"], region=region, chunk=chunk), rep


def sfi_records(path: str):
    """The SFI's records, via the proven parser (tools/vdmkenny_sfi_rebuild.py)."""
    import importlib.util
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "_vdmkenny_sfi_rebuild", os.path.join(here, os.pardir, "vdmkenny_sfi_rebuild.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.parse(open(path, "rb").read()).records


# A stage-2 frame's length field is a u16. The frame is 8 bytes of header plus the payload, and a
# 0xFD program payload is 8 bytes of header plus the chunk, so the chunk must leave 16 bytes of room.

# A chunk must also DIVIDE the flash block size. Program addresses advance by off // unit, so a chunk
# that is not a divisor leaves consecutive chunks pointing at the same block address, each
# overwriting the last. The largest divisor under the frame limit is 0x8000.
def _check_chunk(chunk: int, unit: int) -> None:
    if chunk > MAX_FRAME_CHUNK:
        raise ValueError(f"chunk {chunk:#x} exceeds MAX_FRAME_CHUNK {MAX_FRAME_CHUNK:#x}: a stage-2 "
                         f"frame length is a u16")
    if chunk > DEVICE_CHUNK_LIMIT and (DEVICE_CHUNK_LIMIT - 1) & chunk:
        raise ValueError(f"chunk {chunk:#x} is neither <= the device chunk limit "
                         f"{DEVICE_CHUNK_LIMIT:#x} nor a power-of-two divisor of it")
    if unit % chunk:
        raise ValueError(f"chunk {chunk:#x} does not divide the unit {unit:#x}")


def plan_from_mapped_image(path: str, partition_block: int, partition_end_block: int,
                           descriptor_table: bytes | None = None, unit: int = DEVICE_UNIT,
                           chunk: int = DEVICE_CHUNK_LIMIT, expect_hwid: int | None = None):
    """Plan a full partition write: verify the image, map it, and lay out the frames.

    The SFI's records are mapped into the partition with layout.image_to_flash, the partition's
    bytes are assembled by layout.partition_image (gaps 0xFF), and the result becomes one erase plus
    one program per `chunk` bytes at consecutive block addresses.

    `descriptor_table` supplies the ranges the descriptor declares; pass an MCT block. Without it
    the plan declares the partition itself.

    Returns (plan, verification_report, stats) where stats is a dict with placed/skipped/image_size.
    """
    from . import layout as _layout
    from . import sfi as _sfi
    _check_chunk(chunk, unit)
    rep = _sfi.verify(path, expect_hwid=expect_hwid)
    if rep["verdict"] == "fail":
        raise ValueError("SFI failed verification: " + "; ".join(rep["errors"]))
    recs = sfi_records(path)
    img, placed, skipped, zeroed = _layout.partition_image(recs, partition_block,
                                                            partition_end_block, unit)
    if descriptor_table is not None:
        from . import mct as _mct
        pairs = _mct.ranges(_mct.parse(descriptor_table))
        ranges = [(a, b - a + 1) for a, b in pairs]
    else:
        ranges = [(partition_block, (partition_end_block - partition_block) * unit)]
    # region is (first block, BLOCK COUNT) - block units, matching the descriptor's range table.
    # The count is the partition's span, not the image's byte length: the erase must cover the
    # whole partition, and a byte length is what made the device answer 0xCE.
    plan = FlashPlan(ranges, region=(partition_block, partition_end_block - partition_block + 1),
                     chunk=chunk, unit=unit, descriptor_table=descriptor_table)
    return plan, rep, {"placed": placed, "zeroed": zeroed, "skipped": skipped,
                       "image_size": len(img)}


def run(session, plan: FlashPlan, image: bytes = b"", dry_run: bool = True, verbose: bool = True,
        drain_ms: int = 500):
    """Drive the plan over an open RTAS session.

    `session` = bb9900.rtas.RTASSession (unused when dry_run=True, so pass None).
    dry_run=True (default) only prints the exact wire frames - nothing is sent.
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
        r = session.send(t, payload, direction=dirn, drain_ms=drain_ms)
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
