"""Writable-region tables and the loader's range validator.

SOURCE OF THE TABLE (from RIM's own host tool, Loader-2012.exe): the region table the validator
uses comes FROM THE MCT - the Memory Configuration Table - a FLASH BLOCK on the device. The host's
diagnostics name every field it takes from it ("Flash ID: no MCT!", "OS Address: no MCT!",
"Block Size: %u", "Sector Size: %d", "MCT: block %d"), and it can also SUPPLY the table from
outside ("External MCT/HWV: %sabled") - RIM's own repair route for a device whose on-flash table
is unusable. See bb9900/mct.py.

The validator's multiplier (the "unit") is the MCT's block/sector size - which is why it was
never attributable from the loader image alone.

TWO DISTINCT REGION STRUCTURES — do not conflate them:

1. The DESCRIPTOR-POPULATED table — the one every range command validates against.
   - table : loader RAM 0x4010AD8C  (50-entry (address,limit) table)
   - count : loader RAM 0x40030460
   - unit  : loader RAM 0x40030054  (a runtime page/sector size, seeded at device init)
   Sole writer: FUN_0001db2c, the TLV descriptor parser reached from 0xF1/0xF2/0xF6.
   Table/count/unit all live in RAM BEYOND the loader image, so none of them can be read out
   of the image statically. The validator is FUN_0001da14; its rejection is status 3 and it
   replies tag 0xCE with the 1-byte 0x03.
2. A FIXED device-resident **4-entry** table at loader RAM **0x40101E00**, built by the flash
   probe FUN_00013dc0. It is NOT what the range validator walks — never substitute it for the
   descriptor table.

The bootrom masks (BOOTROM_WRITABLE) are decoded from the 768-B bootrom info block. They are
the BOOTROM's own windows and are NOT what the loader validator uses: 0x41100000 sits inside
the last bootrom window, yet the loader still rejected it with 0xCE/0x03.

THE DESCRIPTOR IS FLASH-BACKED, AND 0xF1/F2/F6 ARE FLASH-WRITING (§2.43)
------------------------------------------------------------------------
The (address,limit) table is not a host buffer and not a stage-2 payload: it lives in a FLASH
BLOCK. RAM **0x400304C0** is a flash-backed descriptor BUFFER — read lazily via FUN_00000354 ->
FUN_00000318(mode 1, 0x400304C0, 0x1000), and written back by FUN_000007f4/FUN_000007fc, which
re-encode the descriptor and PROGRAM 0x1000 B to the flash descriptor block. Every descriptor-path
reader goes through that read (the gate FUN_00000804, the walker FUN_000004e8, the header gate
FUN_000117fc, the parser FUN_0001db2c, the synths FUN_00000c7c/0e7c/0870). An ACCEPTED 0xF1/0xF2/
0xF6 therefore makes the loader write flash; the host payload it carries is NEVER read.

The RESIDENT descriptor today holds the single entry **{0x181, 0x200f}** with unit
**0x80000** (seeded by the boot probe FUN_00013dc0). The validator bound is ``(limit + 1) * unit``
with NO base term (see loader_region_ok), so with that entry only addresses up to **~0x200f** are
accepted — every real flash address (0x41100000 included) answers 0xCE/0x03.

BOOTSTRAP CONSEQUENCE: because the resident ceiling is ~0x200f, there is NO writable scratch range
until the descriptor BLOCK is rewritten. The ONLY way to register our ranges is a flash write of
the descriptor block — erase (0xEE) -> stage (0xFD) -> commit (0xC0) — issued BEFORE any 0xF1, and
that block is boot-critical (the descriptor is read at boot). So the descriptor write IS the
bootstrap, and it is deliberately out of scope until the write path is proven on a scratch range.
"""
from __future__ import annotations
import struct

# --- the two loader region structures (ARM-verified addresses) ----------------
LOADER_TABLE_BASE = 0x4010AD8C      # descriptor-populated (address,limit) table
LOADER_TABLE_COUNT = 0x40030460     # entry count for the table above
LOADER_TABLE_UNIT = 0x40030054      # runtime page/sector unit; written by no code in the image
LOADER_RESIDENT_TABLE = 0x40101E00  # a SEPARATE fixed 4-entry table (flash probe FUN_00013dc0)
LOADER_REJECT_STATUS = 0x03         # the validator's rejection status byte

# --- the flash-backed descriptor (§2.43) --------------------------------------
LOADER_DESCRIPTOR_BUFFER = 0x400304C0   # flash-backed descriptor buffer (FUN_00000354 lazy read);
                                        # NOT the RX buffer (0x40101F34); NEVER host-fed
LOADER_DESCRIPTOR_BLOCK_SIZE = 0x1000   # bytes an accepted 0xF1/F2/F6 programs to the flash block
LOADER_RESIDENT_ENTRY = (0x181, 0x200F) # the (base, limit) pair the flash descriptor block holds
LOADER_UNIT_BOOT_PROBE = 0x80000        # the unit FUN_00013dc0 seeds (the default)
# With the resident entry and unit 0x80000 the biggest accepted address is the entry's limit:
LOADER_RESIDENT_MAX_ADDR = LOADER_RESIDENT_ENTRY[1]

# --- bootrom info-block registry (cmd -> expected reply size) -----------------
BOOTROM_CMD_SIZES = {
    0x01: 0x13, 0x02: 0xA6, 0x03: 0x02, 0x04: 0x06, 0x07: 0x01,
    0x0B: 0x01, 0x3B: 0x02, 0x41: 0x01, 0x43: 0x06, 0x49: 0x05, 0x51: 0x01,
}
# NOTE: cmd 0x02 = 166 B auth-shaped, never observed answering (silent at
# loader; at bootrom never sent with real bytes). cmd 0x13 = silent no-op.

# --- bootrom writable windows (0x0c23 records, access masks) ------------------
BOOTROM_WRITABLE = [
    (0x00000000, 0x0FFFFFFF),
    (0x20000000, 0x2FFFFFFF),
    (0x40000000, 0x4FFFFFFF),
]
BOOTROM_PROTECTED_NOTES = "mask ROM at 0xFFFE0000 outside every window; a write ending at 0x50000000 hangs the session"


def parse_info_block(info: bytes) -> dict:
    """Decode the 768-B bootrom info: header cmd->size pairs, param records,
    0x0c23 access-mask records, checksum @0xf4."""
    out = {"len": len(info), "cmd_sizes": []}
    if len(info) < 0x100:
        return out
    out["checksum"] = struct.unpack("<I", info[0x0F4:0x0F8])[0]
    pairs = []
    i = 8  # after the fixed header
    # header pairs: {cmd u8, size u16} until terminator
    while i + 3 <= len(info) and len(pairs) < 24:
        cmd, size = info[i], struct.unpack("<H", info[i + 1:i + 3])[0]
        if cmd == 0:
            break
        pairs.append((cmd, size))
        i += 3
    out["cmd_sizes"] = pairs
    return out


# --- loader range validator (ARM-faithful port of FUN_0001da14) ---------------
def loader_region_ok(regions, unit: int, addr: int, length: int) -> bool:
    """True if an operation [addr, addr+length) passes a descriptor entry.

    `regions` = iterable of (base, limit). A descriptor TLV supplies them as
    `{u32 base = range address}{u32 limit = address + size}` (the parser writes `addr+size`
    into field2, so limit is an address-like upper bound, not a byte count).

    The validator's acceptance test (ARM @0x4001da80..0x4001da8c: `subs/sbcs/movhs`) is

        unit*addr + (length - 1) <= (limit + 1) * unit          # the UPPER BOUND

    with NO base term in that bound — that is the part the earlier
    `base + (count + 1) * unit` version got wrong. `base` only acts as a floor: the ARM also
    skips an entry whose base is above the operation address
    (`subs r0, addr - base; sbcs r1; blo -> next entry`).

    `unit` is the runtime global at loader RAM LOADER_TABLE_UNIT (0x40030054). It is BSS/RAM
    written by no code in the image, so its value is not statically recoverable; with unit == 0
    the bound collapses to `length - 1 <= 0` and rejects everything. Unknown -> pass a
    plausible unit and read False as "not provably covered", never as a device answer.
    """
    if unit <= 0:
        return False
    for base, limit in regions:
        if addr < base:
            continue
        if unit * addr + (length - 1) <= (limit + 1) * unit:
            return True
    return False
