"""Writable-region tables and the loader range validator.

Bootrom masks: decoded from the 768-B info block. Loader validator:
FUN_0001da14 over region table DAT_0001df24, unit DAT_0001df2c; rejection
status 3.
"""
from __future__ import annotations
import struct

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


# --- loader range validator (reimplementation of FUN_0001da14 math) -----------
def loader_region_ok(regions, unit: int, addr: int, length: int) -> bool:
    """True if [addr, addr+length) fits a region {start, count} scaled by unit.

    regions: iterable of (start, pagecount) — DAT_0001df24 entries are
    {u32 base, s32 count}; bounds = base .. base + (count+1)*unit.
    Port of FUN_0001da14; not yet verified on-device."""
    for base, count in regions:
        lo = base
        hi = base + (count + 1) * unit
        if lo <= addr and addr + length <= hi:
            return True
    return False
