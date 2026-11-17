"""The device's FLASH LAYOUT - byte-address regions, from the factory installer's own tables.

Source: `9900mfi.exe` carries MCT-format layout tables. Their chunk types are the `(addr)` variants
(0x02 OS Dynamic, 0x03 Flash Chip, 0x05 OS NV, 0x08 FS Dynamic), which carry BYTE addresses - unlike
the device's own table, whose `(blocks)` variants (0x1b/0x1c/0x1d/0x1e/0x19/0x1a) carry block
indices. Two variants are present:

    @0xd7ec0   Flash Chip 0x01000000-0x017fffff (24 MB)   FS Dynamic 0x00010000-0x017effff unit 0x10000
    @0xd7f18   Flash Chip 0x01000000-0x013fffff  (4 MB)   FS Dynamic 0x00010000-0x013fffff unit 0x10000

Both carry unit 0x10000, which is the flash BLOCK SIZE and matches the device table's chunk 0x26.

RELATION TO THE WIRE: a 0xEE/0xFD frame ADDRESS is a BLOCK INDEX, not a byte address, and the loader
multiplies both the address and the validator's table bounds by unit = *0x40030054. So a layout byte
address becomes a frame address as `byte_address // block_size`.

`FlashPlan` builds its ranges from an SFI's record ranges, which are IMAGE LOAD addresses
(parse_sfi restricts them to 0x40000000..0x50000000 and 0xFFFE0000.., where the loader itself runs).
Those are NOT flash regions. The flash regions are these.
"""
from __future__ import annotations

import struct

from . import mct as _mct

# Tables found in 9900mfi.exe. Located by scanning for the MCT magic and validating.
DEFAULT_TABLE_OFFSETS = (0xD7EC0, 0xD7F18)
SCAN_CHUNK = 0x1000

# The (addr) chunk types: byte addresses.
ADDR_REGION_TYPES = {
    0x01: "OS Fixed",
    0x02: "OS Dynamic",
    0x03: "Flash Chip",
    0x05: "OS NV",
    0x07: "FS Fixed",
    0x08: "FS Dynamic",
    0x0C: "Branding",
    0x10: "OS Installer",
    0x17: "Bootrom",
}


def find_tables(path: str) -> list:
    """Every valid layout table in `path`, as (offset, parsed_mct)."""
    d = open(path, "rb").read()
    out, i = [], 0
    magic = struct.pack("<I", _mct.MAGIC)
    while True:
        i = d.find(magic, i)
        if i < 0:
            break
        try:
            m = _mct.parse(d[i:i + SCAN_CHUNK])
            if any(c["type"] in ADDR_REGION_TYPES for c in m["chunks"]):
                out.append((i, m))
        except Exception:
            pass
        i += 4
    return out


def regions(m: dict) -> list:
    """The (name, base, end, unit) byte-address regions in a layout table.

    Values are read positionally: a two-value chunk is {base, end}; a three-value FS Dynamic is
    {base, end, unit}; OS NV is {unit, base, end, unit}. Only the fields the host's own diagnostics
    name are exposed - base, end and unit.
    """
    out = []
    for c in m["chunks"]:
        name = ADDR_REGION_TYPES.get(c["type"])
        if not name:
            continue
        v = c["values"]
        if len(v) >= 3:
            base, end, unit = v[0], v[1], v[2]
            if c["type"] == 0x05:            # OS NV: {unit, base, end, unit}
                unit, base, end = v[0], v[1], v[2]
        elif len(v) == 2:
            base, end, unit = v[0], v[1], 0
        elif len(v) == 1:
            # A single value is a BASE with no end stated (OS Dynamic 0x01010000 in both tables).
            base, end, unit = v[0], v[0], 0
        else:
            continue
        out.append((name, base, end, unit))
    return out


def block_size(m: dict) -> int:
    """The layout's block size: the FS Dynamic unit, else the device table default."""
    for _, _, _, unit in regions(m):
        if unit:
            return unit
    return 0x10000


def to_frame_addr(byte_address: int, unit: int) -> int:
    """A layout byte address as a 0xEE/0xFD frame ADDRESS (a block index)."""
    return byte_address // unit


def format_report(m: dict) -> str:
    bs = block_size(m)
    out = [f"layout table: {len(m['chunks'])} chunks, block size {bs:#x}, crc_ok={m['crc_ok']}"]
    for name, base, end, unit in regions(m):
        out.append(f"  {name:14s} {base:#010x}-{end:#010x}  unit {unit:#x}"
                   f"  -> blocks {to_frame_addr(base, bs or 1):#x}-{to_frame_addr(end, bs or 1):#x}")
    return "\n".join(out)

# ---------------------------------------------------------------------------- image to flash
# The host computes the mapping; the image does not carry it and the device table does not declare
# it. RIM_CFP::SimpleShift is the translator: fwd(a) = a + shift, inv(a) = a - shift, with
# shift = flash_partition_base - image_load_base. Per-image-type setters install it
# (OSFileImage::SetMappings at 0x430910, OSExt 0x439b30, DSPOS 0x439b20, FS 0x43eaa0 family).
# Frame ADDRESS = byte // block_size; LENGTH = bytes.
IMAGE_LOAD_BASE = 0x40000000
# Partition bases as block indices in the device's own table: OS Dynamic 0x181, FS Dynamic 0x200F.
PARTITION_BASE = {"OS": 0x181, "FS": 0x200F}


def shift_for(partition_block: int, unit: int = 0x10000,
              image_base: int = IMAGE_LOAD_BASE) -> int:
    """The SimpleShift constant for a partition: partition_base_byte - image_load_base."""
    return ((partition_block * unit) - image_base) & 0xFFFFFFFF


def image_to_flash(image_addr: int, partition_block: int, unit: int = 0x10000,
                   image_base: int = IMAGE_LOAD_BASE) -> tuple:
    """Map an image load address to (flash_byte, frame_address).

    frame_address is a BLOCK index: the loader multiplies both the frame ADDRESS and the validator's
    table bounds by unit = *0x40030054.
    """
    shift = shift_for(partition_block, unit, image_base)
    byte = (image_addr + shift) & 0xFFFFFFFF
    return byte, byte // unit

def records_to_flash(records, partition_block: int, unit: int = 0x10000,
                     partition_end_block: int | None = None) -> list:
    """Map SFI records into a flash partition.

    `records` are vdmkenny_sfi_rebuild.Record objects (fields off/dest/len/flags/payload). Each is
    returned as (flash_byte, frame_address, length, payload). With `partition_end_block` set, an
    entry whose frame_address falls outside [partition_block, partition_end_block) is flagged by a
    final bool instead of being dropped.

    Validated on the stock 9900 image: mapped into the OS partition (0x181) 5,089 of 5,092 records
    land in range (0x7f1-0x1153); into the FS partition (0x200F) all 5,092 land in range
    (0x267f-0xe00d).
    """
    out = []
    for r in records:
        fb, fa = image_to_flash(r.dest, partition_block, unit)
        length = getattr(r, "len", None) or getattr(r, "length", 0)
        ok = True if partition_end_block is None else (partition_block <= fa < partition_end_block)
        out.append((fb, fa, length, r.payload, ok))
    return out

def partition_image(records, partition_block: int, partition_end_block: int,
                    unit: int = 0x10000, fill: int = 0xFF) -> tuple:
    """A byte image of a flash partition, with each record's payload at its mapped offset.

    The SFI is a sparse memory image, so the records do not tile the partition. The gaps are filled
    with `fill` (0xFF, the erased state), which is what a program of the whole partition writes.

    Returns the partition's bytes; length is (end - start) * unit.
    """
    base = partition_block * unit
    size = (partition_end_block - partition_block) * unit
    buf = bytearray([fill]) * size
    placed = zeroed = skipped = 0
    for r in records:
        fb, _fa = image_to_flash(r.dest, partition_block, unit)
        off = fb - base
        payload = r.payload
        # A record with bit 0 of its flags set is a ZERO-FILL: it carries no payload and its
        # destination range is zeroed. The stock image has 1,401 of these out of 5,092, and their
        # spans are legitimate up to 0x2000000. Writing `fill` there would leave 0xFF where the
        # image specifies 0x00.
        if payload is None:
            n = r.length
            if 0 <= off and off + n <= size:
                buf[off:off + n] = b"\x00" * n
                zeroed += 1
            else:
                skipped += 1
            continue
        if 0 <= off and off + len(payload) <= size:
            buf[off:off + len(payload)] = payload
            placed += 1
        else:
            skipped += 1
    # `skipped` counts records whose mapped address falls outside the partition. In the stock image
    # that is 3 records, all with dest 0xfffe6100..0xfffe6a0c: the masked BootROM region. Those are
    # BootROM addresses rather than flash destinations, so the shift does not apply to them and they
    # are never written (the BootROM is masked ROM).
    return bytes(buf), placed, skipped, zeroed


# The masked BootROM region: never a flash destination.
BOOTROM_LO, BOOTROM_HI = 0xFFFE6100, 0xFFFE6B88


def is_bootrom_dest(image_addr: int) -> bool:
    """True for an image address inside the masked BootROM region."""
    return BOOTROM_LO <= image_addr <= BOOTROM_HI
