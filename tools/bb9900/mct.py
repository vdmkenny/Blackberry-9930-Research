"""The MCT (Memory Configuration Table) - the device's partition/region model, and the source of
the loader's range validator's region table.

Source: format strings in RIM's own host tool `Loader-2012.exe`, quoted verbatim:

    MCT:          block %d
    External MCT/HWV:  %sabled
    Flash ID: no MCT!        Number of chips: no MCT!
    OS Address: no MCT!      Total Size: no MCT!
    Block Size: %u           Sector Size: %d
    MCT: Error in MCT:
    %i,%i,%i (Version, Requested Region, Actual Region)
    %-14s     error retrieving partition info
    ACTIVE MCT NAND: 0x%08X-0x%08X      (host range, alongside NV:, OS NAND:, UMP NAND:, BR:)

So: the MCT is a FLASH BLOCK, and it is the source of the flash ID, the chip count, the OS address,
the total size, and the BLOCK and SECTOR SIZES. The host reads it off the device, or supplies it
from outside ("External MCT/HWV").

Block framing, little-endian:

    +0x00  u32  magic = 0x92BE564A
    +0x04  u16  header length  (0x19 in a device MCT, 0x1A in a descriptor)
    +0x06  u16  header version (must be <= 1)
    +0x08  chunks: {type u8, len u8 (whole chunk incl. this 4-byte header), u16 extra, payload...}
           terminator: type 0xFF, or len 0, then 0xFF padding to the block size
           CRC chunk : type 0x09, len 0x08, u32 @+4 == zlib.crc32(block[0:crc_chunk_offset])

Parser sources: device loader FUN_00000354 (block read into RAM 0x400304C0, accepted only if the
magic is at the block start), FUN_000004e8 (chunk walker), FUN_00000408 (header + CRC gate),
FUN_000117fc (header gate: word@4 >> 16 <= 1), FUN_0001db2c (range parser: appends a {u32 @+4,
u32 @+8} table entry per chunk of type 0x1b/0x1c/0x24/0x22/0x1f/0x20/0x21). Host tool
Loader-2012.exe: FUN_0x5A0240 (CRC walker), FUN_0x59F760 (find chunk by type), FUN_0x59F820
(returns the type-9 chunk's u32@+4, its "Data Checksum"), VA 0x5D0D50 (builder), VA 0x5A0110
(chunk-type jump table to region wording).

Real bytes: recon/device-day/info-full.bin MCT @0xF4; recon/device-day/bootrom_metrics.bin
MCT @0xDC; Loader-2012.exe .rdata templates @0x53B328 / 0x53B380.

Adjacent fields the host reports:

    "External MCT/HWV: %sabled" is a DEVICE-REPORTED boot-mode field (printed with "Boot Mode:",
      "Boot OS Count:", "Factory", "Expired factory mode"), not a host config path.
    HWV is a version map: "HWV Entry %d: %04d - %04d"; the host reads it under registry key
      Software\\Research In Motion\\BlackBerry\\Loader.
    "Overlay" is an OS-type table: RAM_FACTORY_OS, FACTORY_OS, SHIPPING_OS, RMA_OS, STP_RAMIMAGE,
      UNTRUSTED_OS, plus "Overlay Table: 0x%08X" - that names what 9900mfi_exe_overlay_image.bin is.

Where these facts are used:

    - The loader's range validator (FUN_0001da14) checks against a region table that comes FROM the
      MCT block; the loader reads that block lazily into RAM 0x400304C0.
    - The validator's multiplier - the "unit" at RAM 0x40030054 - is the MCT's block/sector size.
    - RIM's repair route for a device whose on-flash MCT is unusable is `External MCT/HWV`: the MCT
      can be supplied from outside the device.

NOT established: the block's absolute address/index as the loader sees it, and the MCT's correct
content source.
"""
from __future__ import annotations

import struct
import zlib

MAGIC = 0x92BE564A
HDR_VERSION_MAX = 1
CRC_CHUNK_TYPE = 0x09
END_CHUNK_TYPE = 0xFF
BLOCK_SIZE = 0x1000

# The region names the host reports, in its own order and wording (its diagnostics print one line
# per region). Taken verbatim from Loader-2012.exe's format strings.
MCT_REGION_NAMES = (
    "MBR", "MCT", "Bootrom", "Bootrom 2nd", "Bootrom RSRV", "Flash Chip",
    "OS Fixed", "OS Dynamic", "OS Installer", "OS NV", "FS Fixed", "FS Dynamic",
    "FS Fix Min", "FS Nand FAT", "FS Native", "AppStore", "Apps EFS",
    "Cal Working", "Cal Backup", "MFG Data", "Modem EFS", "BSNRegion", "Branding",
    "BugDisp", "Radio Fixed", "QualComm NV", "NAND Test", "MMC Enhanced",
    "GP0 MMC", "GP1 MMC", "GP2 MMC", "GP3 MMC", "Boot0 MMC", "Boot1 MMC", "QNX Partition",
)

# Chunk type -> the host's own region wording. Source: Loader-2012.exe jump table @VA 0x5A0110.
MCT_TYPE_NAMES = {
    0x00: "Erased Entry", 0x01: "OS Fixed (addr)", 0x02: "OS Dynamic (addr)",
    0x03: "Flash Chip (addr)", 0x04: "Mapping", 0x05: "OS NV (addr)",
    0x06: "QualComm NV", 0x07: "FS Fixed (addr)", 0x08: "FS Dynamic (addr)",
    0x09: "CRC", 0x0A: "Password", 0x0B: "HWV Entry",
    0x0C: "Branding (addr)", 0x0E: "AppStore", 0x0F: "BugDisp",
    0x10: "OS Installer (addr)", 0x12: "DSP OS", 0x13: "OS Extended",
    0x14: "BSNRegion", 0x15: "FS Dyn Min", 0x16: "QNX Partition",
    0x17: "Bootrom (addr)", 0x18: "Bootrom (blocks)", 0x19: "OS Dynamic (blocks)",
    0x1A: "FS Dynamic (blocks)", 0x1B: "OS Fixed (blocks)", 0x1C: "FS Fixed (blocks)",
    0x1D: "Flash Chip (blocks)", 0x1E: "OS NV (blocks)", 0x1F: "OS Installer (blocks)",
    0x20: "Modem EFS", 0x21: "Apps EFS", 0x22: "FS Nand FAT",
    0x23: "RAM Chip", 0x24: "UMP Fixed", 0x25: "MMC Enhanced",
    0x26: "NAND Config", 0x27: "FS Native", 0x28: "NAND Test",
    0x29: "Bootrom 2nd", 0x2A: "Bootrom RSRV", 0x2B: "Boot0 MMC",
    0x2C: "Boot1 MMC", 0x2D: "GP0 MMC", 0x2E: "GP1 MMC",
    0x2F: "GP2 MMC", 0x30: "GP3 MMC", 0x31: "User MMC",
    0x32: "MCT (self block)", 0x33: "MFG Data", 0x34: "MBR",
    0x35: "QNX region", 0x36: "Branding (blocks)", 0x37: "Cal Working",
    0x38: "Cal Backup", 0x39: "QNX Partition", 0x3A: "Radio Fixed",
}

# The host's own MCT entry table, from Loader-2012.exe VA 0x00dd7920: 56 records of 40 bytes,
# {u8 type, u32 chunk_length, char* name, u32 kind}. It is the same enumeration as the 59-case
# wording switch at 0x5A0110 (type 0x09 = CRC, 0x0A = Password, 0x0C = Branding, 0x10 = OS Installer,
# 0x0E = AppStore, 0x0F = BugDisp, 0x0B = HWV Entry, 0x12 = DSP OS, 0x13 = OS Extended,
# 0x14 = BSNRegion, 0x17 = Bootrom - all agree), and it adds the CHUNK LENGTH and a KIND per type.
#
# kind: 1 = a fixed/derived entry the host fills itself, 2 = a chip descriptor, 3 = a region entry.
# The host's MCT text parser (FUN_005cfa10) builds each chunk header as (length << 8) | type, which
# is exactly the {type u8, len u8} pair this module parses.
CHUNK_TYPES = {
    0x01: ("MCT_OS_FIXED", 0x0C, 3),
    0x02: ("MCT_OS_DYNAMIC", 0x08, 3),
    0x03: ("MCT_FLASH_CHIP", 0x0C, 2),
    0x04: ("MCT_MAPPING", 0x10, 3),
    0x05: ("MCT_OS_NV", 0x14, 3),
    0x06: ("MCT_QC_NV", 0x14, 3),
    0x07: ("MCT_FS_FIXED", 0x14, 3),
    0x08: ("MCT_FS_DYNAMIC", 0x10, 3),
    0x09: ("MCT_CRC", 0x08, 3),
    0x0A: ("MCT_PASSWORD", 0x08, 3),
    0x0B: ("MCT_HWV_ENTRY", 0x04, 1),
    0x0C: ("MCT_BRANDING", 0x0C, 3),
    0x0E: ("MCT_APPSTORE", 0x10, 3),
    0x0F: ("MCT_BUGDISP", 0x10, 3),
    0x10: ("MCT_INSTALLER", 0x0C, 3),
    0x12: ("MCT_DSP_OS", 0x0C, 3),
    0x13: ("MCT_OS_EXTENDED", 0x0C, 3),
    0x14: ("MCT_BSN_REGION", 0x0C, 3),
    0x15: ("MCT_FS_DYNAMIC_MINSTART", 0x14, 3),
    0x16: ("MCT_FS_FIXED_MINSTART", 0x18, 3),
    0x17: ("MCT_BOOTROM_START", 0x0C, 3),
    0x18: ("MCT_BOOTROM_NAND", 0x0C, 3),
    0x19: ("MCT_OS_DYNAMIC_NAND", 0x08, 3),
    0x1A: ("MCT_FS_DYNAMIC_NAND", 0x08, 3),
    0x1B: ("MCT_OS_FIXED_NAND", 0x0C, 3),
    0x1C: ("MCT_FS_FIXED_NAND", 0x0C, 3),
    0x1D: ("MCT_FLASH_CHIP_NAND", 0x0C, 2),
    0x1E: ("MCT_OS_NV_NAND", 0x0C, 3),
    0x1F: ("MCT_INSTALLER_NAND", 0x0C, 3),
    0x20: ("MCT_EFS_MODEM_PARTITION", 0x0C, 3),
    0x21: ("MCT_EFS_APPS_PARTITION", 0x0C, 3),
    0x22: ("MCT_FAT_FS_NAND", 0x0C, 3),
    0x23: ("MCT_RAM_CHIP", 0x0C, 1),
    0x24: ("MCT_UMP_FIXED_NAND", 0x0C, 3),
    0x25: ("MCT_ENHANCED_NAND", 0x0C, 3),
    0x26: ("MCT_NAND_CFG", 0x0C, 1),
    0x27: ("MCT_FS_NATIVE_NAND", 0x0C, 1),
    0x28: ("MCT_TEST_NAND", 0x0C, 3),
    0x29: ("MCT_BOOTROM_SEC_NAND", 0x0C, 3),
    0x2A: ("MCT_BOOTROM_RESERVED", 0x0C, 3),
    0x2B: ("MCT_BOOT0_MMC", 0x0C, 1),
    0x2C: ("MCT_BOOT1_MMC", 0x0C, 1),
    0x2D: ("MCT_GP0_MMC", 0x0C, 1),
    0x2E: ("MCT_GP1_MMC", 0x0C, 1),
    0x2F: ("MCT_GP2_MMC", 0x0C, 1),
    0x30: ("MCT_GP3_MMC", 0x0C, 1),
    0x31: ("MCT_USR_MMC", 0x0C, 1),
    0x32: ("MCT_HWV_NAND", 0x08, 1),
    0x33: ("MCT_MFG_NAND", 0x0C, 3),
    0x34: ("MCT_MBR_NAND", 0x0C, 3),
    0x35: ("MCT_OS_QNX", 0x0C, 2),
    0x36: ("MCT_BRANDING_NAND", 0x0C, 3),
    0x37: ("MCT_CAL_WORKING", 0x0C, 3),
    0x38: ("MCT_CAL_BACKUP", 0x0C, 3),
    0x39: ("MCT_QNX", 0x18, 2),
    0x3A: ("MCT_RADIO_FIXED_NAND", 0x0C, 3),
}

# Per-type field offsets, from the host's own geometry code (Loader-2012.exe FUN_004a9d00). The
# chunk header is {type u8, len u8, param u16}, so these are offsets from the CHUNK START:
#
#   MCT_FLASH_CHIP (0x03):  +0x02 and +0x03 are two bytes printed as "chip %d/%d";
#                           +0x04 = start, +0x08 = end, size = end - start + 1
#   MCT_FS_FIXED   (0x07):  +0x08 = start, +0x0C = end, size = end - start + 1
#
# Sizes are in BYTES: with no MCT the host assumes 0x800000 (8 MiB) and prints totals as (total >> 10)
# KiB. The FS_FIXED branch only runs for platform ids 0x104, 0x404 and 0x4000404.
FIELD_OFFSETS = {
    0x03: {"start": 0x04, "end": 0x08},
    0x07: {"start": 0x08, "end": 0x0C},
}
# NOT established: the NAND variants. The 9900's own MCT carries no type-3 chunk at all - it carries
# 0x1D (MCT_FLASH_CHIP_NAND) - so the ARM programmer's legacy loop (FUN_004a9d00, which iterates type
# 3) sums zero for this device and the host takes its "No MCT, assuming 8M device" fallback there. The
# NAND path is a different function (FUN_005cfa10, which reads MCT_FLASH_CHIP_NAND, MCT_MAPPING and
# MCT_FLASH_CHIP by name) and its field offsets have not been read, so no offset is guessed here.
# The device's 0x1D chunk does carry two dwords that look like (0, 0x1FFFF) - a plausible span, but
# "plausible" is not the standard this file holds itself to.


def span(chunk: dict):
    """(start, end, size) for a chunk whose type has a known field layout, else None.

    `chunk` is a dict from parse(). Returns None for types the host reads as a single value rather
    than a span.
    """
    off = FIELD_OFFSETS.get(chunk["type"])
    if off is None:
        return None
    vals = chunk.get("values") or []
    # values are the dwords after the 4-byte chunk header; field offsets are from the chunk start
    def at(o):
        idx = (o - 4) // 4
        return vals[idx] if 0 <= idx < len(vals) else None
    a, b = at(off["start"]), at(off["end"])
    if a is None or b is None:
        return None
    return a, b, (b - a + 1) & 0xFFFFFFFF


# The host's enum name for a type byte, independent of the wording switch that MCT_TYPE_NAMES holds.
# The two disagree only in phrasing; both come from the same table. 0x32 is the case worth knowing:
# the switch prints "MCT: block %d" (the table's self-reference) and the enum calls it MCT_HWV_NAND.
def enum_name(t: int) -> str:
    e = CHUNK_TYPES.get(t)
    return e[0] if e else "UNKNOWN"


def expected_length(t: int):
    """The chunk length the host's table declares for a type, or None."""
    e = CHUNK_TYPES.get(t)
    return e[1] if e else None


# The MCT is SELF-DESCRIBING. The loader holds the block's location in one RAM word, 0x40030070,
# written only by the boot MCT parser FUN_00013dc0 and set from the resident MCT's own chunks, in
# this order: chunk 0x32 present -> value@+4; else chunk 0x29 -> value@+8 plus 1; else chunk 0x18
# -> value@+8 plus 1. The value is a BLOCK INDEX in the loader's flash unit (*0x40030054), not a
# byte address: FUN_00013b74 shifts it to a 512-byte LBA. ARM: 0x4001415C-64, 0x400140E0, 0x400140FC.
SELF_BLOCK_SOURCES = ((0x32, 4, 0), (0x29, 8, 1), (0x18, 8, 1))  # (chunk type, value offset, addend)

# The chunk types the loader's range parser accepts (FUN_0001db2c). The install gate
# (FUN_00000804) requires 0x1b AND 0x24 AND 0x1c present.
RANGE_CHUNK_TYPES = (0x1B, 0x1C, 0x24, 0x22, 0x1F, 0x20, 0x21)
GATE_REQUIRED_TYPES = (0x1B, 0x24, 0x1C)

# The 0xF1 install does not read 0x1b/0x24/0x1c off the wire. It DERIVES them from the two DYNAMIC
# chunks, and the gate only checks that the fixed forms are already present. Device-side, in
# FUN_00000c7c, reached from the 0xF1 handler FUN_00003264:
#
#     c19 = chunk(0x19)                      OS Dynamic (blocks)
#     c1a = chunk(0x1a)                      FS Dynamic (blocks)
#     base = *(u32*)(c19 + 4)
#     entry 0x1b = (base, base)              OS Fixed
#     entry 0x24 = (base+1, base+1)          UMP Fixed
#     entry 0x1c = (base+2, *(u32*)(c1a+4))  FS Fixed
#
# so the installed range is ONE contiguous span base..end and end must be >= base+2. A frame that
# carries 0x1b/0x24/0x1c but not 0x19/0x1a passes the gate and installs nothing, because the derivation
# has no source. Confirmed live: the factory MCT has 0x19=[385] 0x1a=[8207], and the post-write readback
# has 0x1b=[385,385] 0x24=[386,386] 0x1c=[387,8207] with 0x19/0x1a gone.
DERIVED_RANGE_SOURCES = (0x19, 0x1A)
DERIVED_RANGE_TYPES = (0x1B, 0x24, 0x1C)

# The host distinguishes where the table comes from; the second is the repair route.
MCT_SOURCES = ("device flash block", "external (host-supplied)")

# Fields the host reports as coming FROM the MCT. Each is a "no MCT!" error in the host when the
# table is unavailable, which is what makes the attribution certain.
MCT_FIELDS = ("flash_id", "chip_count", "os_address", "total_size", "block_size", "sector_size")

# The host's own diagnostics for a region line, showing what a region entry carries.
REGION_FIELDS = ("virt_base", "virt_end", "phys", "sectors", "blocks", "total", "flags")


class MctError(Exception):
    pass


def crc_matches(buf: bytes, crc_off: int, stored: int) -> bool:
    """The CRC covers block[0:crc_chunk_offset]; the field is stored raw little-endian."""
    return (zlib.crc32(buf[:crc_off]) & 0xFFFFFFFF) == stored


def parse(buf: bytes) -> dict:
    """Decode an MCT block. Raises MctError on a bad magic, a header version above 1, or
    truncation before the terminator."""
    if len(buf) < 12:
        raise MctError("too short (%d bytes)" % len(buf))
    magic, hdr = struct.unpack_from("<II", buf, 0)
    if magic != MAGIC:
        raise MctError("bad magic 0x%08X (want 0x%08X)" % (magic, MAGIC))
    hdr_len, hdr_ver = hdr & 0xFFFF, hdr >> 16
    if hdr_ver > HDR_VERSION_MAX:
        raise MctError("header version %d > %d" % (hdr_ver, HDR_VERSION_MAX))

    chunks, off, crc, terminated = [], 8, None, False
    while off + 2 <= len(buf):
        ctype = buf[off]
        if ctype == END_CHUNK_TYPE:
            terminated = True
            break
        clen = buf[off + 1]
        if clen == 0:
            terminated = True
            break
        if clen < 4 or off + clen > len(buf):
            break
        extra = struct.unpack_from("<H", buf, off + 2)[0]
        vals = list(struct.unpack_from("<%dI" % ((clen - 4) // 4), buf, off + 4))
        chunk = {"type": ctype, "name": MCT_TYPE_NAMES.get(ctype, "Unknown"),
                 "offset": off, "len": clen, "extra": extra, "values": vals}
        if ctype == CRC_CHUNK_TYPE and vals:
            chunk["crc_ok"] = crc_matches(buf, off, vals[0])
            crc = vals[0]
        chunks.append(chunk)
        off += clen

    return {"magic": magic, "header_word": hdr, "header_len": hdr_len,
            "header_version": hdr_ver, "chunks": chunks, "crc": crc,
            "terminator_off": off, "terminated": terminated,
            "crc_ok": all(c.get("crc_ok", True) for c in chunks)}


def ranges(mct: dict) -> list:
    """The (value0, value1) pairs the loader's range parser would append, in chunk order."""
    return [(c["values"][0], c["values"][1]) for c in mct["chunks"]
            if c["type"] in RANGE_CHUNK_TYPES and len(c["values"]) >= 2]


def derived_ranges(mct: dict) -> list:
    """The three fixed ranges the device derives from the dynamic chunks, as [(type, start, end)].

    Mirrors FUN_00000c7c. Empty if either dynamic chunk is missing, which is the case that makes a
    gate-passing 0xF1 install nothing.
    """
    dyn = {c["type"]: c["values"] for c in mct["chunks"]}
    if 0x19 not in dyn or 0x1A not in dyn or not dyn[0x19] or not dyn[0x1A]:
        return []
    base, end = dyn[0x19][0], dyn[0x1A][0]
    if end < base + 2:
        return []
    return [(0x1B, base, base), (0x24, base + 1, base + 1), (0x1C, base + 2, end)]


def block_index(mct: dict) -> tuple:
    """The MCT block's index, as the loader derives it from the resident table.

    Returns (index, source_chunk_type) or (None, None) if no self-describing chunk is present.
    The index is in the loader's flash unit (see unit_from_mct); the byte address is
    index * unit.
    """
    by_type = {}
    for c in mct["chunks"]:
        by_type.setdefault(c["type"], c)
    for ctype, voff, addend in SELF_BLOCK_SOURCES:
        c = by_type.get(ctype)
        if c is None:
            continue
        nvals = (c["len"] - 4) // 4
        if voff + 4 > c["len"] or (voff - 4) // 4 >= nvals:
            continue
        idx = struct.unpack_from("<I", bytes().join(
            struct.pack("<I", v) for v in c["values"]), voff - 4)[0]
        return idx + addend, ctype
    return None, None


# The MCT block's byte address, per the loader: a block index shifted to 512-byte LBAs by
# (log2(block_size) - 9), the shift the loader stores as dev->0x34 = *0x4003005C - 9 (ARM
# 0x40014034). The block size comes from the table's chunk 0x26 (NAND Config); the loader's
# default when the table is absent is 0x80000 ("No MCT, assuming 8M device").
DEFAULT_BLOCK_SIZE = 0x80000
NAND_CONFIG_TYPE = 0x26
LBA_SHIFT_BASE = 9


def block_size(mct: dict) -> int:
    """The flash block size from the table's NAND Config chunk (0x26), else the loader default."""
    for c in mct["chunks"]:
        if c["type"] == NAND_CONFIG_TYPE and len(c["values"]) >= 2 and c["values"][1]:
            return c["values"][1]
    return DEFAULT_BLOCK_SIZE


def block_lba(mct: dict) -> int:
    """The block index as a 512-byte LBA: index << (log2(block_size) - 9). This is the shift the
    loader stores as dev->0x34 (ARM 0x40014034)."""
    idx, _ = block_index(mct)
    return 0 if idx is None else idx << ((block_size(mct).bit_length() - 1) - LBA_SHIFT_BASE)


def block_address(mct: dict) -> int:
    """The MCT block's BYTE address: index * block_size."""
    idx, _ = block_index(mct)
    return 0 if idx is None else idx * block_size(mct)


def unit_from_mct(mct: dict) -> int:
    """The range validator's multiplier is the MCT's block/sector size."""
    return int(mct.get("block_size") or mct.get("sector_size") or 0)


def format_report(mct: dict) -> str:
    out = ["MCT: magic 0x%08X  header_len 0x%02X  version %d  crc %s  %d chunks" % (
        mct["magic"], mct["header_len"], mct["header_version"],
        ("ok" if mct.get("crc_ok") else "MISMATCH"), len(mct["chunks"]))]
    for c in mct["chunks"]:
        vals = " ".join("0x%08X" % v for v in c["values"])
        out.append("  @0x%03X type=0x%02X %-22s len=0x%02X extra=0x%04X %s" % (
            c["offset"], c["type"], c["name"], c["len"], c["extra"], vals))
    return "\n".join(out)
