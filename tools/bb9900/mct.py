"""The MCT (Memory Configuration Table) - the device's own partition/region model.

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

So: **the MCT is a FLASH BLOCK, and it is the source of the flash ID, the chip count, the OS
address, the total size, and the BLOCK and SECTOR SIZES.** The host reads it off the device - or
supplies it from outside ("External MCT/HWV").

Structure (chunked; the field offsets/sizes and the checksum algorithm are NOT established):

    header    Num Records, Data Checksum, Header Version, Header Length
    chunks    Type: 0x%02X, Chunk Header, Block Size, Headers Length
    records   ID: 0x%08X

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
      can be supplied from outside the device, which is how a factory flow rebuilds it.

STATUS OF THIS MODULE: the MODEL and the region NAMES are established from the host tool. The MCT's
BYTE LAYOUT is NOT yet known, nor is the block's absolute address/index as the loader sees it, nor the
MCT's correct content source. `parse()` therefore raises rather than guessing.
"""
from __future__ import annotations

# The region names the host reports, in its own order and wording (its diagnostics print one line
# per region). Taken verbatim from Loader-2012.exe's format strings.
MCT_REGION_NAMES = (
    "MBR",
    "MCT",
    "Bootrom",
    "Bootrom 2nd",
    "Bootrom RSRV",
    "Flash Chip",
    "OS Fixed",
    "OS Dynamic",
    "OS Installer",
    "OS NV",
    "FS Fixed",
    "FS Dynamic",
    "FS Fix Min",
    "FS Nand FAT",
    "FS Native",
    "AppStore",
    "Apps EFS",
    "Cal Working",
    "Cal Backup",
    "MFG Data",
    "Modem EFS",
    "BSNRegion",
    "Branding",
    "BugDisp",
    "Radio Fixed",
    "QualComm NV",
    "NAND Test",
    "MMC Enhanced",
    "GP0 MMC",
    "GP1 MMC",
    "GP2 MMC",
    "GP3 MMC",
    "Boot0 MMC",
    "Boot1 MMC",
    "QNX Partition",
)

# The host distinguishes where the table comes from; the second is the repair route.
MCT_SOURCES = ("device flash block", "external (host-supplied)")

# Fields the host reports as coming FROM the MCT. Each is a "no MCT!" error in the host when the
# table is unavailable, which is what makes the attribution certain.
MCT_FIELDS = ("flash_id", "chip_count", "os_address", "total_size", "block_size", "sector_size")

# The host's own diagnostics for a region line, showing what a region entry carries.
REGION_FIELDS = ("virt_base", "virt_end", "phys", "sectors", "blocks", "total", "flags")


def parse(buf: bytes) -> dict:
    """Decode an MCT block. NOT IMPLEMENTED - the byte layout is not yet known.

    Raises rather than guessing. Fill this in from the static extraction of RIM's host tool, then
    validate it against a real dump before any device use.
    """
    raise NotImplementedError(
        "the MCT byte layout is not established yet. It is being extracted statically from "
        "Loader-2012.exe and BBCFPCOM.dll. Do not invent it - this is a boot-critical structure.")


def unit_from_mct(mct: dict) -> int:
    """The range validator's multiplier is the MCT's block/sector size."""
    return int(mct.get("block_size") or mct.get("sector_size") or 0)
