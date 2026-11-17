"""The MCT (Memory Configuration Table) - the device's own partition/region model.

Established from RIM's OWN host tool (`Loader-2012.exe`), whose diagnostics name every field it
reads. These strings are the evidence; they are quoted verbatim:

    MCT:          block %d
    External MCT/HWV:  %sabled
    Flash ID: no MCT!        Number of chips: no MCT!
    OS Address: no MCT!      Total Size: no MCT!
    Block Size: %u           Sector Size: %d
    MCT: Error in MCT:
    %i,%i,%i (Version, Requested Region, Actual Region)
    %-14s     error retrieving partition info

So: **the MCT is a FLASH BLOCK, and it is the source of the flash ID, the chip count, the OS
address, the total size, and the BLOCK and SECTOR SIZES.** The host reads it off the device - or
supplies it from outside ("External MCT/HWV").

WHY THIS MATTERS (see reference 2.43 and 2.50):

- The loader's range validator (FUN_0001da14) checks against a region table that comes FROM the
  MCT block. The loader reads that block lazily into RAM 0x400304C0.
- The validator's multiplier - the "unit" at RAM 0x40030054, previously unattributable - is the
  MCT's block/sector size.
- **The MCT block is what our 0xF1 frames rewrote on the 9900.** That is why the range commands
  now return SILENCE rather than the 0xCE/0x03 rejection (the loader cannot read the block at all)
  and why the OS will not boot.
- **The repair mechanism is RIM's own: `External MCT/HWV`.** The MCT can be supplied from outside
  the device, which is how a factory flow rebuilds a device whose on-flash table is unusable.

STATUS OF THIS MODULE: the MODEL and the region NAMES are established from the host tool. The
MCT's BYTE LAYOUT is NOT yet known - it is the subject of a static extraction from Loader-2012.exe
and BBCFPCOM.dll. `parse()` therefore raises rather than guessing: an invented layout for a
boot-critical structure is exactly the kind of reconstruction that damaged this device twice.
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
        "Loader-2012.exe and BBCFPCOM.dll. Do not invent it - this is a boot-critical structure "
        "and a reconstructed layout is what damaged the device (reference 2.49).")


def unit_from_mct(mct: dict) -> int:
    """The range validator's multiplier is the MCT's block/sector size."""
    return int(mct.get("block_size") or mct.get("sector_size") or 0)
