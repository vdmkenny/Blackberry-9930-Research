"""bb9900 — BlackBerry Bold 9900/9930 (MSM8655, BBOS 7) host-side protocol library.

Every wire form in this package is corpus- or capture-derived and live-verified
unless explicitly marked UNVERIFIED. See notes/vdmkenny-protocol-reference.md.
"""
__version__ = "1.0.0"

VID_RIM = 0x0FCA

# Device states (USB PID)
PID_BOOTROM_WAIT = 0x0001   # bootrom download window (reachable via RAMLoader warm reboot)
PID_NO_BATTERY   = 0x0004   # exposes MSC iface (macOS-claimed)
PID_LOADER       = 0x8001   # the running RIM loader (own USB stack, 512B endpoints)
PID_BOOTED_JVM   = 0x8004   # composite device / recovery JVM (507 screen lives here)
PID_OSBL         = 0x100E   # never observed on this unit

# Reply status codes (measured)
STATUS_OK        = 0x06     # verify pass / block accepted
STATUS_VALIDATION= 0x03     # range/length validation failed (measured on length-lie)
STATUS_VERIFY_ALT= 0x0A     # verify of non-conforming image (69MB SFI)
STATUS_EXEC_REF  = 0x08     # exec accepted-but-refused (extra gate unmet)

# Capability units (from SetMode acks)
UNIT_BOOTROM = 0x7FC        # 2044 B — bootrom per-write unit
UNIT_LOADER  = 0x1FC        # 508 B   — loader per-write unit
