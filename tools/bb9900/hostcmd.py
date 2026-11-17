"""The loader's command set and status bytes, named from RIM's own host tool.

Every name, every cmd/reply pair and every status meaning here is taken from Loader-2012.exe (the
2012 apploader, PE32, image base 0x400000, sha256 ffca522a350d84891f45...). It is the authoritative
host side of the RTAS protocol: the device-side handler map lives in the loader blob and is recorded
in notes/vdmkenny-protocol-reference.md section 5.

Sources inside Loader-2012.exe
-----------------------------
FUN_005f93b0   send one command frame. Called directly as FUN_005f93b0(0xef,...) and (0xdf,...) for
               the two commands that bypass the exchange.
FUN_005f9450   receive one reply. Returns nonzero on transport failure.
FUN_005db810   the exchange: send, receive, apply the retry loop, then decode the status.
FUN_005db430   the status decoder. Maps the reply's status byte to a host error code.

The exchange (FUN_005db810)
---------------------------
    send(cmd, len)
    do {
        recv(&status)
        switch (status) {
            case 0x19: resend(cmd); break;        // device asked for the frame again
            case 0x18: /* the payload names a RAM image the device wants */ break;
            case 0x1A: /* QCFM idle timeout, the host attempts recovery */ break;
        }
    } while (status in (0x18, 0x19, 0x1A));
    decode_status(status)

So 0x19, 0x18 and 0x1A are NOT terminal: the exchange absorbs them and re-sends. A caller that
implements its own retry loop is modelling a different, coarser retry (see RETRY_HOST_TIMEOUT).

The status decoder (FUN_005db430)
---------------------------------
    status == expected            -> 0 (success)
    0x1F                          -> timeout, or device removal when the device is gone
    0x0F                          -> "CRC error on host"
    0x2E                          -> "Security Failure on device"
    0x2D                          -> "USB driver does not support RTAS"
    0x16                          -> "Failure: missing required access permissions"
    0x15                          -> generic failure; the detail byte sits at reply+0x4020
    0x15 + detail 0x04            -> "Command is not supported on this device"
    0x15 + detail 0x03/0x12/0x13/0x14 -> "Command failed due to flash operation failure"
    anything else                 -> "Unexpected response. Expecting 0x%02X, Actual 0x%02X" -> 0x6C

0x6C therefore means "the reply was not the expected status and was not a recognised fault". The
callers treat 0x6C as retryable and then inspect the RAW status byte for device-specific codes; the
raw codes seen in the callers are RANGE_OUT_OF_RANGE, ALIGNMENT, OVERFLOW and WRITE_PROTECTED below.
"""

# ---------------------------------------------------------------------------------------------
# Status bytes
# ---------------------------------------------------------------------------------------------

STATUS_SUCCESS = 0x00          # placeholder; success is "status == expected reply"

# Non-terminal statuses absorbed by the exchange (FUN_005db810).
STATUS_RETRY = 0x19            # device requests the frame again; the host re-sends it
STATUS_RAMIMAGE = 0x18         # payload names a RAM image; logged as "RAMIMAGE: %s"
STATUS_IDLE_TIMEOUT = 0x1A     # QCFM idle timeout; the host attempts recovery

# Terminal statuses decoded by FUN_005db430.
STATUS_TIMEOUT = 0x1F          # timeout, or device removal if the device has gone
STATUS_CRC_ERROR = 0x0F        # "CRC error on host"
STATUS_SECURITY = 0x2E         # "Security Failure on device"
STATUS_NO_RTAS = 0x2D          # "USB driver does not support RTAS"
STATUS_NO_PERMISSION = 0x16    # "Failure: missing required access permissions"
STATUS_FAILED = 0x15           # generic failure; detail byte at reply+0x4020

# Detail byte accompanying STATUS_FAILED.
DETAIL_NOT_SUPPORTED = 0x04    # "Command is not supported on this device"
DETAIL_FLASH_OP = (0x03, 0x12, 0x13, 0x14)   # "flash operation failure"

# Raw device statuses the callers inspect once the decoder has returned 0x6C.
RANGE_OUT_OF_RANGE = 0xCE      # "The flash region specified is out of range"
ALIGNMENT = 0xCF               # "not a multiple of a DWORD / WORD"
OVERFLOW = 0x11                # "Failure: overflow"
WRITE_PROTECTED = 0xD4         # "The flash region specified is write protected"

# Host-side codes returned by the decoder (not device bytes).
HOST_UNEXPECTED = 0x6C         # "Unexpected response" - retry, then inspect the raw status
HOST_TIMEOUT = 0x0F
HOST_REMOVED = 0x28
HOST_SECURITY = 0x49
HOST_NO_RTAS = 0x5F
HOST_NO_PERMISSION = 0x6B
HOST_NOT_SUPPORTED = 0x20
HOST_FLASH_FAILURE = 0x8E

STATUS_NAMES = {
    STATUS_RETRY: "retry requested (non-terminal, the host re-sends)",
    STATUS_RAMIMAGE: "RAM image named in the payload (non-terminal)",
    STATUS_IDLE_TIMEOUT: "QCFM idle timeout (non-terminal, host recovers)",
    STATUS_TIMEOUT: "timeout, or device removal",
    STATUS_CRC_ERROR: "CRC error on host",
    STATUS_SECURITY: "security failure on device",
    STATUS_NO_RTAS: "USB driver does not support RTAS",
    STATUS_NO_PERMISSION: "missing required access permissions",
    STATUS_FAILED: "generic failure, detail byte at reply+0x4020",
    RANGE_OUT_OF_RANGE: "flash region out of range",
    ALIGNMENT: "address or length not a multiple of a DWORD / WORD",
    OVERFLOW: "overflow",
    WRITE_PROTECTED: "flash region is write protected",
}

# ---------------------------------------------------------------------------------------------
# Retry policy
# ---------------------------------------------------------------------------------------------

# The exchange's own retry is driven by STATUS_RETRY; the retry count is bounded by the device
# record's field at +0x801C and the host sleeps 300 ms between attempts (see every caller's
# `Sleep(300)` loop). A reply timeout surfaces to the caller as HOST_UNEXPECTED.
RETRY_SLEEP_MS = 300
RETRY_LIMIT_FIELD = 0x801C     # offset in the host's device record

# ---------------------------------------------------------------------------------------------
# Commands. cmd -> (reply, name, notes)
# ---------------------------------------------------------------------------------------------

COMMANDS = {
    # --- RAM image / handshake tier ---------------------------------------------------------
    0xAF: (0x29, "SET_RAMIMAGE_TEST_MODE", "Setting RAMImage test mode (0x%08X)"),
    0xB0: (0xD0, "HANDSHAKE", "4-byte reply; 'Connected to BootImage' / 'Connected to RAM Image'"),
    0xB3: (0xB4, "GET_LOADER_ACTION_LOG", "LAL_RESPONSE"),
    0xB4: (0xD2, "GET_FLASH_REGIONS_INFO", ""),
    0xB5: (0xD3, "GET_FLASH_INFO", ""),
    0xB6: (0xF2, "USBMS", "USB mass storage control; USBMSON / USBMSOFF / USBMSFORCE"),
    0xB7: (0xF3, "HASH_BOOTROM", ""),
    0xBB: (0xFB, "SET_BOOT_REGION", "reply is the boot count response"),
    0xBC: (0xBB, "SET_LOAD_STATUS", "no log strings in the sender"),
    0xBD: (0xBE, "GET_HARDWARE_ID_OVERRIDE", ""),
    0xBE: (0xBF, "SET_HARDWARE_ID_OVERRIDE", ""),
    0xBF: (0xD9, "GET_DRAM_INFO", ""),

    # --- identity and metrics ---------------------------------------------------------------
    0xD9: (0xC9, "GET_MEMCFGTABLE", "the MCT read; payload is the MCT block"),
    0xDA: (0xCA, "HIS", ""),
    0xDB: (0xCB, "GET_VENDOR_ID", ""),
    0xE7: (0xD1, "GET_DEVICE_PIN", ""),
    0xE9: (0xFB, "GET_BOOT_COUNT", "reply is BOOT_COUNT_RESPONSE"),
    0xEA: (0xFC, "GET_DEVICE_BSN", ""),
    0xEC: (0xFD, "GET_BLOCKED_OS_CFP", ""),
    0xED: (0xFE, "GET_BLOCKED_RADIO_OS_CFP", ""),
    0xF4: (0xF7, "GET_NUM_UMPS", ""),
    0xF5: (0xF8, "GET_UMP_INFO", ""),

    # --- flash read / verify / dump ----------------------------------------------------------
    0xDC: (0xCC, "DO_CRC_VERIFY", "request payload 0x24 bytes; reply carries a 4-byte CRC"),
    0xDD: (0xCD, "FLASH_DUMP", "reply DONE_FLASH_DUMP"),
    0xD6: (0xC6, "RAM_DUMP", "Dumping Ram 0x%08X - 0x%08X"),
    0xE5: (0xE9, "READ", "device-side; not sent by this host path"),

    # --- flash write ------------------------------------------------------------------------
    0xEE: (0xDE, "ERASE_SECTOR", "address + length; length must be a DWORD multiple"),
    0xFD: (0xDF, "FLASH_DATA", "stage data; sent via FUN_005f93b0, not the exchange"),
    0xC0: (0x06, "COMPLETE", "durability commit; sent via FUN_005f93b0"),
    0xEF: (0xC7, "EXIT", "leaves the service loop; sent via FUN_005f93b0, send LAST"),

    # --- MCT management ---------------------------------------------------------------------
    0xF1: (0xF6, "UPGRADE_MCT_TO_RESIZABLE", "installs a partition range table"),
    0xF2: (0xF5, "RESIZE_MCT_PARTITION", ""),
    0xF3: (0xF4, "ERASE_ALL_MCT", "device side FUN_00011b74(void) -> FUN_00012cd8(0x40030070)"),
    0xF6: (0xF9, "DOWNGRADE_MCT_FROM_RESIZABLE", ""),

    # --- installer / misc -------------------------------------------------------------------
    0xE0: (0xC3, "REMOVE_INSTALLER", "reply INSTALLER_REMOVED"),
    0xE2: (0xED, "FIXMISC", "reply FIXMISC_RESPONSE"),
    0xE3: (0xF1, "ADD_OS_EXTENDED", ""),

    # --- destructive ------------------------------------------------------------------------
    0xD4: (0xC4, "APPSTORE_NUKE", ""),
    0xD5: (0xC5, "SUPER_NUKE", ""),

    # --- security ---------------------------------------------------------------------------
    0xC1: (0x40, "SETAUTHKEY", "reply PROVISION_AUTHKEY_RESPONSE"),
}

# Commands the host sends through FUN_005f93b0 directly rather than through the exchange. They have
# no reply expected by the exchange; the caller reads the reply itself.
DIRECT_SEND = (0xFD, 0xC0, 0xEF)

# Commands whose reply is not a status byte but a payload the caller parses.
PAYLOAD_REPLIES = {
    0xDC: "u32 CRC",
    0xD9: "MCT block",
    0xB4: "flash region table",
    0xB5: "flash info",
    0xE5: "u32 capacity + data",
    0xF4: "u32 count",
    0xF5: "UMP record",
}


def name(cmd: int) -> str:
    """Human name for a command byte."""
    e = COMMANDS.get(cmd)
    return e[1] if e else "UNKNOWN"


def reply_for(cmd: int):
    """The reply byte the host expects for a command, or None."""
    e = COMMANDS.get(cmd)
    return e[0] if e else None


def status_name(b: int) -> str:
    return STATUS_NAMES.get(b, "unknown status")


def is_nonterminal(b: int) -> bool:
    """True for the statuses the exchange absorbs and retries."""
    return b in (STATUS_RETRY, STATUS_RAMIMAGE, STATUS_IDLE_TIMEOUT)
