"""RIM "Control Channel" protocol (host: BbDevMgr.exe).

Provenance: decompiled from recon/device-day/BbDevMgr.exe (372,736 B).
Verified facts and where they come from:

- NAK is signalled by byte 0 of a message being 0x09; anything else is an ACK.
  (FUN_00410649: `if (*param_2 == '\\t') ... "Control Channel: Got a NAK"`)
- The message length is a u16 at offset +2.
  (`*(ushort *)(param_3 + 2)` bounds-checked 8..0x4000 in FUN_00411c16.)
- The message type is a byte at offset +4; the receive dispatch switches on it:
  0 = CODE_REJECT, 1 = ECHO_REQUEST, 2 = ECHO_REPLY, 4 = RESET_REPLY,
  5 = INFO_REQUEST (FUN_00411c47..FUN_00411d9f).
- On NAK the u16 at +0x14 is an index into a 6-entry code table at 0x443110;
  index >= 6 yields 0x80044005 (-0x7fffbffb, "Unexpected transport channel.").
- On ACK the payload is copied from +0x14 with length `total - 0x18`, i.e. the
  frame carries 0x14 bytes of header and a 4-byte trailer (FUN_0040cf54).
- Message types 0xffff0003 (RESET_REPLY) and 0xffff0004 are sent as
  FUN_00414937(..., type, buf, *(u16*)(buf+2), ...).
- Channel lifecycle messages seen as strings: OPEN_REQUEST, OPEN ACK, OPEN NAK,
  INFO_REQUEST/INFO_REPLY, ECHO_REQUEST/ECHO_REPLY, RESET_REPLY, CODE_REJECT,
  DEVICE_FAILURE, TERM_REQUEST, EVENT_CHANNEL_CONNECT, QUEUEDEAD.

IOCTLs used against RimUsb.sys (DeviceIoControl):
  0x222044 = GET_DRIVER_KEY   (out: driver key, prefixed "USB\\")
  0x222048 = SET_DRIVER_KEY   (in: devnode/parent string)
Driver registry key: SYSTEM\\CurrentControlSet\\Services\\RimUsb\\Parameters.

OPEN / not yet verified:
- the exact meaning of byte +1 (used as a channel handle downstream),
- the 4-byte trailer (candidate: CRC-32; not yet read),
- which message type value carries OPEN_REQUEST on the wire.
"""
from __future__ import annotations
import struct

NAK = 0x09
HDR = 0x14          # header bytes before the payload
TRAILER = 4         # bytes after the payload (payload len = total - HDR - TRAILER)

# message types (receive dispatch)
MSG_CODE_REJECT = 0x00
MSG_ECHO_REQUEST = 0x01
MSG_ECHO_REPLY = 0x02
MSG_RESET_REPLY = 0x04
MSG_INFO_REQUEST = 0x05
# verified: the open-request path tests `byte [msg+4] == 7` and requires the
# frame length (u16 at +2) to be >= 0x18 (BbDevMgr 0x411a2d).
MSG_OPEN_REQUEST = 0x07

# open ack/nak path (BbDevMgr 0x411e30): frame length >= 0x1a, and a 16-byte
# block at +4 is memcmp'd against the pending channel's stored name (chan+0x14),
# while byte +3 is compared with chan+0x28.
OPEN_REQ_MIN = 0x18
OPEN_ACK_MIN = 0x1A
OPEN_NAME_LEN = 0x10

# channel events (dispatcher BbDevMgr 0x405f9e..0x406101, name per constant)
EVENT_NOTIFY_CHANNEL = 0x20003
EVENT_CHANNEL_CONNECT = 0x20004
EVENT_CHANNEL_CLOSE = 0x20005
EVENT_NOTIFY_QUEUEDEAD = 0x20006
EVENT_TRIGGER_READ = 0x30000

# message types (send path, 32-bit codes)
MSG_SEND_RESET_REPLY = 0xFFFF0003
MSG_SEND_TYPE_4 = 0xFFFF0004

# DeviceIoControl codes against RimUsb.sys
IOCTL_GET_DRIVER_KEY = 0x222044
IOCTL_SET_DRIVER_KEY = 0x222048

DRIVER_REG_KEY = "SYSTEM\\CurrentControlSet\\Services\\RimUsb\\Parameters"

# 6-entry NAK code table at 0x443110 (read out of the image):
#   0x80040000 .. 0x80040005 - RIM channel/RTAS error codes.
# Loader.exe's ramimage upload interprets 0x80040001 and 0x80040002 specially
# (`cmp eax, 0x80040001 / 0x80040002` in the F009 path), confirming these are
# device-returned channel errors, not host-local ones.
NAK_CODE_TABLE = [0x80040000, 0x80040001, 0x80040002, 0x80040003, 0x80040004, 0x80040005]
NAK_CODE_TABLE_ADDR = 0x443110
ERR_CHANNEL_0 = 0x80040000
ERR_CHANNEL_1 = 0x80040001
ERR_CHANNEL_2 = 0x80040002
ERR_UNEXPECTED_TRANSPORT = 0x80044005  # index >= 6 fallback (-0x7fffbffb)

# Verified meanings, from Loader.exe's ramimage-upload branch targets:
#   0x80040001 -> "ramimage channel not supported!"   (push 0x940e90 @ 0x5b690a)
#   0x80040002 -> "ramimage channel already open"     (push 0x940eb0 @ 0x5b6903)
ERR_TEXT = {
    0x80040001: "ramimage channel not supported!",
    0x80040002: "ramimage channel already open",
    0x80040006: "channel open timeout",          # BbDevMgr 0x4104ce, "Got a timeout on channel"
}
ERR_OPEN_ABORTED = 0x80004004   # "ControlChannel::OpenChannel failed, aborting open on %ls"
ERR_ALLOW_OPEN_FALSE = 0x80004005  # allowOpenChannelReqs == FALSE path


def err_text(code: int) -> str:
    return ERR_TEXT.get(code, f"channel error {code:#010x}")


def parse(msg: bytes) -> dict:
    """Parse a Control Channel message. Field offsets per the decompile."""
    out = {"raw_len": len(msg), "nak": None, "type": None, "length": None, "payload": None}
    if len(msg) < HDR + TRAILER:
        return out
    out["nak"] = msg[0] == NAK
    out["chan"] = msg[1]
    out["length"] = struct.unpack_from("<H", msg, 2)[0]
    out["type"] = msg[4]
    if out["nak"]:
        idx = struct.unpack_from("<H", msg, 0x14)[0]
        out["nak_code_index"] = idx
        out["nak_code"] = NAK_CODE_TABLE[idx] if idx < len(NAK_CODE_TABLE) else ERR_UNEXPECTED_TRANSPORT
    else:
        n = out["length"] - HDR - TRAILER
        if 0 <= n:
            out["payload"] = msg[HDR:HDR + n]
    return out


def build(msg_type: int, chan: int = 0, payload: bytes = b"", trailer: bytes = b"\x00\x00\x00\x00",
          nak: bool = False) -> bytes:
    """Build a Control Channel message.

    Header: [0]=status (0x09 = NAK), [1]=channel, [2..3]=u16 total length,
    [4]=message type, [5..0x13]=rest of header, payload at 0x14, 4-byte trailer.
    """
    total = HDR + len(payload) + TRAILER
    head = struct.pack("<BBHB", NAK if nak else 0, chan, total, msg_type)
    return head + bytes(HDR - len(head)) + payload + trailer
