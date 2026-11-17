"""RTAS frame formats (decompile-derived).

TWO frame classes, decoded from the loader's own code:

1) COMMAND frames (host <-> device), compact, used by the RTAS command server
   (server loop FUN_00010bcc; reply builder FUN_00018fcc):
     {total u16}{cmd u8}{seq u8}{payload}{crc32}
     total = len(payload) + 8; crc32 covers the PAYLOAD ONLY
     (FUN_00018fcc: FUN_00001148(ctx, buf+4, payload_len, 0) then ~crc).
     The server reads cmd at object+2 and seq at object+3 -- i.e. the received
     buffer uses this same layout. CRC = standard CRC-32 (table @0x40026fc0,
     seed 0xffffffff, final ~crc == zlib.crc32).

2) DATA frames (magic-framed TLV chains), validated by FUN_00000408:
     {u32 magic 0x92be564a}{u32 header word}{TLV {type u8, len u8, payload}}...
     {TLV {0x09, len, crc32}}  crc over all preceding bytes.
     Walker FUN_00000528: TLVs start at byte 8, advance by len, stop on
     0xFF or len 0. header word: high16 < 2 (port index). Field types seen:
     0x18 base range, 0x19/0x1a singles, 0x1b/0x1c/0x1f/0x20/0x21/0x22/0x24
     (addr,size) pair lists (parser FUN_0001db2c, 50-entry table), 0x26
     partition entries, 0x29 span, 0x32 alternate layout.

Server command bytes (FUN_00010bcc): 0xB0 hello -> 0xD0 (4-byte payload);
0x15 alive (1-byte payload 0x11); 0xB1 flash id; 0xEF end; 0xD4 error;
0xF7 write-chunk family; 0xE4-0xEB storage ops.
"""
from __future__ import annotations
import struct

from .crc import crc32 as crc32_reflected
from ._s1_frames import build_s2, parse_s2
from .usbdev import EP_IN, EP_OUT, Session

MAGIC = 0x92BE564A
TLV_CRC = 0x09
TLV_END = 0xFF

CMD_HELLO = 0xB0
CMD_HELLO_REPLY = 0xD0
CMD_ALIVE = 0x15
CMD_FLASH_ID = 0xB1
CMD_END = 0xEF
CMD_ERROR = 0xD4

# Frame class = byte 0 of the packet. The loader's port poll (FUN_00018ecc) reads:
#   if (*(u16*)(buf+2) == received_len) {
#       if (buf[0] == 0) FUN_00018c00();            // control/descriptor -> engine
#       else if (buf[0] == 2 && port_state == 5) return 1;   // MESSAGE -> server
#   }
# So control-tier frames (the gate: cmd 7 / cmd 0x0A) start with 0x00, and RTAS
# command frames must start with 0x02. The server then reads cmd at object+2,
# where object = frame+2 = {total u16}{cmd}{seq}{payload}{crc} — i.e. the same
# layout as the reply builder FUN_00018fcc produces.
# Wire framings (see _s1_frames.py): stage 0 `00 00` = bootrom framing, accepted by
# the loader's descriptor ENGINE (its switch is on byte 4 = `type`, persona at byte 8);
# stage 2 `02 00` = flasher framing, routed by the port poll to the RTAS SERVER
# (`buf[0] == 2 && port_state == 5 -> return 1`). Stage 1 `01 00` is what the bootrom
# accepts to receive the RAM loader.
#
# The server reads the command at object+2 and replies FUN_00018fcc(0xD0, seq, 4, ...)
# immediately, with no CRC/length validation of the incoming message. The object layout
# equals the reply layout: {total u16}{cmd}{seq}{payload}{crc32}.
#
# Tag convention (corpus): {dir, cmd} -> a request carries {0xF0, cmd} and the device
# answers {0xFF, cmd} (observed: request tag 0x09F0 -> reply tag 0xFF09).
DIR_REQUEST = 0xF0
DIR_RESPONSE = 0xFF


def tag(cmd: int) -> int:
    """Stage-2 command tag: the command in the low byte, high byte 0 (PROTOCOL.md [V]).

    Observed host request tags are single bytes: 0x00F7 data write, 0x00B0 hello, and
    the device answers with its own tag (0x00DF ack, 0x00D0 hello reply). Direction is
    NOT encoded in a stage-2 tag (that is the stage-1 `dir` field).
    """
    return cmd & 0xFF


# ---------- command frames (compact) ----------

def cmd_frame(cmd: int, seq: int, payload: bytes = b"") -> bytes:
    """{total u16}{cmd u8}{seq u8}{payload}{crc32-over-payload} — the *inner/object* form.

    This is the layout the server reads (cmd at object+2, seq at object+3) and the
    layout the reply builder FUN_00018fcc writes. On the wire a command goes inside
    the stage-2 framing: build_s2(tag(cmd), payload).
    """
    total = len(payload) + 8
    return struct.pack("<HBB", total, cmd, seq) + payload + struct.pack("<I", crc32_reflected(payload))


def parse_cmd_frame(frame: bytes):
    """-> (cmd, seq, payload) | ('CRC_FAIL',) | ('SHORT',) | None."""
    if not frame or len(frame) < 8:
        return None
    total = struct.unpack_from("<H", frame, 0)[0]
    if total < 8 or len(frame) < total:
        return ("SHORT",)
    payload = frame[4:total - 4]
    crc = struct.unpack_from("<I", frame, total - 4)[0]
    if crc32_reflected(payload) != crc:
        return ("CRC_FAIL",)
    return (frame[2], frame[3], payload)


# ---------- data frames (magic + TLV) ----------

def tlv(t_type: int, payload: bytes = b"") -> bytes:
    """{type u8, len u8, payload}; len counts the two header bytes."""
    return bytes([t_type, len(payload) + 2]) + payload


def data_frame(cmd_type: int, payload: bytes = b"", header_word: int = 0) -> bytes:
    """Magic-framed data frame: magic + header + {cmd_type TLV} + {crc TLV}."""
    body = struct.pack("<II", MAGIC, header_word) + tlv(cmd_type, payload)
    return body + tlv(TLV_CRC, struct.pack("<I", crc32_reflected(body)))


def parse_data_frame(frame: bytes) -> dict:
    out = {"magic_ok": False, "tlvs": [], "crc_ok": None}
    if not frame or len(frame) < 10 or struct.unpack_from("<I", frame, 0)[0] != MAGIC:
        return out
    out["magic_ok"] = True
    i = 8
    while i + 2 <= len(frame):
        t, ln = frame[i], frame[i + 1]
        if ln == 0 or t == TLV_END:
            break
        payload = frame[i + 2:i + ln]
        if t == TLV_CRC:
            if len(payload) >= 4:
                out["crc_field"] = struct.unpack_from("<I", payload, 0)[0]
                out["crc_ok"] = out["crc_field"] == crc32_reflected(frame[:i])
        else:
            out["tlvs"].append((t, payload))
        i += ln
    return out


PERSONA_BOOTLOADER = b"RIM-BootLoader\x00\x00"
PERSONA_RAMLOADER = b"RIM-RAMLoader\x00\x00\x00"


def set_persona_ctrl(dev, persona: bytes = PERSONA_RAMLOADER, bm: int = 0x40,
                     req: int = 0x07, w_value: int = 0, w_index: int = 0, timeout: int = 3000):
    """Vendor control transfer carrying the persona string.

    The loader's descriptor engine (FUN_00018c00, reached from the port poll
    FUN_00018ecc) switches on byte 1 of the received packet and compares bytes
    2..17 with "RIM-BootLoader" / "RIM-RAMLoader" in its case 7 (request code
    7). It is fed by whatever packet arrives, so the persona must be delivered
    with the request code at byte 1 and the string at byte 2 -- i.e. as a
    control transfer, not the bulk control frame (whose command sits at byte 4).
    Passing this step moves the port state 0 -> 1; a second request moves it
    1 -> 5, the only state in which the RTAS server loop polls for messages.
    """
    return dev.ctrl_transfer(bm, req, w_value, w_index, persona, timeout=timeout)


class RTASSession(Session):
    """One RTAS session attempt against a fresh 0x8001 enumeration."""
    def __init__(self, dev, log_path="traffic.log"):
        super().__init__(dev, log_path=log_path, config=1)
        self.seq = 0
        self.exchanges = 0

    def _drain(self, tmo=300, ep: int = EP_IN):
        return self.t.read(ep, timeout=tmo)

    def send(self, cmd: int, payload: bytes = b"", tmo=4000,
             ep_out: int = EP_OUT, ep_in: int = EP_IN, wire: bool = True):
        self.seq += 1
        self._drain(500, ep=ep_in)
        frame = build_s2(tag(cmd), payload) if wire else cmd_frame(cmd, self.seq, payload)
        self.t.write(ep_out, frame)
        self.exchanges += 1
        r = self.t.read(ep_in, timeout=tmo)
        if not r:
            return None
        # The device answers in the stage-2 framing; its tag carries the reply command
        # (0xD0 for a 0xB0 hello). Fall back to the inner layout for non-stage-2 frames.
        try:
            d = parse_s2(r)
            return (d["tag"] & 0xFF, 0, d["payload"])
        except Exception:
            return parse_cmd_frame(r)

    def hello(self, tmo=4000):
        return self.send(CMD_HELLO, tmo=tmo)

    def alive(self, tmo=4000):
        return self.send(CMD_ALIVE, bytes([0x11]), tmo=tmo)

    def get_flash_id(self, tmo=4000):
        return self.send(CMD_FLASH_ID, tmo=tmo)

    def end(self, tmo=3000):
        return self.send(CMD_END, tmo=tmo)
