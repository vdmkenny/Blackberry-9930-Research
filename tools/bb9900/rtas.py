"""RTAS / loader frame formats (decompile-derived).

Requests (host -> device): magic-framed TLV chains, validated by FUN_00000408:
  {u32 magic = 0x92be564a}
  {u32 header word}          (FUN_00000408 checks word[1] >> 16 < 2; semantics OPEN)
  {TLV entries {type u8, len u8, payload}}...
  {TLV {0x09, len, crc32 u32}}   crc over all preceding bytes
Walker FUN_00000528 advances by len; stops on type 0xFF or len 0.

Replies (device -> host): encoder FUN_00018fcc, asymmetric to requests:
  {total u16}{cmd u8}{seq u8}{payload}{crc32 u32}   reflected CRC 0xEDB88320

Server command bytes (FUN_00010bcc): 0xB0 hello -> 0xD0; 0xB1 flash id;
0xEF end (reboots); 0xF7 write-chunk family; 0xE4-0xEB storage ops.
"""
from __future__ import annotations
import struct

from .usbdev import Logged, claim

EP_OUT, EP_IN = 0x02, 0x82

MAGIC = 0x92BE564A
TLV_CRC = 0x09
TLV_END = 0xFF


def crc32_reflected(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def tlv(t_type: int, payload: bytes = b"") -> bytes:
    """{type u8, len u8, payload}; len counts the two header bytes."""
    return bytes([t_type, len(payload) + 2]) + payload


def request(cmd: int, payload: bytes = b"", header_word: int = 0) -> bytes:
    """Host -> device frame: magic + header + {cmd TLV} + {crc TLV}."""
    body = struct.pack("<II", MAGIC, header_word) + tlv(cmd, payload)
    return body + tlv(TLV_CRC, struct.pack("<I", crc32_reflected(body)))


def parse_request(frame: bytes) -> dict:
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


def rtas_frame(cmd: int, seq: int, payload: bytes = b"") -> bytes:
    """Reply-side frame (device -> host format), for host-side tests."""
    total = 8 + len(payload)
    body = struct.pack("<HBB", total, cmd, seq) + payload
    return body + struct.pack("<I", crc32_reflected(body))


def rtas_parse(frame: bytes):
    """Parse a reply-side frame -> (cmd, seq, payload) or ('CRC_FAIL',) or None."""
    if not frame or len(frame) < 8:
        return None
    total = struct.unpack_from("<H", frame, 0)[0]
    if len(frame) < total or total < 8:
        return None
    body, crc = frame[:total - 4], struct.unpack_from("<I", frame, total - 4)[0]
    if crc32_reflected(body) != crc:
        return ("CRC_FAIL",)
    return (frame[2], frame[3], frame[8:total - 4])


class RTASSession:
    """One session attempt against a fresh 0x8001 enumeration."""

    def __init__(self, dev, log_path="traffic.log"):
        self.dev = dev
        claim(dev, config=1)
        self.t = Logged(dev, log_path)
        self.seq = 0
        self.exchanges = 0

    def _drain(self, tmo=300, ep: int = EP_IN):
        return self.t.read(ep, timeout=tmo)

    def send(self, cmd: int, payload: bytes = b"", tmo=4000,
             ep_out: int = EP_OUT, ep_in: int = EP_IN):
        self.seq += 1
        self._drain(500, ep=ep_in)
        self.t.write(ep_out, request(cmd, payload))
        self.exchanges += 1
        r = self.t.read(ep_in, timeout=tmo)
        return rtas_parse(r) if r else None

    def hello(self, tmo=4000):
        return self.send(0xB0, tmo=tmo)

    def get_flash_id(self, tmo=4000):
        return self.send(0xB1, tmo=tmo)

    def end(self, tmo=3000):
        return self.send(0xEF, tmo=tmo)
