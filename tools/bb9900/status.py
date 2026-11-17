"""Stage-1 reply parsing (status decoding on top of the frame layer).

Frame parsing itself lives in _s1_frames.parse_s1 (single source of truth);
this module only maps the payload's status byte to text.

Reply families:
  payload[0] == 0x06 -> direct ack; code = payload[0]
  payload[0] == 0x15 -> status reply; code = payload[4]

Status text exists only for codes with verified meaning; unknown codes
report raw values.
"""
from __future__ import annotations
from enum import IntEnum

from ._s1_frames import parse_s1


class Status(IntEnum):
    BLOCK_OK      = 0x01
    OK            = 0x06
    VALIDATION    = 0x03
    VERIFY_NONCONFORM = 0x0A
    EXEC_REFUSED  = 0x08


_STATUS_TEXT = {
    Status.BLOCK_OK: "block accepted",
    Status.OK: "accepted (ok)",
    Status.VALIDATION: "rejected: range/length validation failed",
    Status.VERIFY_NONCONFORM: "verify: image does not conform",
    Status.EXEC_REFUSED: "exec refused: prerequisite unmet (verify first)",
}


def parse_s1_reply(frame: bytes) -> dict:
    """parse_s1 (crc-checked) + status decoding."""
    out = {"raw": frame, "raw_len": len(frame) if frame else 0}
    if not frame or len(frame) < 16 or frame[:2] != b"\x01\x00":
        return out
    try:
        d = parse_s1(frame)
    except Exception:
        return out
    payload = d["payload"]
    out.update(seq=d["seq"], cmd=d["cmd"], dir=d["dir"], payload=payload, crc_ok=True)
    if len(payload) >= 5 and payload[0] == 0x15:
        out["status_raw"] = payload[4]
    elif len(payload) >= 1 and payload[0] == 0x06:
        out["status_raw"] = payload[0]
    if "status_raw" in out:
        v = out["status_raw"]
        out["status"] = Status(v) if v in Status._value2member_map_ else None
    return out


def human(frame: bytes) -> str:
    if not frame:
        return "silent (no reply)"
    d = parse_s1_reply(frame)
    st = d.get("status")
    if st is not None and st in _STATUS_TEXT:
        return _STATUS_TEXT[st]
    if "status_raw" in d:
        return f"status 0x{d['status_raw']:02x} (unmapped - raw payload {d['payload'].hex()})"
    return f"reply {d['raw_len']}B (no status field) crc_ok={d.get('crc_ok')}"
