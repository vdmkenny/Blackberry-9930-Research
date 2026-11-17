"""Wire formats that are LIVE-WORKING paths.

Stage-1 builders are imported from the capture-derived, battle-tested module
(88-block and 34,167-block streams accepted on-device) — not reimplemented.
Closed paths (JL put tier, SLIP ladder, DIAG) are deliberately NOT exposed:
they are documented dead ends (see notes/vdmkenny-protocol-reference.md §5-§12).
"""
from __future__ import annotations
import struct

# --- the proven stage-1 builder (single source of truth) ----------------------
from ._s1_frames import build_s1, parse_s1, build_s0, DIR_REQUEST, DIR_RESPONSE


def control_frame(cmd: int, data: bytes = b"", mode: int = 0xFF) -> bytes:
    """Control tier: {00 00, len u16, cmd u8, mode u8, 00 00, data}. Byte-exact
    vs traffic.log."""
    return struct.pack("<HHBBH", 0, 8 + len(data), cmd, mode, 0) + data


PERSONA_BOOTLOADER = b"RIM-BootLoader".ljust(15, b"\0") + b"\x01"
PERSONA_RAMLOADER  = b"RIM-RAMLoader\0\0\0\1".ljust(16, b"\0")
PERSONA_JAVALOADER = b"RIM-JavaLoader".ljust(15, b"\0") + b"\x01"

LENGTH_ANNOUNCE = b"\x00\x08\x00"


def s1_write_block(seq: int, addr: int, data: bytes) -> bytes:
    """cmd-04 write-memory block: {addr u32, len u32, data}."""
    return build_s1(seq, 0x04, DIR_REQUEST, struct.pack("<II", addr, len(data)) + data)
