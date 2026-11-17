"""Working wire formats.

Stage-1 builders import the capture-derived module directly. Closed paths
(JL put, SLIP, DIAG) are not exposed; see protocol reference §5-§12.
"""
from __future__ import annotations
import struct

# --- the proven stage-1 builder (single source of truth) ----------------------
from ._s1_frames import build_s1, parse_s1, build_s0, DIR_REQUEST, DIR_RESPONSE


def control_frame(cmd: int, data: bytes = b"", mode: int = 0xFF) -> bytes:
    """Control tier: {00 00, len u16, cmd u8, mode u8, 00 00, data}."""
    return struct.pack("<HHBBH", 0, 8 + len(data), cmd, mode, 0) + data


PERSONA_BOOTLOADER = b"RIM-BootLoader".ljust(15, b"\0") + b"\x01"
PERSONA_RAMLOADER  = b"RIM-RAMLoader\0\0\0\1".ljust(16, b"\0")
PERSONA_JAVALOADER = b"RIM-JavaLoader".ljust(15, b"\0") + b"\x01"

LENGTH_ANNOUNCE = b"\x00\x08\x00"


def s1_write_block(seq: int, addr: int, data: bytes) -> bytes:
    """cmd-04 write-memory block: {addr u32, len u32, data}."""
    return build_s1(seq, 0x04, DIR_REQUEST, struct.pack("<II", addr, len(data)) + data)
