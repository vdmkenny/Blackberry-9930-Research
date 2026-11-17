"""CRC-32, single implementation for every tier.

Standard reflected CRC-32 (poly 0xEDB88320), seed 0xffffffff, final ~crc —
byte-identical to the loader's own table routine and to zlib.crc32.

Verified against the image: table at 0x40026fc0 (pointer stored at 0x1350) is
the standard table; FUN_00001128 seeds 0xffffffff, FUN_00001130 steps
`table[(b ^ crc) & 0xff] ^ (crc >> 8)`, FUN_0000125c finalizes with ~crc.
Reference: notes/vdmkenny-protocol-reference.md §2.8.
"""
from __future__ import annotations
import zlib


def crc32(data: bytes) -> int:
    """CRC-32 of `data` (matches the loader's FUN_00001128/1130/125c chain)."""
    return zlib.crc32(data) & 0xFFFFFFFF
