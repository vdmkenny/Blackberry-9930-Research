"""The BlackBerry module store (JVM flash filesystem) - decoded format.

The 507 "Reload Software" state is corruption of THIS structure, so this module records
what we decoded, as code rather than prose. Everything here is static analysis of the
JVM/OS binaries (RTTI names VMNandFileSystem / VMBlockFileSystem / VMBackingFileSystem,
and the decompiled FS init paths); the full evidence trail with file offsets is in
research/store-format.md.

THE KEY NEGATIVE RESULT - the reason this file exists:

    The module store is NOT part of the OS image. Both 9900 SFI images contain ZERO hits
    of STORE_MAGIC and ZERO of the module-descriptor magics, and the image's 5,637 records
    are a SPARSE RAM IMAGE (their destinations are RAM load addresses such as 0x40000000
    OSBL and 0x49AD0000, not flash addresses).

    The store is device-specific runtime state. A corrupt store therefore CANNOT be
    repaired by writing bytes sourced from the image - no such bytes exist. Flashing a
    full OS re-creates the store from scratch, and that is the repair route.

Layout, little-endian throughout:

    sector header (0x0C bytes)
      +0x00  u32  magic = 0xDA7ABA5E
      +0x04  u8   version = 2

    record header (8 bytes), payload follows immediately
      +0x00  u16  size
      +0x02  u16  handle
      +0x04  u8   f0    0xFF marks end of sector
      +0x05  u8   f1
      +0x06  u8   f2
      +0x07  u8   f3    0xFF = uncommitted, 0x00 = committed
             u32  id, then the payload

    module descriptors
      id 0xFFFFDA7A = creating, 0xFFFFDA7B = installed, 0x58-byte record

    bookkeeping: per-sector count/used/size/free/base arrays, clean-vs-dirty sectors,
    a clean-reserve sector, and a 0x0C-byte handle/dictionary table. NAND semantics:
    erased state is 0xFF and commits use a "secure" protocol.

The device's own recovery (FS init1) validates magic and version, marks bad sectors,
rebuilds the record chains and the handle table, and rebuilds the free list and clean
reserve. It is LOSSY BY DESIGN, which is why a bad enough corruption still ends at 507.

`scan()` and `iter_records()` are here so that the moment we hold a dump, the store can be
read and checked without writing new analysis code. Neither has been run against real
flash yet - no dump exists - so treat their output as a hypothesis to confirm, not fact.
"""
from __future__ import annotations

import struct

MAGIC = 0xDA7ABA5E
VERSION = 2
SECTOR_HDR = 0x0C
REC_HDR = 8
DESC_CREATING = 0xFFFFDA7A
DESC_INSTALLED = 0xFFFFDA7B
DESC_SIZE = 0x58
ERASED = 0xFF

_LE = "<"


def is_sector(buf: bytes, off: int) -> bool:
    """A sector header at `off`: correct magic and version."""
    if off + SECTOR_HDR > len(buf):
        return False
    magic, ver = struct.unpack_from(_LE + "IB", buf, off)
    return magic == MAGIC and ver == VERSION


def scan(buf: bytes, start: int = 0) -> list:
    """Offsets of every plausible sector header in `buf`.

    Linear scan for MAGIC + version, which is what the device's own init1 does before
    validating further. A dump's sector size and base are not yet known, so this returns
    offsets rather than an indexed sector array.
    """
    out = []
    pat = struct.pack(_LE + "I", MAGIC)
    i = buf.find(pat, start)
    while i != -1:
        if is_sector(buf, i):
            out.append(i)
        i = buf.find(pat, i + 1)
    return out


def iter_records(buf: bytes, sector_off: int, limit: int = 4096):
    """Yield (record_offset, size, handle, f3, id) for a sector, following the chain.

    Stops at an end-of-sector marker (f0 == 0xFF), at a record running past the buffer,
    or at `limit`. `id` is read as the u32 immediately after the 8-byte header, which is
    what the module descriptors use; for non-module records treat it as opaque.
    """
    off = sector_off + SECTOR_HDR
    for _ in range(limit):
        if off + REC_HDR + 4 > len(buf):
            return
        size, handle, f0, f1, f2, f3 = struct.unpack_from(_LE + "HHBBBB", buf, off)
        if f0 == ERASED:
            return
        rec_id = struct.unpack_from(_LE + "I", buf, off + REC_HDR)[0]
        yield (off, size, handle, f3, rec_id)
        off += REC_HDR + size


def describe(buf: bytes, sector_off: int) -> dict:
    """A one-line summary of a sector: header validity, record count, module descriptors."""
    info = {"offset": sector_off, "valid": is_sector(buf, sector_off),
            "records": 0, "installed": [], "creating": []}
    for off, size, handle, f3, rec_id in iter_records(buf, sector_off):
        info["records"] += 1
        if rec_id == DESC_INSTALLED:
            info["installed"].append(off)
        elif rec_id == DESC_CREATING:
            info["creating"].append(off)
    return info


def _selftest() -> int:
    """Build a synthetic sector and read it back. Proves the parser against a known input."""
    recs = b""
    for rid in (0x1234, DESC_INSTALLED, DESC_CREATING):
        payload = struct.pack(_LE + "I", rid) + b"\xAA" * 0x54
        recs += struct.pack(_LE + "HHBBBB", len(payload), 1, 0, 0, 0, 0) + payload
    recs += struct.pack(_LE + "HHBBBB", 0, 0, ERASED, 0, 0, 0)
    sector = struct.pack(_LE + "IB", MAGIC, VERSION) + b"\x00" * (SECTOR_HDR - 5) + recs
    buf = b"\xFF" * 0x100 + sector + b"\xFF" * 0x100

    offs = scan(buf)
    assert offs == [0x100], f"scan found {offs}"
    desc = describe(buf, offs[0])
    assert desc["records"] == 3, desc
    assert len(desc["installed"]) == 1 and len(desc["creating"]) == 1, desc
    got = [r[4] for r in iter_records(buf, offs[0])]
    assert got == [0x1234, DESC_INSTALLED, DESC_CREATING], got
    print(f"store.py selftest OK: 1 sector at {offs[0]:#x}, "
          f"{desc['records']} records, ids {[hex(i) for i in got]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
