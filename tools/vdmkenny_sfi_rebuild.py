#!/usr/bin/env python3
"""vdmkenny session 1 — SFI record-stream parser / rebuilder.

Parses BlackBerry OS 7-era SFI files into: file header, initial image,
outer init-record stream (10-byte headers {u32 dest, u32 len, u16 flags},
4-aligned, FF/00 padding preserved), and tail sections (manifest clusters +
component directory + components). Rebuilds byte-identical output from the
parsed representation (round-trip test in __main__). Supports same-length
payload patching of individual records for flash experiments.

Record flags (recovered statically, session 1 + Hermes continuation):
  bit0 zero-fill | 0x10/0x20 phase masks | 0x100/0x400/0x800/0x4000 other
  0x8000 terminal-after-process. 0x400 = compressed group (unsupported here).

Usage:
  python3 vdmkenny_sfi_rebuild.py <sfi>            # parse + round-trip test
  python3 vdmkenny_sfi_rebuild.py <sfi> --dump dir # write parts to dir
"""
import struct, sys, os, json
from dataclasses import dataclass, field
from typing import Optional

@dataclass
class Record:
    file_offset: int
    dest: int
    length: int
    flags: int
    payload: Optional[bytes]
    pad: bytes = field(repr=False, default=b"")

@dataclass
class Sfi:
    header: bytes
    initial_image: bytes
    records: list
    tail: bytes
    stream_start: int

def _walk(d: bytes, start: int):
    """Walk records from start until terminal; return (records, end) or None."""
    recs, off = [], start
    span = 0
    while True:
        if off + 10 > len(d):
            return None
        dest, ln, fl = struct.unpack("<IIH", d[off:off+10])
        if (fl & 0x400) or dest == 0 or ln == 0:
            return None
        if fl & 1:  # zero-fill: no payload, huge spans legitimate
            if ln > 0x2000000:
                return None
        elif ln > 0x100000:  # copy records are page-sized in practice
            return None
        if not (0x40000000 <= dest < 0x50000000 or 0xfffe0000 <= dest <= 0xffffffff):
            return None
        payload = None if fl & 1 else d[off+10:off+10+ln]
        if payload is not None and len(payload) != ln:
            return None
        recs.append((dest, ln, fl))
        span += ln
        end = off + 10 + (0 if fl & 1 else ln)
        nxt = (end + 3) & ~3
        if nxt + 10 > len(d) and not (fl & 0x8000):
            return None
        off = nxt
        if fl & 0x8000:
            # terminal: require a substantial stream, not a degenerate prefix
            if len(recs) >= 100 and span >= 0x100000:
                return recs, off
            return None

def find_stream_start(d: bytes) -> int:
    for start in range(0x14, len(d) - 10, 4):
        if _walk(d, start):
            return start
    return -1

def parse(d: bytes) -> Sfi:
    ss = find_stream_start(d)
    if ss < 0:
        raise SystemExit("no record stream found")
    records, off = [], ss
    while True:
        dest, ln, fl = struct.unpack("<IIH", d[off:off+10])
        payload = None if fl & 1 else d[off+10:off+10+ln]
        end = off + 10 + (0 if fl & 1 else ln)
        nxt = (end + 3) & ~3
        records.append(Record(off, dest, ln, fl, payload, d[end:nxt]))
        off = nxt
        if fl & 0x8000:
            break
    return Sfi(d[:0x14], d[0x14:ss], records, d[off:], ss)

def rebuild(p: Sfi) -> bytes:
    out = bytearray()
    out += p.header
    out += p.initial_image
    for r in p.records:
        out += struct.pack("<IIH", r.dest, r.length, r.flags)
        if r.payload is not None:
            out += r.payload
        out += r.pad
    out += p.tail
    return bytes(out)

def patch_record(p: Sfi, dest_start: int, patch_fn) -> Record:
    """patch_fn(payload)->new payload (same length) on first covering record."""
    for r in p.records:
        if r.payload is not None and r.dest <= dest_start < r.dest + r.length:
            new = patch_fn(r.payload)
            assert len(new) == len(r.payload), "length change unsupported"
            r.payload = new
            return r
    raise SystemExit(f"no record covers {dest_start:#x}")

if __name__ == "__main__":
    path = sys.argv[1]
    d = open(path, "rb").read()
    p = parse(d)
    ok = rebuild(p) == d
    regions: dict = {}
    for r in p.records:
        regions[r.dest >> 24] = regions.get(r.dest >> 24, 0) + r.length
    print(f"file: {path} ({len(d):,} bytes)")
    print(f"stream starts @ {p.stream_start:#x}; initial image {len(p.initial_image):,} B; "
          f"{len(p.records)} records; tail {len(p.tail):,} B")
    print("destination regions (high byte -> bytes): " +
          ", ".join(f"{k:#x}->{v:,}" for k, v in sorted(regions.items())))
    print(f"round-trip byte-identical: {ok}")
    if len(sys.argv) > 3 and sys.argv[2] == "--dump":
        os.makedirs(sys.argv[3], exist_ok=True)
        with open(os.path.join(sys.argv[3], "records.json"), "w") as f:
            json.dump([{"file_offset": r.file_offset, "dest": r.dest,
                        "len": r.length, "flags": r.flags} for r in p.records], f, indent=1)
        open(os.path.join(sys.argv[3], "initial_image.bin"), "wb").write(p.initial_image)
        open(os.path.join(sys.argv[3], "tail.bin"), "wb").write(p.tail)
        print("parts dumped")
    sys.exit(0 if ok else 1)
