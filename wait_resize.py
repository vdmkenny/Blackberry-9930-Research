#!/usr/bin/env python3
"""Wait for the phone, open a serving session, and resize the descriptor's range table.

0xF2 (RESIZE_MCT_PARTITION) is the one descriptor command that takes a value from the FRAME. Read off
the loader: FUN_00000870(type, value) rebuilds the block with a new {start, end} for one of
0x1b/0x24/0x1c and programs it via FUN_000007f4, which writes 0x1000 B straight to the block and never
consults the range validator. For 0x1b it sets end = start + value - 1.

The table the validator walks is built ONLY by the 0xF1/F2 path (FUN_0001db2c zeroes the count and
returns early on any failure), so it is EMPTY at boot and every range is refused until an install runs.
That is why 0xDC refused everything in a session where no install had been sent.

Usage: wait_resize.py [count]     (default: the partition's own block count)
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

from bb9900 import flash, mct                     # noqa: E402
from bb9900.sessions import open_loader_rtas      # noqa: E402
from bb9900.rtas import DIR_HOST                  # noqa: E402
from bb9900.usbdev import find_any, pid, release  # noqa: E402

LOADER = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
PART, PART_END = 0x181, 0x200F
BLOCKS = PART_END - PART + 1
U = flash.DEVICE_UNIT


def log(m):
    print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)


def wait_device(timeout=300.0):
    """Wait for a FRESH 0x0001 download window - the only state that gives a serving session."""
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        d = find_any()
        cur = pid()
        if cur != last:
            log(f"device: {cur}")
            last = cur
        from bb9900 import PID_BOOTROM_WAIT
        if d is not None and d.idProduct == PID_BOOTROM_WAIT:
            return d
        time.sleep(0.2)
    return None


def read_table(rs, label):
    r = rs.send(0xD9, b"", direction=DIR_HOST)
    if r is None or not r[2]:
        log(f"  {label}: no MCT (reply {r})")
        return None
    m = mct.parse(r[2])
    got = {c["type"]: c["values"] for c in m["chunks"] if c["type"] in (0x1B, 0x24, 0x1C)}
    log(f"  {label}: 1b={got.get(0x1B)} 24={got.get(0x24)} 1c={got.get(0x1C)} crc_ok={m['crc_ok']}")
    ent = mct.ranges(m)
    req_end = PART * U + BLOCKS * U
    hit = [(a, b) for a, b in ent if a <= PART and req_end <= (b + 1) * U]
    log(f"    entries {[(hex(a), hex(b)) for a, b in ent]}")
    log(f"    partition fits ONE entry: "
        + ("YES " + str([(hex(a), hex(b)) for a, b in hit]) if hit else "NO"))
    return m


sel = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0
count = int(sys.argv[2], 0) if len(sys.argv) > 2 else BLOCKS
NAME = {0: "0x1b (OS Fixed)", 1: "0x24 (UMP Fixed)", 2: "0x1c (FS Fixed)"}
log(f"target: resize {NAME.get(sel, sel)} to value {count} (partition {PART:#x}..{PART_END:#x} = {BLOCKS})")

d = wait_device()
if d is None:
    raise SystemExit("no device appeared in 300s (replug the phone)")

dev, ls, rs = open_loader_rtas(open(LOADER, "rb").read(), log_path="resize-traffic.log")
log(f"SESSION SERVING pid={dev.idProduct:#06x}")

log("before:")
read_table(rs, "as-held")

payload = struct.pack("<B3xI", sel, count)        # +4 = the selector (0=0x1b, 1=0x24, 2=0x1c), +8 = the value
log(f"0xF2 payload {payload.hex()} ({len(payload)} B)")
r = rs.send(0xF2, payload, direction=DIR_HOST)
log("  0xF2 -> " + (f"tag {r[0]:#x}, {len(r[2])} B {r[2].hex()}" if r else "silent"))

log("after:")
after = read_table(rs, "after-0xF2")
if after:
    ent = mct.ranges(after)
    req_end = PART * U + BLOCKS * U
    ok = any(a <= PART and req_end <= (b + 1) * U for a, b in ent)
    log(f"RESULT: the partition is {'WRITABLE (fits one entry)' if ok else 'still not covered'}")
release(dev)
