#!/usr/bin/env python3
"""Test the 3-chunk idea: the installed table's entries (385,385) (386,386) (387,8207) together cover
the partition 385..8207, and the validator only needs each REQUEST inside ONE entry.

Earlier 0xDC probes of these ranges were refused, but in sessions where no install had been sent - and
FUN_0001db2c zeroes the count and returns early on failure, so the table is EMPTY until 0xF1/F2 runs.
Those refusals were therefore meaningless. This run sends the install FIRST, then probes.

0xDC is read-only: 0xCC = accepted, 0xCE = refused.
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

from bb9900 import flash, mct                              # noqa: E402
from bb9900 import PID_BOOTROM_WAIT                        # noqa: E402
from bb9900.sessions import open_loader_rtas               # noqa: E402
from bb9900.rtas import DIR_HOST                           # noqa: E402
from bb9900.usbdev import find_any, pid, release           # noqa: E402

LOADER = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
TABLE = os.path.join(HERE, "recon", "device-day", "info-full.bin")
PART, PART_END = 0x181, 0x200F
U = flash.DEVICE_UNIT


def log(m, **kw):
    print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)


def wait_window(timeout=300.0):
    """Wait for a FRESH 0x0001 window, forcing a re-enumeration when the device is stuck at 0x8001.

    A spent loader cannot be reused (one control session per USB enumeration), and the table is only
    rebuilt by 0xF1/F2, so every attempt needs its own window.
    """
    from bb9900 import PID_LOADER
    from bb9900.usbdev import port_reset
    t0 = time.time()
    last = None
    reset_done = False
    while time.time() - t0 < timeout:
        d = find_any()
        cur = pid()
        if cur != last:
            log(f"device: {cur}")
            last = cur
        if d is not None and d.idProduct == PID_BOOTROM_WAIT:
            return d
        if d is not None and d.idProduct == PID_LOADER and not reset_done:
            log("  at 0x8001 - forcing a re-enumeration")
            port_reset(d)
            release(d)
            reset_done = True
            time.sleep(1.5)
        time.sleep(0.2)
    return None


d = wait_window()
if d is None:
    raise SystemExit("no fresh 0x0001 window in 300s (replug the phone)")
dev, ls, rs = open_loader_rtas(open(LOADER, "rb").read(), log_path="chunks-traffic.log")
log(f"SESSION SERVING pid={dev.idProduct:#06x}")

# 1. install, so the resident table is non-empty
table = open(TABLE, "rb").read()[0xF4:]
r = rs.send(0xF1, flash.descriptor_frame_from_table(table), direction=DIR_HOST)
log(f"0xF1 -> {flash.reply_name(flash.reply_tag(r))}")

# 2. confirm the table now exists
r = rs.send(0xD9, b"", direction=DIR_HOST)
m = mct.parse(r[2])
log(f"table entries: {[(hex(a), hex(b)) for a, b in mct.ranges(m)]}")

# 3. probe the three sub-ranges the entries define
def dc(label, start, blocks):
    r = rs.send(0xDC, struct.pack("<II", start, blocks * U), direction=DIR_HOST)
    tag = None if r is None else r[0]
    v = {0xCC: "ACCEPT", 0xCE: "REFUSE 0xCE"}.get(tag, f"?{tag:#x}" if tag else "silent")
    log(f"  {label:<40} start={start:#06x} blocks={blocks:<6} -> {v}", flush=True)
    return tag

log("=== the three sub-ranges, with the table installed ===")
dc("entry 0x1b: block 385", 0x181, 1)
dc("entry 0x24: block 386", 0x182, 1)
dc("entry 0x1c: blocks 387..8207", 0x183, PART_END - 0x183 + 1)
log("=== for contrast: the whole partition in one request ===")
dc("whole partition", PART, PART_END - PART + 1)
release(dev)
