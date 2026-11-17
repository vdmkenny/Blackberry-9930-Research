#!/usr/bin/env python3
"""Enable the device's USB mass-storage personality (PID 0x0007) and watch for it.

From the host decompile, FUN_005dfe90 ("Dealing with USBMS" / "Got USBMS"):

    if (2 < param_3) return 4;                                   // mode must be 0, 1 or 2
    *(uint *)(param_1 + 0x24) = param_3;
    iVar1 = FUN_005db810(0xb6, 0xf2, 0, &status, 4, timeout);    // 0xB6 -> 0xF2, 4-byte mode
    ... "Got USBMS"
    if (*(int *)(param_1 + 0x24) != *(int *)(param_1 + 0x4020)) return 2;   // device echoes the mode

So 0xB6 takes a 4-byte mode (our hostcmd names them USBMSON / USBMSOFF / USBMSFORCE) and the device
answers 0xF2 echoing the mode it accepted. The point of this mode is that RIM's own tool enumerates
USB\\VID_0FCA&PID_0007* and then drives it with IOCTL_STORAGE_* - a storage path that never touches the
loader's range validator, which is what blocks us on the protocol route.

On macOS a mass-storage device appears as /dev/disk*, i.e. writable with dd.

Usage: usbms.py [mode]      mode 0, 1 or 2 (default 1 = ON)
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

import usb.core                                                    # noqa: E402
from bb9900 import PID_BOOTROM_WAIT, PID_LOADER                    # noqa: E402
from bb9900.sessions import open_loader_rtas                       # noqa: E402
from bb9900.rtas import DIR_HOST                                   # noqa: E402
from bb9900.usbdev import find_any, pid, release, port_reset       # noqa: E402

LOADER = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
MODE = int(sys.argv[1], 0) if len(sys.argv) > 1 else 1
NAMES = {0: "USBMSOFF", 1: "USBMSON", 2: "USBMSFORCE"}


def log(m):
    print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)


def rim_devices():
    return [(d.idProduct, d.address) for d in usb.core.find(find_all=True, idVendor=0x0FCA)]


def wait_window(timeout=300.0):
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
        # A port-reset window is NOT usable: the loader stream dies with USBError 5 (measured
        # twice). Only a real replug yields a window that can carry the 176,688-byte upload.
        time.sleep(0.2)
    return None


log(f"mode {MODE} ({NAMES.get(MODE, '?')})")
d = wait_window()
if d is None:
    raise SystemExit("no fresh 0x0001 window in 300s (replug the phone)")

dev, ls, rs = open_loader_rtas(open(LOADER, "rb").read(), log_path="usbms-traffic.log")
log(f"SESSION SERVING pid={dev.idProduct:#06x}")

log(f"sending 0xB6 with mode {MODE} ({NAMES.get(MODE, '?')})")
payload = struct.pack("<I", MODE)
r = rs.send(0xB6, payload, direction=DIR_HOST)
if r:
    log(f"  0xB6 -> tag {r[0]:#x} payload {r[2].hex()}"
        + (f"  echoed mode {struct.unpack('<I', r[2][:4])[0]}" if len(r[2]) >= 4 else ""))
else:
    log("  0xB6 -> silent")

log("watching the bus for the storage personality (10 s)")
t0 = time.time()
last = None
while time.time() - t0 < 10:
    cur = rim_devices()
    if cur != last:
        log(f"  {[hex(p) for p, _ in cur]}")
        last = cur
    if any(p == 0x0007 for p, _ in cur):
        log("  *** PID 0x0007 PRESENT - the storage personality came up ***")
        break
    time.sleep(0.25)

log("all RIM devices now: " + str([(hex(p), a) for p, a in rim_devices()]))
log("macOS disks (if 0x0007 came up, a disk should appear):")
os.system("diskutil list 2>/dev/null | head -30")
release(dev)
