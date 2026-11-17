#!/usr/bin/env python3
"""Unlock the loader's range validator WITHOUT tripping the bootrom's integrity check.

The problem: patching loader-9900-2012.bin and uploading it makes the bootrom's stage-1 verify (cmd
0x0A) fail with status 0x8000000A - CRC-or-RSA verify FAILURE - and the image never runs.

The way round it: the bootrom verifies what we UPLOAD, but the exec runs what is in RAM, and the
stage-1 protocol has cmd 04 write-memory. So:

    handshake -> load the STOCK image (passes verify) -> verify (0x0A) -> cmd 04 the patch into RAM
    -> exec (0x05) -> the loader runs PATCHED

Sequence, from sessions.py: BootromSession.handshake / load / verify, then one more s1_write_block
before exec_and_reattach. Patch is `mov r0,#1 ; bx lr` at the two check functions, which makes every
range acceptable (every caller branches `if (result == 0) reject`).

READ-ONLY test: only 0xDC is sent afterwards, which writes nothing.
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

from bb9900 import flash                                                  # noqa: E402
from bb9900 import PID_BOOTROM_WAIT, PID_LOADER                            # noqa: E402
from bb9900.frames import s1_write_block, LENGTH_ANNOUNCE                  # noqa: E402
from bb9900.rtas import RTASSession, DIR_HOST                              # noqa: E402
from bb9900.sessions import BootromSession, LoaderSession                  # noqa: E402
from bb9900.usbdev import (EP_IN, EP_OUT, find_any, pid, release,          # noqa: E402
                           wait_pid)

STOCK = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
BASE = 0x40000000
U = flash.DEVICE_UNIT
# (VA, bytes) - the two check functions become `mov r0,#1 ; bx lr`
# ONLY the range validator. FUN_0001daf8 is the flash-window check and the loader's own startup may
# rely on a 0 from it, so forcing it to 1 could break the boot. One variable at a time.
#
# --noop writes the ORIGINAL bytes back at the same address. Control: if the loader boots with a
# redundant write, the write path is harmless and the real patch failing means the bootrom re-copies
# or re-verifies at exec. If it does NOT boot, the write itself is what breaks the boot.
NOOP = "--noop" in sys.argv
PATCHES = ((0x4001DA14, bytes.fromhex("0100a0e31eff2fe1")),)


def log(m):
    print(f"[{time.strftime('%H:%M:%S')}] {m}", flush=True)


def wait_window(timeout=300.0):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        d = find_any()
        cur = pid()
        if cur != last:
            log(f"device: {cur}")
            last = cur
        if d is not None and d.idProduct == PID_BOOTROM_WAIT:
            return d
        time.sleep(0.2)
    return None


d = wait_window()
if d is None:
    raise SystemExit("no fresh 0x0001 window in 300s (replug the phone)")

img = open(STOCK, "rb").read()
log(f"1. handshake + upload the STOCK image ({len(img):,} B, unmodified so the verify passes)")
bs = BootromSession(d, log_path="patchlive-traffic.log")
bs.handshake()
bs.load(img, base=BASE)
log("2. verify (0x0A) - the bootrom is now satisfied with what it holds")
bs.verify()

log("3. NOW write RAM, after the verify, before the exec")
for va, data in PATCHES:
    if NOOP:
        data = img[va - BASE:va - BASE + len(data)]        # the ORIGINAL bytes = a true no-op
        log(f"   [control] writing the ORIGINAL bytes back at {va:#010x}: {data.hex()}")
    bs.t.write(EP_OUT, LENGTH_ANNOUNCE)
    bs.t.write(EP_OUT, s1_write_block(bs.seq, va, data))
    r = bs.t.read(EP_IN, timeout=3000)
    bs.t.read(EP_IN, timeout=1000)
    ok = bool(r and len(r) >= 16)
    log(f"   wrote {len(data)} B at {va:#010x}: {'acked' if ok else 'NO ACK'}")
    bs.seq += 1

log("4. exec -> the loader runs with the patch in place")
dev = bs.exec_and_reattach(base=BASE)
log(f"   loader enumerated at {dev.idProduct:#06x}")

ls = LoaderSession(dev, log_path="patchlive-traffic.log")
ls.open_rtas_port(wait_ready=True)
rs = RTASSession(dev, log_path="patchlive-traffic.log", direction=DIR_HOST)
r = rs.hello()
log(f"   hello -> {r[0]:#x}" if r else "   hello silent")


def dc(label, start, length):
    r = rs.send(0xDC, struct.pack("<II", start, length), direction=DIR_HOST)
    tag = None if r is None else r[0]
    log(f"  {label:<44} start={start:#08x} len={length:#012x} -> "
        + {0xCC: "ACCEPT", 0xCE: "REFUSE 0xCE"}.get(tag, f"?{tag:#x}" if tag else "silent"))
    return tag


log("5. ranges the STOCK loader refused, on the patched one")
dc("the whole OS partition in one range", 0x181, 7823 * U)
dc("the descriptor/MCT block (0x10)", 0x10, U)
dc("block 0", 0x0, U)
release(dev)
