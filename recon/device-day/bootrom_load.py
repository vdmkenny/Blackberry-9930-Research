#!/usr/bin/env python3
"""bootrom_load.py — Sachesi-proven flow to the resident flash loader.

boot.cpp (Sachesi, GPL): SetMode(RIM-BootLoader) -> SendPass(none set) ->
wait ReadyForDataTransfer(0x13) -> startSend(16B raw) -> read info ->
command 0x0B LoadTransferredData -> device runs its RESIDENT usb
bootloader -> re-enumerates at flash-mode PID. Then OSBL protocol
(cfp_host FD/C0/E5) flashes the OS.
"""
import sys, time, struct
import usb.core
from usb import util as _usbutil

_pkt = [0]
MODE = [0xFF]
def frame(cmd, data=b""):
    _pkt[0] += 1
    return struct.pack("<HHBBH", 0x0000, 8 + len(data), cmd, MODE[0], _pkt[0] & 0xFFFF) + data

def main():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d is None:
        print("not at 0x0001"); return 1
    try: d.set_configuration()
    except Exception: pass
    try: _usbutil.claim_interface(d, 0)
    except Exception as e: print("claim:", e)

    def tx(buf, timeout=5000):
        d.write(0x02, buf, timeout=timeout)
    def rx(timeout=4000):
        try:
            return bytes(d.read(0x82, 0x10000, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None

    # 1) SetMode(1) — accept already-set (09ff/0200)
    tx(frame(0x07, b"RIM-BootLoader".ljust(16, b"\x00") + b"\x01"))
    r = rx()
    print("SetMode:", r.hex()[:70] if r else "noreply", flush=True)
    if not (r and len(r) >= 8 and (r[4] == 0x08 or (r[4] == 0x09 and r[-2:] == b"\x02\x00"))):
        return 2
    if r[4] == 0x08:
        MODE[0] = 1  # success reply carries mode 1

    # 2) password (size-8 = none set)
    tx(frame(0x0A))
    r = rx()
    print("password:", r.hex()[:40] if r else "noreply", flush=True)

    # 3) wait ReadyForDataTransfer
    ready = None
    for _ in range(15):
        r = rx(1500)
        if r and len(r) >= 8 and r[4] == 0x13:
            ready = r; break
    if not ready:
        print("no ready"); return 4
    print("READY", flush=True)

    # 4) startSend (Sachesi bytes)
    tx(bytes([0x01, 0x00, 0x10, 0x00, 0x7b, 0x09, 0x2b, 0x96,
              0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xf0]))
    time.sleep(0.4)
    r = rx(6000)
    print("startSend info:", (r[:48].hex() + "...") if r else "noreply", flush=True)

    # 5) THE MISSING STEP: command 0x0B LoadTransferredData
    tx(frame(0x0B))
    r = rx(10000)
    print("0x0B reply:", r.hex()[:100] if r else "noreply", flush=True)
    if r and len(r) >= 8:
        print(f"  -> cmd {r[4]:#04x} ({'SUCCESS 0x0C' if r[4] == 0x0c else 'FAILURE 0x0D' if r[4] == 0x0d else '?'})", flush=True)

    # 6) watch re-enumeration
    print("watching for re-enumeration...", flush=True)
    time.sleep(2)
    for i in range(16):
        P = None
        try:
            import subprocess
            out = subprocess.run(["ioreg", "-p", "IOUSB", "-l"], capture_output=True, text=True, timeout=5).stdout
            import re
            m = re.search(r"idProduct\"? ?= (\d+)", out)
            if m:
                P = int(m.group(1))
        except Exception:
            pass
        v = f"0x{P:04x}" if P else "off"
        print(f"t+{i*3}s PID: {v}", flush=True)
        if P and P != 1:
            print("=== DEVICE CHANGED STATE ===", flush=True)
            break
        time.sleep(3)
    return 0

if __name__ == "__main__":
    sys.exit(main())
