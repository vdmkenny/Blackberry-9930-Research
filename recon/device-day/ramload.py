#!/usr/bin/env python3
"""ramload.py — full RAM-loader upload with pipe discipline.

Sequence (all failures tonight traced to missing drains):
  SetMode(1) -> password -> ready(0x13 read) -> startSend(16B raw) ->
  info read -> FULL DRAIN -> F009 setup (raw brm frame) -> per-chunk:
  DRAIN then F004 -> F00A verify -> F005 execute -> 0x0B commit ->
  PID watch.
Image: RIM's own signed RAM loader for the 9900 (176,688 B).
"""
import time, struct, sys
import usb.core
from usb import util as _usbutil
sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
from vdmkenny_cfp_host import brm_f009_setup, brm_f004_data, brm_f00a_verify, brm_f005_execute

IMAGE = "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/host-download/loaders/loader-9900-2012.bin"
BASE = 0x40000000
CHUNK = 0x800

_pkt = [0]
MODE = [0xFF]
def ctl(cmd, data=b""):
    _pkt[0] += 1
    return struct.pack("<HHBBH", 0x0000, 8 + len(data), cmd, MODE[0], _pkt[0] & 0xFFFF) + data

FORM = ['raw']
def slip_encode(data):
    out = bytearray([0xC0])
    for b in data:
        if b == 0xC0: out += b"\xdb\xdc"
        elif b == 0xDB: out += b"\xdb\xdd"
        else: out.append(b)
    out.append(0xC0)
    return bytes(out)

FORM = ['raw']
def main():
    img = open(IMAGE, "rb").read()
    print(f"image {len(img)}B", flush=True)
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d is None:
        print("not at 0x0001"); return 1
    try: d.set_configuration()
    except Exception: pass
    try: _usbutil.claim_interface(d, 0)
    except Exception as e: print("claim:", e)

    def tx(buf, timeout=6000):
        d.write(0x02, buf, timeout=timeout)
    def rx(t=4000):
        try: return bytes(d.read(0x82, 0x10000, timeout=t))
        except usb.core.USBTimeoutError: return None
    def drain(label=""):
        n = 0
        while True:
            r = rx(700)
            if r is None: return n
            n += 1
            if n <= 4: print(f"  drain{label}[{n}]: {r.hex()[:60]}", flush=True)

    # 1-2: mode + password
    tx(ctl(0x07, b"RIM-BootLoader".ljust(16, b"\0") + b"\x01"))
    r = rx()
    print("SetMode:", r.hex()[:50] if r else "noreply", flush=True)
    if not (r and len(r) >= 8 and (r[4] == 0x08 or (r[4] == 0x09 and r[-2:] == b"\x02\x00"))):
        return 2
    if r[4] == 0x08: MODE[0] = 1
    tx(ctl(0x0A)); r = rx()
    print("pwd:", r.hex()[:30] if r else "noreply", flush=True)

    # 3: ready
    for _ in range(15):
        r = rx(1500)
        if r and len(r) >= 8 and r[4] == 0x13:
            print("READY", flush=True); break
    else:
        print("no ready"); return 3

    # 4-6: startSend, info, FULL drain
    tx(bytes([1, 0, 0x10, 0, 0x7b, 0x09, 0x2b, 0x96, 0x0c, 0, 0, 0, 0, 0, 1, 0xf0]))
    time.sleep(0.3)
    r = rx(6000)
    print("info:", (r[:28].hex() + "...") if r else "noreply", flush=True)
    n = drain("-post-info")
    print(f"post-info drain: {n}", flush=True)

    # 7: F009 (raw brm frame)
    seq = [0]
    def s():
        seq[0] += 1
        return seq[0]
    # F009 both forms on the drained pipe: raw first, then SLIP
    f009 = brm_f009_setup(s(), BASE, len(img))
    r = None
    for label, wire in (("raw", f009), ("slip", slip_encode(f009))):
        drain(f"-pre-{label}")
        try:
            tx(wire)
        except Exception as e:
            print(f"F009/{label}: TX fail {type(e).__name__}", flush=True)
            drain(f"-{label}-wedged"); continue
        r = rx(10000)
        if r:
            print(f"F009/{label}: RX {r.hex()[:90]}", flush=True)
            FORM[0] = label
            break
        print(f"F009/{label}: no reply", flush=True)
    if r is None:
        return 5

    # 8: F004 chunks — DRAIN BEFORE EVERY WRITE
    off = 0; n = 0
    while off < len(img):
        ch = img[off:off+CHUNK]
        drain("") if n % 4 == 3 else None   # periodic drain, light
        try:
            wire = brm_f004_data(s(), BASE + off, ch)
            if FORM[0] == 'slip':
                wire = slip_encode(wire)
            tx(wire)
        except Exception as e:
            print(f"F004[{n}] TX fail {type(e).__name__} at {off}B", flush=True)
            drain("-wedged"); return 6
        off += len(ch); n += 1
        r = rx(10000)
        if r is None:
            print(f"F004[{n}] no reply at {off}B", flush=True)
            drain("-f004"); return 6
        if n % 10 == 0:
            print(f"...{n}/{len(img)//CHUNK} chunks {off}B", flush=True)
    print(f"uploaded {n} chunks / {off}B", flush=True)
    drain("-post-upload")

    # 9: F00A verify
    try:
        wirev = brm_f00a_verify(s())
        if FORM[0] == 'slip': wirev = slip_encode(wirev)
        tx(wirev)
    except Exception as e:
        print(f"F00A TX fail {type(e).__name__}", flush=True); return 7
    r = rx(25000)
    print("F00A:", r.hex()[:90] if r else "noreply", flush=True)
    drain("-post-verify")

    # 10: F005 execute
    try:
        wirex = brm_f005_execute(s(), BASE)
        if FORM[0] == 'slip': wirex = slip_encode(wirex)
        tx(wirex)
    except Exception as e:
        print(f"F005 TX fail {type(e).__name__}", flush=True); return 8
    r = rx(15000)
    print("F005:", r.hex()[:90] if r else "noreply", flush=True)

    # 11: 0x0B commit
    drain("-pre-commit")
    try:
        tx(ctl(0x0B))
    except Exception as e:
        print(f"0x0B TX fail {type(e).__name__}", flush=True)
    r = rx(12000)
    print("0x0B:", r.hex()[:60] if r else "noreply", flush=True)
    print("PHASE DONE — watching PID", flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
