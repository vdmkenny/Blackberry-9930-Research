#!/usr/bin/env python3
"""ep_matrix.py — post-handshake tunnel probes on BOTH endpoint pairs.

Control tier on EP02 (proven). Then after info+drain, try on EP 0x01/0x81
AND EP 0x02/0x82: (a) raw 01 00 handshake, (b) SLIP F-frame. Report all.
"""
import time, struct, sys
import usb.core
from usb import util as _usbutil

sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
from vdmkenny_cfp_host import crc32_frame

def frame(cmd, seq, fields=b""):
    total = 12 + len(fields)
    body = struct.pack("<IHH", total, seq, cmd) + fields
    crc = crc32_frame(body) ^ 0xFFFFFFFF
    return struct.pack("<I", crc) + body

def slip(fb):
    out = bytearray([0xC0])
    for b in fb:
        if b == 0xC0: out += b"\xdb\xdc"
        elif b == 0xDB: out += b"\xdb\xdd"
        else: out.append(b)
    out.append(0xC0)
    return bytes(out)

_pkt = [0]; MODE = [0xFF]
def ctl(cmd, data=b""):
    _pkt[0] += 1
    return struct.pack("<HHBBH", 0, 8+len(data), cmd, MODE[0], _pkt[0] & 0xFFFF) + data

def main():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d is None:
        print("not at 0x0001"); return 1
    try: d.set_configuration()
    except Exception: pass
    try: _usbutil.claim_interface(d, 0)
    except Exception as e: print("claim:", e)

    def tx(buf, ep=0x02, timeout=5000):
        d.write(ep, buf, timeout=timeout)
    def rx(t=4000, ep=0x82):
        try: return bytes(d.read(ep, 0x10000, timeout=t))
        except usb.core.USBTimeoutError: return None
    def drain():
        while True:
            if rx(700) is None: return

    tx(ctl(0x07, b"RIM-BootLoader".ljust(16, b"\0") + b"\x01"))
    r = rx()
    print("SetMode:", r.hex()[:50] if r else "noreply", flush=True)
    if not (r and len(r) >= 8 and (r[4] == 0x08 or (r[4] == 0x09 and r[-2:] == b"\x02\x00"))):
        return 2
    if r[4] == 0x08: MODE[0] = 1
    tx(ctl(0x0A)); r = rx()
    print("pwd:", r.hex()[:30] if r else "noreply", flush=True)
    for _ in range(15):
        r = rx(1500)
        if r and len(r) >= 8 and r[4] == 0x13: break
    else:
        print("no ready"); return 3
    print("READY", flush=True)
    tx(bytes([1, 0, 0x10, 0, 0x7b, 0x09, 0x2b, 0x96, 0x0c, 0, 0, 0, 0, 0, 1, 0xf0]))
    time.sleep(0.3)
    r = rx(6000)
    print("info ok" if r else "info noreply", flush=True)
    drain()

    # matrix: {handshake-raw, F001-frame-raw, F001-frame-slip} x {EP01, EP02}
    probes = [
        ("hsk-raw", struct.pack("<H", 1)),
        ("f001-raw", frame(0xF001, 1)),
        ("f001-slip", slip(frame(0xF001, 1))),
        ("0606-raw", frame(0x0606, 1, struct.pack("<H", 0x10))),
        ("0606-slip", slip(frame(0x0606, 1, struct.pack("<H", 0x10)))),
    ]
    for ep_out, ep_in in ((0x01, 0x81), (0x02, 0x82)):
        for label, payload in probes:
            drain()
            try:
                tx(payload, ep=ep_out, timeout=3500)
                status = "TX ok"
            except Exception as e:
                status = f"TX {type(e).__name__}"
            rep = "noreply"
            if "ok" in status:
                r = rx(5000, ep=ep_in)
                if r is None:
                    r = rx(3000, ep=0x82 if ep_in == 0x81 else 0x81)  # cross-read
                rep = r.hex()[:80] if r else "noreply"
            print(f"[EP{ep_out:02x}] {label}: {status} | {rep}", flush=True)
    print("matrix done", flush=True)
    return 0

if __name__ == "__main__":
    import traceback
    try:
        sys.exit(main())
    except BaseException:
        traceback.print_exc()
