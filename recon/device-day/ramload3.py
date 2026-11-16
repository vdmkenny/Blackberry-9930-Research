#!/usr/bin/env python3
"""ramload3.py — F-frames in the 2012-tunnel layout.

From FUN_005d8e30 receive validation: frames decode as u32 words —
word[2]=seq, word[3]=cmd(0x15/0x1ff status classes), word[4]=status.
So the frame = [total u32][crc u32][seq u32][cmd u32][fields...],
CRC32 over seq+cmd+fields. Try raw AND slip wire forms.
"""
import time, struct, sys
import usb.core
from usb import util as _usbutil

sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
from vdmkenny_cfp_host import crc32_frame

IMAGE = "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/host-download/loaders/loader-9900-2012.bin"
BASE = 0x40000000
CHUNK = 0x800

def slip_encode(data):
    out = bytearray([0xC0])
    for b in data:
        if b == 0xC0: out += b"\xdb\xdc"
        elif b == 0xDB: out += b"\xdb\xdd"
        else: out.append(b)
    out.append(0xC0)
    return bytes(out)

def frame2012(cmd, seq, fields=b""):
    body = struct.pack("<II", seq, cmd) + fields
    total = 8 + len(body)
    crc = crc32_frame(body)
    return struct.pack("<II", total, crc) + body

def f009(seq, base, total_len):
    return frame2012(0xF009, seq, struct.pack("<II", base, total_len))

def f004(seq, addr, data):
    return frame2012(0xF004, seq, struct.pack("<II", addr, len(data)) + data)

def f00a(seq):
    return frame2012(0xF00A, seq)

def f005(seq, base):
    return frame2012(0xF005, seq, struct.pack("<I", base))

_pkt = [0]
MODE = [0xFF]
def ctl(cmd, data=b""):
    _pkt[0] += 1
    return struct.pack("<HHBBH", 0x0000, 8 + len(data), cmd, MODE[0], _pkt[0] & 0xFFFF) + data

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
    def drain():
        n = 0
        while True:
            r = rx(700)
            if r is None: return n
            n += 1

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
        if r and len(r) >= 8 and r[4] == 0x13:
            print("READY", flush=True); break
    else:
        print("no ready"); return 3
    tx(bytes([1, 0, 0x10, 0, 0x7b, 0x09, 0x2b, 0x96, 0x0c, 0, 0, 0, 0, 0, 1, 0xf0]))
    time.sleep(0.3)
    r = rx(6000)
    print("info:", (r[:24].hex() + "...") if r else "noreply", flush=True)
    n = drain()
    print(f"post-info drain: {n}", flush=True)

    # BBCFPCOM-grounded sequence: F007 lead opens the tunnel, then F-frames.
    # Frame layout = cfp_host brm_frame (14-byte F007 fits day-1 decode).
    def brm(cmd, seq, fields=b""):
        body = struct.pack("<HH", cmd, seq) + fields
        return struct.pack("<II", 8 + len(body), crc32_frame(body)) + body
    seq = [0]
    def s():
        seq[0] += 1
        return seq[0]
    got = None; form = None
    for fld in (0x0010, 0x0001, 0x0000):
        lead = brm(0xF007, s(), struct.pack("<H", fld))
        for label, wire in (("raw", lead), ("slip", slip_encode(lead))):
            drain()
            try:
                tx(wire)
            except Exception as e:
                print(f"F007({fld:#06x})/{label}: TX fail {type(e).__name__}", flush=True)
                continue
            r = rx(8000)
            if r:
                print(f"F007({fld:#06x})/{label}: RX {r.hex()[:90]}", flush=True)
                got, form = r, label
                break
            print(f"F007({fld:#06x})/{label}: no reply", flush=True)
        if got is not None:
            break
    if got is None:
        print("F007 lead unanswered — tunnel not open"); return 5
    # tunnel open: F009 in the SAME wire form
    f = f009(s(), BASE, len(img))
    if form == "slip": f = slip_encode(f)
    drain()
    try:
        tx(f)
    except Exception as e:
        print(f"F009 TX fail {type(e).__name__}", flush=True); return 5
    r = rx(12000)
    print("F009:", r.hex()[:90] if r else "noreply", flush=True)
    if r is None:
        print("F009 unanswered after F007"); return 5

    def wire_up(frame_bytes):
        return slip_encode(frame_bytes) if form == "slip" else frame_bytes

    off = 0; n = 0
    while off < len(img):
        ch = img[off:off+CHUNK]
        try:
            tx(wire_up(f004(s(), BASE + off, ch)))
        except Exception as e:
            print(f"F004[{n}] TX fail at {off}B", flush=True); return 6
        off += len(ch); n += 1
        r = rx(10000)
        if r is None:
            print(f"F004[{n}] no reply at {off}B", flush=True); return 6
        if n % 10 == 0:
            print(f"...{n} chunks {off}B", flush=True)
    print(f"uploaded {n} chunks / {off}B", flush=True)

    drain()
    try:
        tx(wire_up(f00a(s())))
    except Exception as e:
        print(f"F00A TX fail", flush=True); return 7
    r = rx(25000)
    print("F00A:", r.hex()[:90] if r else "noreply", flush=True)

    drain()
    try:
        tx(wire_up(f005(s(), BASE)))
    except Exception as e:
        print(f"F005 TX fail", flush=True); return 8
    r = rx(15000)
    print("F005:", r.hex()[:90] if r else "noreply", flush=True)
    print("DONE — watch PID", flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
