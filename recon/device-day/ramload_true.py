#!/usr/bin/env python3
"""ramload_true.py — BBCFPCOM-verbatim tunnel: [crc][len][seq][cmd][fields].

From FUN_1002d4e0 (F004 loop): frame = [crc u32][total u32][seq u16]
[cmd u16][fields]; total = 0x14+data; CRC32 (reflected) over total..end,
complemented, placed FIRST. Chunk = 0x100. Handshake cmd = 0x0606 (14B)
after control-tier password. SLIP: 0xC0 as own write, escaped chunks
<=0x80 (FUN_10020e70). Reply success pattern: cmd 0xFFxx @812, 6 @810,
0x80000000 @80c; -0x7ffffff9 = retry.
"""
import time, struct, sys
import usb.core
from usb import util as _usbutil

sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
from vdmkenny_cfp_host import crc32_frame

IMAGE = "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/host-download/loaders/loader-9900-2012.bin"
BASE = 0x40000000
CHUNK = 0x100

def frame(cmd, seq, fields=b""):
    total = 0x14 + len(fields) if cmd in (0xF004,) else 8 + 2 + 2 + len(fields)
    # per F004: total=Size+0x14 (= 4crc+4len+2seq+2cmd+4addr+4dlen+data)
    # generic: 12 + len(fields) (+8 if addr/len present as fields)
    total = 12 + len(fields)
    body = struct.pack("<IHH", total, seq, cmd) + fields
    crc = crc32_frame(body) ^ 0xFFFFFFFF  # complement
    return struct.pack("<I", crc) + body

def f006_hsk(seq):
    # 14-byte handshake: total=0x0e, cmd 0x0606, 2B fields (0x0010?)
    body = struct.pack("<IHH", 0x0e, seq, 0x0606) + struct.pack("<H", 0x0010)
    crc = crc32_frame(body) ^ 0xFFFFFFFF
    return struct.pack("<I", crc) + body

def f009(seq, base, total_len):
    body = struct.pack("<IH H", 0x18, seq, 0xF009)[:8] + struct.pack("<II", base, total_len)
    # total = 0x18 (24) = 12 + 8 fields ✓
    body = struct.pack("<IHH", 0x18, seq, 0xF009) + struct.pack("<II", base, total_len)
    crc = crc32_frame(body) ^ 0xFFFFFFFF
    return struct.pack("<I", crc) + body

def f004(seq, addr, data):
    total = 0x14 + len(data)
    body = struct.pack("<IHH", total, seq, 0xF004) + struct.pack("<II", addr, len(data)) + data
    crc = crc32_frame(body) ^ 0xFFFFFFFF
    return struct.pack("<I", crc) + body

def f00a(seq):
    body = struct.pack("<IHH", 0x0c, seq, 0xF00A)
    crc = crc32_frame(body) ^ 0xFFFFFFFF
    return struct.pack("<I", crc) + body

def f005(seq, base):
    body = struct.pack("<IHH", 0x10, seq, 0xF005) + struct.pack("<I", base)
    crc = crc32_frame(body) ^ 0xFFFFFFFF
    return struct.pack("<I", crc) + body

_pkt = [0]; MODE = [0xFF]
def ctl(cmd, data=b""):
    _pkt[0] += 1
    return struct.pack("<HHBBH", 0, 8+len(data), cmd, MODE[0], _pkt[0] & 0xFFFF) + data

def main():
    img = open(IMAGE, "rb").read()
    print(f"image {len(img)}B, chunks {len(img)//CHUNK}", flush=True)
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
        while True:
            if rx(700) is None: return

    # control tier
    tx(ctl(0x07, b"RIM-BootLoader".ljust(16, b"\0") + b"\x01"))
    r = rx()
    print("SetMode:", r.hex()[:50] if r else "noreply", flush=True)
    if not (r and len(r) >= 8 and (r[4] == 0x08 or (r[4] == 0x09 and r[-2:] == b"\x02\x00"))):
        return 2
    if r[4] == 0x08: MODE[0] = 1
    tx(ctl(0x0A)); r = rx()
    print("pwd:", r.hex()[:30] if r else "noreply", flush=True)
    got_ready = False
    for _ in range(15):
        r = rx(1500)
        if r and len(r) >= 8 and r[4] == 0x13:
            got_ready = True; break
    if not got_ready:
        print("no ready"); return 3
    print("READY", flush=True)
    tx(bytes([1, 0, 0x10, 0, 0x7b, 0x09, 0x2b, 0x96, 0x0c, 0, 0, 0, 0, 0, 1, 0xf0]))
    time.sleep(0.3)
    r = rx(6000)
    print("info:", (r[:24].hex() + "...") if r else "noreply", flush=True)
    drain()

    # SLIP sender per FUN_10020e70: 0xC0 own write, escaped chunks <=0x80
    def slip_tx(frame_bytes):
        # entire SLIP frame as ONE bulk write (COM-stream equivalent)
        esc = bytearray([0xC0])
        for b in frame_bytes:
            if b == 0xC0: esc += b"\xdb\xdc"
            elif b == 0xDB: esc += b"\xdb\xdd"
            else: esc.append(b)
        esc.append(0xC0)
        try:
            tx(bytes(esc))
        except Exception as e:
            print(f"slip_tx: {type(e).__name__}: {e}", flush=True)
            raise

    seq = [0]
    def s():
        seq[0] += 1
        return seq[0] & 0xFFFF

    def exchange(fb, label, tmo=12000):
        try:
            slip_tx(fb)
        except Exception:
            return None
        r = rx(tmo)
        print(f"{label}: RX {r.hex()[:100] if r else 'noreply'}", flush=True)
        return r

    # BootImage handshake: TWO RAW BYTES 01 00 (FUN_1002ce00: send(&880,2)), then read
    try:
        tx(struct.pack("<H", 1))
        print("hsk raw 01 00 TX ok", flush=True)
    except Exception as e:
        print(f"hsk TX fail: {type(e).__name__}", flush=True); return 5
    r = rx(10000)
    print("hsk reply:", r.hex()[:100] if r else "noreply", flush=True)
    if r is None:
        print("handshake unanswered"); return 5
    # F009 setup
    r = exchange(f009(s(), BASE, len(img)), "F009")
    if r is None:
        return 5
    # F004 loop
    off = 0; n = 0
    while off < len(img):
        ch = img[off:off+CHUNK]
        r = exchange(f004(s(), BASE + off, ch), f"F004[{n}]")
        if r is None:
            print(f"abort at {off}B"); return 6
        off += len(ch); n += 1
        if n % 25 == 0:
            print(f"...{n} chunks / {off}B", flush=True)
    print(f"uploaded {n} chunks / {off}B", flush=True)
    r = exchange(f00a(s()), "F00A", tmo=30000)
    r = exchange(f005(s(), BASE), "F005")
    print("DONE — watch for loader state", flush=True)
    return 0

if __name__ == "__main__":
    import traceback
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException:
        traceback.print_exc()
        sys.exit(9)
