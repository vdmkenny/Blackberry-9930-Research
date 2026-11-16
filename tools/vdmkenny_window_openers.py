#!/usr/bin/env python3
"""vdmkenny_window_openers.py — fire the opener battery into a maximized download-listen window.

Context (session 2): counter saturated by pull sequence -> every boot has a
~30s listen window before 0x8004. The original campaign only ever had 1-8s.
Openers = plain bulk writes ONLY. NO d.reset(), NO set_configuration loops,
NO session probes (cycler lesson: port resets wedge the JVM).

Targets PID 0x0001 the moment it appears, fires the full opener zoo with
reply listening, repeats across the whole window.
"""
import sys, time, re, subprocess, struct
sys.path.insert(0, ".")
import usb.core, usb.util

def pid():
    out = subprocess.run(["ioreg","-p","IOUSB","-l"], capture_output=True, text=True).stdout
    i = out.find("RIM Composite")
    if i < 0: return None
    m = re.search(r'"idProduct"\s*=\s*(\d+)', out[i:i+3000])
    return int(m.group(1)) if m else -1

def crc32(b): return __import__("zlib").crc32(b) & 0xFFFFFFFF

def brm(cmd, seq, fields=b""):
    body = struct.pack("<HH", cmd, seq) + fields
    total = 8 + len(body)
    return struct.pack("<II", total, crc32(body)) + body

def slip(frame):
    f = frame.replace(b"\xdb", b"\xdb\xdd").replace(b"\xc0", b"\xdb\xdc")
    return b"\xc0" + f + b"\xc0"

# opener zoo (best-formed from the campaign + factory decode)
def openers():
    f007_14 = brm(0x0007, 0x0001, struct.pack(">I", 0x0010) + b"\x00"*6)
    yield "F007-slip14", slip(f007_14)
    yield "F007-raw14", f007_14
    f007_16 = brm(0x0007, 0x0001, struct.pack(">I", 0x0001) + b"\x00"*8)
    yield "F007-raw16", f007_16
    yield "F007-slip16", slip(f007_16)
    yield "F00A-hello", brm(0x000A, 0x0001, struct.pack(">III", 0, 0, 0x40))
    yield "F009-hello", brm(0x0009, 0x0001, struct.pack(">II", 0x40, 0))
    # JL-framed HELLO on the SB channel
    jl_hello = struct.pack("<HHB", 0, 8, 0x64) + struct.pack("<H", 0) + b"\x00"
    yield "JL-hello", jl_hello
    yield "SB-select", struct.pack("<HHB", 0, 8+16, 0x07) + struct.pack("<H", 0) + b"\x00" + b"RIM_JavaLoader".ljust(16, b"\x00")

def main():
    print("waiting for 0x0001 window...", flush=True)
    t0 = time.time()
    dev = None
    while time.time() - t0 < 240:
        p = pid()
        if p == 1:
            dev = usb.core.find(idVendor=0x0FCA, idProduct=1)
            if dev is not None: break
        time.sleep(0.15)
    if dev is None:
        print("no 0x0001 window in 240s; state:", pid(), flush=True)
        return
    t1 = time.time()
    print(f"window open at +{t1-t0:.0f}s (window lasts ~30s)", flush=True)
    try:
        usb.util.claim_interface(dev, 0)
    except Exception as e:
        print("claim failed:", e, flush=True)
        return
    replies = 0
    rounds = 0
    while time.time() - t1 < 34:
        rounds += 1
        for name, frame in openers():
            try:
                dev.write(0x02, frame, timeout=800)
            except Exception:
                pass
            try:
                r = dev.read(0x82, 4096, timeout=250)
                if r:
                    replies += 1
                    print(f"*** REPLY to {name}: {bytes(r).hex()}", flush=True)
            except Exception:
                pass
        time.sleep(0.4)
    print(f"window closed: {rounds} rounds, {replies} replies", flush=True)

if __name__ == "__main__":
    main()
