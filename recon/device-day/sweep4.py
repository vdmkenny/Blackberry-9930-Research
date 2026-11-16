#!/usr/bin/env python3
"""sweep4 — two-frame chunks + CONTINUOUS background IN reader.

Theory: device interleaves async packets (0x13/0x0b) with acks; my
read-after-write pattern lets the IN endpoint fill; the device's channel
thread blocks on send and stops processing OUT => stall after ~4-5
chunks (count varies with async traffic = timing).
Fix: dedicated reader thread draining EP_IN into a queue at all times;
main loop pulls acks from the queue.
"""
import sys, time, struct, threading, queue
sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
import bb_jl as J

base = open("/tmp/fuzz_base.cod","rb").read()
jl = J.JL(reset=False)
sock = jl.select_open()
print("socket:", sock, flush=True)
d = jl.d

q = queue.Queue()
stop = [False]
async_count = [0]

def reader():
    while not stop[0]:
        try:
            raw = bytes(d.read(J.EP_IN, 0x10000, timeout=200))
            if raw:
                if len(raw) >= 5 and raw[4] in (0x13, 0x0b):
                    async_count[0] += 1
                    continue  # consume async silently
                q.put(raw)
        except Exception:
            time.sleep(0.05)

t = threading.Thread(target=reader, daemon=True)
t.start()

def wait_ack(tmo=15.0):
    t0 = time.time()
    while time.time() - t0 < tmo:
        try:
            return q.get(timeout=0.5)
        except queue.Empty:
            continue
    return None

def send2(cmd, data=b"", unknown=0):
    if data:
        d.write(J.EP_OUT, J.jlcmd(sock, cmd, unknown, len(data)), timeout=2000)
        d.write(J.EP_OUT, J.jldata(sock, data), timeout=2000)
    else:
        d.write(J.EP_OUT, J.jlcmd(sock, cmd, unknown, 0), timeout=2000)

def put(label, blob, CH=0x7F8, pace=0.06):
    print(f"== {label} ({len(blob)}B two-frame, bg-reader) ==", flush=True)
    while not q.empty(): q.get_nowait()
    send2(0x67, struct.pack(">I", len(blob)), 1); time.sleep(0.5)
    a = wait_ack(8)
    if not (a and a[4] == 0x64):
        print(f"   open: {a.hex() if a else 'noreply'}", flush=True); return None
    off = 0; n = 0
    while off < len(blob):
        ch = blob[off:off+CH]; off += len(ch); n += 1
        send2(0x68, ch); time.sleep(pace)
        a = wait_ack(15)
        if a is None:
            print(f"   STALL chunk {n}: {off}B sent, {off-len(ch)}B acked (async seen: {async_count[0]})", flush=True)
            return ("stall", n, off-len(ch))
        if a[4] != 0x64:
            print(f"   chunk resp {a[4]:#04x}: {a.hex()}", flush=True); return (a[4], n, off)
        if n % 10 == 0: print(f"   ...{n} chunks / {off}B (async {async_count[0]})", flush=True)
    a = wait_ack(30)
    b2 = wait_ack(5) if a else None
    print(f"   FINAL: {a.hex() if a else 'silence'} {b2.hex() if b2 else ''}", flush=True)
    return ("final", a.hex() if a else None, off)

def close():
    try:
        send2(0x8d); time.sleep(0.3); wait_ack(3)
        d.write(J.EP_OUT, J.pkt(sock, J.SB_CLOSE_SOCKET), timeout=1500)
        wait_ack(3)
        d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=1500)
        wait_ack(3)
        stop[0] = True; time.sleep(0.4)
        print("clean close done", flush=True)
    except Exception as e:
        print("close err:", e, flush=True)

import atexit; atexit.register(close)

r = put("FULL cldc + bg-reader", base)
if r and r[0] == "final":
    b = bytearray(base); struct.pack_into("<I", b, 0x1C, 0x7FFFFFF0)
    put("MUT dataptr wild", bytes(b))
close()
