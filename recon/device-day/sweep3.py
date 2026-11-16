#!/usr/bin/env python3
"""sweep3 — single-SB-frame chunks (Loader.exe style, correctly framed).

put_module decode (Jvm.dll FUN_1011e360): recv delivers one JL frame per
call ([cmd][unk][psize][payload], max 0x7F8 payload). Two-frame chunks
(jlcmd + jldata as separate SB packets) desync the channel after a few
frames => the stall. Correct single-frame: jlcmd(sock, 0x68, 0, len(ch)) + ch
SB length field already covers the appended payload.
"""
import sys, time, struct
sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
import bb_jl as J

base = open("/tmp/fuzz_base.cod","rb").read()
jl = J.JL(reset=False)
sock = jl.select_open()
print("socket:", sock, flush=True)
d = jl.d

def drainq():
    try:
        while J.readpkt(d, 250, verbose=False) is not None: pass
    except Exception: pass
    time.sleep(0.3)

def send_cmd2(cmd, data=b"", unknown=0):
    """two-frame (legacy) send"""
    if data:
        d.write(J.EP_OUT, J.jlcmd(sock, cmd, unknown, len(data)), timeout=2000)
        d.write(J.EP_OUT, J.jldata(sock, data), timeout=2000)
    else:
        d.write(J.EP_OUT, J.jlcmd(sock, cmd, unknown, 0), timeout=2000)

def send_one(cmd, payload, unknown=0):
    """single SB frame with embedded payload (Loader.exe channel-send style)"""
    frame = J.jlcmd(sock, cmd, unknown, len(payload)) + payload
    d.write(J.EP_OUT, frame, timeout=3000)

def put(label, blob, CH=0x7F8, one=True, pace=0.08):
    print(f"== {label} ({len(blob)}B, {'ONE-frame' if one else 'two-frame'}, chunk={CH:#x}) ==", flush=True)
    drainq()
    send_cmd2(0x67, struct.pack(">I", len(blob)), 1); time.sleep(0.5)
    a = J.readpkt(d, 6000, verbose=False)
    if not (a and a[4] == 0x64):
        print(f"   open: {a.hex() if a else 'noreply'}", flush=True); return None
    off = 0; n = 0
    while off < len(blob):
        ch = blob[off:off+CH]; off += len(ch); n += 1
        if one: send_one(0x68, ch)
        else:   send_cmd2(0x68, ch)
        time.sleep(pace)
        a = J.readpkt(d, 15000, verbose=False)
        if a is None:
            print(f"   STALL chunk {n}: {off}B sent, {off-len(ch)}B acked", flush=True); return ("stall", n, off-len(ch))
        if a[4] != 0x64:
            print(f"   chunk resp {a[4]:#04x}: {a.hex()}", flush=True); return (a[4], n, off)
        if n % 10 == 0: print(f"   ...{n} chunks / {off}B", flush=True)
    a = J.readpkt(d, 30000, verbose=False)
    b2 = J.readpkt(d, 6000, verbose=False) if a else None
    print(f"   FINAL: {a.hex() if a else 'silence'} {b2.hex() if b2 else ''}", flush=True)
    return ("final", a.hex() if a else None, off)

r = put("FULL clddc ONE-frame", base)

# clean close on all paths
def close():
    try:
        send_cmd2(0x8d); time.sleep(0.2); J.readpkt(d, 2000, verbose=False)
        d.write(J.EP_OUT, J.pkt(sock, J.SB_CLOSE_SOCKET), timeout=1500)
        J.readpkt(d, 2000, verbose=False)
        d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=1500)
        J.readpkt(d, 2000, verbose=False)
        print("clean close done", flush=True)
    except Exception as e:
        print("close err:", e, flush=True)

import atexit; atexit.register(close)
if r and r[0] == "final":
    # jackpot-adjacent: try a mutation through the working pipe
    b = bytearray(base); struct.pack_into("<I", b, 0x1C, 0x7FFFFFF0)
    put("MUT dataptr wild (ONE-frame)", bytes(b))
close()
