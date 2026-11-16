#!/usr/bin/env python3
"""JVMDebug probe v2 — CORRECT framing: JVM command as SB-layer command byte.
Commands (Barry): 0x06 status, 0x08 threads, 0x8d modules, 0x01 attach-ish.
CAUTION: 0x02 Stop halts the VM — not sent here.
"""
import sys, struct, time
import usb.core

sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
import bb_jl

def wait_booted(tmo=300):
    t0 = time.time()
    while time.time() - t0 < tmo:
        try:
            d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        except Exception:
            d = None
        if d:
            time.sleep(8)
            try:
                if usb.core.find(idVendor=0x0FCA, idProduct=0x8004):
                    return d
            except Exception:
                pass
        time.sleep(2)
    return None

d = wait_booted()
if d is None:
    print("no booted device in 5 min"); sys.exit(1)

j = bb_jl.JL(reset=True)
dd = j.d; bb_jl.drain(dd); bb_jl._seq[0] = 0
dd.write(bb_jl.EP_OUT, bb_jl.pkt(0x00FF, bb_jl.SB_SELECT_MODE, b"RIM_JVMDebug".ljust(16, b"\x00")), timeout=2000)
r = bb_jl.readpkt(dd)
print("select:", r.hex() if r else None)
sock = struct.unpack_from('<H', r, 5)[0] if r and r[4] == 0x08 else None
if sock is None:
    print("select failed"); sys.exit(1)
dd.write(bb_jl.EP_OUT, bb_jl.pkt(sock, bb_jl.SB_OPEN_SOCKET), timeout=2000)
print("open:", (bb_jl.readpkt(dd) or b"").hex())
time.sleep(0.5)

def rd(t=3000):
    try: return bytes(dd.read(bb_jl.EP_IN, 4096, t))
    except usb.core.USBError:
        return b""

def jvm(cmd, param=b""):
    # SB framing with the JVM command AS the SB command byte (jlcmd-style)
    dd.write(bb_jl.EP_OUT, bb_jl.jlcmd(sock, cmd, 0, len(param)), timeout=2000)
    if param:
        dd.write(bb_jl.EP_OUT, bb_jl.jldata(sock, param), timeout=2000)

for name, cmd in (("status-06", 0x06), ("attach-01", 0x01), ("threads-08", 0x08), ("modules-8d", 0x8d)):
    jvm(cmd)
    chunks = []
    for _ in range(4):
        r = rd(2500)
        if not r: break
        chunks.append(r)
    total = sum(len(c) for c in chunks)
    print(f"{name}: {total}B", " | ".join(c.hex()[:60] for c in chunks[:2]) if chunks else "-")
    time.sleep(0.4)
print("done")
