import sys, time, struct, threading, queue
sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
import bb_jl as J
from vdmkenny_cfp_host import brm_frame, brm_f009_setup

for attempt in range(40):
    try:
        d = J.open_dev(); J._seq[0] = 0
        d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_SELECT_MODE, b"RIM_JavaLoader".ljust(16, b"\x00")), timeout=2000)
        r = J.readpkt(d, 3000, verbose=False)
        if r and r[4] == 0x08:
            print(f"LIVE on attempt {attempt+1}", flush=True)
            break
        print(f"[{attempt+1}] select: {r.hex()[:40] if r else 'noreply'}", flush=True)
    except SystemExit:
        print(f"[{attempt+1}] device absent", flush=True)
    except Exception as e:
        print(f"[{attempt+1}] {type(e).__name__}", flush=True)
    time.sleep(15)
else:
    print("JVM never answered"); raise SystemExit(1)

sock = struct.unpack_from("<H", r, 5)[0]
print("JL socket:", sock, flush=True)
d.write(J.EP_OUT, J.pkt(sock, J.SB_OPEN_SOCKET), timeout=2000)
J.readpkt(d, 3000, verbose=False)
time.sleep(0.4)

q = queue.Queue(); stop=[False]
def reader():
    while not stop[0]:
        try:
            raw = bytes(d.read(J.EP_IN, 0x10000, timeout=200))
            if raw:
                if len(raw) >= 5 and raw[4] in (0x13, 0x0b): continue
                q.put(raw)
        except Exception:
            time.sleep(0.05)
threading.Thread(target=reader, daemon=True).start()
def wait(t=8.0):
    t0=time.time()
    while time.time()-t0 < t:
        try: return q.get(timeout=0.5)
        except queue.Empty: continue
    return None
def drain():
    while True:
        try: q.get(timeout=0.3)
        except queue.Empty: return

d.write(J.EP_OUT, J.jlcmd(sock, J.JL_HELLO), timeout=2000)
a = wait(4)
print("hello:", a.hex()[:40] if a else "noreply", flush=True)

seq=[0]
def s():
    seq[0]+=1; return seq[0]
def cp(payload):
    return struct.pack("<HH", sock, 4+len(payload)) + payload

drain()
f007 = brm_frame(0xF007, s(), struct.pack("<H", 0x0010))
d.write(J.EP_OUT, cp(f007), timeout=4000)
r = wait(10)
print("F007-cp:", r.hex()[:90] if r else "noreply", flush=True)
if not r:
    # variant: JL command-wrapped
    drain()
    d.write(J.EP_OUT, J.jlcmd(sock, 0xF0, 0, 0), timeout=4000)
    r = wait(6)
    print("probe 0xF0 cmd:", r.hex()[:60] if r else "noreply", flush=True)
stop[0]=True; time.sleep(0.3)
print("done", flush=True)
