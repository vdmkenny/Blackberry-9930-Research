#!/usr/bin/env python3
"""full_chain.py — one process: 0x0001 handshake -> 0x100e latch -> OSBL probes."""
import time, subprocess, re, struct, sys
import usb.core
from usb import util as _usbutil
sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
from vdmkenny_cfp_host import Frame

def pid():
    try:
        out = subprocess.run(["ioreg","-p","IOUSB","-l"], capture_output=True, text=True, timeout=3).stdout
        for m in re.finditer(r'(BlackBerry|RIM)[^\n]*\n(?:.*\n){0,14}?\s*"idProduct" = (\d+)', out):
            return int(m.group(2))
        return None
    except Exception:
        return None

def main():
    p = pid()
    print(f"start: {f'0x{p:04x}' if p else 'off'}", flush=True)
    if p != 1:
        print("not at 0x0001"); return 1
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    try: d.set_configuration()
    except Exception: pass
    try: _usbutil.claim_interface(d, 0)
    except Exception as e: print("claim:", e)

    _pkt=[0]; MODE=[0xFF]
    def frame(cmd, data=b""):
        _pkt[0]+=1
        return struct.pack("<HHBBH",0,8+len(data),cmd,MODE[0],_pkt[0]&0xFFFF)+data
    def rx(t=4000):
        try: return bytes(d.read(0x82,0x10000,timeout=t))
        except usb.core.USBTimeoutError: return None

    d.write(0x02, frame(0x07, b"RIM-BootLoader".ljust(16,b"\0")+b"\x01"), timeout=4000)
    r = rx(); print("SetMode:", r.hex()[:50] if r else "noreply", flush=True)
    if not (r and len(r)>=8 and (r[4]==0x08 or (r[4]==0x09 and r[-2:]==b"\x02\x00"))):
        return 2
    if r[4]==0x08: MODE[0]=1
    d.write(0x02, frame(0x0A), timeout=4000); r = rx()
    print("pwd:", r.hex()[:30] if r else "noreply", flush=True)
    got_ready=False
    for _ in range(15):
        r = rx(1500)
        if r and len(r)>=8 and r[4]==0x13: got_ready=True; break
    if not got_ready:
        print("no ready"); return 3
    print("READY", flush=True)
    d.write(0x02, bytes([1,0,0x10,0,0x7b,0x09,0x2b,0x96,0x0c,0,0,0,0,0,1,0xf0]), timeout=4000)
    time.sleep(0.4)
    r = rx(6000); print("info:", (r[:30].hex()+"...") if r else "noreply", flush=True)
    n=0
    while True:
        r = rx(1000)
        if r is None: break
        n+=1
    print(f"drained {n}", flush=True)

    # 0x0B LoadTransferredData (Sachesi commandLoadBootloader) on the HEALTHY pipe
    d.write(0x02, frame(0x0B), timeout=5000)
    r = rx(10000)
    print("0x0B:", r.hex()[:80] if r else "noreply", flush=True)
    if r and len(r) >= 8:
        print(f"  cmd {r[4]:#04x}", flush=True)

    claimed = None; t0=time.time()
    while time.time()-t0 < 90 and claimed is None:
        p = pid()
        if p == 0x100e:
            for att in range(8):
                dd = usb.core.find(idVendor=0x0FCA, idProduct=0x100e)
                if dd:
                    try:
                        dd.set_configuration(); _usbutil.claim_interface(dd, 0)
                        print(f"CLAIMED at {time.time()-t0:.1f}s", flush=True); claimed=dd; break
                    except Exception as e:
                        print("claim err:", str(e)[:40], flush=True)
                time.sleep(0.03)
        elif p is not None and p != 1:
            print(f"  saw 0x{p:04x} at {time.time()-t0:.1f}s", flush=True)
        time.sleep(0.1)

    # loader session at 0x0004: F-frames raw on EP 0x01 / replies 0x81
    L = None; t1=time.time()
    while time.time()-t1 < 120 and L is None:
        p = pid()
        if p == 0x0004:
            for att in range(6):
                dd = usb.core.find(idVendor=0x0FCA, idProduct=0x0004)
                if dd:
                    try:
                        dd.set_configuration(); _usbutil.claim_interface(dd, 0)
                        print(f"LOADER CLAIMED at {time.time()-t1:.1f}s", flush=True); L=dd; break
                    except Exception as e:
                        print("lclaim err:", str(e)[:40], flush=True)
                time.sleep(0.05)
        time.sleep(0.1)
    if L is None:
        print("no 0x0004 latch", flush=True); return 4
    def lrx(t=6000):
        try: return bytes(L.read(0x81,0x10000,timeout=t))
        except usb.core.USBTimeoutError: return None
    def ldrain():
        while lrx(600) is not None: pass
    from vdmkenny_cfp_host import brm_f009_setup, brm_f004_data, brm_f00a_verify, brm_f005_execute
    seq=[0]
    def s():
        seq[0]+=1; return seq[0]
    IMG = open("/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/host-download/loaders/loader-9900-2012.bin","rb").read()
    BASE=0x40000000; CHUNK=0x800
    ldrain()
    try:
        L.write(0x01, brm_f009_setup(s(), BASE, len(IMG)), timeout=5000)
        print("F009 TX ok on EP01", flush=True)
    except Exception as e:
        print(f"F009 TX fail {type(e).__name__}", flush=True); return 5
    r = lrx(10000)
    print("F009:", r.hex()[:90] if r else "noreply", flush=True)
    if r is None:
        print("F007 lead attempt at loader tier:", flush=True)
        from vdmkenny_cfp_host import brm_frame
        ldrain()
        try:
            L.write(0x01, brm_frame(0xF007, s(), b"\x10\x00"), timeout=5000)
            r = lrx(8000)
            print("F007:", r.hex()[:90] if r else "noreply", flush=True)
        except Exception as e:
            print(f"F007 TX fail {type(e).__name__}", flush=True)
        return 5
    off=0; n=0
    while off < len(IMG):
        ch = IMG[off:off+CHUNK]
        try:
            L.write(0x01, brm_f004_data(s(), BASE+off, ch), timeout=8000)
        except Exception as e:
            print(f"F004[{n}] TX fail at {off}B", flush=True); return 6
        off += len(ch); n += 1
        r = lrx(10000)
        if r is None:
            print(f"F004[{n}] no reply at {off}B", flush=True); return 6
        if n % 10 == 0: print(f"...{n} {off}B", flush=True)
    print(f"uploaded {n} chunks / {off}B", flush=True)
    ldrain()
    L.write(0x01, brm_f00a_verify(s()), timeout=8000)
    r = lrx(25000)
    print("F00A:", r.hex()[:90] if r else "noreply", flush=True)
    ldrain()
    L.write(0x01, brm_f005_execute(s(), BASE), timeout=8000)
    r = lrx(15000)
    print("F005:", r.hex()[:90] if r else "noreply", flush=True)
    print("DONE", flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
