#!/usr/bin/env python3
"""vdmkenny_boot_cycler.py — reliable host-side boot-interrupt cycler.

Ticks the 9900 boot-failure counter without hands: races each boot with a
session-based SB_RESET fired the moment the JL channel serves, so no boot
completes cleanly (a completed boot resets the counter).

Verified mechanics baked in (session 2, notes parts 15-27 + corrections):
- raw writes without a live JL session are silently dropped (desktop mode lesson)
- a session reset landed while the JVM is mid-start = counter tick (App Error 104 episode)
- write acceptance != reset landed; only off-bus within 30s counts as a tick
- stale USB handles cause silent drops; fresh enumeration (pyusb d.reset()) before each attempt
- mode lock: one JL session per boot; clean close (GOODBYE 0x8d + closes) frees the slot
- counter evidence: boot->enumeration latency grows (1s -> 8s observed)

Usage: python3 vdmkenny_boot_cycler.py [ticks] [--settle]
  ticks   how many interrupts to land (default 8)
  --settle  final phase: let one boot complete, watch 180s for flash PIDs
"""
import sys, time, re, subprocess, struct
sys.path.insert(0, ".")
import usb.core, usb.util
import bb_jl as J

RESET_PKT = J.pkt(0x00FF, 0x03)

def pid():
    out = subprocess.run(["ioreg", "-p", "IOUSB", "-l"], capture_output=True, text=True).stdout
    i = out.find("RIM Composite")
    if i < 0: return None
    m = re.search(r'"idProduct"\s*=\s*(\d+)', out[i:i+3000])
    return int(m.group(1)) if m else -1

def wait_pid(target, tmo):
    t0 = time.time()
    while time.time() - t0 < tmo:
        p = pid()
        if p == target: return time.time() - t0
        time.sleep(0.2)
    return None

def fresh_device(p=0x8004):
    """Fresh enumeration of the device (USB reset + re-find)."""
    d = usb.core.find(idVendor=0x0FCA, idProduct=p)
    if d is None: return None
    try: d.reset()
    except Exception: pass
    time.sleep(1.5)
    d = usb.core.find(idVendor=0x0FCA, idProduct=p)
    return d

def attempt_reset():
    """Open a fresh session and fire the reset. Returns True if the phone
    left the bus within 35s (reset actually landed)."""
    try:
        jl = J.JL(reset=True)          # reset=True does the USB device reset + settle
        sock = jl.select_open()        # full handshake (fresh session this boot)
    except Exception:
        return False
    try:
        jl.d.write(J.EP_OUT, RESET_PKT, timeout=1500)
    except Exception:
        pass  # write can throw as the device drops mid-teardown — still may have landed
    # verify: device must leave the bus
    gone = wait_pid(None, 35)
    return gone is not None

def clean_close_all():
    """Best-effort clean close of any session we hold (desktop-mode lesson)."""
    try:
        jl = J.JL(reset=False)
        sock = jl.select_open()
        jl.d.write(J.EP_OUT, J.jlcmd(sock, 0x8d, 0, 0), timeout=1500)
        J.readpkt(jl.d, 2000, verbose=False)
        jl.d.write(J.EP_OUT, J.pkt(sock, J.SB_CLOSE_SOCKET), timeout=1500)
        J.readpkt(jl.d, 2000, verbose=False)
        jl.d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=1500)
        J.readpkt(jl.d, 2000, verbose=False)
        return True
    except Exception:
        return False

def main():
    ticks_wanted = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 8
    settle = "--settle" in sys.argv
    print(f"cycler: {ticks_wanted} ticks, settle={settle}", flush=True)

    landed = 0
    attempts = 0
    latencies = []
    while landed < ticks_wanted and attempts < ticks_wanted * 6:
        attempts += 1
        # wait for the device to serve (0x8004) — this is near end of boot; race it
        t0 = time.time()
        seen = wait_pid(0x8004, 150)
        if seen is None:
            print(f"[{landed}] no enumeration in 150s; state={pid()}", flush=True)
            time.sleep(10)
            continue
        enum_latency = time.time() - t0
        # fire the interrupt IMMEDIATELY
        ok = attempt_reset()
        if ok:
            landed += 1
            latencies.append(round(enum_latency, 1))
            print(f"TICK {landed}/{ticks_wanted} landed (boot->enum {enum_latency:.0f}s, hist {latencies})", flush=True)
        else:
            print(f"[{landed}] reset dropped (attempt {attempts}); retrying with fresh enum", flush=True)
            time.sleep(3)

    print(f"tick phase done: {landed}/{ticks_wanted} landed; latencies={latencies}", flush=True)
    if not settle:
        clean = clean_close_all()
        print(f"clean close: {clean}", flush=True)
        return

    print("settle phase: letting one boot complete; watching 240s for flash PIDs", flush=True)
    t0 = time.time()
    while time.time() - t0 < 240:
        p = pid()
        if p in (0x8008, 0x800A, 0x800B):
            print(f"*** FLASH STATE {p:#06x} at t+{time.time()-t0:.0f}s ***", flush=True)
            return
        time.sleep(3)
    print(f"no flash PID; final: {hex(pid() or 0)}", flush=True)

if __name__ == "__main__":
    main()
