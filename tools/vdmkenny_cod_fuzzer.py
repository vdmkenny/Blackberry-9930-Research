#!/usr/bin/env python3
"""vdmkenny_cod_fuzzer.py — live COD parser mutation tests over PUT_MODULE.

Exploit-line active test (session 2, part 28+): the module deep-parser runs
on fully attacker-controlled data BEFORE the signature chain. This harness
installs header/data-field mutations of a device-sourced module and watches
every outcome channel: reply code, USB liveness, PID transitions (a
corruption-induced restart that enumerates as 0x8008/0x800A/0x800B is the
jackpot — corruption pushing the phone into download mode).

One JL session per boot (mode lock); installs are independent transactions
(finalize frees the handle on reject). Ladder ordered safe -> spicy:
  T0  baseline: unmodified base module
  T1  header field mutations (alignment, sizes, version)
  T2  wild segment pointers (data_section_ptr / module_info_ptr)
  T3  data-section interior mutations (module-info counts area)

Usage: python3 vdmkenny_cod_fuzzer.py [module_name]
"""
import sys, struct, time, re, subprocess
sys.path.insert(0, ".")
import bb_jl as J

FLASH_PIDS = (0x8008, 0x800A, 0x800B)

def pid():
    out = subprocess.run(["ioreg","-p","IOUSB","-l"], capture_output=True, text=True).stdout
    i = out.find("RIM Composite")
    if i < 0: return None
    m = re.search(r'"idProduct"\s*=\s*(\d+)', out[i:i+3000])
    return int(m.group(1)) if m else -1

def drain(d):
    try:
        while J.readpkt(d, 250, verbose=False) is not None: pass
    except Exception: pass

def watch(tmo=8):
    """Watch USB for anomaly; returns event string or None."""
    t0 = time.time(); seen = []
    while time.time() - t0 < tmo:
        p = pid()
        tag = hex(p) if p else "off"
        if not seen or seen[-1][0] != tag:
            seen.append((tag, round(time.time()-t0,1)))
            if p in FLASH_PIDS:
                return f"*** FLASH PID {p:#06x} ***"
            if p is None and len(seen) > 1:
                return f"device left bus at t+{seen[-1][1]}s"
        time.sleep(1)
    return None

def main():
    name = (sys.argv[1] if len(sys.argv) > 1 else "net_rim_cldc").encode()
    jl = J.JL(reset=True)
    sock = jl.select_open()
    print("socket:", sock, flush=True)
    d = jl.d

    def send(cmd, data=b"", unknown=0):
        if data:
            d.write(J.EP_OUT, J.jlcmd(sock, cmd, unknown, len(data)), timeout=2000)
            d.write(J.EP_OUT, J.jldata(sock, data), timeout=2000)
        else:
            d.write(J.EP_OUT, J.jlcmd(sock, cmd, unknown, 0), timeout=2000)

    def ack(tmo=8000):
        return J.readpkt(d, tmo, verbose=False)

    def drainq():
        drain(d); time.sleep(0.3); drain(d)

    # clean close on EVERY exit path (desktop-mode + mode-lock lessons)
    def close_all():
        try:
            send(0x8d); time.sleep(0.2); ack(2000)
        except Exception: pass
        try:
            d.write(J.EP_OUT, J.pkt(sock, J.SB_CLOSE_SOCKET), timeout=1500)
            J.readpkt(d, 2000, verbose=False)
            d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=1500)
            J.readpkt(d, 2000, verbose=False)
            print("clean close done", flush=True)
        except Exception as e:
            print("close:", e, flush=True)

    import atexit
    atexit.register(close_all)

    # ---- pull base module ----
    drainq()
    send(0x80, name); time.sleep(0.5)
    a = ack(); mid = None
    if a and a[4] == 0x64 and struct.unpack_from("<H", a, 6)[0] == 2:
        dd = ack()
        if dd: mid = struct.unpack_from(">H", dd, 4)[0]
    if mid is None:
        print("base module not found:", a.hex() if a else None); return
    drainq()
    send(0x7e, struct.pack(">H", mid)); time.sleep(0.6)
    size = None
    for _ in range(3):
        a = ack()
        print("  0x7e ack:", a.hex() if a else None, flush=True)
        if a and a[4] == 0x64:
            dd = ack(10000)
            print("  0x7e data:", dd.hex()[:40] if dd else None, flush=True)
            if dd: size = struct.unpack_from(">I", dd, 4)[0]
            if size: break
        time.sleep(0.8)
    if not size:
        print("no size"); return
    base = b""
    while len(base) < size:
        send(0x68); time.sleep(0.15)
        a = ack()
        if a is None or a[4] == 0x64: break
        if a[4] == 0x6e:
            n = struct.unpack_from("<H", a, 6)[0]
            c = ack()
            if c is None: break
            base += c[4:4+n]
    print(f"base: {name.decode()} id {mid:#06x} size {len(base)}/{size} magic {base[:4].hex()}", flush=True)
    if len(base) < 0x40:
        print("base too small"); return
    open("/tmp/fuzz_base.cod","wb").write(base)

    hdr = struct.unpack_from("<iii i i i hh ii hhh", base, 0) if False else None
    # field offsets per bb-cod header.rs
    def set_u16(buf, off, val): struct.pack_into("<H", buf, off, val & 0xFFFF)
    def set_u32(buf, off, val): struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)

    variants = []
    def V(label, mut):
        b = bytearray(base); mut(b); variants.append((label, bytes(b)))

    V("T0-unmodified", lambda b: None)
    V("T1-codesize+1-align", lambda b: set_u16(b, 0x26, (struct.unpack_from('<H', b, 0x26)[0] | 1)))
    V("T1-codesize-0xFFF0", lambda b: set_u16(b, 0x26, 0xFFF0))
    V("T1-datasize-0xFFF0", lambda b: set_u16(b, 0x28, 0xFFF0))
    V("T1-version-0", lambda b: set_u16(b, 0x24, 0))
    V("T1-version-0xFFFF", lambda b: set_u16(b, 0x24, 0xFFFF))
    V("T1-codesize-0", lambda b: set_u16(b, 0x26, 0))
    V("T2-dataptr-0x7FFFFFF0", lambda b: set_u32(b, 0x1C, 0x7FFFFFF0))
    V("T2-dataptr-0x40000000", lambda b: set_u32(b, 0x1C, 0x40000000))
    V("T2-modinfoptr-0x7FFFFFF0", lambda b: set_u32(b, 0x20, 0x7FFFFFF0))
    V("T2-dataptr-past-end", lambda b: set_u32(b, 0x1C, len(b) + 0x10000))
    V("T2-both-ptrs-same-wild", lambda b: (set_u32(b, 0x1C, 0xFFFFFFF0), set_u32(b, 0x20, 0xFFFFFFF0)))
    # T3: interior mutations in the data-section area (past header+code)
    def t3_low(b):
        if len(b) > 0x80: b[0x40] ^= 0xFF
    def t3_count(b):
        # module-info area: past data_section_ptr target; flip first bytes there
        dsp = struct.unpack_from("<I", b, 0x1C)[0]
        if 0 < dsp < len(b) - 8:
            b[dsp] ^= 0xFF; b[dsp+1] ^= 0xFF
    V("T3-code-interior-flip", t3_low)
    V("T3-datasec-first-flip", t3_count)

    def install(data, label):
        print(f"== {label} ({len(data)}B) ==", flush=True)
        drain(d); time.sleep(0.2)
        send(0x67, struct.pack(">I", len(data)), 1); time.sleep(0.3)
        a = ack()
        if not (a and a[4] == 0x64):
            print(f"   open reject: {a.hex() if a else 'noreply'}", flush=True)
            return "open-reject"
        CH = 0x7F8; off = 0
        while off < len(data):
            chunk = data[off:off+CH]; off += len(chunk)
            send(0x68, chunk); time.sleep(0.12)
            a = ack()
            if a is None:
                print(f"   chunk timeout at {off}", flush=True)
                return "chunk-timeout"
            if a[4] != 0x64:
                print(f"   chunk resp {a[4]:#04x} at {off}: {a.hex()}", flush=True)
                return f"resp-{a[4]:02x}"
        # final reply (finalize result)
        a = ack(15000)
        result = f"final-{a[4]:02x}" if a else "final-silence"
        extra = ack(4000) if a else None
        print(f"   result: {result} {a.hex() if a else ''}", flush=True)
        return result

    results = {}
    for label, data in variants:
        r = install(data, label)
        results[label] = r
        ev = watch(8)
        if ev:
            print(f"   *** EVENT after {label}: {ev} ***", flush=True)
            results[label] += " | " + ev
            if "FLASH" in ev:
                print("JACKPOT — stopping.", flush=True)
                break
            # device left bus: watch the re-enumeration
            t0 = time.time()
            while time.time() - t0 < 150:
                p = pid()
                if p in FLASH_PIDS:
                    print(f"*** FLASH PID {p:#06x} on re-enumeration ***", flush=True)
                    results[label] += f" | FLASH {p:#06x}"
                    break
                if p == 0x8004:
                    print("   re-enumerated 0x8004 (restarted normally)", flush=True)
                    results[label] += " | restarted-8004"
                    break
                time.sleep(2)
            if p in FLASH_PIDS: break
            # session may be gone after restart
            try:
                drain(d)
                jl2 = J.JL(reset=False)
            except Exception:
                pass
        drain(d)

    print("\n===== RESULTS =====", flush=True)
    for k, v in results.items():
        print(f"{k:32s} {v}", flush=True)

    # clean close (desktop-mode lesson)
    try:
        send(0x8d); time.sleep(0.2); ack(2000)
        d.write(J.EP_OUT, J.pkt(sock, J.SB_CLOSE_SOCKET), timeout=2000)
        J.readpkt(d, 2000, verbose=False)
        d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=2000)
        J.readpkt(d, 2000, verbose=False)
        print("clean close done", flush=True)
    except Exception as e:
        print("close:", e, flush=True)

if __name__ == "__main__":
    main()
