#!/usr/bin/env python3
"""vdmkenny_cod_fuzzer.py v3 — working full-pipeline mutation harness.

Proven in session 2 part 31:
  - two-frame chunks (jlcmd + jldata), 0x7F8 max
  - MANDATORY background EP_IN reader (IN backpressure = the wall)
  - final chunk carries the VERDICT (0x64 accept / 0x6f sig reject /
    0x68 header reject / 0x6a alloc fail / ... full table in notes p30)
  - async 0x13/0x0b consumed silently
  - wedge rules: one abnormal put per boot; clean close every exit path
Usage: vdmkenny_cod_fuzzer3.py <case>   (or 'ladder' for the preset ladder)
"""
import sys, time, struct, threading, queue, atexit
sys.path.insert(0, "/Users/vdmkenny/Documents/Codex/2026-11-03/https-github-com-stanw47-blackberry-9930/work/9930-research/tools")
import bb_jl as J

BASE_PATH = "/tmp/fuzz_base.cod"

class Session:
    def __init__(self):
        self.jl = J.JL(reset=False)
        self.sock = self.jl.select_open()
        self.d = self.jl.d
        self.q = queue.Queue()
        self.stop = [False]
        self.nasync = [0]
        self.alive = True
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while not self.stop[0]:
            try:
                raw = bytes(self.d.read(J.EP_IN, 0x10000, timeout=200))
                if raw:
                    if len(raw) >= 5 and raw[4] in (0x13, 0x0b):
                        self.nasync[0] += 1
                        continue
                    self.q.put(raw)
            except Exception:
                if self.alive: time.sleep(0.05)

    def wait_ack(self, tmo=15.0):
        t0 = time.time()
        while time.time() - t0 < tmo:
            try: return self.q.get(timeout=0.5)
            except queue.Empty: continue
        return None

    def send2(self, cmd, data=b"", unknown=0):
        if data:
            self.d.write(J.EP_OUT, J.jlcmd(self.sock, cmd, unknown, len(data)), timeout=2000)
            self.d.write(J.EP_OUT, J.jldata(self.sock, data), timeout=2000)
        else:
            self.d.write(J.EP_OUT, J.jlcmd(self.sock, cmd, unknown, 0), timeout=2000)

    def put(self, blob, label=""):
        """Returns (verdict, n_chunks, detail). Verdict: int code or 'accept' or 'stall' or None."""
        while not self.q.empty(): self.q.get_nowait()
        self.send2(0x67, struct.pack(">I", len(blob)), 1); time.sleep(0.5)
        a = self.wait_ack(8)
        if not (a and a[4] == 0x64):
            return (None, 0, f"open:{a.hex() if a else 'noreply'}")
        off = 0; n = 0
        while off < len(blob):
            ch = blob[off:off+0x7F8]; off += len(ch); n += 1
            self.send2(0x68, ch); time.sleep(0.06)
            a = self.wait_ack(15)
            if a is None:
                return ("stall", n, f"timeout@{off}B")
            if a[4] != 0x64:
                return (a[4], n, a.hex())   # verdict or early reject
        # all chunks sent; the LAST ack (if 0x64) may have been the verdict-accept
        extra = self.wait_ack(45)
        if extra is None:
            return ("accept", n, "no-extra-reply (last ack = verdict 0x64)")
        return (extra[4], n, extra.hex())

    def close(self):
        try:
            self.send2(0x8d); time.sleep(0.3); self.wait_ack(3)
            self.d.write(J.EP_OUT, J.pkt(self.sock, J.SB_CLOSE_SOCKET), timeout=1500)
            self.wait_ack(3)
            self.d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=1500)
            self.wait_ack(3)
        except Exception:
            pass
        finally:
            self.stop[0] = True; self.alive = False
            time.sleep(0.3)

def flip(base, pos, mask=0xFF):
    b = bytearray(base); b[pos] ^= mask; return bytes(b)

def setu16(base, off, val):
    b = bytearray(base); struct.pack_into("<H", b, off, val); return bytes(b)

def setu32(base, off, val):
    b = bytearray(base); struct.pack_into("<I", b, off, val); return bytes(b)

# header layout (LE): 00 magic 04 sections 08 vtable 0C timestamp 10 userver
# 14 fieldrefs 18 maxtype(res u16) 1C data_ptr 20 modinfo_ptr 24 version
# 26 code_size 28 data_size 2A flags
CASES = {
    "T0-genuine":   lambda b: bytes(b),
    "code-flip":    lambda b: flip(b, 0x2C + 0x6000),
    "data-flip":    lambda b: flip(b, 0x2C + 0xCC80 + 0x100),
    "magic-hi":     lambda b: flip(b, 0x03),
    "sections-2":   lambda b: setu32(b, 0x04, 2),
    "vtable-set":   lambda b: setu32(b, 0x08, 0x2C + 0x100),
    "ts-future":    lambda b: setu32(b, 0x0C, 0x7FFFFFFF),
    "ts-zero":      lambda b: setu32(b, 0x0C, 0),
    "maxtype-0":    lambda b: setu16(b, 0x18, 0),
    "maxtype-ffff": lambda b: setu16(b, 0x18, 0xFFFF),
    "modinfo-hdr":  lambda b: setu32(b, 0x20, 0x2C),
    "modinfo-code": lambda b: setu32(b, 0x20, 0x2C + 0xCC80),
    "modinfo-end":  lambda b: setu32(b, 0x20, 0x11B2C),
    "modinfo-end4": lambda b: setu32(b, 0x20, 0x11B28),
    "codesize-0":   lambda b: setu16(b, 0x26, 0),
    "codesize-4":   lambda b: setu16(b, 0x26, 4),
    "codesize-1fb": lambda b: setu16(b, 0x26, 0x1FB0),
    "version-0":    lambda b: setu16(b, 0x24, 0),
    "flags-flip":   lambda b: flip(b, 0x2A, 0xFF),
}

LADDER = ["T0-genuine", "codesize-0", "codesize-4", "codesize-1fb",
          "modinfo-hdr", "modinfo-code", "modinfo-end", "modinfo-end4",
          "maxtype-ffff", "sections-2", "vtable-set", "ts-zero",
          "ts-future", "version-0", "flags-flip"]

def main():
    base = open(BASE_PATH, "rb").read()
    sel = sys.argv[1] if len(sys.argv) > 1 else "ladder"
    cases = LADDER if sel == "ladder" else [sel]
    s = Session()
    atexit.register(s.close)
    print(f"socket {s.sock}; base {len(base)}B; cases: {cases}", flush=True)
    results = {}
    for c in cases:
        blob = CASES[c](base)
        try:
            v, n, detail = s.put(blob, c)
        except Exception as e:
            v, n, detail = "EXC", 0, str(e)[:60]
        results[c] = (v, n, detail)
        print(f"{c:14s} -> {v} (chunks {n}) {detail}", flush=True)
        if v == "stall" or v == "EXC" or v is None:
            print("  wedge/abnormal — stopping for this boot", flush=True)
            break
        time.sleep(1.0)
    print("SUMMARY:", {k: v[0] for k, v in results.items()}, flush=True)

if __name__ == "__main__":
    main()
