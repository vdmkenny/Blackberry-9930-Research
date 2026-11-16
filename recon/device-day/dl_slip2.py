#!/usr/bin/env python3
"""SLIP-F007 window prober v2: 14-byte variants FIRST (the factory function's lead packet)."""
import usb.core, usb.util, struct, time, sys, zlib

def slip(data: bytes) -> bytes:
    out = bytearray(b"\xc0")
    for b in data:
        if b == 0xC0: out += b"\xdb\xdc"
        elif b == 0xDB: out += b"\xdb\xdd"
        else: out.append(b)
    out += b"\xc0"
    return bytes(out)

def brm(cmd, seq, fields=b""):
    body = struct.pack("<HH", cmd, seq) + fields
    return struct.pack("<II", 12 + len(fields), zlib.crc32(body) & 0xFFFFFFFF) + body

LOG = open("slipwin2.log", "a", buffering=1)
def log(*a):
    s = time.strftime("%H:%M:%S") + " ".join(str(x) for x in a)
    print(s, flush=True); LOG.write(s + "\n")

def find(pid):
    try: return usb.core.find(idVendor=0x0FCA, idProduct=pid)
    except Exception: return None

VARIANTS = [
    ("F007-14B", lambda s: brm(0xF007, s, b"\x10\x00")),
    ("F007-14Bz", lambda s: brm(0xF007, s, b"\x00\x00")),
    ("F007-16B0", lambda s: brm(0xF007, s, struct.pack("<I", 0))),
    ("F00A", lambda s: brm(0xF00A, s)),
    ("F009", lambda s: brm(0xF009, s, struct.pack("<II", 0x40002000, 0x1000))),
]

t0 = time.time(); idx = 0; windows = 0
while time.time() - t0 < 1500 and windows < 25:
    d = find(0x0001)
    if d is None:
        time.sleep(0.08); continue
    time.sleep(0.5)
    if find(0x0001) is None: continue
    windows += 1
    name, mk = VARIANTS[idx % len(VARIANTS)]; idx += 1
    try:
        d.set_configuration(); usb.util.claim_interface(d, 0)
    except Exception as e:
        log(f"w{windows} claim: {e}"); continue
    wire = slip(mk(windows))
    try:
        d.write(0x02, wire, 1200)
        log(f"w{windows} -> SLIP {name}: {wire.hex()}")
    except Exception as e:
        log(f"w{windows} {name} wr: {e}")
        usb.util.dispose_resources(d); continue
    try:
        r = bytes(d.read(0x82, 4096, 4000))
        if r:
            log(f"w{windows} <- REPLY: {r.hex()}")
            log("*** SLIP REPLY ***")
            for n2, mk2 in (
                ("F007x", lambda: brm(0xF007, 100, b"\x10\x00")),
                ("F00A", lambda: brm(0xF00A, 101)),
                ("F009", lambda: brm(0xF009, 102, struct.pack("<II", 0x40002000, 0x1000))),
            ):
                try:
                    d.write(0x02, slip(mk2()), 1200)
                    log(f"  -> {n2}")
                    r2 = bytes(d.read(0x82, 4096, 3000))
                    if r2: log(f"  <- {n2}: {r2.hex()[:140]}")
                except Exception as e2:
                    log(f"  {n2}: {e2}"); break
                time.sleep(0.3)
            log("=== SLIP SESSION DONE ===")
            break
    except usb.core.USBError:
        pass
    try: usb.util.release_interface(d, 0)
    except Exception: pass
    usb.util.dispose_resources(d)
    time.sleep(0.3)
log(f"done; windows={windows}")
