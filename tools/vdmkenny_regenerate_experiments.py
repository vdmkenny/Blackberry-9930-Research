#!/usr/bin/env python3
"""vdmkenny session 1 — regenerate the experiment images from a stock SFI.

The experiment SFIs (work/experiments/) are ~70MB each and are NOT committed;
this script rebuilds them byte-for-byte from a stock specimen. Requires
tools/vdmkenny_sfi_rebuild.py in the same directory.

Usage: python3 vdmkenny_regenerate_experiments.py <stock-9930.sfi> <outdir>

Patches (9930 7.0.0.374, rim0x05001204.sfi,
sha256 e744dfe017641c7398786f28733b30ce91349ad1212282801229cbf2a32cfa9f):
  L1 second-image entry (0x49210000) -> branch-to-self
  L2 third-image entry  (0x4c600000) -> branch-to-self
  L3 initial-image byte 0x2b0: '2'->'3' (platform string 5.0.0.552)
  L4 policy getter (0x40008404) -> mov r0,#0; bx lr  (always policy-zero)
  L5 third-image entry -> B +0x2000; 72B dumper payload + 'DUMPv1\\0\\0'
"""
import sys, os, struct, hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vdmkenny_sfi_rebuild import parse, rebuild  # noqa: E402

B_SELF = struct.pack("<I", 0xEAFFFFFE)
# dumper payload words, verified against llvm-objdump of dumper_v1_9930.o
_DUMPER_WORDS = [
    0xE59F002C,  # ldr r0, =0xFFFE0000
    0xE3A01401,  # mov r1, #0x01000000
    0xE3A02802,  # mov r2, #0x20000
    0xE4903004,  # ldr r3, [r0], #4
    0xE4813004,  # str r3, [r1], #4
    0xE2522004,  # subs r2, r2, #4
    0x1AFFFFFB,  # bne loop
    0xE59F3014,  # ldr r3, =0x564D4B31 ("VMK1")
    0xE59F1014,  # ldr r1, =0x01010000
    0xE5813000,  # str r3, [r1]
    0xE59F0010,  # ldr r0, =0x400061A8 (9930 native download method)
    0xE59F3010,  # ldr r3, =0x400E77FC (boot trampoline)
    0xE12FFF13,  # bx r3
    0xFFFE0000, 0x564D4B31, 0x01010000, 0x400061A8, 0x400E77FC,  # literals
]
DUMPER = b"".join(struct.pack("<I", w) for w in _DUMPER_WORDS) + b"DUMPv1\x00\x00"

def patch_entry_branch(p, entry, word=B_SELF, at=0):
    for r in p.records:
        if r.payload and r.dest <= entry < r.dest + r.length:
            b = bytearray(r.payload)
            b[at*0 if False else 0:4] = word if at == 0 else b[0:4]
            if at:  # branch to offset 'at' inside the record
                b[0:4] = struct.pack("<I", 0xEA000000 | (((at - 8) // 4) & 0xFFFFFF))
                b[at:at+len(DUMPER)] = DUMPER
            r.payload = bytes(b)
            return True
    return False

def main():
    stock, outdir = sys.argv[1], sys.argv[2]
    d = open(stock, "rb").read()
    assert hashlib.sha256(d).hexdigest().startswith("e744dfe017641c73"), "unexpected stock specimen"
    os.makedirs(outdir, exist_ok=True)
    written = {}
    # L1/L2: entry -> branch-to-self
    for name, entry in (("L1", 0x49210000), ("L2", 0x4C600000)):
        p = parse(d)
        assert patch_entry_branch(p, entry)
        out = rebuild(p); written[f"9930-7.0.0.374-{name}"] = out
    # L3: one byte in the initial image (file offset)
    l3 = bytearray(d); assert l3[0x2b0:0x2b1] == b"2"; l3[0x2b0:0x2b1] = b"3"
    written["9930-7.0.0.374-L3"] = bytes(l3)
    # L4: policy getter -> mov r0,#0; bx lr
    l4 = bytearray(d)
    fo = 0x40008404 - 0x40000000 + 0x14
    assert l4[fo:fo+8] == bytes.fromhex("bc019fe51c0090e5")
    l4[fo:fo+8] = struct.pack("<II", 0xE3A00000, 0xE12FFF1E)
    written["9930-7.0.0.374-L4"] = bytes(l4)
    # L5: entry -> branch to +0x2000, dumper payload there
    p = parse(d)
    assert patch_entry_branch(p, 0x4C600000, at=0x2000)
    written["9930-7.0.0.374-L5"] = rebuild(p)
    for name, out in written.items():
        path = os.path.join(outdir, f"{name}-{'second' if 'L1' in name else 'third' if 'L2' in name else 'initial' if 'L3' in name else 'policy' if 'L4' in name else 'bootrom'}"
                        + ("-image-entry-hang.sfi" if name in ("9930-7.0.0.374-L1", "9930-7.0.0.374-L2")
                           else "-image-byte.sfi" if "L3" in name
                           else "-getter-zero.sfi" if "L4" in name
                           else "-dumper.sfi"))
        open(path, "wb").write(out)
        print(f"{path}  ({len(out):,} bytes, {sum(1 for a, b in zip(d, out) if a != b)} bytes differ)")

if __name__ == "__main__":
    main()
