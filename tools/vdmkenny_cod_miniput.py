#!/usr/bin/env python3
"""vdmkenny_cod_miniput.py — minimal PUT_MODULE parser probes.

Findings baked in (session 2): install open = cmd 0x67 unknown=1 psize 4
payload BE-u32 length (ACKs clean in a fresh session — do the READ phase
in a SEPARATE session or skip it: mixing read+put poisons the channel);
chunks = 0x68; abort = 0x7a; finalize reply = parser/verdict code.

Probes (256B modules, valid 5-check header, controlled bodies):
  P1 valid-header + zero body        -> how far does parse get?
  P2..: header-field mutations now INSIDE a working put pipeline
"""
import sys, time, struct
sys.path.insert(0, ".")
import bb_jl as J

def drainq(d):
    try:
        while J.readpkt(d, 250, verbose=False) is not None: pass
    except Exception: pass
    time.sleep(0.3)

def make_mod(code_size=0x40, data_size=0x40, version=0x4A,
             data_ptr=None, modinfo_ptr=None, body_code=b"", body_data=b"",
             total=None):
    hdr = struct.pack("<Iii i i i hh ii HHHH",
        0xFFFFC0DE,              # flash id (u32 0xFFFFC0DE = i32 -16162)
        1,                        # sections
        0,                        # vtable
        0x50C1A000,               # timestamp > 0x2fffffff
        1,                        # user version
        1,                        # field refs
        4, 0,                     # max type list, reserved
        0x6C,                     # data_section_ptr (default: header+code)
        0xAC,                     # module_info_ptr (default: data start+0x40)
        version, code_size, data_size, 0)
    if data_ptr is not None: hdr = bytearray(hdr); struct.pack_into("<I", hdr, 0x1C, data_ptr); hdr = bytes(hdr)
    if modinfo_ptr is not None: hdr = bytearray(hdr); struct.pack_into("<I", hdr, 0x20, modinfo_ptr); hdr = bytes(hdr)
    code = (body_code + b"\x00" * code_size)[:code_size]
    data = (body_data + b"\x00" * data_size)[:data_size]
    blob = hdr + code + data
    if total: blob = (blob + b"\x00" * total)[:total]
    return blob

def main():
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

    def put(label, blob):
        print(f"== {label} ({len(blob)}B) ==", flush=True)
        drainq(d)
        send(0x67, struct.pack(">I", len(blob)), 1); time.sleep(0.4)
        a = J.readpkt(d, 5000, verbose=False)
        if not (a and a[4] == 0x64):
            print(f"   open: {a.hex() if a else 'noreply'}", flush=True)
            # abort any pending state
            send(0x7a); time.sleep(0.3); drainq(d)
            return
        off = 0
        while off < len(blob):
            ch = blob[off:off+0x7F8]; off += len(ch)
            send(0x68, ch); time.sleep(0.12)
            a = J.readpkt(d, 6000, verbose=False)
            if a is None:
                print(f"   chunk timeout at {off}", flush=True); return
            if a[4] != 0x64:
                print(f"   chunk resp {a[4]:#04x}: {a.hex()}", flush=True); return
        a = J.readpkt(d, 15000, verbose=False)
        b2 = J.readpkt(d, 4000, verbose=False) if a else None
        print(f"   FINAL: {a.hex() if a else 'silence'} {b2.hex() if b2 else ''}", flush=True)

    # P1: minimal valid-header module, zeroed body
    put("P1 valid-hdr zeros", make_mod())
    # P2: wild data_section_ptr
    put("P2 dataptr=0x7FFFFFF0", make_mod(data_ptr=0x7FFFFFF0))
    # P3: wild module_info_ptr
    put("P3 modinfo=0x7FFFFFF0", make_mod(modinfo_ptr=0x7FFFFFF0))
    # P4: negative/wrap pointers
    put("P4 dataptr=0xFFFFFFF0", make_mod(data_ptr=0xFFFFFFF0))
    # P5: sizes huge
    put("P5 code_size=0xFFF0", make_mod(code_size=0xFFF0))
    # P6: version 0
    put("P6 version=0", make_mod(version=0))
    # P7: tiny module (header only + 8)
    put("P7 minimal 0x34B", make_mod(code_size=4, data_size=4))

    # clean close
    send(0x8d); time.sleep(0.2); J.readpkt(d, 2000, verbose=False)
    d.write(J.EP_OUT, J.pkt(sock, J.SB_CLOSE_SOCKET), timeout=1500)
    J.readpkt(d, 2000, verbose=False)
    d.write(J.EP_OUT, J.pkt(0x00FF, J.SB_CLOSE_SOCKET), timeout=1500)
    J.readpkt(d, 2000, verbose=False)
    print("clean close done", flush=True)

if __name__ == "__main__":
    main()
