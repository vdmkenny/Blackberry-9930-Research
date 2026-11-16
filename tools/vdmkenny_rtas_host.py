#!/usr/bin/env python3
"""vdmkenny_rtas_host.py — unified BBOS7 flash-stack host (static phase deliverable).

Complete protocol stack reimplemented from the decoded corpus
(sessions 1+2, BBCFPCOM.dll + Loader.exe + device-side OSBL):

  TIER 1  USB control (0x0001 bootrom):  [u16 type=0][u16 size][u8 cmd][u8 mode][u16 pktid][data]
          SetMode(1)/GetPasswordInfo(0x0A,size-8=none)/ReadyForDataTransfer(0x13)
          + Sachesi startSend channel-select; DRAIN BEFORE EVERY WRITE (IN
          backpressure rule, proven at 4 tiers). cmd 0x0B = commit.
          LIVE-PROVEN (SetMode..0x0B/0x0C success, twice).
  TIER 2  Image upload: F-frames per FUN_1002d4e0:
          [crc u32][total u32][seq u16][cmd u16][fields]
          total=0x14+data for F004; crc=reflected-complement over total..end.
          F009 {base,total_len} / F004 {addr,len,data} chunk=0x100 /
          F00A verify / F005 execute {base}. Retry status -0x7ffffff9.
          Pre-step: rate-set control cmd (FUN_1001a7f0: +0x28(5,0,0xe),
          1382400bps class).
  TIER 3  RTAS handshake + ops (post-image): session-1 frame format
          [u16 total][u8 cmd][u8 seq][payload][u32 crc32] (FUN_10039090
          = device 0x40018fcc decode). Tags: 0x1f timeout, 0x0f host-crc,
          0x2E secfail, 0x2D no-rtas, 0xB5 bugdisp, 0xD0 CONNECTED,
          0xC8 flash-id; cmd 0xB1 GET_FLASH_ID (FUN_1002e8b0).
  TIER 4  OSBL flash command set (cfp_host, session 1): FD program /
          C0 complete / E5 read / F1/F2/F6 layout — CRC-only FD path
          (no OSBL signature verify; policy getter +0x1c).

WIRE-FORM OPEN QUESTION (one live test when USB returns): whether Tier-2
F-frames ride raw on EP 0x02, SLIP'd, or SB-wrapped at the 0x0001
bootrom. Ep-matrix eliminated: raw+SLIP of this layout on both EPs
WITHOUT the rate-set pre-step and WITHOUT retries. Test order:
(a) rate-set then raw F009; (b) rate-set then SLIP F009; (c) SB-wrapped
F009 on the JL-style channel.
"""
import struct, sys

def crc32_frame(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF

# ---------------- TIER 1: control ----------------
def ctl_frame(cmd, mode, pktid, data=b""):
    return struct.pack("<HHBBH", 0x0000, 8 + len(data), cmd, mode, pktid) + data

SETMODE_DATA = b"RIM-BootLoader".ljust(16, b"\0") + b"\x01"
STARTSEND = bytes([0x01, 0x00, 0x10, 0x00, 0x7b, 0x09, 0x2b, 0x96,
                   0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xf0])

# control command set (Sachesi boot.h + live-proven)
CMD_PING, CMD_REBOOT, CMD_GETVAR = 0x01, 0x03, 0x05
CMD_SETMODE, CMD_GETPWDINFO, CMD_LOAD = 0x07, 0x0A, 0x0B
CMD_SENDPWD = 0x0F
RSP_SETMODE_OK, RSP_READY = 0x08, 0x13

# ---------------- TIER 2: F-frames ----------------
def fframe(cmd: int, seq: int, fields: bytes = b"") -> bytes:
    total = 12 + len(fields)
    body = struct.pack("<IHH", total, seq, cmd) + fields
    return struct.pack("<I", crc32_frame(body)) + body

def f009_setup(seq, base, total_len):
    return fframe(0xF009, seq, struct.pack("<II", base, total_len))

def f004_chunk(seq, addr, data):
    return fframe(0xF004, seq, struct.pack("<II", addr, len(data)) + data)

def f00a_verify(seq):
    return fframe(0xF00A, seq)

def f005_execute(seq, base):
    return fframe(0xF005, seq, struct.pack("<I", base))

def slip(fb: bytes) -> bytes:
    out = bytearray([0xC0])
    for b in fb:
        if b == 0xC0: out += b"\xdb\xdc"
        elif b == 0xDB: out += b"\xdb\xdd"
        else: out.append(b)
    out.append(0xC0)
    return bytes(out)

# ---------------- TIER 3: RTAS (session-1 format) ----------------
def rtas_frame(cmd: int, seq: int, payload: bytes = b"") -> bytes:
    total = 8 + len(payload)
    body = struct.pack("<HBB", total, cmd, seq) + payload
    return body + struct.pack("<I", crc32_frame(body))

TAG_TIMEOUT, TAG_HOST_CRC, TAG_SECFAIL, TAG_NORTAS = 0x1F, 0x0F, 0x2E, 0x2D
TAG_BUGDISP, TAG_CONNECTED, TAG_FLASHID = 0xB5, 0xD0, 0xC8
CMD_GET_FLASH_ID = 0xB1

def rtas_parse(raw: bytes):  # returns ("CRC_FAIL", None, None) on bad crc
    total = struct.unpack_from("<H", raw, 0)[0]
    if len(raw) < total or total < 8:
        return None
    body, crc = raw[:total-4], struct.unpack_from("<I", raw, total-4)[0]
    if crc32_frame(body) != crc:
        return ("CRC_FAIL", None, None)
    cmd, seq = raw[2], raw[3]
    return (cmd, seq, raw[8:total-4])

if __name__ == "__main__":
    # self-test against decompile-derived constants
    f9 = f009_setup(1, 0x40000000, 176688)
    assert len(f9) == 0x14, hex(len(f9))
    assert struct.unpack_from("<I", f9, 4)[0] == 0x14
    f4 = f004_chunk(2, 0x40000000, b"A"*0x100)
    assert len(f4) == 0x14 + 0x100
    assert struct.unpack_from("<I", f4, 4)[0] == 0x114
    r = rtas_frame(0xB1, 1)
    assert len(r) == 8
    p = rtas_parse(r)
    assert p[0] == 0xB1 and p[1] == 1 and p[2] == b""
    print("self-test OK: tier-2 F-frames + tier-3 RTAS round-trip")

# ---- live sequence (part 35 synthesis) ----
# 1. control: SetMode(1) -> pwd(0x0A,size-8) -> wait ready 0x13 -> DRAIN
# 2. startSend (STARTSEND bytes) -> info burst -> DRAIN FULLY
# 3. stream loader-9900-2012.bin as RAW bytes on EP 0x02
#    (chunk 0x100 first; device sends async 0x13 flow packets — drain them;
#     no per-chunk ack documented)
# 4. ctl(0x0B) -> expect 0x0C success -> device runs the image
# 5. RTAS tier-3 handshake (tag 0xD0) -> metrics -> FD flash tier
