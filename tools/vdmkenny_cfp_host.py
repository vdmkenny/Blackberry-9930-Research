#!/usr/bin/env python3
"""vdmkenny session 1 — 9900/9930 RAM-loader host tool skeleton.

Implements the statically recovered loader protocol (see
notes/vdmkenny-session01-host-protocol.md). USB transport is a placeholder
until endpoint discovery on a real device; framing/CRC and command layouts
are from the decompiled loader (loader-9900-2012.bin, SHA d86593b3...).

Status: OFFLINE SKELETON — framing is decompiler-verified, command payload
layouts need device confirmation. Nothing here talks to hardware yet.
"""
import struct, sys

def crc32_frame(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF

class Frame:
    """[u16 LE total][u8 cmd][u8 seq][payload][u32 LE crc32]
    crc covers header+payload (everything before the crc field)."""

    HDR = 4
    CRC = 4

    def __init__(self, cmd: int, seq: int, payload: bytes = b""):
        self.cmd, self.seq, self.payload = cmd, seq, payload

    def pack(self) -> bytes:
        total = self.HDR + len(self.payload) + self.CRC
        head = struct.pack("<HBB", total, self.cmd, self.seq)
        body = head + self.payload
        return body + struct.pack("<I", crc32_frame(body))

    @classmethod
    def unpack(cls, raw: bytes) -> "Frame":
        total, cmd, seq = struct.unpack("<HBB", raw[:4])
        assert total == len(raw), f"length mismatch {total} != {len(raw)}"
        assert crc32_frame(raw[:-4]) == struct.unpack("<I", raw[-4:])[0], "CRC mismatch"
        return cls(cmd, seq, raw[4:-4])

    def __repr__(self):
        return f"Frame(cmd={self.cmd:#04x}, seq={self.seq:#04x}, {len(self.payload)}B)"

    def __eq__(self, other):
        return isinstance(other, Frame) and (self.cmd, self.seq, self.payload) == (other.cmd, other.seq, other.payload)

# ---- command builders (payload layouts from decompiles; TODO verify on device) ----

def fd_program(block: int, offset: int, data: bytes, reserved: int = 0) -> Frame:
    # FD: payload = [u32 block][u32 offset][u32 reserved][data]; frame_len-0x10 = len(data)
    return Frame(0xFD, 0, struct.pack("<III", block, offset, reserved) + data)

def c0_complete(flush_verify: bool = True) -> Frame:
    # flags byte at payload[0]: bit 0x40 = flush + readback verify
    return Frame(0xC0, 0, bytes([0x40 if flush_verify else 0]))

def e5_read(block: int, length: int) -> Frame:
    return Frame(0xE5, 0, struct.pack("<II", block, length))

def f2_reshape(type_sel: int, new_span: int) -> Frame:
    # byte4 type sel (0->1b,1->24,2->1c); value at packet+8 per 40003264 case 0xf2
    return Frame(0xF2, 0, bytes([type_sel]) + b"\x00\x00\x00" + struct.pack("<I", new_span))

def f1_table_to_intervals() -> Frame: return Frame(0xF1, 0, b"")
def f6_table_to_19a1() -> Frame:      return Frame(0xF6, 0, b"")
def f3_table_query() -> Frame:        return Frame(0xF3, 0, b"")
def f4_component_count() -> Frame:    return Frame(0xF4, 0, b"")
def f5_component_get(index: int) -> Frame: return Frame(0xF5, 0, struct.pack("<I", index))
def ef_exit() -> Frame:               return Frame(0xEF, 0, b"")

# ---- BootROM upload layer (f009/f004/f00a/f005, from Loader-2012.exe host_cfp_upload_verify_execute_ram) ----
# Packet: [u32 length][u32 crc][u16 cmd][u16 seq][fields...]  — crc over everything
# before the crc? NO: crc field is part of header; FUN_005d4160 computes CRC over
# (length .. end minus crc field), complemented (~). Field layout by command:
#   f009 setup (secure): len=0x14, addr=base,   dlen=total_length
#   f004 data:           len=0x14+chunk, addr=base+off, dlen=chunk, data follows
#   f00a verify(secure): len=0x0c
#   f005 execute:        len=0x10, addr=base
# Sequence: u16 counter per command. Responses land in 0x80c-byte buffer, 10s
# timeout. Device status 0x8000000a = BootROM CRC/RSA verify failure.

def brm_frame(cmd: int, seq: int, fields: bytes = b"") -> bytes:
    # [u32 total_len][u32 crc][u16 cmd][u16 seq][fields]; crc over cmd+seq+fields
    body = struct.pack("<HH", cmd, seq) + fields
    length = 8 + len(body)
    crc = crc32_frame(body)
    return struct.pack("<II", length, crc) + body

def brm_f009_setup(seq, base, total):   return brm_frame(0xF009, seq, struct.pack("<II", base, total))
def brm_f004_data(seq, base, data):     return brm_frame(0xF004, seq, struct.pack("<II", base, len(data)) + data)
def brm_f00a_verify(seq):               return brm_frame(0xF00A, seq)
def brm_f005_execute(seq, base):        return brm_frame(0xF005, seq, struct.pack("<I", base))

# ---- transport placeholder ----

class Transport:
    """USB transport to the RAM loader. On device day: find the RIM USB
    device the BootROM enumerated (VID 0x0FCA), claim the interface,
    discover bulk in/out endpoints, then read/write framed packets.
    The loader's CDC layer (40044d6c) delivers whole frames to 40018ecc."""
    def send(self, frame: Frame): raise NotImplementedError("device pending")
    def recv(self) -> Frame:      raise NotImplementedError("device pending")

class LoopbackTransport(Transport):
    """Offline self-test: verifies framing round-trip only."""
    def __init__(self): self.queue = []
    def send(self, frame): self.queue.append(frame.pack())
    def recv(self):
        raw, self.queue = self.queue[0], self.queue[1:]
        return Frame.unpack(raw)

if __name__ == "__main__":
    t = LoopbackTransport()
    for f in (f4_component_count(), fd_program(0x10, 0x40, b"\xde\xad\xbe\xef"),
              f2_reshape(1, 0x40000), e5_read(0x10, 0x100), c0_complete(), ef_exit()):
        t.send(f)
        print("sent", f, "->", "ok" if t.recv() == f else "FAIL")
    print("framing self-test complete")
