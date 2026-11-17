"""Session state machines: bootrom (0x0001) and loader (0x8001).

Encodes the proven sequences and their hard rules:
- Bootrom: setmode -> pwd-info(0x0A mode 1) -> startSend(magic) -> info ->
  0x0B -> 0x09 setup -> 0x0D -> blocks (3-byte announce + cmd-04, DOUBLE READ
  per exchange — undrained count packets wedge the next write) -> verify(0x0A)
  -> exec(0x05). Execute + SET_CONFIGURATION(0) = the jump; loader enumerates
  as 0x8001.
- Loader: control tier answers setmode/mode tables; small cmds reply cmd+1;
  ENTIRE command table parked behind "USB Port not set!" (semaphore-family
  gate; PageReadEx flash-read present but unreachable). Pipe budget ~1 select
  + 2 queries per enumeration; then wedge; port-reset unwedges.
"""
from __future__ import annotations
import struct, time

import usb.core

from . import (PID_BOOTED_JVM, PID_BOOTROM_WAIT, PID_LOADER,
               UNIT_BOOTROM, STATUS_OK)
from .usbdev import find, wait_pid, wait_gone, Logged, claim, port_reset, pid
from .frames import (control_frame, PERSONA_BOOTLOADER, PERSONA_RAMLOADER,
                     build_s1, s1_write_block, LENGTH_ANNOUNCE)

STARTSEND = bytes([0x1, 0x0, 0x10, 0x0, 0x7B, 0x9, 0x2B, 0x96,
                   0xC, 0x0, 0x0, 0x0, 0x0, 0, 0x1, 0xF0])
EP_OUT, EP_IN = 0x02, 0x82


class SessionError(RuntimeError):
    pass


def reboot_to_bootrom(dev, log: Logged, settle: float = 10.0) -> usb.core.Device:
    """0x8004 -> arm RAMLoader -> ctl(0x03) -> catch 0x0001. The software-only
    bootrom entry (no battery pull)."""
    dev = find(PID_BOOTED_JVM)
    if dev is None:
        raise SessionError(f"device not at 0x8004 (pid={pid()})")
    time.sleep(settle)
    t = Logged(dev, log.log_path)
    t.write(EP_OUT, control_frame(0x07, PERSONA_RAMLOADER))
    t.read(EP_IN, timeout=1500)
    t.write(EP_OUT, control_frame(0x03))
    t.read(EP_IN, timeout=1500)
    wait_gone(PID_BOOTED_JVM, timeout=25)
    d = wait_pid(PID_BOOTROM_WAIT, timeout=90, poll=0.05)
    if d is None:
        raise SessionError("no 0x0001 window after reboot")
    return d


class BootromSession:
    """The solved stage-1 data phase (88-block and 34,167-block proven)."""

    def __init__(self, dev, log_path="traffic.log"):
        self.dev = dev
        claim(dev)
        self.t = Logged(dev, log_path)
        self.seq = 1

    def _rd(self, tmo=2500):
        return self.t.read(EP_IN, timeout=tmo)

    def _exchange(self, cmd, payload=b"", label=""):
        """Send one stage-1 frame; DOUBLE-READ the reply (data + count packet).
        Skipping the drain wedges the next write (measured twice)."""
        self.t.write(EP_OUT, LENGTH_ANNOUNCE)
        self.t.write(EP_OUT, build_s1(self.seq, cmd, 0xF0, payload))
        r = self._rd(3000)
        c = self._rd(1200)
        self.seq += 1
        return r

    def handshake(self) -> bytes:
        """setmode(BootLoader) -> pwd-info -> startSend(magic) -> info(768B)."""
        for _ in range(8):
            try:
                self.t.write(EP_OUT, control_frame(0x07, PERSONA_BOOTLOADER), timeout=1500)
            except Exception:
                time.sleep(1.5); continue
            r = self._rd(2000)
            if r and len(r) >= 5 and r[4] in (0x08, 0x09):
                break
            time.sleep(1)
        else:
            raise SessionError("setmode dead")
        self.t.write(EP_OUT, control_frame(0x0A, mode=1))
        if self._rd(2000) is None:
            raise SessionError("pwd-info silent")
        t0 = time.time()
        while time.time() - t0 < 8:
            x = self._rd(1000)
            if x and len(x) >= 5 and x[4] == 0x13:
                break
        self.t.write(EP_OUT, STARTSEND, timeout=3000)
        info = b""
        t0 = time.time()
        while time.time() - t0 < 10:
            x = self._rd(1500)
            if x:
                info += x
            elif info:
                break
        if not info:
            raise SessionError("no info block")
        return info

    def load(self, image: bytes, base: int = 0x40000000, block: int = UNIT_BOOTROM - 20):
        """Stream image via 0x0B/0x09/0x0D + cmd-04 blocks. Returns bytes sent."""
        self._exchange(0x0B)
        self._exchange(0x09, struct.pack("<II", base, len(image)))
        self._exchange(0x0D)
        off = 0
        while off < len(image):
            chunk = image[off:off + block]
            self.t.write(EP_OUT, LENGTH_ANNOUNCE)
            self.t.write(EP_OUT, s1_write_block(self.seq, base + off, chunk))
            r = self._rd(3000)
            c = self._rd(1000)
            if not (r and len(r) >= 16):
                raise SessionError(f"no block ack at {off:#x}")
            off += len(chunk)
            self.seq += 1
        return off

    def verify(self):
        return self._exchange(0x0A)

    def exec(self, base: int = 0x40000000):
        return self._exchange(0x05, struct.pack("<I", base))

    def exec_and_reattach(self, base: int = 0x40000000, timeout: float = 30.0):
        """exec + SET_CONFIGURATION(0) — THE jump. Returns the 0x8001 loader dev."""
        self.exec(base)
        time.sleep(1)
        try:
            self.dev.set_configuration(0)
        except Exception:
            pass
        d = wait_pid(PID_LOADER, timeout=timeout)
        if d is None:
            raise SessionError("loader did not enumerate after deconfig")
        return d


class LoaderSession:
    """The loader state (0x8001). Facts, not hopes: the command table is
    gated ("USB Port not set!" — semaphore family); the gate-setter is not
    yet found; PageReadEx (flash read) exists behind it."""

    MODE_TABLES = {  # setmode 0x07 replies, live-captured
        "RIM-BootLoader": "00001a0009ff010052494d2d426f6f744c6f6164657200010200",
        "RIM-JavaLoader": "00001a0009ff010052494d2d4a6176614c6f6164657200010100",
        "RIM-RAMLoader":  ("000031000802010052494d2d52414d4c6f6164657200000100"
                           "00000001fc"),
    }
    PIPE_BUDGET = 3  # ~1 select + 2 queries per enumeration, then wedge (measured)

    def __init__(self, dev, log_path="traffic.log"):
        self.dev = dev
        claim(dev, config=1)
        self.t = Logged(dev, log_path)
        self.exchanges = 0

    def setmode(self, persona: bytes):
        self.t.write(EP_OUT, control_frame(0x07, persona))
        self.exchanges += 1
        return self.t.read(EP_IN, timeout=2200)

    def query(self, cmd: int, payload: bytes = b""):
        if self.exchanges >= self.PIPE_BUDGET:
            raise SessionError("pipe budget spent — fresh enumeration needed")
        self.t.write(EP_OUT, control_frame(cmd, payload))
        self.exchanges += 1
        return self.t.read(EP_IN, timeout=3000)

    def unwedge(self):
        """Port-reset the spent pipe; phone reboots through to 0x8004."""
        return port_reset(self.dev)
