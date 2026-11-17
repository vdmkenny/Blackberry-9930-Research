"""USB device management: discovery, traffic logging, claim discipline, unwedging.

- One process per device. Stale claims raise USBError 13; dispose first.
- A USB port reset (dev.reset()) unwedges spent pipes; the device reboots.
- Reboots with USB attached may hang at the bootrom state.
- All traffic is logged, both directions, with timestamps.
"""
from __future__ import annotations
import time, struct
import usb.core
import usb.util

from . import VID_RIM, PID_BOOTROM_WAIT, PID_LOADER, PID_BOOTED_JVM


def pid(dev=None) -> str:
    """Current RIM device PID as '0x%04x', or 'off'."""
    try:
        d = dev if dev is not None else usb.core.find(idVendor=VID_RIM)
        return f"0x{d.idProduct:04x}" if d else "off"
    except Exception:
        return "off"


def find(pid_value: int):
    """Find the RIM device at a specific PID, releasing any stale claims."""
    d = usb.core.find(idVendor=VID_RIM, idProduct=pid_value)
    if d is not None:
        try:
            usb.util.dispose_resources(d)
        except Exception:
            pass
    return d


def wait_pid(pid_value: int, timeout: float = 120.0, poll: float = 0.25):
    """Wait for the device to appear at pid_value. Returns device or None."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        d = find(pid_value)
        if d is not None:
            return d
        time.sleep(poll)
    return None


def wait_gone(pid_value: int, timeout: float = 30.0, poll: float = 0.3):
    """Wait for the device to LEAVE pid_value (reboot transitions)."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            d = usb.core.find(idVendor=VID_RIM)
        except Exception:
            d = None
        if d is None or d.idProduct != pid_value:
            return True
        time.sleep(poll)
    return False


class Logged:
    """Thin wrapper that timestamps every read/write to a log file.

    'log all traffic' — every byte both directions, forever."""

    def __init__(self, dev, log_path="traffic.log"):
        self.dev = dev
        self.log_path = log_path

    def _log(self, arrow, ep, data):
        try:
            with open(self.log_path, "a") as f:
                f.write(f"{time.strftime('%H:%M:%S')}.{int(time.time()*1000)%1000:03d} "
                        f"{arrow} EP{ep:02x} len={len(data)} {data.hex()}\n")
        except Exception:
            pass

    def write(self, ep, data, timeout=2000):
        self._log(">>", ep, bytes(data))
        return self.dev.write(ep, data, timeout=timeout)

    def read(self, ep, length=0x10000, timeout=2500):
        try:
            r = self.dev.read(ep, length, timeout=timeout)
        except Exception:
            return None
        if r is not None:
            self._log("<<", ep, bytes(r))
        return bytes(r) if r is not None else None


def claim(dev, iface=0, config=1):
    """set_configuration + claim_interface."""
    try:
        dev.set_configuration(config)
    except Exception:
        pass
    try:
        usb.util.claim_interface(dev, iface)
    except Exception:
        pass
    return dev


def port_reset(dev):
    """Unwedge a spent pipe: host port reset; the device reboots."""
    try:
        usb.util.dispose_resources(dev)
    except Exception:
        pass
    try:
        dev.reset()
        return True
    except Exception:
        return False
