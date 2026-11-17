"""USB device management: discovery, traffic logging, claim discipline, unwedging.

- One process per device. Stale claims raise USBError 13; dispose first.
- A USB port reset (dev.reset()) unwedges spent pipes; the device reboots.
- Reboots with USB attached may hang at the bootrom state.
- All traffic is logged, both directions, with timestamps.
"""
from __future__ import annotations
import time, struct
import threading
import usb.core
import usb.util

from . import VID_RIM, PID_BOOTROM_WAIT, PID_LOADER, PID_BOOTED_JVM

# Bulk endpoint pair used by every tier (bootrom, loader control, RTAS).
EP_OUT, EP_IN = 0x02, 0x82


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


def find_any():
    """Find the RIM device at whatever PID it currently presents."""
    d = usb.core.find(idVendor=VID_RIM)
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

    'log all traffic' - every byte both directions, forever."""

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


def release(dev, iface: int = 0):
    """Release the interface and dispose the handle. The host's 'close channel' half.

    Loader.exe FUN_005b6610 resets a device it finds stuck in the ramimage state by closing the
    channel; on this side that means releasing the interface and disposing the device handle so the
    next open starts clean. Leaked handles are what produce the misleading USBError 13 on a later
    claim, so every cycle should end with this.
    """
    try:
        usb.util.release_interface(dev, iface)
    except Exception:
        pass
    try:
        usb.util.dispose_resources(dev)
    except Exception:
        pass


def close_channel(dev, iface: int = 0, settle: float = 0.6, log_path: str = "traffic.log"):
    """The vendor's channel reset (Loader.exe FUN_005b6610, 'reset by closing channel').

    Release, drop the configuration (which makes the device re-init its channel state), then
    re-establish and re-find. Returns the device or None if it left the bus. This is a SOFTWARE
    reset: it does not power-cycle the device, so a device whose USB engine has stopped servicing
    transfers will still be silent afterwards. port_reset() is the heavier tool.
    """
    release(dev, iface)
    try:
        dev.set_configuration(0)
    except Exception:
        pass
    time.sleep(settle)
    log_ev("CLOSE_CHANNEL", "", log_path)
    d = usb.core.find(idVendor=VID_RIM)
    if d is None:
        return None
    try:
        d.set_configuration(1)
    except Exception:
        pass
    claim(d, iface=iface)
    return d


def port_reset(dev):
    """Unwedge a spent pipe: host port reset; the device reboots.

    On this hardware a port reset lands the device in a fresh 0x0001 bootrom window within about a
    second, which is the reliable entry for a device that will not answer at 0x8001.
    """
    try:
        usb.util.dispose_resources(dev)
    except Exception:
        pass
    try:
        dev.reset()
        return True
    except Exception:
        return False


# --- bus event log (every tier logs through one place) -----------------------

_BUS_LOG = None
_BUS_LOCK = threading.Lock()


def log_ev(kind: str, detail: str = "", log_path: str = "traffic.log"):
    """Append a timestamped event line to the traffic log."""
    global _BUS_LOG
    with _BUS_LOCK:
        try:
            if _BUS_LOG is None:
                _BUS_LOG = open(log_path, "a", buffering=1)
            _BUS_LOG.write(f"{time.strftime('%H:%M:%S')}.{int(time.time()*1000)%1000:03d} "
                           f"EV  {kind} {detail}\n")
        except Exception:
            pass


class BusWatch(threading.Thread):
    """Background PID-transition logger (device appears/leaves states)."""

    def __init__(self, log_path: str = "traffic.log", poll: float = 0.2):
        super().__init__(daemon=True)
        self.stop = False
        self.last = None
        self.log_path = log_path
        self.poll = poll

    def run(self):
        while not self.stop:
            try:
                d = usb.core.find(idVendor=VID_RIM)
                cur = f"0x{d.idProduct:04x}" if d else "off"
            except Exception:
                cur = "err"
            if cur != self.last:
                log_ev("BUS", cur, self.log_path)
                self.last = cur
            time.sleep(self.poll)


def start_buswatch(log_path: str = "traffic.log"):
    bw = BusWatch(log_path)
    bw.start()
    return bw


class Session:
    """Common device setup for every tier: claim + timestamped traffic log."""

    def __init__(self, dev, log_path: str = "traffic.log", iface: int = 0, config: int = 1):
        claim(dev, iface=iface, config=config)
        self.dev = dev
        self.t = Logged(dev, log_path)
