"""Session state machines: bootrom (0x0001) and loader (0x8001).

Bootrom: setmode -> pwd-info -> startSend -> info -> 0x0B -> 0x09 -> 0x0D ->
blocks -> verify -> exec. Each block exchange reads twice (data + count
packet); an undrained count packet wedges the next write. exec requires a
preceding verify. exec + SET_CONFIGURATION(0) re-enumerates the loader at
0x8001.

Loader: control tier serves setmode/mode tables and small queries (reply
cmd = request + 1); all table commands reject ("USB Port not set!").
The "~3 writes per enumeration" budget was a host-side artifact: one enumeration
carries the gate, the hello, the descriptor install and several range commands,
each answered. Serialize strictly (send, read reply, send).
Port reset unwedges.
"""
from __future__ import annotations
import struct, time

import usb.core

from . import (PID_BOOTED_JVM, PID_BOOTROM_WAIT, PID_LOADER,
               UNIT_BOOTROM, STATUS_OK)
from .usbdev import (find, find_any, wait_pid, wait_gone, Logged, claim, port_reset, pid,
                     EP_OUT, EP_IN, Session)
from .frames import (control_frame, PERSONA_BOOTLOADER, PERSONA_RAMLOADER,
                     build_s1, s1_write_block, LENGTH_ANNOUNCE)

STARTSEND = bytes([0x1, 0x0, 0x10, 0x0, 0x7B, 0x9, 0x2B, 0x96,
                   0xC, 0x0, 0x0, 0x0, 0x0, 0, 0x1, 0xF0])


class SessionError(RuntimeError):
    pass


def reboot_to_bootrom(dev, log=None, settle: float = 10.0) -> usb.core.Device:
    """0x8004 -> arm RAMLoader -> ctl(0x03) -> catch 0x0001."""
    dev = find(PID_BOOTED_JVM)
    if dev is None:
        raise SessionError(f"device not at 0x8004 (pid={pid()})")
    time.sleep(settle)
    t = log if log is not None else Logged(dev)
    t.write(EP_OUT, control_frame(0x07, PERSONA_RAMLOADER))
    t.read(EP_IN, timeout=1500)
    t.write(EP_OUT, control_frame(0x03))
    t.read(EP_IN, timeout=1500)
    wait_gone(PID_BOOTED_JVM, timeout=25)
    d = wait_pid(PID_BOOTROM_WAIT, timeout=90, poll=0.05)
    if d is None:
        raise SessionError("no 0x0001 window after reboot")
    return d


def open_loader_rtas(loader_image: bytes, base: int = 0x40000000, *,
                     settle: float = 10.0, log_path: str = "traffic.log",
                     direction: int | None = None, hello: bool = True,
                     require_hello: bool = True, skip_cycle: bool = False):
    """Bring the RTAS command session up the ONE way: cycle -> gate -> hello.

       0x8004 --reboot_to_bootrom--> 0x0001 --handshake + load + verify--> exec_and_reattach
              -> 0x8001 --open_rtas_port(wait_ready=True)--> port state 5 --wait 0x13--> hello (0xB0)

    This is the only sequence that opens a serving session. The frames it emits, in order:

        gate 1   0000190007ff000052494d2d52414d4c6f6164657200000001   (cmd 7 + RIM-RAMLoader)
        gate 2   000008000a020000                                     (cmd 0x0A mode 2)
        hello    02000c000800b0f057ab88bd  (direction 0xF0)  /  02000c000800b0004b593500 (--dir 0)

    `loader_image` is the RAM-loader blob to stream (176,688 B for the 9900). Pass
    `skip_cycle=True` to drive a loader already enumerated at 0x8001 (note: an already-open
    loader is SPENT - its port state is consumed and the gate times out; take a fresh cycle
    unless you know otherwise).

    `direction` sets the stage-2 host-request direction byte on the RTAS session (default
    bb9900.rtas.DIR_HOST = 0xF0; every captured RIM frame used 0x00, and `--dir 0` reproduces
    them byte for byte - both are answered).

    The hello reply is CHECKED: if the loader does not answer 0xB0 with 0xD0 the session is not
    serving, so this raises SessionError instead of handing back a silent session that a caller
    would only discover one wasted write later. Pass require_hello=False to skip the check.
    Returns (dev, loader_session, rtas_session).
    """
    from .rtas import RTASSession, DIR_HOST, reply_tag
    from .flash import R_HELLO

    # Auto-detect. The caller never says where the device is; all three states are handled here.
    #   0x8004 recovery JVM  -> reboot into a 0x0001 window, then upload + exec
    #   0x0001 bootrom       -> upload + exec from the window already open
    #   0x8001 loader        -> already running, go straight to the gate
    d_jvm = find(PID_BOOTED_JVM)
    d_boot = find(PID_BOOTROM_WAIT)
    d_loader = find(PID_LOADER)
    if d_loader is not None and not skip_cycle:
        ls = LoaderSession(d_loader, log_path=log_path)
        ls.open_rtas_port(wait_ready=True)
        rs = RTASSession(d_loader, log_path=log_path,
                         direction=DIR_HOST if direction is None else direction)
        hr = rs.hello() if hello else None
        if hello and require_hello and reply_tag(hr) != R_HELLO:
            raise SessionError(
                f"loader did not answer the 0xB0 hello with 0xD0 (got {reply_tag(hr)!r}) - the "
                f"session is NOT serving; its port state is likely already consumed.")
        return d_loader, ls, rs
    if skip_cycle:
        dev = d_loader
        if dev is None:
            raise SessionError(f"skip_cycle=True but no loader at 0x8001 (pid={pid()})")
    else:
        d = d_jvm
        at_bootrom = d_boot
        if d is not None:
            # --- the proven sequence, in order ----------------------------
            dev = reboot_to_bootrom(d, None, settle=settle)   # -> 0x0001 bootrom window
            bs = BootromSession(dev, log_path=log_path)
            bs.handshake()                                # setmode BootLoader + info block
        elif at_bootrom is not None:
            # Already in a bootrom window: the same handshake the 0x8004 path uses, i.e.
            # PERSONA_BOOTLOADER. A window in this state answers setmode(BootLoader) with a 49-byte
            # reply carrying capabilities, then answers 0x0A (pwd-info), 0x13 and the 768-B info
            # block. setmode(PERSONA_RAMLOADER) on the same window returns a 26-byte reply and then
            # goes silent at 0x0A.
            dev = at_bootrom
            bs = BootromSession(dev, log_path=log_path)
            bs.handshake()
        else:
            raise SessionError(
                f"no RIM device to open a session against (pid={pid()}). Expected one of: "
                f"0x8004 recovery JVM, 0x0001 bootrom window, 0x8001 loader.")
        if loader_image:
            bs.load(loader_image, base=base)              # stage-1 stream (0x0B/0x09/0x0D/04)
        bs.verify()                                       # the proven recipe verifies ...
        dev = bs.exec_and_reattach(base=base)             # ... then exec + SET_CONFIGURATION(0)
                                                          #     + re-find 0x8001 (NOT plain exec)
    ls = LoaderSession(dev, log_path=log_path)
    ls.open_rtas_port(wait_ready=True)                    # gate; waits for the device's 0x13
    rs = RTASSession(dev, log_path=log_path,
                     direction=DIR_HOST if direction is None else direction)
    hr = rs.hello() if hello else None
    if hello and require_hello and reply_tag(hr) != R_HELLO:
        raise SessionError(
            f"loader did not answer the 0xB0 hello with 0xD0 (got {reply_tag(hr)!r}) - the session "
            f"is NOT serving. A silent/served-out port or an unsettled cycle; do not send further "
            f"commands (they wedge the pipe). See notes/vdmkenny-protocol-reference.md §4.6.")
    return dev, ls, rs


def capture_info_block(dev=None, reset: bool = True, log_path: str = "traffic.log",
                       timeout: float = 30.0):
    """Get a fresh bootrom control session and read the 768-B info block.

    One control session per USB enumeration, so a spent window needs a re-enumeration.
    port_reset() reboots the device into a fresh 0x0001 window in about a second; reset=False uses
    the current window. Returns (info_bytes, device). The block carries the MCT at offset 0xF4.
    """
    dev = dev or find(PID_BOOTROM_WAIT)
    if dev is None:
        raise SessionError(f"device not at 0x0001 (pid={pid()})")
    if reset:
        port_reset(dev)
        dev = wait_pid(PID_BOOTROM_WAIT, timeout=timeout, poll=0.05)
        if dev is None:
            raise SessionError("no 0x0001 window after reset")
    return BootromSession(dev, log_path=log_path).handshake(), dev


def probe_responsive(dev=None, log_path: str = "traffic.log", timeout: int = 2000):
    """Is the device answering at all? Sends the benign ping (cmd 0x01) and reports the reply.

    Non-destructive: cmd 0x01 on the stage-1 control frame is answered with reply cmd 0x02 by any
    live tier. Returns (responding, pid, detail). A device that enumerates but answers nothing is in
    the state the vendor calls 'stuck in ramimage' (Loader.exe FUN_005b6610).
    """
    from .frames import control_frame
    from .usbdev import EP_IN, EP_OUT, Logged, pid as _pid

    dev = dev or find_any()
    if dev is None:
        return False, "off", "no RIM device on the bus"
    p = _pid(dev)
    t = Logged(dev, log_path)
    f = control_frame(0x01, b"")
    last = "no attempt"
    for ep_out, ep_in in ((EP_OUT, EP_IN), (0x01, 0x81)):
        try:
            t.write(ep_out, f, timeout=timeout)
        except Exception as ex:
            last = f"EP{ep_out:02x} write {type(ex).__name__}"
            continue
        r = t.read(ep_in, timeout=timeout)
        if r:
            return True, p, f"EP{ep_out:02x}/{ep_in:02x} replied {r.hex()[:40]}"
        last = f"EP{ep_out:02x}/{ep_in:02x} silent"
    return False, p, last


def recover(log_path: str = "traffic.log", settle: float = 1.0, window_timeout: float = 30.0):
    """Escalate through the recovery ladder and report where the device ends up.

    Order, cheapest first:
      1. probe as-is
      2. close_channel (Loader.exe FUN_005b6610's reset-by-closing-channel)
      3. probe again
      4. port_reset, then wait for a fresh 0x0001 bootrom window
    Returns (state, detail) where state is 'responsive', 'bootrom-window' or 'silent'.
    """
    from .usbdev import close_channel, pid as _pid, port_reset

    ok, p, detail = probe_responsive(log_path=log_path)
    if ok:
        return "responsive", f"{p}: {detail}"

    dev = find_any()
    if dev is None:
        return "silent", "device off the bus"
    dev = close_channel(dev, settle=settle, log_path=log_path)
    if dev is not None:
        time.sleep(settle)
        ok, p, detail = probe_responsive(dev, log_path=log_path)
        if ok:
            return "responsive", f"after close_channel: {p}: {detail}"

    dev = find_any()
    if dev is not None:
        port_reset(dev)
    d = wait_pid(PID_BOOTROM_WAIT, timeout=window_timeout, poll=0.02)
    if d is not None:
        return "bootrom-window", f"0x0001 window after port_reset (addr {d.address})"
    return "silent", f"still {_pid()} after close_channel and port_reset"


class BootromSession(Session):
    """Bootrom stage-1 data phase."""

    def __init__(self, dev, log_path="traffic.log"):
        super().__init__(dev, log_path=log_path)
        self.seq = 1

    def _rd(self, tmo=2500):
        return self.t.read(EP_IN, timeout=tmo)

    def _exchange(self, cmd, payload=b"", label=""):
        """Send one stage-1 frame; read data + count packet replies."""
        self.t.write(EP_OUT, LENGTH_ANNOUNCE)
        self.t.write(EP_OUT, build_s1(self.seq, cmd, 0xF0, payload))
        r = self._rd(3000)
        c = self._rd(1200)
        self.seq += 1
        return r

    def handshake(self, persona: bytes = PERSONA_BOOTLOADER) -> bytes:
        """setmode(persona) -> pwd-info -> startSend(magic) -> info(768B).

        `persona` selects which name the bootrom is asked to arm. The bootrom answers a persona it
        serves with type 0x09 and the name echoed, and any other with a transitional type 0x08
        carrying zeros - so the persona is not interchangeable: a 0x0001 window opened by
        reboot_to_bootrom serves PERSONA_RAMLOADER, while the plain bootrom window serves
        PERSONA_BOOTLOADER.

        ONE attempt, no retry. Every frame consumes the enumeration's single control session, so a
        retry cannot succeed - the first frame spends the window and the rest are answered with
        nothing. A spent or dead window needs a re-enumeration (port_reset) before another attempt.
        """
        self.t.write(EP_OUT, control_frame(0x07, persona), timeout=1500)
        r = self._rd(2000)
        # A SERVING bootrom ECHOES the persona name at offset 8; a TRANSITIONAL window answers
        # type 0x08 with an all-zero payload in place of the echo and fails the next step.
        #   serving      = 00001a0009ff00 52494d2d426f6f744c6f61646572 00010200
        #   transitional = 00001a0008000000000000000000000000000000000000000000
        # SERVING is identified by the PERSONA BEING ECHOED at offset 8 - that is the signal. The
        # type byte varies with state (01, 08 and 09 are observed), so it must NOT be the test.
        # Compare the NAME only. The persona frame carries a 4-byte counter after the NUL padding
        # (RIM-RAMLoader\x00\x00\x00\x01) and the device echoes it INCREMENTED (...\x00\x00\x00\x02),
        # so a byte-equal comparison of the whole persona can never match a serving reply.
        name = persona.split(b"\x00")[0]
        serving = bool(r) and len(r) >= 8 + len(name) and r[8:8 + len(name)] == name
        if not serving and r and len(r) >= 5 and r[4] == 0x08 and r[8:16] == b"\x00" * 8:
            raise SessionError(
                "bootrom returned a TRANSITIONAL (non-serving) reply: type 0x08 with an empty "
                "payload. The control window is SPENT - one control session is granted per USB "
                "enumeration. Re-enumerate (port_reset or replug) before another attempt.")
        if not serving:
            raise SessionError(
                f"setmode got no serving reply ({'timeout' if r is None else r[:12].hex()}). "
                "One control session per USB enumeration: re-enumerate before another attempt. "
                "Do not retry - the frame already spent the window.")
        self.t.write(EP_OUT, control_frame(0x0A, mode=1))
        if self._rd(2000) is None:
            raise SessionError(
                "pwd-info silent - the bootrom answered the persona frame but not this one, so the "
                "control window is SPENT. One control session is granted per USB enumeration: "
                "re-enumerate (port_reset or replug) and retry. Do not loop.")
        # The device then sends a 12-byte 0x13 READY frame UNPROMPTED. It must be read before
        # startSend, or the pipe desyncs and the info-block read times out.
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
        """verify -> exec + SET_CONFIGURATION(0). Returns the 0x8001 loader dev.
        exec without a preceding verify is refused (status 8)."""
        self.verify()
        time.sleep(0.3)
        return self.exec_and_reattach_noverify(base, timeout)

    def exec_and_reattach_noverify(self, base: int = 0x40000000, timeout: float = 30.0):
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


class LoaderSession(Session):
    """Loader state (0x8001): mode tables, small-query tier, pipe budget."""

    MODE_TABLES = {  # setmode 0x07 replies
        "RIM-BootLoader": "00001a0009ff010052494d2d426f6f744c6f6164657200010200",
        "RIM-JavaLoader": "00001a0009ff010052494d2d4a6176614c6f6164657200010100",
        "RIM-RAMLoader":  ("000031000802010052494d2d52414d4c6f6164657200000100"
                           "00000001fc"),
    }
    PIPE_BUDGET = 3  # exchanges per enumeration before the pipe wedges

    def __init__(self, dev, log_path="traffic.log"):
        super().__init__(dev, log_path=log_path, config=1)
        self.exchanges = 0

    def setmode(self, persona: bytes):
        self.t.write(EP_OUT, control_frame(0x07, persona))
        self.exchanges += 1
        return self.t.read(EP_IN, timeout=2200)

    def query(self, cmd: int, payload: bytes = b""):
        if self.exchanges >= self.PIPE_BUDGET:
            raise SessionError("pipe budget spent - fresh enumeration needed")
        self.t.write(EP_OUT, control_frame(cmd, payload))
        self.exchanges += 1
        return self.t.read(EP_IN, timeout=3000)

    # --- RTAS port open (the state gate) -------------------------------------
    # Verified in the loader image (ARM, FUN_00018c00):
    #   cmd 7  (case 7 @0x18d2c): memcmp(buf+8, "RIM-BootLoader"/"RIM-RAMLoader", 16);
    #          on match with port state 0 -> port state 1, reply len 0x31 type 08.
    #   cmd 0x0A (case 10 @0x18dcc): byte+5 (the control frame's mode) == 2 and
    #          port state == 1 -> port state 5, reply len 8 type 0x10.
    # State 5 is the only state in which the RTAS server (FUN_00010bcc) polls.
    def open_rtas_port(self, persona: bytes = PERSONA_RAMLOADER, mode: int = 2,
                       wait_ready: bool = True, ready_wait: float = 3.0):
        """cmd 7 + persona (state 0->1), cmd 0x0A mode 2 (state 1->5), then wait for
        the loader's own 0x13 ready frame before the host may speak.

        Returns (r1, r2, ready). r1/r2 are the engine replies; ready is the 0x13
        frame if it arrived. The loader emits 0x13 ~1 s after the gate, i.e. after
        the gate replies - sending a command before it appears is what kept the
        server from answering.
        """
        r1 = self.query(0x07, persona)
        self.t.write(EP_OUT, control_frame(0x0A, b"", mode))
        self.exchanges += 1
        r2 = self.t.read(EP_IN, timeout=3000)
        ready = None
        if wait_ready:
            t0 = time.time()
            while time.time() - t0 < ready_wait:
                try:
                    f = self.t.read(EP_IN, timeout=700)
                except Exception:
                    continue
                if not f:
                    continue
                if len(f) >= 5 and f[4] == 0x13:
                    ready = f
                    break
                ready = ready or f
        return r1, r2, ready

    def unwedge(self):
        """Port-reset the spent pipe; phone reboots through to 0x8004."""
        return port_reset(self.dev)
