#!/usr/bin/env python3
"""bb9900-cli — drive the BlackBerry 9900 protocol from the command line.

Examples:
  bb9900-cli status
  bb9900-cli load loader-9900-2012.bin          # full bootrom cycle + stream
  bb9900-cli loader                               # cycle to 0x8001 and drop to facts
  bb9900-cli rtas                                 # cycle + RTAS 0xB0 hello
  bb9900-cli probe-length-lie                     # brick-safe probes
"""
import argparse, sys, time, os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bb9900 import (PID_BOOTED_JVM, PID_BOOTROM_WAIT, PID_LOADER, STATUS_OK,
                    UNIT_BOOTROM, UNIT_LOADER)
from bb9900.usbdev import pid, find, wait_pid, port_reset
from bb9900.sessions import (BootromSession, LoaderSession, SessionError,
                             reboot_to_bootrom)
from bb9900.frames import control_frame, PERSONA_BOOTLOADER
from bb9900.regions import parse_info_block


def cmd_status(args):
    p = pid()
    print(f"device: {p}")
    if p == "0x8004":
        print("state: recovery JVM (507 screen class) — bootrom entry via soft reboot")
    elif p == "0x0001":
        print("state: bootrom window — needs persona arming for a serving session")
    elif p == "0x8001":
        print("state: RIM loader running (black screen; port-reset to exit)")
    elif p == "off":
        print("state: off bus")
    return 0


def cmd_load(args):
    image = open(args.image, "rb").read()
    print(f"image: {len(image):,}B  base={args.base:#x}")
    d = find(PID_BOOTED_JVM)
    if d is None:
        print("no 0x8004 — cycle the device first"); return 1
    brd = reboot_to_bootrom(d, None)
    s = BootromSession(brd)
    info = s.handshake()
    print(f"info: {len(info)}B")
    if args.save_info:
        open(args.save_info, "wb").write(info)
        print(f"info saved: {args.save_info}")
    sent = s.load(image, base=args.base)
    print(f"stream: {sent:,}B in {s.seq - 1} exchanges")
    v = s.verify()
    print(f"verify: {(v.hex() if v else 'silent')}")
    e = s.exec(args.base)
    print(f"exec: {(e.hex() if e else 'silent')}")
    if args.reattach:
        try:
            ld = s.exec_and_reattach(args.base) if e is None else None
        except Exception:
            ld = None
        if ld:
            print(f"loader up: 0x8001")
    return 0


def cmd_loader(args):
    d = find(PID_BOOTED_JVM)
    if d is None:
        print("no 0x8004 — cycle the device first"); return 1
    brd = reboot_to_bootrom(d, None)
    s = BootromSession(brd)
    s.handshake()
    s.load(open(args.image, "rb").read()) if args.image else None
    ld = s.exec_and_reattach()
    print("loader at 0x8001 — control tier facts:")
    ls = LoaderSession(ld)
    for persona_name, persona in (("BootLoader", PERSONA_BOOTLOADER),):
        r = ls.setmode(persona)
        print(f"  setmode {persona_name}: {(r.hex() if r else 'silent')}")
    for c in (0x01, 0x03, 0x0B):
        r = ls.query(c)
        print(f"  cmd {c:#04x}: {(r.hex() if r else 'silent')}")
    print(f"  pipe budget: {ls.exchanges}/{LoaderSession.PIPE_BUDGET} spent")
    return 0


def cmd_rtas(args):
    """RTAS command session against a fresh loader enumeration."""
    from bb9900.rtas import RTASSession, cmd_frame
    d = find(PID_BOOTED_JVM)
    if d is None:
        print("no 0x8004 — cycle the device first"); return 1
    brd = reboot_to_bootrom(d, None)
    s = BootromSession(brd)
    s.handshake()
    if args.image:
        s.load(open(args.image, "rb").read())
    ld = s.exec_and_reattach()
    print(f"hello frame: {cmd_frame(0xB0, 1).hex()}")
    rs = RTASSession(ld)
    r = rs.hello()
    print(f"hello reply: {r}")
    if r and r[0] == 0xD0:
        print(f"CONNECTED — payload {r[2].hex()}")
        print(f"flash id: {rs.get_flash_id()}")
    return 0


def cmd_sfi(args):
    """Verify an SFI image before flashing it."""
    from bb9900 import sfi as _sfi
    rep = _sfi.verify(args.image, expect_hwid=args.expect_hwid)
    print(_sfi.format_report(rep))
    if args.json:
        import json
        with open(args.json, "w") as f:
            json.dump(rep, f, indent=1)
        print(f"  report -> {args.json}")
    return 0 if rep["verdict"] != "fail" else 1


def main():
    ap = argparse.ArgumentParser(prog="bb9900-cli", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="device PID and state")
    p_load = sub.add_parser("load", help="bootrom cycle + stage-1 stream + verify + exec")
    p_load.add_argument("image")
    p_load.add_argument("--base", type=lambda x: int(x, 0), default=0x40000000)
    p_load.add_argument("--save-info", metavar="FILE")
    p_load.add_argument("--reattach", action="store_true", help="exec + deconfig -> 0x8001")
    p_loader = sub.add_parser("loader", help="cycle to the 0x8001 loader state")
    p_loader.add_argument("--image", help="optional image to load first")
    p_rtas = sub.add_parser("rtas", help="cycle to loader + RTAS 0xB0 hello (cmd frame)")
    p_rtas.add_argument("--image", help="optional image to load first")
    p_sfi = sub.add_parser("sfi", help="verify an SFI image before flashing (no device needed)")
    p_sfi.add_argument("image")
    p_sfi.add_argument("--expect-hwid", type=lambda x: int(x, 0),
                       help="model/version field the image must carry, e.g. 0x07001204 for the 9900")
    p_sfi.add_argument("--json", metavar="FILE", help="write the report as JSON")
    args = ap.parse_args()
    return {"status": cmd_status, "load": cmd_load, "loader": cmd_loader,
            "rtas": cmd_rtas, "sfi": cmd_sfi}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
