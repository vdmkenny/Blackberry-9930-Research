#!/usr/bin/env python3
"""Repair runner: bricked 9900 -> bootrom -> loader -> RTAS -> full write of the stock image.

The brick enumerates at 0x8001 and answers nothing, but with the battery OUT it comes up in the
bootrom download window (0x0001), which is a state the tooling drives. The window is ONE control
session per USB enumeration, so this is one process from the first frame to the last: nothing here
may be split across invocations, and a spent window needs a fresh enumeration (unplug/replug, or
port_reset).

Order:
  1. detect the state (0x0001 bootrom / 0x8004 JVM / 0x8001 loader / off)
  2. open the RTAS session: handshake -> stream the loader -> verify -> exec -> re-attach 0x8001
     -> open_rtas_port -> hello (0xB0 must answer 0xD0)
  3. VALIDATE (read-only): read the flash descriptor off the device and check it against the plan
  4. install the descriptor (0xF1), erase the partition (0xEE), program (0xFD x N), commit (0xC0),
     verify (0xDC), exit (0xEF)

Steps 1-3 write nothing. Step 4 is the repair and only runs with --go.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

from bb9900 import flash, layout, mct                              # noqa: E402
from bb9900 import PID_BOOTROM_WAIT, PID_BOOTED_JVM, PID_LOADER     # noqa: E402
from bb9900.sessions import open_loader_rtas, SessionError          # noqa: E402
from bb9900.usbdev import find, find_any, wait_pid, port_reset, pid  # noqa: E402
from vdmkenny_sfi_rebuild import parse as sfi_parse                 # noqa: E402

LOADER = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
SFI = os.path.join(HERE, os.pardir, "firmware", "9900-585", "extracted", "UMTS",
                   "rim0x07001204.sfi")
TABLE = os.path.join(HERE, "recon", "device-day", "info-full.bin")
TABLE_OFF = 0xF4
PART, PART_END = 0x181, 0x200F
PROGRESS = os.path.join(HERE, "repair.progress")


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def state():
    """(name, dev) for whatever the device currently presents."""
    for name, p in (("0x0001 bootrom window", PID_BOOTROM_WAIT),
                    ("0x8004 recovery JVM", PID_BOOTED_JVM),
                    ("0x8001 loader", PID_LOADER)):
        d = find(p)
        if d is not None:
            return name, d
    d = find_any()
    return ("off the bus", None) if d is None else (f"unknown {d.idProduct:#06x}", d)


def wait_for_any(timeout: float = 180.0):
    """Wait for the device to appear at any PID - the plug-in catch.

    Polls tightly: with no battery the window opens on plug-in and the device may move on quickly.
    """
    t0 = time.time()
    while time.time() - t0 < timeout:
        n, d = state()
        if d is not None:
            return n, d
        time.sleep(0.02)
    return "off the bus", None


def open_session(retries: int = 3, settle: float = 2.0):
    """Get to a serving RTAS session, re-enumerating between attempts.

    A spent window cannot be retried in place (one control session per enumeration), so each retry
    first forces a fresh enumeration.
    """
    img = open(LOADER, "rb").read()
    last = None
    for attempt in range(1, retries + 1):
        n, d = state()
        log(f"attempt {attempt}/{retries}: device is {n}")
        if d is None:
            n, d = wait_for_any()
            if d is None:
                raise SystemExit("no device appeared")
            log(f"  caught {n}")
        if d.idProduct == PID_LOADER:
            log("  at 0x8001 - resetting for a fresh window (an already-open loader is spent)")
            port_reset(d)
            time.sleep(settle)
            d = wait_pid(PID_BOOTROM_WAIT, timeout=30, poll=0.02)
            if d is None:
                log("  no 0x0001 window after the reset")
                continue
            log("  fresh 0x0001 window")
        try:
            t0 = time.time()
            dev, ls, rs = open_loader_rtas(img, log_path="repair-traffic.log")
            log(f"  SESSION SERVING pid={dev.idProduct:#06x} in {time.time()-t0:.0f}s")
            return dev, ls, rs
        except SessionError as ex:
            last = ex
            log(f"  session failed: {ex}")
            log("  re-enumerating and retrying")
            dev = find_any()
            if dev is not None:
                port_reset(dev)
            time.sleep(settle)
    raise SystemExit(f"could not open a serving session: {last}")


def validate(rs, table, img):
    """Read-only checks against the live device before anything is written."""
    ok = True
    log("VALIDATE 1: the device's own flash descriptor")
    dev_table = None
    try:
        r = rs.send(0xD9, b"", direction=0xF0)      # GET_MEMCFGTABLE -> 0xC9, payload is the MCT
        if r is None or not r[2]:
            log(f"  0xD9 gave no MCT (reply {r})")
            ok = False
        else:
            payload = r[2]
            dev_table = payload
            m = mct.parse(payload)
            log(f"  header {m['header_word']:#010x} chunks {len(m['chunks'])} crc_ok={m['crc_ok']}")
            for c in m["chunks"]:
                log(f"    {c['type']:#04x} {mct.enum_name(c['type']):<26} {c['values'][:4]}")
    except Exception as ex:
        log(f"  descriptor read/parse failed: {type(ex).__name__}: {ex}")
        ok = False

    log("VALIDATE 2: the ranges the loader will accept, vs the partition we intend to write")
    if dev_table is not None:
        try:
            rs_ranges = mct.ranges(mct.parse(dev_table))
            log(f"  device table spans: {[(hex(a), hex(b)) for a, b in rs_ranges]}")
            # The validator needs the WHOLE request inside ONE entry, not merely covered by the union.
            req_end = PART * flash.DEVICE_UNIT + (PART_END - PART + 1) * flash.DEVICE_UNIT
            covers = any(a <= PART and req_end <= (b + 1) * flash.DEVICE_UNIT for a, b in rs_ranges)
            log(f"  covers our partition {PART:#x}..{PART_END:#x}: {covers}")
            if not covers:
                log("  the device's table does not cover the partition - 0xF1 must install it first")
        except Exception as ex:
            log(f"  range check failed: {ex}")
            ok = False

    log("VALIDATE 3: the plan we would send")
    steps = flash.plan_from_mapped_image(SFI, PART, PART_END,
                                        descriptor_table=table)[0].steps(img)
    log(f"  {len(steps)} steps, image {len(img):,} B, unit {flash.DEVICE_UNIT:#x}, "
        f"chunk {flash.DEVICE_CHUNK_LIMIT:#x}")
    log(f"  erase: start {PART:#x}, {PART_END - PART + 1} BLOCKS")
    return ok, dev_table


def main():
    go = "--go" in sys.argv
    table = open(TABLE, "rb").read()[TABLE_OFF:]
    recs = sfi_parse(open(SFI, "rb").read()).records
    img, placed, skipped, zeroed = layout.partition_image(recs, PART, PART_END)
    log(f"stock image 7.0.0.585: {len(img):,} B mapped, {placed} placed, {skipped} skipped, "
        f"{zeroed} zeroed")

    dev, ls, rs = open_session()
    ok, dev_table = validate(rs, table, img)

    if not ok:
        raise SystemExit("validation failed - nothing written")
    if not go:
        log("validation only (pass --go to write). The session is now spent; replug for a fresh one.")
        return

    log("INSTALL: 0xF1 with the whole table, dynamic span overridden so ONE entry covers PART")
    # The device derives the installed fixed ranges from 0x19/0x1a as (base,base), (base+1,base+1),
    # (base+2,end). The validator requires the whole request inside ONE entry, so the span must be
    # installed with base = PART - 2. With the table's own 0x19 = PART the partition splits into
    # three entries and the erase is refused 0xCE.
    frame = flash.descriptor_frame_from_table(table, dynamic=(PART - 2, PART_END))
    r = rs.send(0xF1, frame, direction=0xF0)
    log(f"  0xF1 -> {flash.reply_name(flash.reply_tag(r))}")
    if r is None:
        raise SystemExit("0xF1 silent - nothing written")

    log("WRITE: erase, program, commit, verify")
    results = flash.run(rs, flash.plan_from_mapped_image(
        SFI, PART, PART_END, descriptor_table=table)[0], img, dry_run=False, verbose=False)
    bad, silent = [], 0
    for t, rr, note in results:
        if rr is None:
            silent += 1
        elif flash.reply_tag(rr) in (flash.R_RANGE_INVALID, flash.R_ERROR,
                                     flash.R_COMMIT_FAIL, flash.R_PROGRAM_OVERFLOW):
            bad.append((t, flash.reply_name(flash.reply_tag(rr))))
    log(f"DONE steps={len(results)} rejected={len(bad)} silent={silent}")
    for t, n in bad[:12]:
        log(f"    rejected 0x{t:02x} {n}")


if __name__ == "__main__":
    main()
