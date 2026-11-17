#!/usr/bin/env python3
"""Resumable full OS write to the 9900.

The bulk pipe wedges after roughly 190 units (~24 MB). Each wedge needs a re-enumeration, which
restarts the loader, so this writes unit by unit and records the last completed unit in a progress
file. On a wedge it re-opens the session (auto-detecting the device state), re-sends the descriptor,
and continues at the next unit.

Progress file: fullwrite.progress, a single hex unit index.
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

from bb9900.sessions import open_loader_rtas          # noqa: E402
from bb9900 import flash, layout                      # noqa: E402
from vdmkenny_sfi_rebuild import parse as sfi_parse   # noqa: E402

IMG_PATH = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
SFI = os.path.join(HERE, os.pardir, "firmware", "9900-585", "extracted", "UMTS",
                   "rim0x07001204.sfi")
TABLE = os.path.join(HERE, "recon", "device-day", "info-full.bin")
TABLE_OFF = 0xF4
PART, PART_END = 0x181, 0x200F
PROGRESS = os.path.join(HERE, "fullwrite.progress")
PER_UNIT = flash.DEVICE_UNIT // flash.DEVICE_CHUNK_LIMIT

table = open(TABLE, "rb").read()[TABLE_OFF:]
recs = sfi_parse(open(SFI, "rb").read()).records
img, placed, skipped, zeroed = layout.partition_image(recs, PART, PART_END)
last_unit = PART + (len(img) - 1) // flash.DEVICE_UNIT

resume = PART
if os.path.exists(PROGRESS):
    try:
        resume = int(open(PROGRESS).read().strip(), 16)
        print(f"resuming at unit {resume:#x}", flush=True)
    except Exception:
        pass

print(f"image {len(img):,} B | units {PART:#x}..{last_unit:#x} | {PER_UNIT} frames/unit", flush=True)
print(f"writing {resume:#x}..{last_unit:#x}", flush=True)


def open_session(erase=False):
    """Open a session, send the descriptor, and optionally erase the partition.

    The erase is required before the first program: the device refuses to program non-erased flash,
    which is why a run that only sends 0xFD frames wedges on its first frame.
    """
    dev, ls, rs = open_loader_rtas(open(IMG_PATH, "rb").read(), log_path="traffic.log")
    r = rs.send(0xF1, flash.descriptor_frame_from_table(table), direction=0xF0)
    print(f"  session pid={dev.idProduct:#06x}; 0xF1 -> {flash.reply_name(flash.reply_tag(r))}",
          flush=True)
    if erase:
        er = flash.erase_payload(PART, (PART_END - PART) * flash.DEVICE_UNIT)
        rr = rs.send(0xEE, er, direction=0xF0)
        print(f"  0xEE erase {PART:#x} -> {flash.reply_name(flash.reply_tag(rr))}", flush=True)
        if rr is None:
            raise SystemExit("erase silent; not programming")
    return dev, ls, rs


def unit_frames(unit):
    base = (unit - PART) * flash.DEVICE_UNIT
    out = []
    for off in range(0, flash.DEVICE_UNIT, flash.DEVICE_CHUNK_LIMIT):
        blk = img[base + off:base + off + flash.DEVICE_CHUNK_LIMIT]
        if not blk:
            break
        out.append((0xFD, flash.program_payload(unit, blk)))
    return out


t0 = time.time()
# Erase only on a fresh start. A resumed run must not erase what earlier sessions wrote.
dev, ls, rs = open_session(erase=(resume == PART))
done = 0
unit = resume
while unit <= last_unit:
    wedged = False
    for tag, payload in unit_frames(unit):
        try:
            r = rs.send(tag, payload, direction=0xF0, drain_ms=0)
        except Exception as ex:
            print(f"  wedge at unit {unit:#x}: {type(ex).__name__}", flush=True)
            open(PROGRESS, "w").write(f"{unit:x}")
            wedged = True
            break
        if r is None:
            print(f"  silent at unit {unit:#x}", flush=True)
            open(PROGRESS, "w").write(f"{unit:x}")
            raise SystemExit(3)
    if wedged:
        time.sleep(3)
        try:
            dev, ls, rs = open_session()
        except Exception as ex2:
            print(f"  reopen failed: {type(ex2).__name__}: {str(ex2)[:90]}", flush=True)
            print(f"  progress saved at {unit:#x}; re-run to continue", flush=True)
            raise SystemExit(2)
        continue
    open(PROGRESS, "w").write(f"{unit + 1:x}")
    done += 1
    unit += 1
    if done % 20 == 0:
        print(f"  unit {unit:#x} done ({done} this session, {time.time()-t0:.0f}s)", flush=True)

# the plan's tail: commit and verify
cr = rs.send(0xC0, flash.complete_payload(), direction=0xF0)
print(f"  0xC0 commit -> {flash.reply_name(flash.reply_tag(cr))}", flush=True)
vr = rs.send(0xDC, flash.verify_payload(PART, (PART_END - PART) * flash.DEVICE_UNIT),
             direction=0xF0)
print(f"  0xDC verify -> {flash.reply_name(flash.reply_tag(vr))}", flush=True)
print(f"COMPLETE units {resume:#x}..{last_unit:#x} in {time.time()-t0:.0f}s", flush=True)
