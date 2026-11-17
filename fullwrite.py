#!/usr/bin/env python3
"""Full OS write to the 9900: descriptor, erase, program the partition, commit, verify.

Detached-safe: prints progress every N frames and logs all traffic. Run it in the background.
"""
import sys
import time
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "tools"))

from bb9900.sessions import open_loader_rtas          # noqa: E402
from bb9900 import flash, layout                      # noqa: E402
from vdmkenny_sfi_rebuild import parse as sfi_parse   # noqa: E402

IMG = os.path.join(HERE, os.pardir, "host-download", "loaders", "loader-9900-2012.bin")
SFI = os.path.join(HERE, os.pardir, "firmware", "9900-585", "extracted", "UMTS",
                   "rim0x07001204.sfi")
TABLE = os.path.join(HERE, "recon", "device-day", "info-full.bin")
TABLE_OFF = 0xF4
PART, PART_END = 0x181, 0x200F

table = open(TABLE, "rb").read()[TABLE_OFF:]
recs = sfi_parse(open(SFI, "rb").read()).records
img, placed, skipped, zeroed = layout.partition_image(recs, PART, PART_END)
plan, rep, st = flash.plan_from_mapped_image(SFI, PART, PART_END, descriptor_table=table)
steps = plan.steps(img)
print(f"image {len(img):,} B | {len(steps)} steps | unit {flash.DEVICE_UNIT:#x} "
      f"chunk {flash.DEVICE_CHUNK_LIMIT:#x}", flush=True)

t0 = time.time()
dev, ls, rs = open_loader_rtas(open(IMG, "rb").read(), log_path="traffic.log")
print(f"session open pid={dev.idProduct:#06x} ({time.time()-t0:.0f}s)", flush=True)

r = rs.send(0xF1, flash.descriptor_frame_from_table(table), direction=0xF0)
print(f"  0xF1 -> {flash.reply_name(flash.reply_tag(r))}", flush=True)
if r is None:
    raise SystemExit("0xF1 silent; nothing written")

results = flash.run(rs, plan, img, dry_run=False, verbose=False)
bad = []
silent = 0
for t, rr, note in results:
    if rr is None:
        silent += 1
        continue
    if flash.reply_tag(rr) in (flash.R_RANGE_INVALID, flash.R_ERROR,
                               flash.R_COMMIT_FAIL, flash.R_PROGRAM_OVERFLOW):
        bad.append((t, flash.reply_name(flash.reply_tag(rr))))
print(f"DONE steps={len(results)} rejected={len(bad)} silent={silent} "
      f"elapsed={time.time()-t0:.0f}s", flush=True)
for t, n in bad[:10]:
    print(f"    rejected 0x{t:02x} {n}", flush=True)
