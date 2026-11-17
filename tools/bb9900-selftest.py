#!/usr/bin/env python3
"""End-to-end selftest for the static flash pipeline: mapping, partition assembly, plan, frames.

Run:  python3 tools/bb9900-selftest.py

Every check is against an artefact on disk or a captured device frame, not against this code's own
assumptions. Exit code 0 if all pass, 1 otherwise.
"""
from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from bb9900 import flash, layout, mct                      # noqa: E402
from vdmkenny_sfi_rebuild import parse as sfi_parse        # noqa: E402

SFI = os.path.join(REPO, os.pardir, "firmware", "9900-585", "extracted", "UMTS",
                   "rim0x07001204.sfi")
MFI = os.path.join(REPO, os.pardir, "host-download", "mfi-42383", "extracted", "9900mfi.exe")
CAPTURE = os.path.join(REPO, "recon", "device-day", "info-full.bin")
CAPTURE_OFF = 0xF4
OS_PARTITION, OS_END = 0x181, 0x200F

FAILURES = []


def check(cond, label):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        FAILURES.append(label)


def main():
    table = open(CAPTURE, "rb").read()[CAPTURE_OFF:]
    records = sfi_parse(open(SFI, "rb").read()).records

    print("1. mapping vs the captured device frame")
    byte, addr = layout.image_to_flash(0x40000000, OS_PARTITION)
    check(addr == 0x181 and byte == 0x1810000,
          f"image 0x40000000 -> flash {byte:#x}, frame ADDRESS {addr:#x} (device sent 0x181)")

    print("2. block size agrees across the device table and the layout tables")
    check(mct.block_size(mct.parse(table)) == 0x10000, "device table chunk 0x26 -> 0x10000")
    tables = layout.find_tables(MFI)
    check(tables and all(layout.block_size(t) == 0x10000 for _, t in tables),
          f"{len(tables)} layout tables in 9900mfi.exe -> 0x10000")

    print("3. partition image places payloads at their mapped offsets")
    img, placed, skipped, zeroed = layout.partition_image(records, OS_PARTITION, OS_END)
    base = OS_PARTITION * 0x10000
    data = [r for r in records if r.payload is not None][:200]
    good = sum(1 for r in data
               if img[layout.image_to_flash(r.dest, OS_PARTITION)[0] - base:][:len(r.payload)]
               == r.payload)
    check(good == len(data), f"{good}/{len(data)} sampled data records byte-exact")

    print("4. zero-fill records are 0x00 over their whole span")
    zf = [r for r in records if r.payload is None][:200]
    zg = 0
    for r in zf:
        off = layout.image_to_flash(r.dest, OS_PARTITION)[0] - base
        if 0 <= off and off + r.length <= len(img) and img[off:off + r.length] == b"\x00" * r.length:
            zg += 1
    check(zg == len(zf), f"{zg}/{len(zf)} sampled zero-fill records are 0x00")

    print("5. record accounting")
    check(placed + zeroed + skipped == len(records),
          f"placed {placed} + zeroed {zeroed} + skipped {skipped} == {len(records)}")

    print("6. plan addresses: one frame ADDRESS per unit, frames appending into the staging buffer")
    plan, _rep, _st = flash.plan_from_mapped_image(SFI, OS_PARTITION, OS_END,
                                                   descriptor_table=table)
    progs = [s for s in plan.steps(img) if s[0] == 0xFD]
    addrs = [struct.unpack_from("<I", p, 0)[0] for _, p, _, _ in progs]
    per = flash.DEVICE_UNIT // flash.DEVICE_CHUNK_LIMIT
    check(addrs[0] == OS_PARTITION, f"first address {addrs[0]:#x}")
    check(addrs[-1] == OS_PARTITION + (len(img) - 1) // flash.DEVICE_UNIT,
          f"last address {addrs[-1]:#x} (the partition's last unit)")
    check(addrs == sorted(addrs), "addresses non-decreasing")
    check(len(progs) <= len(set(addrs)) * per, f"{len(progs)} frames over {len(set(addrs))} addresses")
    check(sum(len(p) - 8 for _, p, _, _ in progs) == len(img),
          f"programmed bytes {sum(len(p) - 8 for _, p, _, _ in progs):,} == image")
    check(max(len(p) + 8 for _, p, _, _ in progs) <= 0xFFFF, "frames fit the u16 length")
    er = [s for s in plan.steps(img) if s[0] == 0xEE][0]
    check(len(er[1]) == 36, f"erase payload is the host's 36-byte long form ({len(er[1])} B)")
    ea, ee, _, _, _, _, _, _, eblocks = struct.unpack("<IIIIIIIII", er[1])
    check(ea == OS_PARTITION and ee == OS_END,
          f"erase start {ea:#x} end {ee:#x} in BLOCK units (the table's own units)")
    check(eblocks == OS_END - OS_PARTITION + 1, f"erase blocks {eblocks}")
    # The device computes length = blocks * *0x40030054 and the validator adds param_3 to
    # param_1 * unit, so both sides are in blocks x unit. The whole request must fit ONE entry.
    req_end = ea * flash.DEVICE_UNIT + eblocks * flash.DEVICE_UNIT
    ent = mct.derived_ranges(mct.parse(
        flash.descriptor_frame_from_table(table, dynamic=(OS_PARTITION - 2, OS_END))))
    check(any(a <= ea and req_end <= (b + 1) * flash.DEVICE_UNIT for _, a, b in ent),
          f"with dynamic=(PART-2, END) the request fits ONE entry: {ent}")

    print("7. descriptor frame carries the whole table plus the gate types")
    rt = mct.parse(flash.descriptor_frame_from_table(table))
    types = [c["type"] for c in rt["chunks"]]
    check(rt["crc_ok"] and 0x19 in types and 0x1A in types and {0x1B, 0x24, 0x1C} <= set(types),
          f"crc_ok with chunks {[hex(t) for t in types]}")
    # The default (no dynamic override) keeps the table's own 0x19 = PART, which splits the
    # partition into three entries - that is the shape that produced the live 0xCE.
    split = mct.derived_ranges(mct.parse(flash.descriptor_frame_from_table(table)))
    check(not any(a <= OS_PARTITION and req_end <= (b + 1) * flash.DEVICE_UNIT
                  for _, a, b in split),
          f"the table's own 0x19=PART splits the partition so no erase fits: {split}")

    print("8. bootrom destinations are recognised")
    br = [r for r in records if r.dest >= 0xFFFE0000]
    check(br and all(layout.is_bootrom_dest(r.dest) for r in br),
          f"{len(br)} bootrom-dest records recognised")

    print("9. the install derivation, against the live readback")
    rb = mct.parse(open(os.path.join(REPO, "recon", "device-day", "mct-readback.bin"), "rb").read())
    fac = mct.parse(table)
    check(0x19 in {c["type"] for c in fac["chunks"]} and 0x1A in {c["type"] for c in fac["chunks"]},
          "the factory MCT carries the two dynamic chunks the derivation consumes (0x19, 0x1a)")
    check(0x19 not in {c["type"] for c in rb["chunks"]} and 0x1A not in {c["type"] for c in rb["chunks"]},
          "the readback has LOST 0x19/0x1a - the device converted them")
    live = {c["type"]: tuple(c["values"][:2]) for c in rb["chunks"] if c["type"] in (0x1B, 0x24, 0x1C)}
    check(live == {0x1B: (385, 385), 0x24: (386, 386), 0x1C: (387, 8207)},
          f"the readback's fixed ranges are the live ground truth ({live})")
    der = {t: (a, b) for t, a, b in mct.derived_ranges(fac)}
    check(der == live,
          f"our derivation from the factory's 0x19/0x1a reproduces the readback exactly: {der}")
    dyn = [c["values"][0] for c in fac["chunks"] if c["type"] in (0x19, 0x1A)]
    check({t: (a, b) for t, a, b in
           mct.derived_ranges(mct.parse(flash.descriptor_frame_dynamic(*dyn)))} == live,
          "descriptor_frame_dynamic reproduces the same installed table")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILED")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
