#!/usr/bin/env python3
"""bb9900-cli - command-line front end for the BlackBerry Bold 9900/9930 loader work.

Offline (no device at all):
  sfi     <image> [--expect-hwid N] [--json FILE]     verify an SFI before flashing      READ
  store   <dump> [--scan] [--describe OFF]            scan/describe a module store       READ
  regions <info-block> [--json FILE]                  decode a captured bootrom info block READ
  plan    <image> [--region ADDR:SIZE] [--chunk N]    build a FlashPlan and print its
          [--data FILE] [--json FILE]                 ordered steps + exact frames       DRY

Device, READ-ONLY (cycle -> gate -> hello, then ONLY 0xDC/0xE5 range reads; no flash touched):
  status                                              device PID and state               READ
  probe   [--range ADDR:SIZE ...]                     0xDC + 0xE5 per range, cross-checked READ
  read    <addr:size> [...]                           0xE5 read (hex + printable)        READ
  checksum <addr:size> [...]                          0xDC device CRC vs our crc32 of a
                                                      follow-up 0xE5 read                READ

Device, WRITE PATH - every one is a DRY RUN unless --commit AND --confirm TOKEN are given:
  descriptor <addr:size> [...] [--tlv-type B]         0xF1 descriptor command            WRITES FLASH
  erase   <addr:size>                                0xEE erase a range                 WRITES FLASH
  program <addr:size> <file>                         0xFD stage file bytes (no commit)  WRITES FLASH
  complete                                          0xC0 THE durability commit         WRITES FLASH
  end                                               0xEF exit the loader's loop        WRITES (state)
  flash   <image> [--region ADDR:SIZE] [--data FILE] the whole plan via flash.run       WRITES FLASH
  send    <TAG> <PAYLOAD> | <TAG> --file FILE        ONE arbitrary stage-2 frame        ARBITRARY

**0xF1/F2/F6 ARE FLASH-WRITING, NOT READ-ONLY (§7.2).** The loader's (address,size) descriptor
lives in a FLASH BLOCK - not in loader RAM and not in any stage-2 frame. An accepted 0xF1/F2/F6
makes the loader program 0x1000 B to its flash descriptor block, and the loader NEVER reads the
host payload. `descriptor` is therefore under WRITE PATH, not read-only. The real delivery is a
flash write of the descriptor block (erase -> 0xFD -> 0xC0) performed BEFORE any 0xF1.

`send` fires EXACTLY ONE stage-2 frame with any tag/payload you give it (framing and CRC come
from bb9900.rtas.request_frame / _s1_frames.build_s2 - nothing is hand-rolled). A `send` of a
descriptor-family tag (0xF1/F2/F6) is FLASH-WRITING, NOT RAM-only (§7.2). Same safety gate as every
write verb: dry run prints the exact frame; the --confirm token is the full tag hex (e.g. `f0b0`).

Existing device verbs (unchanged arguments):
  load <image>, loader, rtas

SAFETY - non-negotiable:
  * A write verb with no --commit opens NOTHING; it prints the exact wire frame(s) it would
    send and exits 0. To actually send it you must pass --commit AND --confirm TOKEN, where
    TOKEN is exactly the string the dry run prints (an ADDR:SIZE target, or the word
    `complete` / `end`). --commit with a wrong/missing token refuses and sends nothing.
  * It is impossible to fire a write by accident: two explicit flags are required and the
    token is target-specific.
  * Exit codes: 0 success, 1 failure, 3 a verification/validation failure (distinct on purpose).
  * Nothing here hand-rolls framing or CRC - every frame/payload comes from the bb9900 library.

HONESTY - what is and is not confirmed:
  * The descriptor-frame form (magic 0x92be564a, header 0x0001001a, 12-byte range TLVs with
    field2 = addr+size, 8-byte CRC TLV) is ARM-verified and matches a live 2-range case
    byte-for-byte.  The TLV TYPE (--tlv-type, default 0x1c) is a knob: the loader's region
    table is populated at runtime, so the type's correctness is NOT proven.
  * 0xF1 -> 0xF6 only means the frame parsed; it does NOT prove the loader's region table filled.
    Until it does, 0xDC/0xE5 answer 0xCE with the 1-byte 0x03 = RANGE-INVALID (the validator's
    own rejection status), which is the expected state today.
  * The stage-2 host-request DIRECTION byte (obj+3 = frame+7) is encoded per the reference
    (0xF0 host) because the loader's 0xC0 commit case tests bit 6 of it (ARM @0x4001366c). Every
    captured host frame used 0x00 there and only the handlers that do not test the byte were
    reached, so the marker is UNCONFIRMED live: pass --dir 0 to reproduce the captured frames.
  * store.py has never been run against real flash (no dump exists): its output is a hypothesis.
  * The module store is NOT in the OS image (0 hits of 0xDA7ABA5E), so a surgical repair by
    copying image bytes cannot work; a full flash re-creates the store.
"""
import argparse
import json
import os
import sys
from typing import NoReturn

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from bb9900.rtas import (DIR_HOST, reply_tag, reply_payload, request_frame)
from bb9900 import flash, mct, regions, sfi, store
from bb9900 import sessions
from bb9900.crc import crc32

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_VERIFY = 3            # verification / validation failure (distinct from a runtime error)

DEFAULT_PROBE_RANGE = (0x41100000, 0x1000)   # the descriptor region 0x41100000..0x41101000
_LOADER_IMAGE_CANDIDATES = (
    os.environ.get("BB9900_LOADER_IMAGE") or "",
    "/Users/vdmkenny/.hermes/cache/scratch/bb9900-day/loader-family/loader-53-00986ae8-176688.bin",
)


# --------------------------------------------------------------------- helpers
def _parse_range(s):
    """'ADDR:SIZE' (hex) -> (addr, size)."""
    if ":" not in s:
        raise argparse.ArgumentTypeError(f"expected ADDR:SIZE in hex, got {s!r}")
    a, _, b = s.partition(":")
    try:
        addr = int(a, 16)
        size = int(b, 16) if b else 0
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad ADDR:SIZE {s!r} (both fields are hex)")
    if size <= 0:
        raise argparse.ArgumentTypeError(f"size must be > 0 in {s!r}")
    return (addr, size)


def _rs(a, n):
    return f"{a:#0{n}x}"


def _fmt_frame(frame, head=48, tail=16):
    n = len(frame)
    if n <= head + tail:
        return frame.hex()
    return f"{frame[:head].hex()} … [{n} B] … {frame[-tail:].hex()}"


def _printable(data, limit=256):
    out = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"    {i:04x}  {hexs:<47}  {text}")
    if len(data) > limit:
        out.append(f"    … {len(data) - limit} more bytes")
    return "\n".join(out)


def _loader_image(args):
    path = getattr(args, "loader_image", None)
    if path:
        if not os.path.exists(path):
            raise SystemExit(f"loader image not found: {path}")
        return open(path, "rb").read()
    for cand in _LOADER_IMAGE_CANDIDATES:
        if cand and os.path.exists(cand):
            return open(cand, "rb").read()
    raise SystemExit("no RAM-loader image: pass --loader-image FILE (the 176,688-B 9900 loader), "
                     "or set $BB9900_LOADER_IMAGE")


def _open_rtas(args):
    """The ONE session-open path (cycle -> gate -> hello) via bb9900.sessions.open_loader_rtas.

    open_loader_rtas follows the proven sequence (exec_and_reattach, open_rtas_port(wait_ready),
    hello) and CHECKS the hello: if the loader is silent the opener raises, so a dead session is
    never handed back as a healthy one (§4.6).
    """
    from bb9900.sessions import open_loader_rtas, SessionError
    image = _loader_image(args)
    print(f"opening RTAS session (cycle -> gate -> hello, direction {args.dir:#04x})…")
    try:
        dev, ls, rs = open_loader_rtas(image, settle=args.settle, direction=args.dir,
                                       skip_cycle=getattr(args, "skip_cycle", False))
    except SessionError as ex:
        raise SystemExit(f"session open FAILED: {ex}")
    except Exception as ex:                                   # noqa: BLE001
        raise SystemExit(f"session open FAILED: {type(ex).__name__}: {ex}")
    print("  session open: the loader answered the 0xB0 hello with 0xD0 - the port is serving")
    return dev, ls, rs


def _show(label, r):
    """Print a reply by name; return its tag byte."""
    t = reply_tag(r)
    p = reply_payload(r)
    line = f"  {label}: {flash.reply_name(t)}"
    if p:
        line += f"  payload {p.hex()}"
    print(line)
    if t == flash.R_RANGE_INVALID:
        err = flash.range_reply_error(r)
        if err:
            print(f"    ^ {err[1]}")
    return t


def _commit_gate(args, token, what):
    """None = dry run; True = send; SystemExit(1) if --commit was passed with a bad token."""
    if not args.commit:
        return None
    if args.confirm != token:
        print(f"REFUSED: --commit for {what} requires --confirm {token!r} "
              f"(got {args.confirm!r}). Nothing was sent.")
        raise SystemExit(EXIT_FAIL)
    return True


def _dry_banner(token, frames=1):
    print(f"DRY RUN - nothing was sent ({frames} frame{'s' if frames != 1 else ''} shown above).")
    print(f"To actually send:  re-run with  --commit --confirm {token}")
    print("This writes the device's flash. Make sure that is what you want.")


# ------------------------------------------------------- send: strict hex + payload
def _refuse(msg) -> NoReturn:
    """A validation refusal: clear message, exit code 1, nothing sent."""
    print(f"REFUSED: {msg} Nothing was sent.")
    raise SystemExit(EXIT_FAIL)


def _hex_arg(s, what, allow_empty: bool = True) -> bytes:
    """Strictly parse a hex string -> bytes (rejects odd length / non-hex / empty unless allowed)."""
    t = "".join((s or "").split())          # tolerate internal whitespace, nothing else
    if not t:
        if allow_empty:
            return b""
        _refuse(f"{what} is empty.")
    if len(t) % 2:
        _refuse(f"{what} hex must have an even number of digits (got {len(t)}): {s!r}")
    try:
        return bytes.fromhex(t)
    except ValueError:
        _refuse(f"{what} is not valid hex: {s!r}")


def _parse_tag(s, default_dir) -> tuple:
    """'b0' -> (0x_dir|0xb0 full tag, literal=False); 'f0b0' -> (0xf0b0, literal=True).

    A 1-byte tag is the command byte and the direction comes from --dir (the same convention
    every other device verb uses). A 2-byte tag is taken verbatim as the full u16 tag.
    """
    raw = _hex_arg(s, "tag", allow_empty=False)
    if len(raw) > 2:
        _refuse(f"tag is {len(raw)} bytes; give 1 byte (command, high byte from --dir) "
                f"or 2 bytes (full tag): {s!r}")
    if len(raw) == 1:
        return (((default_dir & 0xFF) << 8) | raw[0], False)
    return (raw[0] | (raw[1] << 8), True)


def _payload_from_file(path) -> bytes:
    """Payload from a file: hex text (whitespace allowed) is decoded, else raw binary is used.

    The two forms are auto-detected: if the whole file is hex digits (+ whitespace) and has an
    even count, it is read as hex; otherwise the raw bytes are the payload.
    """
    if not os.path.exists(path):
        _refuse(f"payload --file not found: {path}")
    raw = open(path, "rb").read()
    text = raw.decode("ascii", "ignore")
    compact = "".join(text.split())
    is_hex = bool(compact) and len(compact) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in compact)
    if is_hex:
        print(f"  --file {path}: {len(compact) // 2} B decoded from hex text")
        return bytes.fromhex(compact)
    print(f"  --file {path}: {len(raw)} B used as raw binary")
    return raw


def _resolve_payload(args) -> bytes:
    if args.file is not None:
        if args.payload is not None:
            _refuse("give the payload EITHER as PAYLOAD_HEX or with --file, not both.")
        return _payload_from_file(args.file)
    return _hex_arg(args.payload, "payload", allow_empty=True)


def _print_reply(r):
    """Print a parsed reply: tag + name (reply_name) + payload hex + a short interpretation."""
    if not r:
        print("  reply: none - the device returned nothing (silent)")
        return None
    t = reply_tag(r)
    p = reply_payload(r)
    print(f"  reply: tag {t:#04x}  -  {flash.reply_name(t)}")
    if p:
        print(f"    payload ({len(p)} B): {p.hex()}")
    if t == flash.R_VERIFY:
        crc = flash.verify_reply_crc(r)
        print(f"    ^ 0xCC verify OK; device CRC = {crc if crc is None else hex(crc)} "
              f"(gate on this)")
    elif t == flash.R_RANGE_INVALID:
        err = flash.range_reply_error(r)
        if err:
            print(f"    ^ {err[1]} - the descriptor/partition table does not cover the range")
    elif t == flash.R_READ:
        hdr, data = flash.read_reply_data(r)
        print(f"    ^ read reply cap {hdr if hdr is None else hex(hdr)}, {len(data)} B of data")
    elif p and len(p) >= 4:
        print(f"    ^ first u32 (LE) = {int.from_bytes(p[:4], 'little'):#010x}")
    return t


# ============================================================ offline verbs
def cmd_sfi(args):
    rep = sfi.verify(args.image, expect_hwid=args.expect_hwid)
    print(sfi.format_report(rep))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(rep, f, indent=1)
        print(f"  report -> {args.json}")
    return EXIT_VERIFY if rep["verdict"] == "fail" else EXIT_OK


def cmd_capture(args):
    """Reset to a fresh bootrom window and read the 768-B info block (READ-ONLY)."""
    info, dev = sessions.capture_info_block(reset=not args.no_reset, log_path=args.log)
    print(f"captured {len(info)} B from pid={dev.idProduct:#06x} (bus {dev.bus} addr {dev.address})")
    if args.out:
        open(args.out, "wb").write(info)
        print(f"  info block -> {args.out}")
    try:
        m = mct.parse(info[0xF4:])
        print(mct.format_report(m))
        idx, src = mct.block_index(m)
        print(f"  self-block index {idx if idx is None else hex(idx)} | "
              f"address {mct.block_address(m):#x}")
    except Exception as ex:
        print(f"  MCT at 0xF4: {type(ex).__name__}: {str(ex)[:90]}")
    return EXIT_OK


def cmd_mct(args):
    """Decode an MCT / flash-descriptor block and report what the loader derives from it."""
    d = open(args.image, "rb").read()[args.offset:]
    m = mct.parse(d)
    print(mct.format_report(m))
    idx, src = mct.block_index(m)
    bs = mct.block_size(m)
    print(f"  self-describing: index={idx if idx is None else hex(idx)}"
          f" from chunk {hex(src) if src is not None else 'none'}")
    print(f"  block size {bs:#x} | lba {mct.block_lba(m):#x} | address {mct.block_address(m):#x}")
    r = mct.ranges(m)
    print(f"  range pairs ({len(r)}): " + ", ".join(f"{a:#x}-{b:#x}" for a, b in r))
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"parsed": m, "block_index": idx, "block_index_source": src,
                       "block_size": bs, "lba": mct.block_lba(m),
                       "address": mct.block_address(m), "ranges": r}, f, indent=1)
        print(f"  report -> {args.json}")
    return EXIT_OK


def cmd_repair_mct(args):
    """Print and optionally send the MCT/descriptor block rewrite plan."""
    raw = open(args.mct or args.dump, "rb").read()[args.offset:]
    idx, src = args.index, None
    if args.mct:
        found, src = mct.block_index(mct.parse(raw))
        if found is not None:
            idx = found
    plan, steps = flash.mct_repair_plan(raw, idx, args.block_size)
    print(f"  MCT source: {args.mct or args.dump} @ {args.offset:#x}  ({len(raw)} B, "
          f"index {idx:#x}" + (f" from chunk {src:#04x})" if src is not None else ")"))
    for tag, payload, note, _ in steps:
        print(f"  tag=0x{tag:02X} payload={len(payload):6d} B  {note}")
    token = f"{idx:x}:{args.block_size:x}"
    send = _commit_gate(args, token, f"repair-mct {token}")
    if send is None:
        flash.run(None, plan, dry_run=True)
        _dry_banner(token, frames=len(steps))
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    # 0xF3 FIRST: it erases the MCT block via *0x40030070 with no address, so it bypasses the
    # range validator. That matters because the resident descriptor does not cover block 0x10, so
    # the ordinary 0xEE erase is refused with 0xCE - the very thing being repaired. flash.run only
    # walks plan.steps(), so this step has to be sent explicitly.
    r0 = rs.send(0xF3, b"", direction=args.dir)
    print(f"  [sent] tag=0xf3 -> {flash.reply_name(reply_tag(r0))}")
    if r0 is None:
        print("  SILENT - the loader dropped the frame. Stopping; do not send further commands.")
        return EXIT_VERIFY
    results = flash.run(rs, plan, dry_run=False)
    bad = []
    for t, r, _ in results:
        if r is None or reply_tag(r) not in (flash.R_RANGE_INVALID, flash.R_ERROR,
                                             flash.R_COMMIT_FAIL, flash.R_PROGRAM_OVERFLOW):
            continue
        if t == 0xEE and reply_tag(r) == flash.R_RANGE_INVALID:
            # Expected: the resident descriptor does not cover block 0x10, which is the condition
            # being repaired. 0xF3 has already erased that block via *0x40030070, so this erase is
            # redundant - note it and continue to the program.
            print("  note: 0xEE refused (0xCE) - expected, the descriptor does not cover block 0x10; "
                  "0xF3 already erased it")
            continue
        bad.append((t, r))
    if bad:
        print(f"repair FAILED: {len(bad)} step(s) rejected")
        return EXIT_FAIL
    print("repair sequence completed; verify each reply above before trusting it")
    return EXIT_OK


def cmd_store(args):
    buf = open(args.dump, "rb").read()
    print(f"module store dump: {args.dump}  ({len(buf):,} B)")
    print("UNVALIDATED: store.py has never been run against real flash (no dump exists),")
    print("             so treat everything below as a hypothesis to confirm, not as fact.")
    if args.describe is not None:
        off = int(args.describe, 0)
        if off < 0 or off + store.SECTOR_HDR > len(buf):
            print(f"  describe @ {off:#x}: offset out of range")
            return EXIT_FAIL
        d = store.describe(buf, off)
        print(f"  sector @ {off:#x}: valid={d['valid']} records={d['records']}")
        print(f"    installed descriptors @ {[hex(x) for x in d['installed']]}")
        print(f"    creating  descriptors @ {[hex(x) for x in d['creating']]}")
        return EXIT_OK
    offs = store.scan(buf)
    print(f"  sector headers (magic {store.MAGIC:#010x} v{store.VERSION}): {len(offs)}")
    if args.scan:
        for o in offs[:64]:
            print(f"    @ {o:#x}")
        if len(offs) > 64:
            print(f"    … {len(offs) - 64} more")
    elif offs:
        print(f"    first @ {offs[0]:#x} … last @ {offs[-1]:#x}")
    if not offs:
        print("  (0 found - expected for a non-store file; a real store dump would show sectors)")
    return EXIT_OK


def cmd_regions(args):
    buf = open(args.info_block, "rb").read()
    info = regions.parse_info_block(buf)
    print(f"bootrom info block: {args.info_block}  ({len(buf)} B)")
    print(f"  len      : {info['len']}")
    if len(buf) < 0x100:
        print("  NOTE: shorter than the 0x100-B minimum the parser expects; only `len` is "
              "meaningful. The full 768-B capture is recon/device-day/info-full.bin.")
    if "checksum" in info:
        print(f"  checksum : {info['checksum']:#010x}  (@0xf4)")
    if info.get("cmd_sizes"):
        print("  header cmd->size pairs (from 0x8):")
        for c, s in info["cmd_sizes"]:
            print(f"    cmd {c:#04x} -> {s:#06x}")
    else:
        print("  header cmd->size pairs: none parsed")
    print("  bootrom writable windows (info 0x0c23 masks - NOT what the loader validator uses):")
    for lo, hi in regions.BOOTROM_WRITABLE:
        print(f"    {lo:#010x} .. {hi:#010x}")
    print("  loader region structures (ARM-verified):")
    print(f"    descriptor table {regions.LOADER_TABLE_BASE:#010x}  count {regions.LOADER_TABLE_COUNT:#010x}"
          f"  unit {regions.LOADER_TABLE_UNIT:#010x}  (sole writer FUN_0001db2c)")
    print(f"    resident 4-entry table {regions.LOADER_RESIDENT_TABLE:#010x} (flash probe FUN_00013dc0)")
    print(f"    rejection status {regions.LOADER_REJECT_STATUS:#04x} -> reply 0xCE")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(info, f, indent=1)
        print(f"  info -> {args.json}")
    return EXIT_OK


def cmd_plan(args):
    region = args.region
    data = open(args.data, "rb").read() if args.data else b""
    try:
        plan, rep = flash.FlashPlan.from_sfi(args.image, expect_hwid=args.expect_hwid,
                                             region=region, chunk=args.chunk,
                                             require_verified=not args.allow_unverified)
    except ValueError as ex:
        print(f"REFUSED: {ex}")
        return EXIT_VERIFY
    print(f"plan for {rep['file']}: verdict={rep['verdict'].upper()}  "
          f"{rep['range_count']} descriptor ranges  span {rep['span'][0]:#x}..{rep['span'][1]:#x}")
    print(f"region={region}  chunk={args.chunk:#x}  data={len(data):,} B")
    steps = plan.steps(data)
    frames = plan.frames(data)
    print(f"ordered steps ({len(steps)}):")
    for i, (t, payload, note, dirn) in enumerate(steps):
        print(f"  {i:2d}  tag {t:#04x}  dir {dirn:#04x}  payload {len(payload):7d} B  {note}")
    print("exact frames (nothing is sent):")
    for i, (t, frame, note, dirn) in enumerate(frames):
        print(f"  {i:2d}  tag {t:#04x}  {len(frame):7d} B  {_fmt_frame(frame)}")
    if region and not data:
        print("  NOTE: --region given without --data, so no 0xFD program steps are included.")
        print("        Pass --data FILE (the raw bytes to program into the region) to add them.")
    print("  NOTE: 0xF1/F2/F6 are FLASH-WRITING and the host payload is IGNORED (§7.2); the plan's")
    print("        0xF1 step only re-parses the flash-backed descriptor. The REAL descriptor")
    print("        delivery is a write of the descriptor BLOCK (erase -> 0xFD -> 0xC0) BEFORE any")
    print("        0xF1 - pass FlashPlan(descriptor_block=(addr,size), descriptor_bytes=...) for it.")
    if args.json:
        doc = {"image": rep["file"], "verdict": rep["verdict"], "range_count": rep["range_count"],
               "span": rep["span"], "ranges": rep["ranges"], "region": region, "chunk": args.chunk,
               "steps": [{"index": i, "tag": t, "direction": dirn, "note": note,
                          "frame": frames[i][1].hex()} for i, (t, _, note, dirn) in enumerate(steps)]}
        with open(args.json, "w") as f:
            json.dump(doc, f, indent=1)
        print(f"  plan -> {args.json}")
    return EXIT_OK


# ============================================================ device, read-only
def cmd_status(args):
    from bb9900.usbdev import pid
    p = pid()
    print(f"device: {p}")
    states = {"0x8004": "recovery JVM / 507 screen (where the cycle starts)",
              "0x0001": "bootrom window (needs persona arming for a serving session)",
              "0x8001": "RIM loader running (black screen; port-reset to exit)",
              "off": "off bus"}
    print(f"state : {states.get(p, 'unknown')}")
    return EXIT_OK


def cmd_cmds(args):
    """Print the loader's command and status tables (offline, from Loader-2012.exe)."""
    from bb9900 import hostcmd as H
    print("loader command table (Loader-2012.exe; see reference 10.3)")
    print()
    print("  cmd   reply  name                          notes")
    for cmd in sorted(H.COMMANDS):
        rep, name, note = H.COMMANDS[cmd]
        flag = " [direct send]" if cmd in H.DIRECT_SEND else ""
        print(f"  {cmd:#04x}  {rep:#04x}   {name:<28}  {note}{flag}")
    print()
    print("status bytes")
    for b in sorted(H.STATUS_NAMES):
        tag = "  (non-terminal, exchange retries)" if H.is_nonterminal(b) else ""
        print(f"  {b:#04x}  {H.STATUS_NAMES[b]}{tag}")
    print()
    print(f"host-side codes: unexpected={H.HOST_UNEXPECTED:#04x} timeout={H.HOST_TIMEOUT:#04x} "
          f"removed={H.HOST_REMOVED:#04x} security={H.HOST_SECURITY:#04x} "
          f"no-rtas={H.HOST_NO_RTAS:#04x} no-permission={H.HOST_NO_PERMISSION:#04x} "
          f"not-supported={H.HOST_NOT_SUPPORTED:#04x} flash-failure={H.HOST_FLASH_FAILURE:#04x}")
    print(f"retry: exchange re-sends on {H.STATUS_RETRY:#04x}; callers re-send on "
          f"{H.HOST_UNEXPECTED:#04x} after {H.RETRY_SLEEP_MS} ms")
    return EXIT_OK


def cmd_recover(args):
    """Probe the device, then escalate through the recovery ladder."""
    from bb9900.sessions import probe_responsive, recover
    if args.probe_only:
        ok, p, detail = probe_responsive()
        print(f"device {p}: {'RESPONDING' if ok else 'silent'} - {detail}")
        return EXIT_OK if ok else EXIT_FAIL
    print("ladder: probe -> close_channel -> probe -> port_reset -> wait 0x0001")
    state, detail = recover()
    print(f"result: {state} - {detail}")
    if state == "bootrom-window":
        print("next: `loader` or `flash` to open a fresh session from the bootrom window")
    return EXIT_OK if state != "silent" else EXIT_FAIL


PROBE_READONLY = "probe is READ-ONLY: only 0xDC (checksum) and 0xE5 (read) are sent - no flash is written."

_PROBE_EPILOG = """\
probe is READ-ONLY (reference §7.2)
====================================
After cycle -> gate -> hello, probe sends ONLY the two READ-ONLY range commands:

  0xDC checksum   {addr u32}{count u32} -> 0xCC + 4-byte CRC, or 0xCE + 1 byte 0x03 when the
                  descriptor does not cover the range.   READ-ONLY (no flash write).
  0xE5 read       the IDENTICAL payload -> 0xE9 + {u32 cap}{data}.   READ-ONLY (no flash write).

Neither mutates flash. The descriptor command 0xF1/F2/F6 is deliberately NOT here: those are
FLASH-WRITING (an accepted one programs 0x1000 B to the flash descriptor block) and live under the
WRITE PATH as `descriptor`.

Expected today - the resident descriptor holds {0x181, 0x200f} with unit 0x80000, so only
addresses up to ~0x200f are covered:
  checksum 181:1000        -> covered (the resident pair)
  checksum 41100000:1000   -> 0xCE + 03 (NOT covered until the descriptor BLOCK is rewritten)

A SILENT reply is not an error reply: it means the loader dropped the frame. probe then STOPS
instead of sending another command, because a second write to a silent loader wedges the pipe.
"""


def cmd_probe(args):
    ranges = args.range or [DEFAULT_PROBE_RANGE]
    dev, ls, rs = _open_rtas(args)
    from bb9900.usbdev import pid
    print(f"connected: pid {pid(dev)}")
    print(PROBE_READONLY)
    print("  (the 0xF1 descriptor command is FLASH-WRITING and lives under WRITE PATH as "
          "`descriptor`; §7.2. 0xB1 metrics is not in probe - get it from `rtas`/`send`.)")

    print("\n[1] checksum (0xDC) + read (0xE5) per range, cross-checked")
    mismatches = 0
    for addr, count in ranges:
        cr = rs.checksum(addr, count, direction=args.dir)
        t = _show(f"0xDC {addr:#x}+{count:#x}", cr)
        if cr is None:
            print("    NO REPLY - the loader dropped the frame (silence is not an error reply).")
            print("    STOPPING here: a second write to a silent loader wedges the pipe (§4.6).")
            return EXIT_VERIFY
        dev_crc = flash.verify_reply_crc(cr)
        rr = rs.read_range(addr, count, direction=args.dir)
        _show(f"0xE5 {addr:#x}+{count:#x}", rr)
        hdr, data = flash.read_reply_data(rr)
        if t == flash.R_RANGE_INVALID or reply_tag(rr) == flash.R_RANGE_INVALID:
            print(f"    both range commands rejected - the descriptor does not cover {addr:#x}")
            mismatches += 1
            continue
        if data:
            our = crc32(data)
            ok = dev_crc is not None and our == dev_crc
            print(f"    read {len(data):,} B (cap header {hdr if hdr is None else hex(hdr)}); "
                  f"device crc {dev_crc if dev_crc is None else hex(dev_crc)}  "
                  f"our crc32 {our:#010x}  MATCH={ok}")
            if dev_crc is not None and not ok:
                mismatches += 1
        else:
            print("    no read data returned")
    print(f"\nprobe done: {len(ranges)} range(s), {mismatches} mismatch/rejection(s)")
    return EXIT_OK if mismatches == 0 else EXIT_VERIFY


def _read_or_checksum(args, mode):
    dev, ls, rs = _open_rtas(args)
    bad = 0
    for addr, count in args.range:
        if mode == "checksum":
            cr = rs.checksum(addr, count, direction=args.dir)
            t = _show(f"0xDC {addr:#x}+{count:#x}", cr)
            if cr is None:
                print("    NO REPLY - the loader dropped the frame. STOPPING here: another write "
                      "to a silent loader wedges the pipe (§4.6).")
                return EXIT_VERIFY
            dev_crc = flash.verify_reply_crc(cr)
            if t == flash.R_RANGE_INVALID:
                bad += 1
                continue
            rr = rs.read_range(addr, count, direction=args.dir)
            hdr, data = flash.read_reply_data(rr)
            if data:
                our = crc32(data)
                ok = dev_crc is not None and our == dev_crc
                print(f"    device crc {dev_crc if dev_crc is None else hex(dev_crc)}  "
                      f"our crc32 {our:#010x} over {len(data):,} B  MATCH={ok}")
                if not ok:
                    bad += 1
            else:
                print(f"    read gave no data ({flash.reply_name(reply_tag(rr))})")
                bad += 1
        else:
            r = rs.read_range(addr, count, direction=args.dir)
            t = _show(f"0xE5 {addr:#x}+{count:#x}", r)
            if r is None:
                print("    NO REPLY - the loader dropped the frame. STOPPING here: another write "
                      "to a silent loader wedges the pipe (§4.6).")
                return EXIT_VERIFY
            if t == flash.R_RANGE_INVALID:
                bad += 1
                continue
            hdr, data = flash.read_reply_data(r)
            if hdr is not None and hdr != flash.R_READ_CAP:
                print(f"    note: reply header {hdr:#x} != cap {flash.R_READ_CAP:#x}")
            print(f"    {len(data):,} B returned:")
            print(data.hex() if len(data) <= 64 else _fmt_frame(data))
            print(_printable(data))
    return EXIT_OK if bad == 0 else EXIT_VERIFY


def cmd_read(args):
    return _read_or_checksum(args, "read")


def cmd_checksum(args):
    return _read_or_checksum(args, "checksum")


def cmd_descriptor(args):
    """0xF1 descriptor command - FLASH-WRITING, so it uses the same write gate as erase/program."""
    tag = (args.dir << 8) | flash.T_DESCRIPTOR_SETUP
    token = f"{tag:04x}"
    payload = flash.descriptor_frame(args.range, tlv_type=args.tlv_type)
    frame = request_frame(flash.T_DESCRIPTOR_SETUP, payload, args.dir)
    print("descriptor - 0xF1 descriptor command  (WRITES FLASH)")
    print(f"  ranges   : {', '.join(f'{a:#x}:{s:#x}' for a, s in args.range)}")
    print(f"  frame [{len(frame)} B]: {_fmt_frame(frame)}")
    print("  !! FLASH WRITE: 0xF1/F2/F6 are NOT read-only. An ACCEPTED one makes the loader")
    print("     program 0x1000 bytes to its FLASH descriptor block (FUN_000007f4 -> FUN_00000318")
    print("     mode 2). The host payload above is IGNORED - the loader reads the descriptor from")
    print("     flash (buffer 0x400304C0), never from this frame. The REAL delivery is a descriptor-")
    print("     block write (erase 0xEE -> 0xFD -> 0xC0) BEFORE any 0xF1 (reference §7.2).")
    print("     0xF6/0xF9 only mean the frame parsed; they do NOT prove the region table filled.")
    send = _commit_gate(args, token, f"descriptor tag {tag:#06x}")
    if send is None:
        _dry_banner(token)
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    r = rs.descriptor(args.range, tlv_type=args.tlv_type, direction=args.dir)
    _show("0xF1", r)
    print("  (the loader re-parsed its flash-backed descriptor; the host payload was not read)")
    return EXIT_OK if reply_tag(r) == flash.R_DESCRIPTOR else EXIT_FAIL


# ============================================================ device, WRITE PATH
def _load_file(path):
    if not os.path.exists(path):
        raise SystemExit(f"file not found: {path}")
    return open(path, "rb").read()


def cmd_erase(args):
    addr, size = args.range
    token = f"{addr:x}:{size:x}"
    payload = flash.erase_payload(addr, size)
    frame = request_frame(flash.T_ERASE, payload, args.dir)
    print(f"erase {addr:#010x} .. {addr + size:#010x}  ({size:#x} B)")
    print(f"  0xEE SHORT form (body_len {len(frame) - 4:#x} < 0x24; length from COUNT)")
    print(f"  frame: {frame.hex()}")
    send = _commit_gate(args, token, f"erase {token}")
    if send is None:
        _dry_banner(token)
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    r = rs.erase(addr, size, direction=args.dir)
    t = _show("0xEE", r)
    return EXIT_OK if t == flash.R_ERASE else EXIT_FAIL


def cmd_program(args):
    addr, size = args.range
    data = _load_file(args.file)
    token = f"{addr:x}:{size:x}"
    if len(data) > size:
        print(f"WARNING: file is {len(data):,} B > the declared range {size:#x}; only the "
              f"declared range is meaningful.")
    frames = []
    for off in range(0, len(data), args.chunk):
        blk = data[off:off + args.chunk]
        frames.append((addr + off, blk, request_frame(flash.T_PROGRAM,
                                                      flash.program_payload(addr + off, blk), args.dir)))
    print(f"program {addr:#010x} .. {addr + size:#010x} from {args.file}")
    print(f"  {len(data):,} B in {len(frames)} x 0xFD frame(s), chunk {args.chunk:#x}")
    print("  COUNT = 0xFF pad bytes (0 here); the declared address IS the flash address;"
          " 0xFD only STAGES - it does not commit")
    for i, (a, blk, fr) in enumerate(frames):
        if i < 8 or i >= len(frames) - 2:
            print(f"    [{i}] @ {a:#010x}  {len(fr):6d} B  {_fmt_frame(fr)}")
        elif i == 8:
            print(f"    … {len(frames) - 10} more frames …")
    send = _commit_gate(args, token, f"program {token}")
    if send is None:
        _dry_banner(token, frames=len(frames))
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    bad = 0
    for a, blk, _ in frames:
        r = rs.program(a, blk, direction=args.dir)
        if _show(f"0xFD @ {a:#010x}", r) != flash.R_PROGRAM:
            bad += 1
            break
    print("  0xFD stages only - run `complete` (0xC0) to commit to flash")
    return EXIT_OK if bad == 0 else EXIT_FAIL


def cmd_complete(args):
    token = "complete"
    frame = request_frame(flash.T_COMPLETE, flash.complete_payload(), flash.complete_direction(args.dir))
    print("complete - 0xC0 THE durability commit (program -> read-back verify -> clear -> 0x06 -> reset)")
    print(f"  direction byte {flash.complete_direction(args.dir):#04x} (bit 6 must be set; 0x00 no-ops)")
    print(f"  frame: {frame.hex()}")
    send = _commit_gate(args, token, "complete")
    if send is None:
        _dry_banner(token)
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    r = rs.complete(direction=args.dir)
    t = _show("0xC0", r)
    return EXIT_OK if t == flash.R_COMPLETE else EXIT_FAIL


def cmd_end(args):
    token = "end"
    frame = request_frame(flash.T_EXIT, b"", args.dir)
    print("end - 0xEF exit the loader's service loop (send LAST)")
    print(f"  frame: {frame.hex()}")
    send = _commit_gate(args, token, "end")
    if send is None:
        _dry_banner(token)
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    r = rs.end(direction=args.dir)
    t = _show("0xEF", r)
    return EXIT_OK if t == flash.R_EXIT else EXIT_FAIL


_SEND_EPILOG = """\
FLASH DESCRIPTOR NOTE (reference §7.2) - READ BEFORE RUNNING ANY 0xFx
=====================================================================
0xF1 / 0xF2 / 0xF6 are FLASH-WRITING, not RAM-only. An ACCEPTED one makes the loader
program 0x1000 B to its FLASH descriptor block. The descriptor is flash-backed; the host
stage-2 payload is NEVER consulted, so no `send` of a descriptor frame delivers a table.
The only real delivery is a flash write of the descriptor block (erase -> 0xFD -> 0xC0)
before any 0xF1.

Gate EVERY step below on the 0xDC reply (0xCC = covered, 0xCE + 1 byte 0x03 = still not
covered), NEVER on the 0xFx status. Add --dir 0 to reproduce the captured host frames (the
default --dir is 0xf0). Each line below is a plain CLI call.

Single range: base=0x41100000, size=0x1000, end=0x41101000.

Frames (the loader's own TLV encoding; header word 0x0001001A; CRC TLV 09 08 00 00
<crc32>), copied VERBATIM from the doc. Replace each <F_B>/<F_C> with the hex shown:

  F_A  0x1C-only (current)    4a56be921a0001001c0c0000000010410010104109080000dd7105ae          (28 B)  dead end
  F_B  FULL 0x1b+0x24+0x1c    4a56be921a0001001b0c00000000104100001041240c000000001041000010411c0c0000000010410010104109080000814a9b78  (52 B)
  F_C  PAIR 0x19+0x1a         4a56be921a00010019080000000010411a0800000010104109080000ef324594          (32 B)

Steps:
  1) send f6 <F_B>            # -> expect 0xF9 (status 1; has 1b+24+1c)
     checksum 41100000:1000   # -> gate: 0xCC ok / 0xCE 03 not
  2) send f1 <F_C>            # -> expect 0xF6 (status 1; 0x19+0x1a)
     checksum 41100000:1000
  3) send f2 <F2_PAYLOAD>     # 0xF2 -> 0xF5. The payload form is UNCONFIRMED in the doc;
                              #    reading A: {selector=02 00 00 00}{u32 00000000}
                              #    reading B: that 8-byte block PREPENDED to <F_B>
     checksum 41100000:1000
  4) send f1 <F_B>            # CONTROL: expect 0xF6 status 1 + parser SKIPPED
  5) RAW EP_OUT, NO stage-2 wrapper: write <F_B> so buf[0:4]==4a56be92, then the
     0xF6/0xF1 trigger frame, then 0xDC. `send` ALWAYS adds the stage-2 wrapper, so it
     cannot run step 5 - that path needs a raw endpoint write.
  6) send f4                  # -> 0xF7, 8 B: read the descriptor tables back
     send f5 00000000         # -> 0xF8, 68 B: read entry 0

Diagnostics (read-only): `checksum 41101000:1000` (just past the declared range) must
return 0xCE/0x03 - a cheap proof the validator is using YOUR table.
"""


def cmd_send(args):
    tag, literal = _parse_tag(args.tag, args.dir)
    payload = _resolve_payload(args)
    frame = request_frame(tag & 0xFF, payload, (tag >> 8) & 0xFF)   # library framing/CRC only
    who = "from the 2-byte tag" if literal else "from --dir"
    print("send - ONE stage-2 frame (arbitrary tag)")
    print(f"  tag      {tag:#06x}  (command {tag & 0xFF:#04x}, direction {(tag >> 8) & 0xFF:#04x} {who})")
    print(f"  payload  {len(payload)} B" + (f": {payload.hex()}" if payload else " (empty)"))
    print(f"  frame [{len(frame)} B]: {frame.hex()}")
    print("  (framing + CRC from bb9900.rtas.request_frame - stage-2, not hand-rolled)")
    if tag & 0xFF in (flash.T_DESCRIPTOR_SETUP, flash.T_DESCRIPTOR_SETUP_2, flash.T_DESCRIPTOR_SETUP_3):
        print("  (descriptor-family tag 0xF1/F2/F6 - FLASH-WRITING, NOT RAM-only: an accepted one "
              "programs 0x1000 B to the flash descriptor block; §7.2)")
    token = f"{tag:04x}"                                   # what --confirm must equal
    send = _commit_gate(args, token, f"send tag {tag:#06x}")
    if send is None:
        _dry_banner(token)
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)                          # cycle -> gate -> 0x13 ready -> hello
    r = rs.send(tag & 0xFF, payload, direction=(tag >> 8) & 0xFF)
    _print_reply(r)
    return EXIT_OK


def cmd_flash(args):
    try:
        table = None
        if getattr(args, "table", None):
            spec = args.table.split(":")
            raw = open(spec[0], "rb").read()
            off = int(spec[1], 0) if len(spec) > 1 else 0
            table = raw[off:]
            print(f"descriptor table: {spec[0]} @ {off:#x}")
        if args.region and not args.data:
            # A full partition write from the SFI itself. --region is ADDR:SIZE in BLOCK units
            # (first block, block count), the same units the descriptor's range table uses, so the
            # erase that comes out is the host's 36-byte long form over [ADDR, ADDR+SIZE-1].
            part, count = args.region
            part_end = part + count - 1
            plan, rep, _stats = flash.plan_from_mapped_image(
                args.image, part, part_end, chunk=args.chunk, unit=flash.DEVICE_UNIT,
                expect_hwid=args.expect_hwid, descriptor_table=table)
            from bb9900 import layout as _lay
            _img, _, _, _ = _lay.partition_image(flash.sfi_records(args.image), part, part_end)
            data = _img
        else:
            plan, rep = flash.FlashPlan.from_sfi(args.image, expect_hwid=args.expect_hwid,
                                                 region=args.region, chunk=args.chunk,
                                                 require_verified=not args.allow_unverified,
                                                 descriptor_table=table)
    except ValueError as ex:
        print(f"REFUSED (verification): {ex}")
        return EXIT_VERIFY
    if args.region:
        token = f"{args.region[0]:x}:{args.region[1]:x}"
    elif plan.ranges:
        lo = min(a for a, _ in plan.ranges)
        hi = max(a + n for a, n in plan.ranges)
        token = f"{lo:x}:{hi - lo:x}"
    else:
        token = f"{rep['span'][0]:x}:{rep['span'][1]:x}"
    if args.data:
        data = _load_file(args.data)
    elif not args.region:
        data = b""
    print(f"flash plan: {rep['file']}  verdict={rep['verdict'].upper()}  "
          f"{rep['range_count']} ranges  span {rep['span'][0]:#x}..{rep['span'][1]:#x}")
    if rep["verdict"] == "warn":
        print("  WARNING - image verified with warnings:")
        for w in rep["warnings"]:
            print(f"    - {w}")
    if args.region and not data:
        print("  NOTE: --region without --data - the plan has no 0xFD program steps.")
    send = _commit_gate(args, token, f"flash {token}")
    if send is None:
        flash.run(None, plan, data, dry_run=True)
        _dry_banner(token, frames=len(plan.steps(data)))
        return EXIT_OK
    dev, ls, rs = _open_rtas(args)
    results = flash.run(rs, plan, data, dry_run=False)
    bad = [(t, r) for t, r, _ in results if r is not None and reply_tag(r) in
           (flash.R_RANGE_INVALID, flash.R_ERROR, flash.R_COMMIT_FAIL, flash.R_PROGRAM_OVERFLOW)]
    if bad:
        print(f"flash FAILED: {len(bad)} step(s) rejected")
        return EXIT_FAIL
    print("flash sequence completed; verify each reply above before trusting it")
    return EXIT_OK


# ============================================================ existing verbs
def cmd_load(args):
    from bb9900 import PID_BOOTED_JVM
    from bb9900.usbdev import find
    from bb9900.sessions import BootromSession, reboot_to_bootrom
    image = open(args.image, "rb").read()
    print(f"image: {len(image):,}B  base={args.base:#x}")
    d = find(PID_BOOTED_JVM)
    if d is None:
        print("no 0x8004 - cycle the device first")
        return EXIT_FAIL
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
            print("loader up: 0x8001")
    return EXIT_OK


def cmd_loader(args):
    from bb9900 import PID_BOOTED_JVM
    from bb9900.usbdev import find
    from bb9900.sessions import BootromSession, LoaderSession, reboot_to_bootrom
    from bb9900.frames import PERSONA_BOOTLOADER
    d = find(PID_BOOTED_JVM)
    if d is None:
        print("no 0x8004 - cycle the device first")
        return EXIT_FAIL
    brd = reboot_to_bootrom(d, None)
    s = BootromSession(brd)
    s.handshake()
    if args.image:
        s.load(open(args.image, "rb").read())
    ld = s.exec_and_reattach()
    print("loader at 0x8001 - control tier facts:")
    ls = LoaderSession(ld)
    r = ls.setmode(PERSONA_BOOTLOADER)
    print(f"  setmode BootLoader: {(r.hex() if r else 'silent')}")
    for c in (0x01, 0x03, 0x0B):
        r = ls.query(c)
        print(f"  cmd {c:#04x}: {(r.hex() if r else 'silent')}")
    print(f"  pipe budget: {ls.exchanges}/{LoaderSession.PIPE_BUDGET} spent")
    return EXIT_OK


def cmd_rtas(args):
    """RTAS command session against a fresh loader enumeration."""
    from bb9900 import PID_BOOTED_JVM
    from bb9900.usbdev import find
    from bb9900.sessions import BootromSession, LoaderSession, reboot_to_bootrom
    from bb9900.rtas import RTASSession, request_frame
    d = find(PID_BOOTED_JVM)
    if d is None:
        print("no 0x8004 - cycle the device first")
        return EXIT_FAIL
    brd = reboot_to_bootrom(d, None)
    s = BootromSession(brd)
    s.handshake()
    if args.image:
        s.load(open(args.image, "rb").read())
    ld = s.exec_and_reattach()
    print(f"hello frame: {request_frame(0xB0, b'', args.dir).hex()}")
    LoaderSession(ld).open_rtas_port()
    rs = RTASSession(ld, direction=args.dir)
    r = rs.hello(direction=args.dir)
    print(f"hello reply: {flash.reply_name(reply_tag(r))}  payload {reply_payload(r).hex()}")
    if reply_tag(r) == flash.R_HELLO:
        print("CONNECTED")
        r2 = rs.get_flash_id(direction=args.dir)
        print(f"flash id: {flash.reply_name(reply_tag(r2))}  payload {reply_payload(r2).hex()}")
    return EXIT_OK


# ============================================================ argument plumbing
def _add_device_args(p):
    p.add_argument("--loader-image", metavar="FILE", default=None,
                   help="RAM-loader blob to stream (176,688 B for the 9900); defaults to "
                        "$BB9900_LOADER_IMAGE or a known scratch copy")
    p.add_argument("--settle", type=float, default=10.0,
                   help="seconds to let the phone settle before cycling (default 10)")
    p.add_argument("--dir", type=lambda x: int(x, 0), default=DIR_HOST,
                   help=f"stage-2 host-request direction byte (obj+3 / frame+7), default "
                        f"{DIR_HOST:#04x}. The 0xC0 commit needs bit 6 set; pass 0 to reproduce "
                        f"the captured 0x00 frames")



def _add_commit_args(p):
    p.add_argument("--commit", action="store_true",
                   help="REALLY write: open the device and send the command. Without it the verb "
                        "is a dry run that prints the exact frame and touches nothing")
    p.add_argument("--confirm", metavar="TOKEN", default=None,
                   help="must exactly match the token the dry run prints; --commit alone will "
                        "not fire")


def main():
    ap = argparse.ArgumentParser(prog="bb9900-cli", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    # offline
    sub.add_parser("status", help="device PID and state (no session)")
    sub.add_parser("cmds", help="print the loader command and status tables (offline, READ)")

    p = sub.add_parser("recover",
                       help="probe the device and escalate: close_channel, then port_reset "
                            "(READ; close_channel drops and re-establishes the configuration)")
    p.add_argument("--probe-only", action="store_true",
                   help="just report whether the device answers the benign 0x01 ping")

    p = sub.add_parser("sfi", help="verify an SFI image before flashing (READ)")
    p.add_argument("image")
    p.add_argument("--expect-hwid", type=lambda x: int(x, 0),
                   help="model/OS-line field the image must carry, e.g. 0x07001204 for the 9900")
    p.add_argument("--json", metavar="FILE", help="write the report as JSON")

    p = sub.add_parser("capture", help="reset to a fresh bootrom window and read the 768-B info block (READ-ONLY)")
    p.add_argument("--out", metavar="FILE", help="write the info block to FILE")
    p.add_argument("--log", default="traffic.log", help="traffic log path")
    p.add_argument("--no-reset", action="store_true", help="use the current window instead of resetting")

    p = sub.add_parser("mct", help="decode an MCT / flash-descriptor block (READ, static)")
    p.add_argument("image", help="file holding the MCT, or a device dump containing it")
    p.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                   help="byte offset of the MCT inside the file, e.g. 0xF4 for info-full.bin")
    p.add_argument("--json", metavar="FILE", help="write the decoded block as JSON")

    p = sub.add_parser("repair-mct",
                       help="MCT/descriptor block rewrite plan (WRITES FLASH; dry-run unless --commit --confirm)")
    p.add_argument("--mct", help="file holding the MCT table (offset with --offset)")
    p.add_argument("--dump", help="raw block dump to program instead")
    p.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    p.add_argument("--index", type=lambda x: int(x, 0), default=0x10,
                   help="MCT block index (default 0x10, the captured table's chunk 0x32 value)")
    p.add_argument("--block-size", type=lambda x: int(x, 0), default=flash.MCT_BLOCK_SIZE,
                   help="MCT/descriptor block size in bytes (default 0x1000)")
    p.add_argument("--commit", action="store_true")
    p.add_argument("--confirm", metavar="INDEX:SIZE", help="must match exactly, e.g. 0x10:0x1000")
    p.add_argument("--loader-image", metavar="FILE",
                   help="RAM-loader blob to stream (176,688 B for the 9900)")
    p.add_argument("--settle", type=float, default=10.0, help="seconds to settle before cycling")
    p.add_argument("--dir", type=lambda x: int(x, 0), default=DIR_HOST,
                   help=f"stage-2 host-request direction byte (default {DIR_HOST:#04x})")


    p = sub.add_parser("store", help="scan/describe a module-store dump (READ, format unvalidated)")
    p.add_argument("dump")
    p.add_argument("--scan", action="store_true", help="list every plausible sector offset")
    p.add_argument("--describe", metavar="OFF", help="describe the sector at this offset (decimal or 0x..)")

    p = sub.add_parser("regions", help="decode a captured bootrom info block (READ)")
    p.add_argument("info_block")
    p.add_argument("--json", metavar="FILE")

    p = sub.add_parser("plan", help="build a FlashPlan from an SFI and print steps+frames (DRY)")
    p.add_argument("image")
    p.add_argument("--region", type=_parse_range, metavar="ADDR:SIZE")
    p.add_argument("--chunk", type=lambda x: int(x, 0), default=0x1000)
    p.add_argument("--data", metavar="FILE", help="raw bytes to program into --region")
    p.add_argument("--expect-hwid", type=lambda x: int(x, 0))
    p.add_argument("--allow-unverified", action="store_true",
                   help="plan even when the SFI verification returns 'fail'")
    p.add_argument("--json", metavar="FILE")

    # device, read-only
    p = sub.add_parser("probe", help="READ-ONLY: 0xDC checksum + 0xE5 read per range, cross-checked",
                       epilog=_PROBE_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_device_args(p)
    p.add_argument("--range", type=_parse_range, action="append", metavar="ADDR:SIZE",
                   help=f"a range to checksum/read (repeatable; default {DEFAULT_PROBE_RANGE[0]:#x}:"
                        f"{DEFAULT_PROBE_RANGE[1]:x})")

    p = sub.add_parser("read", help="0xE5 validated-range read (READ-ONLY)")
    _add_device_args(p)
    p.add_argument("range", type=_parse_range, nargs="+", metavar="ADDR:SIZE")

    p = sub.add_parser("checksum", help="0xDC device CRC vs our crc32 of a 0xE5 read (READ-ONLY)")
    _add_device_args(p)
    p.add_argument("range", type=_parse_range, nargs="+", metavar="ADDR:SIZE")

    # device, WRITE PATH - descriptor is FLASH-WRITING (§7.2), NOT read-only
    p = sub.add_parser("descriptor",
                       help="0xF1 descriptor command (WRITES FLASH: programs 0x1000 B to the flash "
                            "descriptor block; dry-run unless --commit --confirm)")
    _add_device_args(p)
    _add_commit_args(p)
    p.add_argument("range", type=_parse_range, nargs="+", metavar="ADDR:SIZE")
    p.add_argument("--tlv-type", type=lambda x: int(x, 0), default=0x1C,
                   help="descriptor TLV type (UNCONFIRMED; default 0x1c)")

    # device, WRITE PATH
    p = sub.add_parser("erase", help="0xEE erase a range (WRITES FLASH; dry-run unless --commit --confirm)")
    _add_device_args(p)
    _add_commit_args(p)
    p.add_argument("range", type=_parse_range, metavar="ADDR:SIZE")

    p = sub.add_parser("program", help="0xFD stage file bytes (WRITES FLASH; dry-run unless --commit --confirm)")
    _add_device_args(p)
    _add_commit_args(p)
    p.add_argument("range", type=_parse_range, metavar="ADDR:SIZE")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--chunk", type=lambda x: int(x, 0), default=0x1000)

    p = sub.add_parser("complete", help="0xC0 THE durability commit (WRITES FLASH; dry-run unless --commit --confirm)")
    _add_device_args(p)
    _add_commit_args(p)

    p = sub.add_parser("end", help="0xEF exit the loader's loop (WRITES state; dry-run unless --commit --confirm)")
    _add_device_args(p)
    _add_commit_args(p)

    p = sub.add_parser("flash", help="run the whole plan (WRITES FLASH; dry-run unless --commit --confirm)")
    _add_device_args(p)
    _add_commit_args(p)
    p.add_argument("image")
    p.add_argument("--region", type=_parse_range, metavar="ADDR:SIZE")
    p.add_argument("--data", metavar="FILE", help="raw bytes to program into --region")
    p.add_argument("--chunk", type=lambda x: int(x, 0), default=0x1000)
    p.add_argument("--expect-hwid", type=lambda x: int(x, 0))
    p.add_argument("--allow-unverified", action="store_true")
    p.add_argument("--table", metavar="FILE[:OFFSET]",
                   help="an MCT block supplying the descriptor's ranges (block indices). "
                        "Without it the SFI's record ranges are used, and those are image LOAD "
                        "addresses, so the descriptor they declare is rejected with 0xCE. "
                        "e.g. recon/device-day/info-full.bin:0xF4")

    p = sub.add_parser("send",
                       help="send ONE arbitrary stage-2 frame (dry-run unless --commit --confirm)",
                       epilog=_SEND_EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_device_args(p)
    _add_commit_args(p)
    p.add_argument("tag", metavar="TAG_HEX",
                   help="1-byte command tag (e.g. b0) whose direction byte comes from --dir, or a "
                        "2-byte full tag (e.g. f0b0) used verbatim")
    p.add_argument("payload", nargs="?", default=None, metavar="PAYLOAD_HEX",
                   help="payload bytes as hex (omit for an empty payload, e.g. the 0xB0 hello)")
    p.add_argument("--file", metavar="FILE",
                   help="read the payload from FILE instead of PAYLOAD_HEX: hex text (whitespace "
                        "allowed) is decoded, otherwise the raw bytes are used (auto-detected)")

    # existing device verbs
    p = sub.add_parser("load", help="bootrom cycle + stage-1 stream + verify + exec")
    p.add_argument("image")
    p.add_argument("--base", type=lambda x: int(x, 0), default=0x40000000)
    p.add_argument("--save-info", metavar="FILE")
    p.add_argument("--reattach", action="store_true", help="exec + deconfig -> 0x8001")

    p = sub.add_parser("loader", help="cycle to the 0x8001 loader state")
    p.add_argument("--image", help="optional image to load first")

    p = sub.add_parser("rtas", help="cycle to loader + gate + RTAS 0xB0 hello")
    p.add_argument("--image", help="optional image to load first")
    p.add_argument("--dir", type=lambda x: int(x, 0), default=DIR_HOST,
                   help=f"stage-2 host-request direction byte (default {DIR_HOST:#04x})")

    args = ap.parse_args()
    table = {
        "status": cmd_status, "cmds": cmd_cmds, "recover": cmd_recover,
        "sfi": cmd_sfi, "store": cmd_store, "regions": cmd_regions,
        "mct": cmd_mct,
        "capture": cmd_capture,
        "repair-mct": cmd_repair_mct,
        "plan": cmd_plan, "probe": cmd_probe, "read": cmd_read, "checksum": cmd_checksum,
        "descriptor": cmd_descriptor, "erase": cmd_erase, "program": cmd_program,
        "complete": cmd_complete, "end": cmd_end, "flash": cmd_flash, "send": cmd_send,
        "load": cmd_load,
        "loader": cmd_loader, "rtas": cmd_rtas,
    }
    return table[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
