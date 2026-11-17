"""SFI verification before flashing.

Answers, before a single byte is sent:
  1. Is the file structurally intact?  -> the proven parser's byte-identical round-trip
  2. What is it?                        -> model/version field + build date + size + sha256
  3. What would it write?               -> the coalesced (address,size) cover, which IS the
                                           descriptor the flasher must declare
  4. Are its payloads intact?           -> component-directory entries, ELF check, per-component
                                           payload sha256
  5. What signs it?                     -> signature record tags + signer manifests with blob
                                           fingerprints (presence/fingerprint only: RIM's
                                           SFI keys are not in our corpus, so no signature
                                           VERDICT is claimed here)

The record-stream parse/rebuild is NOT reimplemented - `tools/vdmkenny_sfi_rebuild.py` is the
proven implementation (byte-identical round-trip on the 9900, 9930 and 7.1.0.1033 images) and
is imported from its file. The container decode (component directory, signature records,
manifests, identity) follows the same layout recorded in `research/sfi-components.md`.

`flash.FlashPlan.from_sfi()` refuses to build a plan from an image that does not verify.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import struct

MAGIC_SFI = 0x59AB797D
MAGIC_CODE = 0xD7A82D1F
MAGIC_RSA = 0xD7C82D1F
MAGIC_EC512 = 0xB5A60BFD
MAGIC_EC256 = 0xC6B71C0E
MAGIC_COMPDIR = 0x5770A1A9
COMPDIR_VER = 0x00010002
COMPDIR_HDR = 0x34

SIG_TAGS = {"EC521-SHA512": MAGIC_EC512, "EC521-SHA256": MAGIC_EC256, "RSA-1024": MAGIC_RSA}
SIG_MARKERS = (b"RIMOS-ECC-SHA512", b"RIMOS-ECC-SHA256", b"RIMOSSA1", b"OSEH", b"OSEL",
               b"RIMUMP-ECC-SHA512", b"RIMUMP-ECC-SHA256", b"RIMUMP-RSA-1024", b"UMPL")
# the hardware/OS-line field the device reports as HWID; NOT a build number
KNOWN_HWID = {0x07001204: "9900 (Dakota, UMTS)", 0x05001204: "9930 (Dakota, CDMA)"}

_HERE = os.path.dirname(os.path.abspath(__file__))


def _proven():
    """Load the proven parser from its file (one implementation, not a copy)."""
    path = os.path.join(_HERE, "..", "vdmkenny_sfi_rebuild.py")
    spec = importlib.util.spec_from_file_location("vdmkenny_sfi_rebuild", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load the proven SFI parser from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _u32(d: bytes, o: int) -> int:
    return struct.unpack_from("<I", d, o)[0]


def _find_u32(d: bytes, val: int):
    pat, out, i = struct.pack("<I", val), [], d.find(struct.pack("<I", val))
    while i != -1:
        out.append(i)
        i = d.find(pat, i + 1)
    return out


def coalesce(records) -> list:
    """Record list -> disjoint (address, size) cover, in address order.

    This is the set a flasher descriptor must declare. Adjacent/overlapping records are
    merged; the result is what `flash.descriptor_frame` wants.
    """
    spans = []
    for r in records:
        dest, ln = (r["dest"], r["length"]) if isinstance(r, dict) else (r.dest, r.length)
        spans.append((dest, dest + ln))
    spans.sort()
    out = []
    for a, b in spans:
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b - a) for a, b in out]


def component_dir(d: bytes) -> list:
    """Named components from the tail directory (magic 0x5770A1A9)."""
    out = []
    for o in _find_u32(d, MAGIC_COMPDIR):
        if o + COMPDIR_HDR > len(d):
            continue
        ver, hdr = _u32(d, o + 4), _u32(d, o + 8)
        if ver != COMPDIR_VER or hdr != COMPDIR_HDR:
            continue
        size = _u32(d, o + 0xC)
        name = d[o + 0x10:o + 0x30].split(b"\x00", 1)[0].decode("latin1", "replace")
        pay_off = o + COMPDIR_HDR
        payload = d[pay_off:pay_off + size]
        out.append({"name": name, "header_offset": o, "payload_size": size,
                    "payload_offset": pay_off, "type2": _u32(d, o + 0x30),
                    "is_elf": payload[:4] == b"\x7fELF",
                    "payload_sha256": hashlib.sha256(payload).hexdigest(),
                    "payload_complete": len(payload) == size})
    return out


def code_load_blocks(d: bytes) -> list:
    """Code/load block headers (magic 0xD7A82D1F): load address + entry point."""
    out = []
    for o in _find_u32(d, MAGIC_CODE):
        if o + 12 <= len(d):
            out.append({"offset": o, "load_addr": _u32(d, o + 4), "entry": _u32(d, o + 8)})
    return out


def sig_records(d: bytes) -> list:
    """Signature record tags, in file order."""
    out = []
    for algo, tag in SIG_TAGS.items():
        for o in _find_u32(d, tag):
            body = d[o + 4:o + 0x20]
            marker = body.split(b"\x00", 1)[0]
            marker = marker.decode("latin1") if marker and all(32 <= b < 127 for b in marker) else ""
            out.append({"algo": algo, "offset": o, "post_tag_word": _u32(d, o + 4), "marker": marker})
    out.sort(key=lambda r: r["offset"])
    return out


def manifests(d: bytes) -> list:
    """Signer manifests: marker + a u32 length (0x88 ECC / 0x80 RSA) + the signature blob."""
    out = []
    for tag in SIG_MARKERS:
        for o in _find_bytes(d, tag):
            ln, loff = 0, 0
            for k in range(4, 0x40):
                if o + k + 4 > len(d):
                    break
                v = _u32(d, o + k)
                if v in (0x80, 0x88):
                    ln, loff = v, o + k + 4
                    break
            if ln not in (0x80, 0x88) or loff + ln > len(d):
                continue
            blob = d[loff:loff + ln]
            out.append({"marker": tag.decode("latin1"), "offset": o, "sig_len": ln,
                        "blob_offset": loff, "blob_sha256": hashlib.sha256(blob).hexdigest()})
    out.sort(key=lambda r: r["offset"])
    return out


def _find_bytes(d: bytes, pat: bytes):
    out, i = [], d.find(pat)
    while i != -1:
        out.append(i)
        i = d.find(pat, i + 1)
    return out


def identity(d: bytes) -> dict:
    """What the image says it is: model field, build date, identity strings."""
    hwid = None
    for v, label in KNOWN_HWID.items():
        if _find_u32(d[:0x400], v):
            hwid = {"field": v, "label": label}
            break
    dates = re.findall(rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-9]\d \d{4}", d[:0x400])
    return {
        "hwid": hwid,
        "build_date": dates[0].decode() if dates else None,
        "device_string": b"RIM BlackBerry Device" in d[:0x400],
        "header_magic": _u32(d, 0) == MAGIC_SFI,
        "header_magic_actual": hex(_u32(d, 0)),
    }


def verify(path: str, expect_hwid: int | None = None) -> dict:
    """Full pre-flash verification. Returns a report dict with a `verdict` field.

    verdict = 'ok'      everything checked out
              'warn'    structurally intact but something to look at (see `warnings`)
              'fail'    do not flash this file (see `errors`)
    """
    d = open(path, "rb").read()
    prov = _proven()
    rep = {"file": os.path.basename(path), "path": os.path.abspath(path),
           "size": len(d), "sha256": hashlib.sha256(d).hexdigest(),
           "errors": [], "warnings": []}

    # 1. structural integrity: parse + byte-identical rebuild
    try:
        p = prov.parse(d)
        rep["round_trip"] = prov.rebuild(p) == d
        rep["stream_start"] = p.stream_start
        rep["record_count"] = len(p.records)
        rep["records_bytes"] = sum(r.length for r in p.records)
    except SystemExit as ex:
        rep["round_trip"] = False
        rep["errors"].append(f"record stream did not parse: {ex}")
        rep["verdict"] = "fail"
        return rep
    if not rep["round_trip"]:
        rep["errors"].append("rebuild is NOT byte-identical: structure is inconsistent")
    if rep["record_count"] < 100:
        rep["warnings"].append(f"only {rep['record_count']} records (expected thousands)")

    # 2. what it would write
    rep["ranges"] = coalesce(p.records)
    rep["range_count"] = len(rep["ranges"])
    lo = min(a for a, _ in rep["ranges"])
    hi = max(a + s for a, s in rep["ranges"])
    rep["span"] = (lo, hi)

    # 3. identity
    rep["identity"] = identity(d)
    if not rep["identity"]["header_magic"]:
        rep["errors"].append(f"header magic is {rep['identity']['header_magic_actual']}, expected 0x59ab797d")
    if not rep["identity"]["device_string"]:
        rep["warnings"].append("no 'RIM BlackBerry Device' identity string in the first 0x400 bytes")
    if expect_hwid is not None:
        got = (rep["identity"]["hwid"] or {}).get("field")
        if got != expect_hwid:
            rep["errors"].append(
                f"model field is {got if got is None else hex(got)}, expected {hex(expect_hwid)} "
                "- this image is for a different device")
    elif rep["identity"]["hwid"] is None:
        rep["warnings"].append("model/version field not recognised in the header")

    # 4. payloads
    rep["components"] = component_dir(d)
    rep["code_load"] = code_load_blocks(d)
    for c in rep["components"]:
        if not c["payload_complete"]:
            rep["errors"].append(f"component {c['name']!r} payload runs past end of file")
        if not c["is_elf"]:
            rep["warnings"].append(f"component {c['name']!r} is not an ELF payload")
    if not rep["components"]:
        rep["warnings"].append("no component-directory entries found")
    if not rep["code_load"]:
        rep["errors"].append("no code/load block header (0xd7a82d1f) found")

    # 5. signatures (presence + fingerprint only; no verdict - RIM's SFI keys are not in corpus)
    rep["sig_records"] = sig_records(d)
    rep["manifests"] = manifests(d)
    if not rep["sig_records"]:
        rep["warnings"].append("no signature records found")
    if not rep["manifests"]:
        rep["warnings"].append("no signer manifests found")

    rep["verdict"] = "fail" if rep["errors"] else ("warn" if rep["warnings"] else "ok")
    return rep


def format_report(rep: dict) -> str:
    L = []
    L.append(f"SFI verification: {rep['file']}")
    L.append(f"  verdict      : {rep['verdict'].upper()}")
    L.append(f"  size / sha256: {rep['size']:,} B / {rep['sha256']}")
    if "record_count" in rep:
        L.append(f"  records      : {rep['record_count']} ({rep['records_bytes']:,} B written), "
                 f"stream @ {rep['stream_start']:#x}")
        L.append(f"  round-trip   : {'byte-identical' if rep['round_trip'] else 'FAILED'}")
        L.append(f"  ranges       : {rep['range_count']} disjoint spans, "
                 f"{rep['span'][0]:#x}..{rep['span'][1]:#x}")
    idn = rep.get("identity", {})
    if idn:
        h = idn.get("hwid")
        L.append(f"  identity     : {h['label'] if h else 'unrecognised'} / build {idn.get('build_date')}")
    for c in rep.get("components", []):
        L.append(f"  component    : {c['name']:26s} {c['payload_size']:>9,} B  elf={c['is_elf']}  {c['payload_sha256'][:16]}…")
    for b in rep.get("code_load", []):
        L.append(f"  code/load    : @{b['offset']:#x} load={b['load_addr']:#x} entry={b['entry']:#x}")
    L.append(f"  signatures   : {len(rep.get('sig_records', []))} records, {len(rep.get('manifests', []))} manifests")
    for m in rep.get("manifests", []):
        L.append(f"                 {m['marker']:20s} {m['sig_len']:>3} B blob {m['blob_sha256'][:16]}…")
    for e in rep.get("errors", []):
        L.append(f"  ERROR        : {e}")
    for w in rep.get("warnings", []):
        L.append(f"  warning      : {w}")
    return "\n".join(L)
