#!/usr/bin/env python3
"""Offline layout triage only: no signature validation or firmware execution.

Scan every byte offset for conventional little-endian 40-byte download headers.
Contiguous payload/signature/certificate addresses are a heuristic, not a proven
format requirement. Three possible file layouts are tried. A DER-looking outer
certificate shape is a lead, not proof of authenticity or device compatibility.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path


def tlv(data, offset, end):
    if offset + 2 > end:
        return None
    tag, count = data[offset:offset + 2]
    start = offset + 2
    if count & 0x80:
        n = count & 0x7f
        if not 1 <= n <= 4 or start + n > end:
            return None
        count = int.from_bytes(data[start:start + n], 'big')
        start += n
    if start + count > end:
        return None
    return tag, start, start + count


def certificate_shape(data, start, length):
    """Only check SEQUENCE {SEQUENCE, SEQUENCE, BIT STRING}; not full X.509."""
    outer = tlv(data, start, start + length)
    if not outer or outer[0] != 0x30:
        return False
    pos = outer[1]
    for tag in (0x30, 0x30, 0x03):
        child = tlv(data, pos, outer[2])
        if not child or child[0] != tag:
            return False
        pos = child[2]
    return pos == outer[2]


def scan(path):
    data = path.read_bytes()
    hits = []
    for sig_size in (128, 256, 512):
        pattern = struct.pack('<I', sig_size)
        cursor = 0
        while (pos := data.find(pattern, cursor)) >= 0:
            cursor = pos + 1
            off = pos - 0x1c
            if off < 0 or off + 40 > len(data):
                continue
            h = struct.unpack_from('<10I', data, off)
            _, _, source, payload, total, length, sig, _, cert, cert_len = h
            if not (0 < length < 0x4000000 and 128 <= cert_len <= 0x10000
                    and payload + length == sig and sig + sig_size == cert):
                continue
            row = {'header_offset': hex(off), 'header_offset_mod4': off % 4,
                   'payload_address_mod4': payload % 4,
                   'words': [hex(word) for word in h],
                   'conventional_total_matches': total == length + sig_size + cert_len,
                   'layouts': []}
            for mode, payload_off in [('immediate', off + 40),
                                      ('source-relative', off + source),
                                      ('source-absolute', source)]:
                cert_off = payload_off + length + sig_size
                if 0 <= payload_off and cert_off + cert_len <= len(data):
                    row['layouts'].append({'mode': mode,
                        'payload_offset': hex(payload_off), 'cert_offset': hex(cert_off),
                        'cert_prefix': data[cert_off:cert_off + 16].hex(),
                        'certificate_outer_shape': certificate_shape(data, cert_off, cert_len)})
            hits.append(row)
    markers = {}
    for name, value in [('RIMOS-ECC-SHA512', b'RIMOS-ECC-SHA512'),
                        ('container-trailer-d7c82d1f', bytes.fromhex('1f2dc8d7'))]:
        cursor, positions = 0, []
        while (pos := data.find(value, cursor)) >= 0:
            positions.append(hex(pos))
            cursor = pos + 1
        markers[name] = positions
    return {'file': path.name, 'size': len(data),
            'sha256': hashlib.sha256(data).hexdigest(),
            'first_40_bytes': data[:40].hex(), 'markers': markers,
            'relaxed_candidate_count': len(hits),
            'conventional_total_candidate_count': sum(h['conventional_total_matches'] for h in hits),
            'certificate_shape_lead_count': sum(any(l['certificate_outer_shape'] for l in h['layouts']) for h in hits),
            'candidates': hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', nargs='+', type=Path)
    args = parser.parse_args()
    print(json.dumps({'limits': [
        'Heuristic only; noncontiguous, compressed, encrypted, other-size and host-constructed headers may be missed.',
        'Field +0x10 total-size convention is not established by the reviewed verifier.',
        'DER outer shape does not establish X.509 validity, trusted chain, signature validity, or model compatibility.',
        'File offset alignment and payload address alignment are distinct; no candidate is discarded for either.'
    ], 'images': [scan(path) for path in args.images]}, indent=2))


if __name__ == '__main__':
    main()
