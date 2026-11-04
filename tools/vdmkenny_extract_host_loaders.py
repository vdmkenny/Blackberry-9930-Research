#!/usr/bin/env python3
"""Extract two reviewed gzip members from the exact July 2012 AppLoader PE.

Offline only. No PE execution and no cryptographic signature validation.
The 48-byte row layout was suggested by bb10root/bb10mt/uextractloaders.pas;
offsets, hardware IDs, gzip members and hashes are checked independently here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

HOST_SHA = 'ffca522a350d84891f452943bad1a100e6757a8ff98d151387fc158925fbb018'
ROWS = [
    ('9900', 0x07001204, 0x9d0fd0, 'd86593b3e984b6dc730ff5edf12d0422910182f7ac3189385ae74695aaf0b2c5'),
    ('9930', 0x05001204, 0x9d0fa0, '408f1d780653928616c5f281a130ade264629b44e0c9b609638b9ec1b6c02938'),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect_tail(data):
    """Bounded final RSA-shaped record; presence is not signature validity."""
    size, version, magic = struct.unpack_from('<III', data, len(data) - 16)
    # Last four bytes follow the magic; match the observed tail geometry.
    tag = len(data) - 8
    if magic != 0xd7c82d1f or size > tag - 4 or size < 8:
        raise ValueError('Unexpected bounded signature trailer')
    body = tag - size - 4
    return {'tag_offset': hex(tag), 'body_offset': hex(body),
            'declared_size': size, 'version': hex(version),
            'cryptographically_validated': False}


def extract(host, output):
    blob = host.read_bytes()
    if sha(blob) != HOST_SHA:
        raise ValueError('Wrong Loader.exe specimen; this audit is deliberately hash-guarded')
    results = []
    output.mkdir(parents=True, exist_ok=True)
    for model, device_id, row_at, expected in ROWS:
        row = struct.unpack_from('<12I', blob, row_at)
        if row[0] != device_id or row[2:4] != (10, 2):
            raise ValueError('Unexpected row identity/type')
        # Reviewed PE .data mapping, valid only after exact hash check.
        at = row[4] - 0xa27000 + 0x625a00
        if not 0x625a00 <= at < 0x9f8200 or blob[at:at+3] != b'\x1f\x8b\x08':
            raise ValueError('Pointer is not an embedded gzip member')
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        payload = decoder.decompress(blob[at:], 8 * 1024 * 1024)
        if not decoder.eof or decoder.unconsumed_tail or sha(payload) != expected:
            raise ValueError('Incomplete, oversized or unexpected gzip payload')
        compressed_size = len(blob) - at - len(decoder.unused_data)
        size_va = {'9900': 0xd880e4, '9930': 0xd25da0}[model]
        size_at = size_va - 0xa27000 + 0x625a00
        if struct.unpack_from('<I', blob, size_at)[0] != compressed_size:
            raise ValueError('Static initializer size differs from gzip member length')
        target = output / f'loader-{model}-2012.bin'
        if target.exists() and target.read_bytes() != payload:
            raise ValueError(f'Refusing to replace different data: {target}')
        target.write_bytes(payload)
        labels = {}
        for label in [b'RIMOS-ECC-SHA512', b'RIMOS-ECC-SHA256', b'RIMOSSA1']:
            labels[label.decode()] = hex(payload.index(label))
        results.append({'model': model, 'host_sha256': HOST_SHA,
            'row_file_offset': hex(row_at), 'row_va': hex(row_at - 0x625a00 + 0xa27000),
            'row_words': [hex(x) for x in row], 'gzip_va': hex(row[4]),
            'gzip_file_offset': hex(at), 'gzip_bytes': compressed_size,
            'compressed_size_initializer_va': '0x925300',
            'compressed_size_source_va': hex(size_va),
            'size': len(payload), 'sha256': sha(payload),
            'first_four_words': [hex(x) for x in struct.unpack_from('<4I', payload)],
            'base_and_length_dword_aligned': row[6] % 4 == 0 and len(payload) % 4 == 0,
            'signature_labels': labels, 'final_signature_record': inspect_tail(payload),
            'saved': str(target)})
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', type=Path)
    parser.add_argument('output_dir', type=Path)
    args = parser.parse_args()
    print(json.dumps(extract(args.host, args.output_dir), indent=2))
