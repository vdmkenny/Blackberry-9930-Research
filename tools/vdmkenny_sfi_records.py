"""Bounded reconstruction of the plain record subset observed in two 9900 SFIs.

Decoder evidence: Thumb 0x49ee1f84 (342), 0x49ee6544 (1033).
Bit 0 selects zero-fill; bit 15 terminates AFTER applying the record.
This deliberately rejects compressed/extended records, rather than masking
unexamined flags. It reconstructs static recipes, not observed runtime RAM.
"""
import hashlib
import struct
from collections import Counter


def parse_records(data, marker):
    magic, length = struct.unpack_from('<II', data, marker)
    if magic != 0x77777777:
        raise ValueError('Wrong initialization stream marker')
    start = marker + 8
    limit = start + length
    if limit > len(data):
        raise ValueError('Declared stream exceeds input')
    p, records = start, []
    while p + 10 <= limit:
        dest, size, flags = struct.unpack_from('<IIH', data, p)
        if flags not in (0x20, 0x21, 0x8020, 0x8021):
            raise ValueError(f'Unsupported flags {flags:#x} at {p:#x}')
        if size > 0x10000000 or dest + size > 0x100000000:
            raise ValueError('Invalid destination extent')
        payload = None if flags & 1 else p + 10
        end = p + 10 + (0 if payload is None else size)
        nxt = start + ((end - start + 3) & ~3)
        if nxt > limit or any(v not in (0, 255) for v in data[end:nxt]):
            raise ValueError('Invalid payload extent or specimen padding')
        records.append(dict(fields=p, destination=dest, length=size,
                            operation=flags, payload=payload))
        p = nxt
        if flags & 0x8000:
            if p != limit:
                raise ValueError('Terminal record differs from declared boundary')
            return records, limit
    raise ValueError('Missing terminal record')


def inspect_nested(image, previous_size, initializer):
    descriptor = struct.unpack_from('<I', image, 0x28)[0] - 0x49ad0000
    marker = struct.unpack_from('<I', image, descriptor + 0xd0)[0] - 0x49ad0000
    records, end = parse_records(image, marker)
    tail_records = [r for r in records if r['fields'] + 10 +
                    (r['length'] if r['payload'] is not None else 0) > previous_size]
    copies = []
    for r in tail_records:
        if r['payload'] is None:
            continue
        payload = image[r['payload']:r['payload'] + r['length']]
        copies.append(dict(**r, payload_hex=payload.hex(),
                           sha256=hashlib.sha256(payload).hexdigest()))
    targets = (initializer, initializer | 1, 0x46634248, 0x46634264)
    tail = image[previous_size:]
    return dict(marker=hex(0x49ad0000 + marker),
                end=hex(0x49ad0000 + end), record_count=len(records),
                operation_counts=dict(Counter(hex(r['operation']) for r in records)),
                tail_record_count=len(tail_records),
                tail_operation_counts=dict(Counter(hex(r['operation']) for r in tail_records)),
                tail_copies=copies,
                tail_copy_bytes=sum(r['length'] for r in copies),
                tail_sha256=hashlib.sha256(tail).hexdigest(),
                tail_pointer_offsets={hex(t): [hex(i) for i in range(len(tail)-3)
                    if tail[i:i+4] == struct.pack('<I', t)] for t in targets},
                shared_state_destination_records=[r for r in records
                    if r['destination'] < 0x466342a0 and
                    r['destination'] + r['length'] > 0x46634248],
                tail_policy_markers={s.decode(): s in tail for s in
                    (b'boot_pbl', b'pbl_', b'boot_auth')},
                post_stream_trailer_size=len(image)-end,
                post_stream_trailer_sha256=hashlib.sha256(image[end:]).hexdigest()), records
