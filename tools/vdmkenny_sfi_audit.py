#!/usr/bin/env python3
"""Reproduce vdmkenny session 1 observations; reads inputs without modifying them."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

HASH_9900 = '81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699'
HASH_9930 = 'e744dfe017641c7398786f28733b30ce91349ad1212282801229cbf2a32cfa9f'


def pbl_reference_candidates(data):
    """Bounded raw candidates, independent of Ghidra's existing code definitions."""
    literal_reads, branches = [], []
    for offset in range(0x14, 0x188ccc, 2):
        pc = 0x40000000 + offset - 0x14
        if offset % 4 == 0:
            word = struct.unpack_from('<I', data, offset)[0]
            if word & 0x0f7f0000 == 0x051f0000:
                dest = pc + 8 + (word & 0xfff) * (1 if word & (1 << 23) else -1)
                if dest == 0x40008674:
                    literal_reads.append(hex(pc))
            if word & 0x0e000000 == 0x0a000000:
                imm = word & 0xffffff
                if imm & 0x800000:
                    imm -= 0x1000000
                target = pc + 8 + imm * 4
                if word >> 28 == 15:
                    target += (word >> 23) & 2
                if target == 0x400085a4:
                    branches.append({'address': hex(pc), 'encoding': 'ARM'})
        first, second = struct.unpack_from('<HH', data, offset)
        if first & 0xf800 != 0xf000:
            continue
        mode = second & 0xd001
        if second & 0xd000 != 0xd000 and mode != 0xc000:
            continue
        s = (first >> 10) & 1
        i1, i2 = 1 ^ (((second >> 13) & 1) ^ s), 1 ^ (((second >> 11) & 1) ^ s)
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((first & 0x3ff) << 12) | ((second & 0x7ff) << 1)
        if s:
            imm -= 1 << 25
        base = (pc + 4) & ~3 if mode == 0xc000 else pc + 4
        if base + imm == 0x400085a4:
            branches.append({'address': hex(pc), 'encoding': 'Thumb BL/BLX'})
    pointers = []
    start = 0
    while (start := data.find(struct.pack('<I', 0x400085a4), start)) >= 0:
        pointers.append(hex(start))
        start += 1
    return {'scan_file_range': ['0x14', '0x188ccc'],
            'state_literal_arm_read_candidates': literal_reads,
            'initializer_direct_branch_candidates': branches,
            'initializer_exact_pointer_offsets_whole_sfi': pointers,
            'scope': 'Raw candidates; no proof excluding indirect or external callers'}


def inspect_9900(data):
    if hashlib.sha256(data).hexdigest() != HASH_9900:
        raise ValueError('9900 specimen differs; fixed-offset observations do not apply')
    u32 = lambda offset: struct.unpack_from('<I', data, offset)[0]
    if u32(0) != 0x59ab797d or u32(0x34) != 0xd7a82d1f:
        raise ValueError('Unexpected SFI header')
    tables = {}
    for record, destination, length in ((0x680396, 0x4660519c, 8),
                                        (0x6803b6, 0x466051b0, 52),
                                        (0x680402, 0x466051f0, 156)):
        if struct.unpack_from('<HIIH', data, record) != (0xffff, destination, length, 0x20):
            raise ValueError('Initialization record mismatch')
        payload = record + 12
        tables.update({hex(destination + i): hex(u32(payload + i))
                       for i in range(0, length, 4)})
    zero_record = struct.unpack_from('<HIIH', data, 0x68f91a)
    if zero_record != (0xffff, 0x46631b80, 0x4000, 0x21):
        raise ValueError('Candidate zero-fill record mismatch')
    auth_call = u32(0x6094)
    displacement = auth_call & 0xffffff
    if displacement & 0x800000:
        displacement -= 0x1000000
    auth_target = 0x40006080 + 8 + displacement * 4
    if auth_call & 0xff000000 != 0xeb000000 or auth_target != 0x4000412c:
        raise ValueError('Download authentication call differs')
    return {
        '9900_sha256': HASH_9900,
        'initial_payload_file_offset': '0x14',
        'initial_load_address': hex(u32(0x38)),
        'raw_import_address': hex(u32(0x38) - 0x14),
        'maximum_program_headers': u32(0x6920),
        'hash_size_callback_bytes': data[0x42e8:0x42f0].hex(),
        'initialization_payload_words': tables,
        'download_path': {
            'default_method_slot_0': tables['0x4660519c'],
            'default_method_slot_1': tables['0x466051a0'],
            'session_state_literal': hex(u32(0x64d0)),
            'authentication_call_instruction': hex(auth_call),
            'authentication_call_runtime_address': '0x40006080',
            'authentication_call_target': hex(auth_target),
            'runtime_transport_availability_verified': False,
        },
        'pbl_state_initializer': {
            'runtime_address': '0x400085a4', 'source': 'caller r0',
            'destination': '0x46634248', 'copy_bytes': 0x58,
            'policy_source_offset': '0x1c',
            'upstream_caller_identified': False,
            'instruction_bytes': data[0x85b8:0x85dc].hex(),
            **pbl_reference_candidates(data),
        },
        'policy_storage_recipe_candidate': {
            'record_offset': '0x68f91a', 'destination': hex(zero_record[1]),
            'length': zero_record[2], 'operation': hex(zero_record[3]),
            'covers_policy': zero_record[1] <= 0x46634264 < zero_record[1] + zero_record[2],
            'copy_initializer_identified': True,
            'runtime_execution_of_initializer_established': False,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sfi_9900', type=Path)
    parser.add_argument('--sfi-9930', type=Path)
    args = parser.parse_args()
    try:
        data = args.sfi_9900.read_bytes()
        result = inspect_9900(data)
        if args.sfi_9930:
            other = args.sfi_9930.read_bytes()
            if hashlib.sha256(other).hexdigest() != HASH_9930:
                raise ValueError('9930 specimen differs; fixed comparison windows do not apply')
            first, second = data[0x62d8:0x7eac], other[0x622c:0x7e00]
            equal = sum(a == b for a, b in zip(first, second))
            result['comparison'] = {
                '9930_sha256': HASH_9930, 'window_bytes': len(first),
                'equal_bytes': equal, 'equal_percent': equal * 100 / len(first),
                'scope': 'specified code/data windows; releases differ',
            }
    except (OSError, ValueError, struct.error) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
