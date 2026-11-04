from pathlib import Path
import struct,json,re,hashlib
import argparse
from vdmkenny_sfi_records import parse_records, inspect_nested
parser=argparse.ArgumentParser(description='Compare the exact 9900 7.1.0.342 and 7.1.0.1033 SFI specimens; reconstruct supported components.')
parser.add_argument('sfi_342',type=Path)
parser.add_argument('sfi_1033',type=Path)
parser.add_argument('--extract-dir',type=Path,required=True)
args=parser.parse_args()
args.extract_dir.mkdir(parents=True,exist_ok=True)
expected_hashes={'342':'81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699','1033':'e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f'}
def direct_candidates(data, target, end):
    hits=[]
    for off in range(20,end,2):
        pc=0x40000000+off-20
        first,second=struct.unpack_from('<HH',data,off)
        if off%4==0:
            word=first|(second<<16)
            if word&0x0e000000==0x0a000000:
                delta=word&0xffffff
                if delta&0x800000:delta-=0x1000000
                dest=(pc+8+delta*4+(((word>>23)&2) if word>>28==15 else 0))&0xffffffff
                if dest==target:hits.append(dict(address=hex(pc),kind='ARM branch candidate'))
        if first&0xf800!=0xf000:continue
        mode=second&0xd001
        if second&0xd000!=0xd000 and mode!=0xc000:continue
        s=(first>>10)&1;i1=1^(((second>>13)&1)^s);i2=1^(((second>>11)&1)^s)
        delta=(s<<24)|(i1<<23)|(i2<<22)|((first&0x3ff)<<12)|((second&0x7ff)<<1)
        if s:delta-=1<<25
        dest=((((pc+4)&~3) if mode==0xc000 else pc+4)+delta)&0xffffffff
        if dest==target:hits.append(dict(address=hex(pc),kind='Thumb BL/BLX candidate'))
    return hits
out=[]
inputs={}
elf_review=[]
for label,path,init in [('342',args.sfi_342,0x400085a4),('1033',args.sfi_1033,0x400085d0)]:
    b=path.read_bytes()
    if hashlib.sha256(b).hexdigest()!=expected_hashes[label]:parser.error('Unexpected specimen for release '+label)
    inputs[label]=b
    descriptor=struct.unpack_from('<I',b,0x3c)[0]-0x40000000+20
    marker=struct.unpack_from('<I',b,descriptor+0xd0)[0]-0x40000000+20
    assert b[marker:marker+4]==bytes.fromhex('77777777')
    records,p=parse_records(b,marker)
    rr=sorted((r for r in records if 0x49ad0000<=r['destination']<0x4b000000),key=lambda r:r['destination'])
    image=bytearray();expected=0x49ad0000
    for r in rr:
        assert r['destination']==expected
        image.extend(b[r['payload']:r['payload']+r['length']] if r['payload'] else bytes(r['length']))
        expected+=r['length']
    second=(args.extract_dir/f'9900-{label}-second-native.bin');second.write_bytes(image)
    nested,nested_records=inspect_nested(image,rr[-1]['destination']-0x49ad0000,init)
    (args.extract_dir/f'nested-records-{label}.json').write_text(json.dumps(nested_records,indent=2))
    pointers=[]
    for target in (init,init|1,0x46634248,0x46634264):
        for m in re.finditer(re.escape(struct.pack('<I',target)),b):
            at=m.start();row=next((r for r in records if r['payload'] is not None and r['payload']<=at<r['payload']+r['length']),None)
            pointers.append(dict(target=hex(target),file=hex(at),mapped_address=hex(row['destination']+at-row['payload']) if row else None,record=row,context=b[at-16:at+24].hex()))
    elfs=[]
    for m in re.finditer(bytes.fromhex('7f454c46010101'),b):
        off=m.start();v=struct.unpack_from('<HHIIIIIHHHHHH',b,off+16)
        if v[1]!=40:continue
        size=struct.unpack_from('<I',b,off-40)[0];name=b[off-36:off-4].split(bytes([0]))[0].decode('ascii')
        assert name in {'NFC_java.elf','OlympiaWebKit.elf','OlympiaWebKitLDLL.ldll','SaaS.elf'}
        assert size>=v[4]+v[8]*v[9] and off+size<=len(b)
        segments=[struct.unpack_from('<8I',b,off+v[4]+k*v[8]) for k in range(v[9])]
        for s in segments:assert s[1]+s[4]<=size
        assert v[5]+v[10]*v[11]<=size
        section_types=[struct.unpack_from('<I',b,off+v[5]+k*v[10]+4)[0] for k in range(v[11])]
        ep=args.extract_dir/f'components-{label}'/name;ep.parent.mkdir(exist_ok=True);ep.write_bytes(b[off:off+size])
        review_name=f'9900-{label}-component-{name}'
        review_path=args.extract_dir/'ghidra-import'/review_name
        review_path.parent.mkdir(exist_ok=True)
        review_path.write_bytes(b[off:off+size])
        elf_review.append('\t'.join([review_name,hashlib.sha256(b[off:off+size]).hexdigest(),label,name,hex(v[3])]))
        elfs.append(dict(section_types=section_types,has_conventional_symbol_table=any(t in (2,11) for t in section_types),policy_markers_present={q.decode():b[off:off+size].find(q)>=0 for q in [b'boot_pbl',b'pbl_',b'boot_auth']},initializer_pointer_offsets=[hex(m.start()) for m in re.finditer(re.escape(struct.pack('<I',init)),b[off:off+size])],name=name,file=hex(off),size=size,entry=hex(v[3]),phoff=hex(v[4]),segments=[[hex(z) for z in s] for s in segments],sha256=hashlib.sha256(b[off:off+size]).hexdigest(),extracted=str(ep)))
    row=dict(release=label,sfi_sha256=hashlib.sha256(b).hexdigest(),size=len(b),initializer=hex(init),record_count=len(records),record_stop=hex(p),terminal_record=records[-1],nested_initialization=nested,second_base='0x49ad0000',second_end=hex(expected),second_size=len(image),second_records=len(rr),second_sha256=hashlib.sha256(image).hexdigest(),second_extracted=str(second),pointer_candidates=pointers,elf_components=elfs)
    row['initializer_direct_branch_candidates']=direct_candidates(b,init,marker)
    row['direct_scan_file_range']=['0x14',hex(marker)]
    row['secondary_policy_markers_present']={q.decode():image.find(q)>=0 for q in [b'boot_pbl',b'pbl_',b'boot_auth']}
    row['secondary_initializer_pointer_offsets']=[hex(m.start()) for m in re.finditer(re.escape(struct.pack('<I',init)),image)]
    out.append(row)
    (args.extract_dir/f'records-{label}.json').write_text(json.dumps(records,indent=2))

comparisons=[]
(args.extract_dir/'elf-review.tsv').write_text('\n'.join(elf_review)+'\n')
for name,address,length in [('policy_getter',0x400084b0,12),('state_copy',0x400085a4,36),('image_authentication',0x40004400,156),('entry_wrapper',0x4000412c,52)]:
    offset=address-0x40000000+20
    old=inputs['342'][offset:offset+length]
    new=inputs['1033'][offset+0x2c:offset+0x2c+length]
    comparisons.append(dict(name=name,address_342=hex(address),address_1033=hex(address+0x2c),length=length,equal_bytes=sum(a==b for a,b in zip(old,new)),changed_offsets=[hex(i) for i in range(length) if old[i]!=new[i]]))
print(json.dumps(dict(specimens=out,function_windows=comparisons,
    limitations='Plain copy/zero records and terminal flags reconstructed with declared-boundary checks. Compressed/extended flag combinations are rejected. Raw pointer/string searches do not prove indirect-call absence or runtime provenance.'),indent=2))

