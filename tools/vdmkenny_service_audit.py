"""Hash-guarded service-call candidates; runtime table contents remain unknown."""
import argparse, hashlib, json, re, struct
from pathlib import Path
from vdmkenny_sfi_records import parse_records


def branches(b, end, targets):
    hits=[]
    for off in range(20,end-3,2):
        pc=0x40000000+off-20
        h1,h2=struct.unpack_from('<HH',b,off)
        if pc%4==0:
            w=h1|(h2<<16)
            if w&0x0e000000==0x0a000000:
                imm=w&0xffffff
                if imm&0x800000:imm-=0x1000000
                dst=(pc+8+4*imm+(((w>>23)&2) if w>>28==15 else 0))&0xffffffff
                if dst in targets:hits.append(dict(address=hex(pc),target=hex(dst),encoding='ARM'))
        if h1&0xf800!=0xf000:continue
        mode=h2&0xd001
        if h2&0xd000!=0xd000 and mode!=0xc000:continue
        s=(h1>>10)&1;i1=1^(((h2>>13)&1)^s);i2=1^(((h2>>11)&1)^s)
        delta=(s<<24)|(i1<<23)|(i2<<22)|((h1&0x3ff)<<12)|((h2&0x7ff)<<1)
        if s:delta-=1<<25
        dst=((((pc+4)&~3) if mode==0xc000 else pc+4)+delta)&0xffffffff
        if dst in targets:hits.append(dict(address=hex(pc),target=hex(dst),encoding='Thumb'))
    return hits


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('sfi_342',type=Path);ap.add_argument('sfi_1033',type=Path);a=ap.parse_args()
    hashes=['81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699','e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f']
    names={0x40008450:'service_table_getter',0x40008478:'slot14',0x400085f8:'slot08',0x400086a0:'slot0c',0x4000872c:'slot00',0x400053d0:'metadata_and_callback_setup',0x400085a4:'state_initializer'}
    rows=[];inputs=[]
    for index,path in enumerate([a.sfi_342,a.sfi_1033]):
        b=path.read_bytes();inputs.append(b);digest=hashlib.sha256(b).hexdigest()
        if digest!=hashes[index]:ap.error('Unexpected specimen')
        shift=0x2c*index;targets={q+shift:name for q,name in names.items()}
        descriptor=struct.unpack_from('<I',b,0x3c)[0]-0x40000000+20
        marker=struct.unpack_from('<I',b,descriptor+0xd0)[0]-0x40000000+20
        records,_=parse_records(b,marker);pointers=[]
        for target in [*targets,0x4663424c]:
            for value in [target,target|1] if target!=0x4663424c else [target]:
                for m in re.finditer(re.escape(struct.pack('<I',value)),b):
                    off=m.start();r=next((r for r in records if r['payload'] is not None and r['payload']<=off<r['payload']+r['length']),None)
                    pointers.append(dict(value=hex(value),file=hex(off),mapped=hex(r['destination']+off-r['payload']) if r else None,context=b[off-8:off+12].hex()))
        refs=[];literal=0x40008674+shift
        for off in range(20,marker-3,4):
            w=struct.unpack_from('<I',b,off)[0];pc=0x40000000+off-20
            if w&0x0f7f0000==0x051f0000:
                dst=pc+8+(w&0xfff)*(1 if w&0x800000 else -1)
                if dst==literal:refs.append(hex(pc))
        zero_records=[r for r in records if r['destination']<=0x46634248 and r['destination']+r['length']>=0x466342a0]
        rows.append(dict(release=['342','1033'][index],sha256=digest,targets={hex(q):n for q,n in targets.items()},initial_scan_end=hex(marker),direct_candidates=branches(b,marker,targets),whole_sfi_pointer_candidates=pointers,state_literal_loads=refs,static_records_covering_state=zero_records))
    windows=[]
    for start,size in [(0x40008450,40),(0x40008478,56),(0x400085f8,124),(0x400086a0,140),(0x4000872c,112),(0x40005368,12),(0x40005374,92),(0x400053d0,212)]:
        off=start-0x40000000+20;x=inputs[0][off:off+size];y=inputs[1][off+44:off+44+size]
        windows.append(dict(address_342=hex(start),address_1033=hex(start+44),length=size,equal_bytes=sum(a==b for a,b in zip(x,y))))
    anchor=0x5afa70
    match=inputs[0].find(inputs[1][anchor-32:anchor+32])
    assert match>=0
    old_lo,old_hi,new_lo=match,match+64,anchor-32
    while old_lo and new_lo and inputs[0][old_lo-1]==inputs[1][new_lo-1]:old_lo-=1;new_lo-=1
    while old_hi<len(inputs[0]) and new_lo+old_hi-old_lo<len(inputs[1]) and inputs[0][old_hi]==inputs[1][new_lo+old_hi-old_lo]:old_hi+=1
    candidate=dict(address_1033='0x405afa5c',raw_target_1033='0x4000847c',
        matching_address_342=hex(0x40000000+match+32-20),
        raw_target_342=hex(0x4000847c+match+32-anchor),
        identical_file_range_342=[hex(old_lo),hex(old_hi)],
        identical_file_range_1033=[hex(new_lo),hex(new_lo+old_hi-old_lo)],
        identical_bytes=old_hi-old_lo,
        assessment='Unvalidated bit-pattern coincidence, deprioritized: unchanged large region moves by 0x48bc; matching old branch would land on veneer literal 0x40003bc0, not its service getter. No executable entry provenance. Candidate context kept as data in Ghidra.')
    print(json.dumps(dict(specimens=rows,comparison=windows,branch_pattern_review=candidate,limits='Raw candidates require disassembly. No runtime table contents were observed. Absence of raw direct branches or pointer words does not exclude computed or externally supplied calls.'),indent=2))


if __name__=='__main__':main()
