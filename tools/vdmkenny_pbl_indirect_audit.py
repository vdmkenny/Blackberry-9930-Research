"""Reproduce bounded raw candidates for vdmkenny session 1; reads firmware only."""
from pathlib import Path
import struct, json, argparse, hashlib
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('sfi', type=Path)
args=parser.parse_args()
b=args.sfi.read_bytes()
if hashlib.sha256(b).hexdigest() != '81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699':
    parser.error('Wrong 9900 specimen; fixed-address observations do not apply')
lo,hi=0x400085a4,0x400085c8
hits=[]
def hit(kind,off,pc,target):
    hits.append(dict(kind=kind,file=hex(off),address=hex(pc),target=hex(target)))
def ror(v,n):
    return ((v>>n)|(v<<(32-n)))&0xffffffff if n else v
# Initial image mapping, extended through its descriptor's data-stream pointer.
for off in range(0x14,0x680384,2):
    pc=0x40000000+off-0x14
    h1,h2=struct.unpack_from('<HH',b,off)
    if off%4==0:
        w=h1|(h2<<16)
        if w&0x0e000000==0x0a000000:
            imm=w&0xffffff
            if imm&0x800000: imm-=0x1000000
            target=pc+8+imm*4
            if w>>28==15: target+=(w>>23)&2
            if lo<=target<hi: hit('ARM B/BL/BLX',off,pc,target)
        if w&0x0e0f0000==0x020f0000 and ((w>>21)&15) in (2,4):
            imm=ror(w&255,((w>>8)&15)*2)
            target=(pc+8+imm*(1 if ((w>>21)&15)==4 else -1))&0xffffffff
            if lo<=target<hi:hit('ARM ADD/SUB PC immediate',off,pc,target)
        if w&0x0ff00000==0x03000000:
            imm=((w>>4)&0xf000)|(w&0xfff)
            if (lo & 0xffff) <= imm < (hi & 0xffff):hit('ARM MOVW low half',off,pc,imm)
        if (pc+w)&0xffffffff in range(lo,hi):hit('self-relative word',off,pc,(pc+w)&0xffffffff)
        if (pc+4+w)&0xffffffff in range(lo,hi):hit('next-word-relative word',off,pc,(pc+4+w)&0xffffffff)
    if h1&0xf800==0xa000:
        target=((pc+4)&~3)+(h1&255)*4
        if lo<=target<hi:hit('Thumb ADR',off,pc,target)
    if h1&0xfbff in (0xf20f,0xf2af):
        imm=(((h1>>10)&1)<<11)|(((h2>>12)&7)<<8)|(h2&255)
        target=(((pc+4)&~3)+imm*(1 if h1&0xfbff==0xf20f else -1))&0xffffffff
        if lo<=target<hi:hit('Thumb ADR.W',off,pc,target)
    if h1&0xfbf0==0xf240:
        imm=((h1&15)<<12)|(((h1>>10)&1)<<11)|(((h2>>12)&7)<<8)|(h2&255)
        if (lo & 0xffff) <= imm < (hi & 0xffff):hit('Thumb MOVW low half',off,pc,imm)
    if h1&0xf800!=0xf000:continue
    mode=h2&0xd001
    if h2&0xd000!=0xd000 and mode!=0xc000:continue
    s=(h1>>10)&1;i1=1^(((h2>>13)&1)^s);i2=1^(((h2>>11)&1)^s)
    imm=(s<<24)|(i1<<23)|(i2<<22)|((h1&0x3ff)<<12)|((h2&0x7ff)<<1)
    if s:imm-=1<<25
    target=(((pc+4)&~3) if mode==0xc000 else pc+4)+imm
    if lo<=target<hi:hit('Thumb BL/BLX',off,pc,target)
# Parse the leading FF-padded initialization records. Padding is alignment,
# not a fixed two-byte record tag. Stop at the first different padding format.
p=0x68038c
records=[]
relative_hits=[]
while p+10<=len(b):
    dest,n,op=struct.unpack_from('<IIH',b,p)
    if op not in (0x20,0x21) or n>0x10000000 or dest+n>0x100000000: break
    end=p+10+(n if op==0x20 else 0)
    nxt=(end+3)&~3
    if end>len(b) or b[end:nxt]!=bytes([255])*(nxt-end): break
    row=dict(fields_offset=hex(p),destination=hex(dest),length=n,operation=hex(op),payload=hex(p+10) if op==0x20 else None)
    records.append(row)
    if op==0x20:
        for o in range(p+10,end-3):
            value=struct.unpack_from('<I',b,o)[0]
            address=dest+o-p-10
            for kind,target in [('absolute',value),('relative_to_word',(address+value)&0xffffffff),('relative_to_next_word',(address+4+value)&0xffffffff)]:
                if lo<=target<hi:
                    relative_hits.append(dict(kind=kind,file=hex(o),address=hex(address),target=hex(target)))
    p=nxt
absolute=[]
for target in range(lo,hi,4):
    for value in (target,target|1):
        start=0
        while (start:=b.find(struct.pack('<I',value),start))>=0:
            absolute.append(dict(file=hex(start),value=hex(value)))
            start+=1
print(json.dumps(dict(
    specimen_sha256=hashlib.sha256(b).hexdigest(),
    target_range=[hex(lo),hex(hi)],
    initial_raw_scan_file_range=['0x14','0x680384'],
    raw_candidates=hits,
    whole_sfi_entry_and_interior_pointers=absolute,
    ff_padded_record_count=len(records),
    record_scan_stop=hex(p),
    recovered_high_records=[r for r in records if int(r['destination'],16)>=0xff000000],
    recovered_payload_pointer_candidates=relative_hits,
    limitations='Raw patterns are not validated callers. Computed calls, runtime changes, and unparsed components remain outside this proof.'
),indent=2))

