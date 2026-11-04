"""Bounded metadata-entry construction audit and boot-auth boundary byte evidence."""
import argparse,hashlib,json,struct
from pathlib import Path
from vdmkenny_service_audit import branches


def ror(v,n):return ((v>>n)|(v<<(32-n)))&0xffffffff if n else v

def address_equivalence(b,i):
    """Decode only reviewed instruction windows; this is not a live-state model."""
    early=44*i;late=0x600*i;prep=0x5f8*i
    def word(va):return struct.unpack_from('<I',b,va-0x40000000+20)[0]
    def span(va,n):return b[va-0x40000000+20:va-0x40000000+20+n].hex()
    def arm_branch(va):
        w=word(va)
        if w&0x0e000000!=0x0a000000:raise ValueError(f'Not ARM branch at {va:x}')
        imm=w&0xffffff
        if imm&0x800000:imm-=1<<24
        return (va+8+4*imm+(((w>>23)&2) if w>>28==15 else 0))&0xffffffff
    startup=0x400f01bc+late;disable=0x400f01f0+late;enable=0x400f0200+late
    trampoline=0x400e5838+prep;entry=word(0x40004e24+early)
    assert arm_branch(0x400000d0)==0x40015314+early
    assert arm_branch(0x400000d4)==startup
    assert arm_branch(0x400000d8)==enable
    assert arm_branch(0x40004dfc+early)==trampoline
    assert entry==0x40006254+early
    assert arm_branch(trampoline+0x48)==0x400144fc+early
    assert arm_branch(trampoline+0x50)==disable
    assert word(trampoline+0x54)==0xe12fff14 # BX r4
    assert word(disable+4)==0xe3c00001 # BIC r0,r0,#1
    assert word(disable+8)==0xee010f10 # SCTLR write
    table=word(0x400f0220+late)
    assert table==word(0x40015480+early)==0x46be4000+0x4000*i
    assert word(0x400f021c+late)==0x00450278
    assert arm_branch(0x40006080+early)==0x4000412c+early
    assert word(0x40006088+early)==0xe58d0004 # STR entry,[sp,#4]
    assert word(0x400060b8+early)==0xe59d0004 # LDR entry,[sp,#4]
    assert arm_branch(0x400060bc+early)==0x400e6c8c+late
    assert word(0x40004150+early)==0x1594000c # conditional header field reload
    feed=0x74*i
    assert word(0x4003d244+feed)==0xb8300000
    return dict(startup_install=hex(startup),startup_sctlr='0x00452278',startup_ttbr0=hex(table|0x18),
        startup_enable=hex(enable),pre_download_trampoline=hex(trampoline),pre_download_target=hex(entry),
        explicit_mmu_disable=hex(disable),trampoline_bytes=span(trampoline,88),
        startup_install_bytes=span(startup,52),
        header_entry_reload=hex(0x40004150+early),command_entry_save=hex(0x40006088+early),
        command_entry_reload=hex(0x400060b8+early),
        cpu_hash_fifo_feed=hex(0x4003d058+feed),hash_fifo_base='0xb8300000',
        hash_feed_bytes=span(0x4003d058+feed,276),
        byte_swap_copy=hex(0x4003cd18+feed),byte_swap_copy_bytes=span(0x4003cd18+feed,96),
        interpretation='Default native-download entry explicitly clears SCTLR.M before command initialization. Final shutdown is not the first on this route. Runtime callbacks, physical remaps, buffer stability and signed-entry alignment remain unproved.')

def constructions(b,end,target):
    out=[]
    for p in range(20,end-7,2):
        pc=0x40000000+p-20;h1,h2=struct.unpack_from('<HH',b,p)
        if pc%4==0:
            w=h1|(h2<<16);nxt=struct.unpack_from('<I',b,p+4)[0]
            if w&0x0ff00000==0x03000000:
                low=((w>>4)&0xf000)|(w&0xfff)
                if low==(target&0xffff):
                    hi=((nxt>>4)&0xf000)|(nxt&0xfff)
                    paired=nxt&0x0ff00000==0x03400000 and (w>>12)&15==(nxt>>12)&15
                    out.append(dict(kind='ARM MOVW low-half candidate',address=hex(pc),low=hex(low),paired_value=hex(low|(hi<<16)) if paired else None))
            if w&0x0e0f0000==0x020f0000 and (w>>21)&15 in (2,4):
                val=(pc+8+ror(w&255,((w>>8)&15)*2)*(1 if (w>>21)&15==4 else -1))&0xffffffff
                if val in (target,target|1):out.append(dict(kind='ARM PC-relative address',address=hex(pc),value=hex(val)))
            for base in (pc,pc+4):
                if (w+base)&0xffffffff in (target,target|1):out.append(dict(kind='relative word candidate',address=hex(pc),base=hex(base)))
        if h1&0xf800==0xa000 and ((pc+4)&~3)+(h1&255)*4==target:out.append(dict(kind='Thumb ADR',address=hex(pc)))
        if h1&0xfbff in (0xf20f,0xf2af):
            imm=(((h1>>10)&1)<<11)|(((h2>>12)&7)<<8)|(h2&255)
            val=(((pc+4)&~3)+imm*(1 if h1&0xfbff==0xf20f else -1))&0xffffffff
            if val in (target,target|1):out.append(dict(kind='Thumb ADR.W',address=hex(pc)))
        if h1&0xfbf0==0xf240:
            imm=((h1&15)<<12)|(((h1>>10)&1)<<11)|(((h2>>12)&7)<<8)|(h2&255)
            if imm==(target&0xffff):out.append(dict(kind='Thumb MOVW low-half candidate',address=hex(pc)))
    return out


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('sfi_342',type=Path);ap.add_argument('sfi_1033',type=Path);a=ap.parse_args();rows=[]
    hashes=['81eb66ae9199d9d32022b100c41e2a22764e9010f8e4067b2cd6055d52647699','e1850f74cdac1fc410be4293c25a08e1cd856f6e2b4918c9fe06fb1ab68f734f']
    for i,path in enumerate([a.sfi_342,a.sfi_1033]):
        b=path.read_bytes();digest=hashlib.sha256(b).hexdigest()
        if digest!=hashes[i]:ap.error('Wrong specimen')
        shift=44*i;target=0x400053d0+shift;descriptor=struct.unpack_from('<I',b,0x3c)[0]-0x40000000+20;end=struct.unpack_from('<I',b,descriptor+0xd0)[0]-0x40000000+20
        entry=0x400e6c8c if i==0 else 0x400e728c;off=entry-0x40000000+20
        callbacks=list(struct.unpack_from('<III',b,off+20));leaf=[]
        for cb in callbacks:
            p=cb-0x40000000+20;w=struct.unpack_from('<I',b,p+4)[0];assert w&0x0f000000==0x0b000000
            delta=w&0xffffff
            if delta&0x800000:delta-=1<<24
            leaf.append(cb+4+8+4*delta)
        constant=0x400e5508 if i==0 else 0x400e5b00
        control=struct.unpack_from('<I',b,constant-0x40000000+20)[0];assert control==0xc56870
        mapping_table=struct.unpack_from('<I',b,0x1546c+shift+20)[0]
        mappings=[dict(zip(['virtual','physical','length','attributes','access','domain'],[hex(v) for v in struct.unpack_from('<6I',b,mapping_table-0x40000000+20+k*24)]))for k in range(12)]
        rows.append(dict(address_equivalence=address_equivalence(b,i),mapping_table=hex(mapping_table),initial_mappings=mappings,release=['342','1033'][i],sha256=digest,metadata_setup=hex(target),initial_scan_file_range=['0x14',hex(end)],direct_metadata_candidates=branches(b,end,{target}),address_construction_candidates=constructions(b,end,target),transfer_entry=hex(entry),transfer_bytes=b[off:off+16].hex(),preparation_callbacks=[hex(v) for v in callbacks],preparation_leaves=[hex(v) for v in leaf],sctlr_constant=hex(control),sctlr_bits={n:(control>>bit)&1 for n,bit in [('M',0),('C',2),('I',12)]}))
    print(json.dumps(dict(specimens=rows,limits='Static bounded patterns and verified literal/branch decoding. No live table or page-table state; no assertion of unreachable code or a signature bypass.'),indent=2))

if __name__=='__main__':main()
