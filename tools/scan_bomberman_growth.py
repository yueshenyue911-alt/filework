from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

rom=Path("bomberman.gba").read_bytes()
BASE=0x08000000
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN)
targets={0x02036268,0x02036270,0x02036272,0x02036274,0x02036276,0x02036278,0x0203627A,0x0203627C,0x0203627E,0x02036280}
hits=[]
for off in range(0x200,min(len(rom)-1,0x800000),2):
    h=struct.unpack_from("<H",rom,off)[0]
    if (h&0xF800)!=0x4800: continue
    addr=BASE+off
    lit=((addr+4)&~3)+((h&0xff)*4)
    lo=lit-BASE
    if lo<0 or lo+4>len(rom): continue
    val=struct.unpack_from("<I",rom,lo)[0]
    if val in targets: hits.append((off,addr,val,(h>>8)&7))
out=[f"TARGET_LITERAL_XREFS={len(hits)}"]
for off,addr,val,reg in hits:
    out.append(f"\n=== REF {addr:08X} -> {val:08X} (ldr r{reg}, literal) ===")
    for x in md.disasm(rom[off:min(len(rom),off+0x90)],addr):
        out.append(f"{x.address:08X}: {x.mnemonic:<8} {x.op_str}")
        if x.address>addr+0x70 and x.mnemonic.lower() in ("bx","pop"): break
for val in sorted(targets):
    needle=struct.pack("<I",val); found=[]; p=0
    while True:
        p=rom.find(needle,p)
        if p<0: break
        found.append(p); p+=1
    out.append(f"\nRAW {val:08X}: "+", ".join(f"{x:06X}" for x in found[:100]))
Path("bomberman_growth_xrefs.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:1200]))
