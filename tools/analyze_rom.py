import hashlib, struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
rom=Path("8.gba").read_bytes()
out=[f"SIZE {len(rom):X}", "SHA256 "+hashlib.sha256(rom).hexdigest(),
     "HEADER "+repr(rom[0xA0:0xC0])]
# Identify contiguous non-zero regions near tail and common ARM/Thumb code density.
for start in range(0, len(rom), 0x10000):
    b=rom[start:start+0x10000]
    if not b: continue
    nz=sum(x!=0 for x in b)
    if nz>0:
        out.append(f"BLOCK {start:08X}-{start+len(b):08X} nonzero={nz}/{len(b)}")
# ARM reset branch target, plus disassembly around target and common ROM code regions.
w=struct.unpack_from("<I",rom,0)[0]
imm=w&0xffffff
if imm&0x800000: imm-=0x1000000
target=0x08000008+(imm<<2); off=target-0x08000000
out += [f"ENTRY {w:08X} => {target:08X} offset={off:08X}"]
for mode,name in [(CS_MODE_ARM,"ARM"),(CS_MODE_THUMB,"THUMB")]:
    md=Cs(CS_ARCH_ARM,mode|CS_MODE_LITTLE_ENDIAN)
    centers=[0x200,0x400,0x800,0x1000,0x4000,0x8000,0x10000,0x20000,0x40000,0x80000,
             0x100000,0x200000,0x400000,0x600000,0x800000,0xA00000,0xC00000,
             max(0,off-0x100),max(0,off),max(0,off+0x100),len(rom)-0x4000]
    for c in sorted(set(centers)):
        if c>=len(rom): continue
        size=min(0x100,len(rom)-c)
        code=list(md.disasm(rom[c:c+size],0x08000000+c))
        if not code: continue
        # only print meaningful non-zero decoded areas
        if sum(rom[c:c+size])==0: continue
        out.append(f"\\n[{name}] OFF {c:08X}")
        out.extend(f"{i.address:08X}: {i.mnemonic:<8} {i.op_str}" for i in code[:48])
Path("analysis_report.txt").write_text("\\n".join(out),encoding="utf-8")
print("\\n".join(out[:30]))
