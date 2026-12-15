from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN, CS_OP_MEM

rom=Path("bomberman.gba").read_bytes()
BASE=0x08000000
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=True
out=[]
targets={0x02036268,0x02036270,0x02036272,0x02036274,0x02036276,0x02036278,0x0203627A,0x0203627C,0x0203627E,0x02036280}
hits=[]
for off in range(0x200, min(len(rom)-4,0x800000), 2):
    ins=next(md.disasm(rom[off:off+4],BASE+off,count=1),None)
    if not ins or ins.mnemonic.lower()!="ldr" or len(ins.operands)<2 or ins.operands[1].type!=CS_OP_MEM: continue
    mem=ins.operands[1].mem
    if ins.reg_name(mem.base)!="pc" or mem.index: continue
    lit=((ins.address+4)&~3)+mem.disp
    lo=lit-BASE
    if lo<0 or lo+4>len(rom): continue
    val=struct.unpack_from("<I",rom,lo)[0]
    if val in targets:
        hits.append((off,ins,val))
out.append(f"TARGET_LITERAL_XREFS={len(hits)}")
for off,ins,val in hits:
    out.append(f"\n=== REF {ins.address:08X} -> {val:08X} ({ins.op_str}) ===")
    # Disassemble a compact linear window after the load, preserving exact addresses.
    start=off
    end=min(len(rom),off+0x90)
    for x in md.disasm(rom[start:end],BASE+start):
        out.append(f"{x.address:08X}: {x.mnemonic:<8} {x.op_str}")
        if x.address>ins.address+0x70 and x.mnemonic.lower() in ("bx","pop"): break
# Also report direct literal data occurrences of the EXP field addresses.
for val in sorted(targets):
    needle=struct.pack("<I",val); found=[]; p=0
    while True:
        p=rom.find(needle,p)
        if p<0: break
        found.append(p); p+=1
    out.append(f"\nRAW {val:08X}: "+", ".join(f"{x:06X}" for x in found[:100]))
Path("bomberman_growth_xrefs.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:1200]))
