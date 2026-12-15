from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN, CS_OP_MEM

rom=Path("bomberman.gba").read_bytes()
BASE=0x08000000
out=[]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=True
hits=[]
# Linear Thumb sweep at halfword boundaries; retain only literal loads that
# resolve to RAM pointers/fields in the game's known data region.
for off in range(0x200, len(rom)-4, 2):
    ins=next(md.disasm(rom[off:off+4],BASE+off,count=1),None)
    if not ins or ins.mnemonic.lower() not in ("ldr","ldrb","ldrh"): continue
    if len(ins.operands)<2 or ins.operands[1].type!=CS_OP_MEM: continue
    mem=ins.operands[1].mem
    if ins.reg_name(mem.base)!="pc" or mem.index: continue
    lit=((ins.address+4)&~3)+mem.disp
    lo=lit-BASE
    if lo<0 or lo+4>len(rom): continue
    val=struct.unpack_from("<I",rom,lo)[0]
    if 0x02030000 <= val <= 0x02038000 or 0x03000000 <= val <= 0x03008000:
        hits.append((ins.address,lit,val,ins.mnemonic,ins.op_str))
out.append(f"ROM_SIZE={len(rom)}; RAM_LITERAL_XREFS={len(hits)}")
for addr,lit,val,mn,op in hits:
    out.append(f"XREF {addr:08X}: {mn} {op}; literal@{lit:08X}={val:08X}")
# Dump unique code neighborhoods around references to the known player-data
# block and adjacent RAM addresses. This helps identify the Charabom data layout.
starts=sorted(set(a & ~0x1f for a,lit,val,mn,op in hits if 0x02036000<=val<=0x02037000))
for start in starts:
    off=start-BASE
    out.append(f"\n--- CODE {start:08X} ---")
    for ins in md.disasm(rom[max(0,off-0x20):min(len(rom),off+0x90)],max(BASE, start-0x20)):
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")
# Raw occurrences of known field addresses as a cross-check.
for value in (0x02036268,0x02036269,0x0203626D,0x0203626E,0x02036270,0x02036352):
    needle=struct.pack("<I",value)
    poss=[]; p=0
    while True:
        p=rom.find(needle,p)
        if p<0: break
        poss.append(p); p+=1
    out.append(f"RAW {value:08X}: "+", ".join(f"{x:06X}" for x in poss[:100]))
Path("bomberman_ram_xrefs.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:250]))
