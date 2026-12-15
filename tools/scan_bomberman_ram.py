from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

rom=Path("bomberman.gba").read_bytes()
BASE=0x08000000
out=[]
hits=[]
# Thumb LDR literal encoding: 01001 Rt imm8. Scan halfwords directly (fast).
for off in range(0x200, len(rom)-1, 2):
    h=struct.unpack_from("<H",rom,off)[0]
    if (h & 0xF800) != 0x4800: continue
    addr=BASE+off
    lit=((addr+4)&~3)+((h&0xff)*4)
    lo=lit-BASE
    if lo<0 or lo+4>len(rom): continue
    val=struct.unpack_from("<I",rom,lo)[0]
    if 0x02030000 <= val <= 0x02038000 or 0x03000000 <= val <= 0x03008000:
        hits.append((addr,lit,val,(h>>8)&7))
out.append(f"ROM_SIZE={len(rom)}; RAM_LITERAL_XREFS={len(hits)}")
for addr,lit,val,reg in hits:
    out.append(f"XREF {addr:08X}: ldr r{reg}, [pc, #]; literal@{lit:08X}={val:08X}")
# Disassemble small neighborhoods around each reference to reveal surrounding routines.
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN)
starts=sorted(set(a & ~0x1f for a,lit,val,reg in hits if 0x02036000<=val<=0x02037000))
for start in starts:
    off=max(0,start-BASE-0x20)
    out.append(f"\n--- CODE {BASE+off:08X} ---")
    for ins in md.disasm(rom[off:min(len(rom),off+0xA0)],BASE+off):
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")
for value in (0x02036268,0x02036269,0x0203626D,0x0203626E,0x02036270,0x02036352):
    needle=struct.pack("<I",value)
    poss=[]; p=0
    while True:
        p=rom.find(needle,p)
        if p<0: break
        poss.append(p); p+=1
    out.append(f"RAW {value:08X}: "+", ".join(f"{x:06X}" for x in poss[:100]))
Path("bomberman_ram_xrefs.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:300]))
