from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_LITTLE_ENDIAN
b=Path("bomberman.gba").read_bytes(); md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN)
ranges=[(0x0802E300,0x0802EC20),(0x0802B000,0x0802B220),(0x0802F580,0x0802F8C0)]
out=[]
for start,end in ranges:
 off=start-0x08000000
 out.append(f"\n===== {start:08X}-{end:08X} =====")
 for i in md.disasm(b[off:end-0x08000000],start):
  out.append(f"{i.address:08X}: {i.mnemonic:<8} {i.op_str}")
Path("bomberman_candidate_disasm.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:1500]))
