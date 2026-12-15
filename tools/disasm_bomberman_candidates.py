from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_LITTLE_ENDIAN
b=Path("bomberman.gba").read_bytes(); md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN)
ranges=[(0x08010C20,0x08010D00),(0x0802DC80,0x0802DDE0),(0x0802DDA0,0x0802DE60),(0x0802B280,0x0802B380),(0x08030340,0x08030420)]
out=[]
for start,end in ranges:
 off=start-0x08000000; out.append(f"\n===== {start:08X}-{end:08X} =====")
 for i in md.disasm(b[off:end-0x08000000],start): out.append(f"{i.address:08X}: {i.mnemonic:<8} {i.op_str}")
Path("bomberman_candidate_disasm.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out))
