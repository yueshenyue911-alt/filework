import hashlib, struct
from pathlib import Path
from collections import deque
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN, CS_OP_IMM, CS_GRP_CALL, CS_GRP_JUMP

rom=Path("8.gba").read_bytes()
out=[f"SIZE 0x{len(rom):X} ({len(rom)} bytes)",
     "SHA256 "+hashlib.sha256(rom).hexdigest(),
     "TITLE "+repr(rom[0xA0:0xAC]),
     "GAME_CODE "+repr(rom[0xAC:0xB0]),
     "HEADER_VERSION "+hex(rom[0xBC])]
w=struct.unpack_from("<I",rom,0)[0]
imm=w&0xffffff
if imm&0x800000: imm-=0x1000000
entry=0x08000008+(imm<<2)
out.append(f"RESET {w:08X} -> {entry:08X} (file {entry-0x08000000:06X})")
# Start from the actual reset target and follow direct control-flow edges.
queue=deque([(entry,CS_MODE_ARM)])
seen=set()
func_count=0
while queue and func_count<900:
    addr,mode=queue.popleft()
    key=(addr,mode)
    if key in seen: continue
    off=addr-0x08000000
    if off<0 or off+4>len(rom): continue
    seen.add(key); func_count+=1
    md=Cs(CS_ARCH_ARM,mode|CS_MODE_LITTLE_ENDIAN); md.detail=True
    insns=list(md.disasm(rom[off:min(off+0x180,len(rom))],addr))
    out.append(f"\\nFUNC {addr:08X} mode={'ARM' if mode==CS_MODE_ARM else 'THUMB'} decoded={len(insns)}")
    for ins in insns[:96]:
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")
        # Follow direct calls and unconditional/conditional direct branches.
        if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)) and ins.operands and ins.operands[0].type==CS_OP_IMM:
            dest=ins.operands[0].imm
            if 0x08000000<=dest<0x0A000000:
                newmode=CS_MODE_THUMB if ins.mnemonic.lower().startswith("blx") and mode==CS_MODE_ARM else mode
                queue.append((dest,newmode))
        # BX LR terminates a routine; BX register is an indirect mode switch.
        if ins.mnemonic.lower() in ("bx","pop") and ("lr" in ins.op_str or "pc" in ins.op_str):
            break
Path("analysis_report.txt").write_text("\\n".join(out),encoding="utf-8")
print("\\n".join(out[:80]))
