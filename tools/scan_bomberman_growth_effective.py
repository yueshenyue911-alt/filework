from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN, CS_OP_MEM, CS_OP_REG, CS_OP_IMM

rom=Path("bomberman.gba").read_bytes()
BASE=0x08000000
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=True
fields=set(range(0x02036272,0x02036282,2))
out=[]
for off in range(0x200,min(len(rom)-4,0x800000),2):
    h=struct.unpack_from("<H",rom,off)[0]
    if (h&0xF800)!=0x4800: continue
    addr=BASE+off; lit=((addr+4)&~3)+((h&0xff)*4); lo=lit-BASE
    if lo<0 or lo+4>len(rom): continue
    if struct.unpack_from("<I",rom,lo)[0]!=0x02036268: continue
    # Simulate simple Thumb register values from this literal load forward.
    insns=list(md.disasm(rom[off:min(len(rom),off+0x100)],addr))
    if not insns: continue
    regs={insns[0].reg_name(insns[0].operands[0].reg):0x02036268}
    for ins in insns[1:]:
        m=ins.mnemonic.lower(); ops=ins.operands
        if m.startswith("bl"):
            for r in ("r0","r1","r2","r3"): regs.pop(r,None)
            continue
        # Memory access with tracked base: detect actual read/write to growth fields.
        if m in ("ldrh","strh","ldrb","strb","ldr","str") and len(ops)>=2 and ops[1].type==CS_OP_MEM:
            mem=ops[1].mem; base=ins.reg_name(mem.base); idx=ins.reg_name(mem.index) if mem.index else None
            ea=regs.get(base)
            if ea is not None:
                ea+=mem.disp
                if idx and idx in regs: ea += regs[idx] << mem.scale
                if ea in fields:
                    out.append(f"ACCESS {ins.address:08X} {m} {ins.op_str} => {ea:08X} from ref {addr:08X}")
        # Track common register arithmetic and immediate values.
        if len(ops)>=2 and ops[0].type==CS_OP_REG:
            dst=ins.reg_name(ops[0].reg)
            val=None
            if m in ("mov","movs") and ops[1].type==CS_OP_REG: val=regs.get(ins.reg_name(ops[1].reg))
            elif m in ("mov","movs") and ops[1].type==CS_OP_IMM: val=ops[1].imm
            elif m in ("adds","add","subs","sub") and ops[1].type==CS_OP_REG:
                src=regs.get(ins.reg_name(ops[1].reg))
                if src is not None:
                    if len(ops)>=3 and ops[2].type==CS_OP_IMM:
                        val=src+ops[2].imm if m in ("adds","add") else src-ops[2].imm
                    elif len(ops)>=3 and ops[2].type==CS_OP_REG and ins.reg_name(ops[2].reg) in regs:
                        x=regs[ins.reg_name(ops[2].reg)]; val=src+x if m in ("adds","add") else src-x
            elif m in ("lsls","lsl") and ops[1].type==CS_OP_REG and len(ops)>=3 and ops[2].type==CS_OP_IMM:
                src=regs.get(ins.reg_name(ops[1].reg))
                if src is not None: val=src<<ops[2].imm
            if val is not None: regs[dst]=val
            else: regs.pop(dst,None)
        # A literal LDR overwrites its destination; preserve only if it's the base pointer.
        if m=="ldr" and len(ops)>=2 and ops[0].type==CS_OP_REG and ops[1].type==CS_OP_MEM and ins.reg_name(ops[1].mem.base)=="pc":
            dst=ins.reg_name(ops[0].reg); lit=((ins.address+4)&~3)+ops[1].mem.disp; lo2=lit-BASE
            val=struct.unpack_from("<I",rom,lo2)[0] if 0<=lo2<=len(rom)-4 else None
            if val==0x02036268: regs[dst]=val
            else: regs.pop(dst,None)
        if m in ("bx","pop") and ("lr" in ins.op_str or "pc" in ins.op_str): break
if not out: out=["No direct tracked accesses to growth addresses found in this pass."]
Path("bomberman_growth_effective.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:500]))
