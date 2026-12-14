import hashlib, struct
from pathlib import Path
from collections import deque
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN, CS_OP_IMM, CS_OP_REG, CS_OP_MEM, CS_GRP_CALL, CS_GRP_JUMP

rom=Path("8.gba").read_bytes()
BASE=0x08000000
out=[f"SIZE 0x{len(rom):X} ({len(rom)} bytes)",
     "SHA256 "+hashlib.sha256(rom).hexdigest(),
     "TITLE "+repr(rom[0xA0:0xAC]),
     "GAME_CODE "+repr(rom[0xAC:0xB0]),
     "HEADER_VERSION "+hex(rom[0xBC])]
def word(addr):
    off=addr-BASE
    return struct.unpack_from("<I",rom,off)[0] if 0<=off<=len(rom)-4 else None
def add_target(addr,mode,why):
    if addr is not None and BASE<= (addr & ~1) < BASE+len(rom):
        if addr&1: mode=CS_MODE_THUMB; addr &= ~1
        queue.append((addr,mode,why))
w=word(BASE)
imm=w&0xffffff
if imm&0x800000: imm-=0x1000000
entry=BASE+8+(imm<<2)
out.append(f"RESET {w:08X} -> {entry:08X} (file {entry-BASE:06X})")
# Show bootstrap pointer literals and the actual reset-stub bytes.
for start,size in [(BASE+0x200,0x60),(0x090046F0,0x140),(BASE+0x5F00,0x1800),(BASE+0x6700,0x1100),(BASE+0x6B00,0x800)]:
    off=start-BASE
    out.append(f"\nDUMP {start:08X}")
    for p in range(off, min(off+size,len(rom)),16):
        out.append(f"{BASE+p:08X}: "+rom[p:p+16].hex(" "))
queue=deque([(entry,CS_MODE_ARM,"header reset"),(0x0801EA64,CS_MODE_THUMB,"reset BX pointer literal 0x0801EA65"),(0x08058C7C,CS_MODE_THUMB,"card helper seed"),(0x08058D44,CS_MODE_THUMB,"card metadata helper seed"),(0x08058D88,CS_MODE_THUMB,"card copy helper seed"),(0x08054168,CS_MODE_THUMB,"duel helper seed"),(0x0801EBA8,CS_MODE_THUMB,"card lookup candidate"),(0x0801EC7C,CS_MODE_THUMB,"card data candidate"),(0x0801E91C,CS_MODE_THUMB,"state mapping candidate"),(0x08041768,CS_MODE_THUMB,"duel routine candidate"),(0x0803B620,CS_MODE_THUMB,"duel caller candidate"),(0x0803BB44,CS_MODE_THUMB,"duel event dispatcher"),(0x0803BD68,CS_MODE_THUMB,"duel event handler"),(0x08053564,CS_MODE_THUMB,"card battle event routine"),(0x080535C4,CS_MODE_THUMB,"card battle event continuation"),(0x0803B904,CS_MODE_THUMB,"event case 1"),(0x0803B9B0,CS_MODE_THUMB,"event case 2"),(0x0803BBD8,CS_MODE_THUMB,"event case 3"),(0x0803BBDC,CS_MODE_THUMB,"event case 4"),(0x0803BA28,CS_MODE_THUMB,"event case 5"),(0x0803BC1C,CS_MODE_THUMB,"event case 6"),(0x0803BC5C,CS_MODE_THUMB,"event case 7"),(0x0803BC7C,CS_MODE_THUMB,"event case 8"),(0x0803BCC8,CS_MODE_THUMB,"event case 9"),(0x0803BCA8,CS_MODE_THUMB,"event case 10"),(0x0803BD14,CS_MODE_THUMB,"event dispatcher tail"),(0x0803BA9C,CS_MODE_THUMB,"event cleanup")])
seen=set(); total=0
while queue and total<1800:
    addr,mode,why=queue.popleft()
    key=(addr,mode)
    if key in seen: continue
    off=addr-BASE
    if off<0 or off+4>len(rom): continue
    seen.add(key); total+=1
    md=Cs(CS_ARCH_ARM,mode|CS_MODE_LITTLE_ENDIAN); md.detail=True
    insns=list(md.disasm(rom[off:min(off+0x240,len(rom))],addr))
    out.append(f"\nFUNC {addr:08X} mode={'ARM' if mode==CS_MODE_ARM else 'THUMB'} via={why} decoded={len(insns)}")
    regs={}
    for ins in insns[:144]:
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")
        ops=ins.operands
        # Resolve PC-relative literal loads into a register.
        if ins.mnemonic.lower()=="ldr" and len(ops)>=2 and ops[0].type==CS_OP_REG and ops[1].type==CS_OP_MEM:
            mem=ops[1].mem
            if ins.reg_name(mem.base)=="pc" and mem.index==0:
                lit=(ins.address+8+mem.disp)&0xffffffff
                val=word(lit)
                if val is not None: regs[ins.reg_name(ops[0].reg)]=val
        # Follow direct calls and branches.
        if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)) and ops and ops[0].type==CS_OP_IMM:
            dest=ops[0].imm
            if BASE<= (dest&~1) < BASE+len(rom):
                add_target(dest, CS_MODE_THUMB if (dest&1) else mode, ins.mnemonic)
        # Follow BX through a register populated by an immediate or literal load.
        if ins.mnemonic.lower()=="bx" and ops and ops[0].type==1:
            reg=ops[0].reg
            if reg in regs: add_target(regs[reg],mode,"indirect BX literal")
            if ins.op_str.lower()=="lr": break
        if ins.mnemonic.lower() in ("pop","ldm","ldmia","ldmfd") and ("pc" in ins.op_str.lower()): break
        if ins.mnemonic.lower()=="bx" and "lr" in ins.op_str.lower(): break

# Decode focused candidate duel code blocks and their immediate caller neighborhoods.
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md.detail=True
for start,size in [(0x08005B00,0x500),(0x08006200,0x900),(0x08006600,0x900),(0x08006A00,0x700),(0x08007400,0x300),(0x08008F80,0x180),(0x0800AE80,0x180),(0x0800BC60,0x180),(0x0801D820,0x180),(0x0801EB00,0x500),(0x08041600,0x400),(0x0803B500,0x500),(0x0803BB00,0x500),(0x08053500,0x400),(0x0803B880,0x500),(0x0803B980,0x500),(0x0803BA00,0x500),(0x0803BB00,0x500),(0x0803BC00,0x500),(0x0803BD00,0x500),(0x0803BE00,0x500)]:
    off=start-BASE
    out.append(f"\\nFOCUS {start:08X}")
    for ins in md.disasm(rom[off:off+size],start):
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")

# Whole-ROM linear sweep: decode the complete ROM as Thumb code at halfword
# boundaries, record direct calls/branches and nearby literal references. This is
# deliberately a candidate map, not proof that every byte is executable.
out.append("\\nWHOLE-ROM THUMB SWEEP")
md_all=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_LITTLE_ENDIAN); md_all.detail=True
call_rows=[]; literal_rows=[]; decoded_count=0
for off in range(0, len(rom)-4, 2):
    ins=next(md_all.disasm(rom[off:off+4], BASE+off, count=1), None)
    if ins is None: continue
    decoded_count+=1
    ops=ins.operands
    if ins.group(CS_GRP_CALL) and ops and ops[0].type==CS_OP_IMM:
        call_rows.append((ins.address, ops[0].imm & ~1, ins.mnemonic))
    if ins.mnemonic.lower()=="ldr" and len(ops)>=2 and ops[1].type==CS_OP_MEM and ins.reg_name(ops[1].mem.base)=="pc":
        lit=(ins.address+4+(ops[1].mem.disp)) & ~3
        val=word(lit)
        if val is not None and BASE <= (val & ~1) < BASE+len(rom):
            literal_rows.append((ins.address,lit,val))
out.append(f"THUMB decoded halfword starts={decoded_count}, direct calls={len(call_rows)}, ROM-pointer literals={len(literal_rows)}")
out.append("DIRECT CALLS TO CURRENT CANDIDATES")
candidate_set={0x0801EBA8,0x0801EC7C,0x0801E91C,0x08041768,0x0803B620,0x0803BB44,0x0803BD68,0x08053564,0x080535C4}
out.extend(f"{src:08X} -> {dst:08X} {mn}" for src,dst,mn in call_rows if dst in candidate_set)
out.append("ROM POINTER LITERALS NEAR DUEL/CARD ADDRESS RANGES")
out.extend(f"{src:08X} literal@{lit:08X} -> {val:08X}" for src,lit,val in literal_rows if 0x0801E000 <= val < 0x08020000 or 0x0803B000 <= val < 0x08055000)
out.append("MOST-CALLED THUMB DESTINATIONS")
from collections import Counter
cc=Counter(dst for _,dst,_ in call_rows)
out.extend(f"{dst:08X} count={n}" for dst,n in cc.most_common(500))

# Fast raw Thumb-2 BL/B.W cross-reference scan (avoid decoding every halfword).
targets={0x08005F78,0x08005FE0,0x08005CC0,0x0800663C,0x080063E8,0x08006708,0x080067EC,0x08006A48,0x08006B68,0x08006D88,0x08006F64,0x080074A0,0x08058C7C,0x08058D44,0x08058D88,0x08054168,0x0805429C,0x080542A4}
xref=[]
for off in range(0,len(rom)-4,2):
    h1=int.from_bytes(rom[off:off+2],"little")
    h2=int.from_bytes(rom[off+2:off+4],"little")
    if (h1 & 0xF800) != 0xF000 or (h2 & 0xD000) != 0xD000: continue
    S=(h1>>10)&1; imm10=h1&0x3ff
    J1=(h2>>13)&1; J2=(h2>>11)&1; imm11=h2&0x7ff
    I1=1^(J1^S); I2=1^(J2^S)
    raw=(S<<24)|(I1<<23)|(I2<<22)|(imm10<<12)|(imm11<<1)
    if raw & (1<<24): raw-=1<<25
    dest=(BASE+off+4+raw)&0xFFFFFFFF
    dest &= ~1
    if dest in targets:
        xref.append(f"{BASE+off:08X} -> {dest:08X} BL/B.W")
out.append("\\nXREFS TO BATTLE/UI ROUTINES")
out.extend(xref[:3000])
Path("analysis_report.txt").write_text("\n".join(out),encoding="utf-8")
print("\n".join(out[:120]))
