#!/usr/bin/env python3
"""Find gameplay code that dereferences per-scene descriptors containing g_KeyState."""
from pathlib import Path
import csv,hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_LDR,ARM_INS_LDRH,ARM_INS_BL,ARM_INS_BLX,ARM_OP_MEM,ARM_OP_REG,ARM_OP_IMM
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000; code_end=0x0806D4E0
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

# Descriptor roots are addresses of 4-word tables whose first word is g_KeyState.
descriptor_pointer_offsets={0x087B5B80:8,0x086B801C:0,0x086B8284:0,0x086B82DC:0,0x086B87FC:0,
                  0x087591B8:0,0x0875930C:0,0x08732360:0,0x08732374:0,0x087325F8:0}
descriptor_addrs=[]
descriptor_values={}
for a,pointer_offset in descriptor_pointer_offsets.items():
    if base<=a+pointer_offset<base+len(rom)-16 and u32(a+pointer_offset)==0x03003300:
        descriptor_addrs.append(a)
        descriptor_values[f"0x{a:08X}"]={"key_state_pointer_offset":f"+0x{pointer_offset:X}","words":[f"0x{u32(a+i*4):08X}" for i in range(4)]}

# Find PC-relative loads of a descriptor pointer.
loads=[]
for off in range(0,code_end-base-4,2):
    addr=base+off
    ins=next(md.disasm(rom[off:off+4],addr,count=1),None)
    if not ins or ins.id!=ARM_INS_LDR or len(ins.operands)<2 or ins.operands[1].type!=ARM_OP_MEM or ins.reg_name(ins.operands[1].mem.base)!="pc":
        continue
    lit=((addr+4)&~3)+ins.operands[1].mem.disp
    if base<=lit<base+len(rom)-3:
        val=u32(lit)
        if val in descriptor_addrs:
            loads.append({"instruction":f"0x{addr:08X}","literal":f"0x{lit:08X}",
                          "descriptor":f"0x{val:08X}","dest":ins.reg_name(ins.operands[0].reg)})

# Decode each descriptor-reference site and track the common LDR [descriptor] -> g_KeyState -> LDRH +offset pattern.
consumers=[]
for hit in loads:
    start=int(hit["instruction"],16)
    regs={hit["dest"]:int(hit["descriptor"],16)}
    seq=[]; reads=[]
    for ins in md.disasm(rom[start-base:min(len(rom),start-base+0xA0)],start):
        ops=ins.operands; m=ins.mnemonic
        row={"address":f"0x{ins.address:08X}","mnemonic":m,"operands":ins.op_str}
        seq.append(row)
        def reg(op): return ins.reg_name(op.reg) if op.type==ARM_OP_REG else None
        if m in ("ldr","ldrh","ldrb") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM and ins.reg_name(ops[1].mem.base)!="pc":
            dest=reg(ops[0]); mem=ops[1].mem; br=ins.reg_name(mem.base) if mem.base else None
            bval=regs.get(br)
            if isinstance(bval,int) and bval in descriptor_addrs and mem.disp==descriptor_pointer_offsets.get(bval,0):
                regs[dest]=0x03003300
            elif isinstance(bval,int) and bval==0x03003300 and m=="ldrh":
                reads.append({"instruction":f"0x{ins.address:08X}","field_offset":mem.disp,
                              "meaning":{2:"previous-held-mask",4:"newly-pressed-mask",6:"released-mask"}.get(mem.disp,"other key-state field")})
                regs[dest]=None
            else:
                regs[dest]=None
        elif m=="ldr" and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM and ins.reg_name(ops[1].mem.base)=="pc":
            lit=((ins.address+4)&~3)+ops[1].mem.disp
            val=u32(lit) if base<=lit<base+len(rom)-3 else None
            regs[reg(ops[0])]=val
        elif m in ("mov","movs") and len(ops)>=2 and ops[0].type==ARM_OP_REG:
            regs[reg(ops[0])]=regs.get(reg(ops[1])) if ops[1].type==ARM_OP_REG else ops[1].imm if ops[1].type==ARM_OP_IMM else None
        elif ins.id in (ARM_INS_BL,ARM_INS_BLX):
            for r in ("r0","r1","r2","r3","r12","lr"): regs[r]=None
        elif m in ("adds","add","subs","sub","lsls","lsl","ands","orrs","eors"):
            if ops and ops[0].type==ARM_OP_REG: regs[reg(ops[0])]=None
    if reads:
        consumers.append({"site":hit,"key_state_reads":reads,"instructions":seq[:48]})

# Exact candidate windows around known actor and map-state routines.
candidate_addrs=[0x08017078,0x080170A8,0x08017160,0x08017194,0x080171D8,0x08017370,
                 0x080164D0,0x08016CCE,0x0803101A,0x08031E84,0x08031FCE,
                 0x08025D2E,0x08025E6E,0x08025EF0,0x08025F66,
                 0x0803362A,0x08033664]
candidate_windows={}
for a in candidate_addrs:
    if base<=a<base+len(rom)-4:
        seq=[]
        for ins in md.disasm(rom[a-base:min(len(rom),a-base+0x100)],a):
            seq.append({"address":f"0x{ins.address:08X}","mnemonic":ins.mnemonic,"operands":ins.op_str})
            if ins.mnemonic=="bx" and ins.op_str=="lr": break
            if ins.mnemonic=="pop" and "pc" in ins.op_str: break
        candidate_windows[f"0x{a:08X}"]=seq

result={
 "status":"KEYSTATE_DESCRIPTOR_CONSUMERS_MAPPED_MOVEMENT_OWNERSHIP_NOT_YET_PROVEN",
 "baseline_sha256":expected,"descriptor_tables":descriptor_values,
 "descriptor_load_sites":loads,"consumer_sites_with_keymask_reads":consumers,
 "candidate_windows":candidate_windows,
 "interpretation":[
  "Each descriptor table listed here begins with a pointer to g_KeyState (0x03003300) in the pinned disassembly's RAM ledger/raw data.",
  "A consumer is reported only when baseline instruction decoding follows a descriptor pointer load, dereferences its first word to 0x03003300, and then reads a halfword field from that state.",
  "Field +2 is previous held keys, +4 newly pressed keys, +6 released keys. These accesses help distinguish continuous movement from edge-triggered menu/action input.",
  "This static pass does not yet prove that any one consumer is the active map player's movement controller; that needs the scene call chain and object-global link."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"INPUT_CONSUMERS_V25.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Input consumers V25","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Descriptor literal load sites: "+str(len(loads)),
"- Consumers with proven key-state halfword reads: "+str(len(consumers)),
"","## Descriptor tables"]
for k,v in descriptor_values.items(): lines.append("- "+k+": "+", ".join(v))
lines += ["","## Descriptor load sites"]
for x in loads: lines.append("- "+x["instruction"]+" loads descriptor "+x["descriptor"]+" into "+x["dest"])
lines += ["","## Proven key-state consumers"]
for c in consumers:
    lines.append("### "+c["site"]["instruction"]+" / "+c["site"]["descriptor"])
    for r in c["key_state_reads"]: lines.append("- "+r["instruction"]+": +"+str(r["field_offset"])+" "+r["meaning"])
    lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in c["instructions"][:32]]
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"INPUT_CONSUMERS_V25.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
