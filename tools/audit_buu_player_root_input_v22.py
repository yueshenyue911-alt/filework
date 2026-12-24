#!/usr/bin/env python3
"""Trace player-root literal xrefs and synthesized GBA KEYINPUT addresses."""
from pathlib import Path
import csv,hashlib,json,re,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_LDR,ARM_INS_LDRB,ARM_INS_LDRH,ARM_INS_BL,ARM_INS_BLX,ARM_OP_MEM,ARM_OP_REG,ARM_OP_IMM

rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000
code_end=0x0806D4E0
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u16(a): return struct.unpack_from("<H",rom,a-base)[0]
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

# Function boundaries are used only to label nearby code; the raw xref addresses remain authoritative.
bounds=[]
p=source_root/"tools/research/FUNCTION_BOUNDS.csv"
if p.exists():
    for row in csv.DictReader(p.open(encoding="utf-8",errors="replace")):
        try:
            a=int(row["address"],16)
            if row["kind"] in ("start","unreferenced") and base<=a<code_end:
                bounds.append(a)
        except Exception: pass
bounds=sorted(set(bounds))
def owner(a):
    prev=[x for x in bounds if x<=a]
    return f"0x{prev[-1]:08X}" if prev else None

# Decode at every halfword alignment in the tracked code image and inspect PC-relative LDR literals.
literal_refs=[]
for off in range(0,code_end-base-2,2):
    addr=base+off
    ins=next(md.disasm(rom[off:off+4],addr,count=1),None)
    if not ins or ins.id!=ARM_INS_LDR or len(ins.operands)<2:
        continue
    mem=ins.operands[1]
    if mem.type!=ARM_OP_MEM or ins.reg_name(mem.mem.base)!="pc":
        continue
    lit=((addr+4)&~3)+mem.mem.disp
    if lit<base or lit+4>base+len(rom): continue
    value=u32(lit)
    if value in (0x03001C34,0x04000130,0x04000100,0x04000000):
        literal_refs.append({"instruction":f"0x{addr:08X}","owner_start":owner(addr),
            "literal":f"0x{lit:08X}","value":f"0x{value:08X}",
            "dest":ins.reg_name(ins.operands[0].reg) if ins.operands[0].type==ARM_OP_REG else None})

# Symbolically track common Thumb constant-building patterns and look for a halfword/byte/word load at KEYINPUT.
synth_hits=[]
candidate_functions=[]
for start in bounds:
    # Each candidate begins at a proven upstream start; bound scan to next start or 0x300 bytes.
    nexts=[x for x in bounds if x>start]
    end=min(nexts[0] if nexts else start+0x300,start+0x300,code_end)
    regs={}
    for ins in md.disasm(rom[start-base:end-base],start):
        ops=ins.operands
        m=ins.mnemonic
        def rn(op): return ins.reg_name(op.reg) if op.type==ARM_OP_REG else None
        def imm(op): return op.imm if op.type==ARM_OP_IMM else None
        # Memory access using a register with a known absolute base.
        if m in ("ldr","ldrh","ldrb","ldrsb","ldrsh") and len(ops)>=2 and ops[1].type==ARM_OP_MEM:
            mem=ops[1].mem
            br=ins.reg_name(mem.base) if mem.base else None
            if br in regs and isinstance(regs[br],int) and regs[br]+mem.disp==0x04000130:
                synth_hits.append({"function_start":f"0x{start:08X}",
                    "instruction":f"0x{ins.address:08X}","mnemonic":m,"operands":ins.op_str,
                    "base_register":br,"base_value":f"0x{regs[br]:08X}",
                    "displacement":mem.disp,"register_constants":dict(regs)})
            # Clear destination unless this is an immediate literal load handled below.
            if ops[0].type==ARM_OP_REG:
                regs[rn(ops[0])]=None
        # PC-relative literal load.
        if m=="ldr" and len(ops)>=2 and ops[1].type==ARM_OP_MEM and ins.reg_name(ops[1].mem.base)=="pc" and ops[0].type==ARM_OP_REG:
            lit=((ins.address+4)&~3)+ops[1].mem.disp
            val=u32(lit) if base<=lit<base+len(rom)-3 else None
            regs[rn(ops[0])]=val
            continue
        # Immediate/register moves.
        if m in ("mov","movs") and len(ops)>=2 and ops[0].type==ARM_OP_REG:
            regs[rn(ops[0])]=imm(ops[1]) if ops[1].type==ARM_OP_IMM else (regs.get(rn(ops[1])) if ops[1].type==ARM_OP_REG else None)
            continue
        if m in ("adds","add") and len(ops)>=2 and ops[0].type==ARM_OP_REG:
            dst=rn(ops[0])
            if len(ops)==3 and ops[1].type==ARM_OP_REG and ops[2].type==ARM_OP_IMM:
                v=regs.get(rn(ops[1])); regs[dst]=(v+imm(ops[2]))&0xFFFFFFFF if isinstance(v,int) else None
            elif len(ops)==2 and ops[1].type==ARM_OP_IMM:
                v=regs.get(dst); regs[dst]=(v+imm(ops[1]))&0xFFFFFFFF if isinstance(v,int) else None
            elif len(ops)==2 and ops[1].type==ARM_OP_REG:
                v,w=regs.get(dst),regs.get(rn(ops[1])); regs[dst]=(v+w)&0xFFFFFFFF if isinstance(v,int) and isinstance(w,int) else None
            else: regs[dst]=None
            continue
        if m in ("lsls","lsl") and len(ops)>=3 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_REG and ops[2].type==ARM_OP_IMM:
            v=regs.get(rn(ops[1])); regs[rn(ops[0])]=(v<<imm(ops[2]))&0xFFFFFFFF if isinstance(v,int) else None
            continue
        if m in ("orr","orrs","subs","sub","eors","ands","muls","mul"):
            if ops and ops[0].type==ARM_OP_REG: regs[rn(ops[0])]=None
        if ins.id in (ARM_INS_BL,ARM_INS_BLX):
            for r in ("r0","r1","r2","r3","r12","lr"): regs[r]=None

# Decode contextual instruction windows for every global-root literal xref.
contexts=[]
for ref in literal_refs:
    if ref["value"]!="0x03001C34": continue
    a=int(ref["instruction"],16)
    start=int(ref["owner_start"],16) if ref["owner_start"] else a
    seq=[]
    for ins in md.disasm(rom[a-base:min(len(rom),a-base+0x90)],a):
        seq.append({"address":f"0x{ins.address:08X}","mnemonic":ins.mnemonic,"operands":ins.op_str})
        if len(seq)>=36: break
    contexts.append({"xref":ref,"instructions":seq})

result={
 "status":"PLAYER_ROOT_CODE_XREFS_MAPPED_INPUT_ADDRESS_SYNTHESIS_SCANNED",
 "baseline_sha256":expected,"global_root":"0x03001C34",
 "literal_reference_count":len(literal_refs),
 "global_root_references":[x for x in literal_refs if x["value"]=="0x03001C34"],
 "io_base_literal_references":[x for x in literal_refs if x["value"] in ("0x04000100","0x04000000")],
 "direct_keyinput_literal_references":[x for x in literal_refs if x["value"]=="0x04000130"],
 "synthesized_keyinput_loads":synth_hits,
 "global_root_contexts":contexts,
 "interpretation":[
  "Each global-root reference is a PC-relative literal load located by decoding the exact baseline ROM. Nearby instructions are included to classify its use.",
  "The synthesized-input scan tracks common Thumb literal loads, MOV/MOVS, ADD/ADDS and LSL/LSLS patterns within upstream function starts. It is a static heuristic, not proof that every indirect or library-based input path has been found.",
  "No ROM bytes were modified."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"PLAYER_ROOT_INPUT_V22.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Player root and input V22 audit","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Global-root PC-relative references: "+str(len(result["global_root_references"])),
"- Direct KEYINPUT literal references: "+str(len(result["direct_keyinput_literal_references"])),
"- Synthesized KEYINPUT load candidates: "+str(len(synth_hits)),
"","## Global-root references"]
for x in result["global_root_references"]:
    lines.append("- "+x["instruction"]+" (literal "+x["literal"]+", owner "+str(x["owner_start"])+")")
lines += ["","## Global-root instruction contexts"]
for c in contexts:
    lines.append("### "+c["xref"]["instruction"]+" / "+str(c["xref"]["owner_start"]))
    lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in c["instructions"][:24]]
lines += ["","## I/O base references"]
lines += ["- "+x["instruction"]+" → "+x["value"]+" (owner "+str(x["owner_start"])+")" for x in result["io_base_literal_references"]]
lines += ["","## Synthesized KEYINPUT candidates"]
if synth_hits:
    for x in synth_hits: lines.append("- "+x["function_start"]+" / "+x["instruction"]+": "+x["mnemonic"]+" "+x["operands"])
else: lines.append("- None found with the tracked common constant-building patterns.")
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
(out/"PLAYER_ROOT_INPUT_V22.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
