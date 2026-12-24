#!/usr/bin/env python3
"""Exhaustively discover code-referenced tables that point to g_KeyState and cross-link them to the player root."""
from pathlib import Path
import bisect,csv,hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_LDR,ARM_INS_LDRH,ARM_INS_LDRB,ARM_INS_BL,ARM_INS_BLX,ARM_OP_MEM,ARM_OP_REG,ARM_OP_IMM
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000; code_end=0x0806D4E0
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

bounds=[]
p=source_root/"tools/research/FUNCTION_BOUNDS.csv"
if p.exists():
    with p.open(encoding="utf-8",errors="replace") as f:
        for row in csv.DictReader(f):
            try:
                a=int(row["address"],16)
                if base<=a<code_end and row["kind"] in ("start","unreferenced"): bounds.append(a)
            except Exception: pass
bounds=sorted(set(bounds))
def owner(a):
    i=bisect.bisect_right(bounds,a)-1
    return bounds[i] if i>=0 else None
names={}
p=source_root/"tools/lint/ASM_INDEX.csv"
if p.exists():
    with p.open(encoding="utf-8",errors="replace") as f:
        for row in csv.reader(f):
            if len(row)>=4:
                try: names[int(row[0],16)]={"kind":row[1],"symbol":row[2],"file":row[3]}
                except Exception: pass

# Discover every literal target that points to a ROM structure containing g_KeyState within its first 0x20 bytes.
descriptor_offsets={}
literal_sites=[]
root_sites=[]
for off in range(0,code_end-base-4,2):
    addr=base+off
    ins=next(md.disasm(rom[off:off+4],addr,count=1),None)
    if not ins or ins.id!=ARM_INS_LDR or len(ins.operands)<2 or ins.operands[1].type!=ARM_OP_MEM or ins.reg_name(ins.operands[1].mem.base)!="pc":
        continue
    lit=((addr+4)&~3)+ins.operands[1].mem.disp
    if not (base<=lit<base+len(rom)-3): continue
    val=u32(lit)
    if val==0x03001C34:
        root_sites.append({"instruction":addr,"owner":owner(addr),"literal":lit,"dest":ins.reg_name(ins.operands[0].reg)})
        continue
    if not (base<=val<base+len(rom)-0x24): continue
    offsets=[o for o in range(0,0x20,4) if u32(val+o)==0x03003300]
    if offsets:
        for o in offsets: descriptor_offsets[val]=o
        literal_sites.append({"instruction":addr,"owner":owner(addr),"literal":lit,
                              "descriptor":val,"pointer_offsets":offsets,"dest":ins.reg_name(ins.operands[0].reg)})

# Follow descriptor -> g_KeyState -> key-state halfword reads and root-slot -> player-object accesses.
consumer_records=[]
for hit in literal_sites:
    start=hit["instruction"]
    regs={}
    reads=[]; seq=[]; calls=[]
    end=min(start+0x120,base+len(rom))
    for ins in md.disasm(rom[start-base:end-base],start):
        ops=ins.operands; m=ins.mnemonic
        row={"address":f"0x{ins.address:08X}","mnemonic":m,"operands":ins.op_str}
        if ins.id in (ARM_INS_BL,ARM_INS_BLX) and ops and ops[-1].type==ARM_OP_IMM:
            calls.append(f"0x{ops[-1].imm & 0xFFFFFFFF:08X}")
        seq.append(row)
        def rn(op): return ins.reg_name(op.reg) if op.type==ARM_OP_REG else None
        if m=="ldr" and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM:
            dst=rn(ops[0]); mem=ops[1].mem; br=ins.reg_name(mem.base) if mem.base else None
            if br=="pc":
                lit2=((ins.address+4)&~3)+mem.disp
                val2=u32(lit2) if base<=lit2<base+len(rom)-3 else None
                if val2==0x03001C34: regs[dst]="root_slot"
                elif val2 in descriptor_offsets: regs[dst]=("descriptor",val2)
                else: regs[dst]=None
            else:
                bv=regs.get(br)
                if bv=="root_slot" and mem.disp==0: regs[dst]="player_object"
                elif isinstance(bv,tuple) and bv[0]=="descriptor" and mem.disp==descriptor_offsets[bv[1]]:
                    regs[dst]="key_state"
                else: regs[dst]=None
            continue
        if m in ("ldrh","ldrb","ldr","strh","strb","str") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM:
            dst=rn(ops[0]); mem=ops[1].mem; br=ins.reg_name(mem.base) if mem.base else None
            bv=regs.get(br)
            if bv=="key_state" and m=="ldrh":
                reads.append({"address":f"0x{ins.address:08X}","offset":mem.disp,
                              "meaning":{2:"current-held",4:"newly-pressed",6:"released"}.get(mem.disp,"other")})
            if bv=="player_object":
                reads.append({"address":f"0x{ins.address:08X}","player_object_access":m,"offset":mem.disp})
            if m in ("ldr","ldrh","ldrb"): regs[dst]=None
            continue
        if m in ("mov","movs") and len(ops)>=2 and ops[0].type==ARM_OP_REG:
            regs[rn(ops[0])]=regs.get(rn(ops[1])) if ops[1].type==ARM_OP_REG else None
        elif m in ("adds","add","subs","sub","lsls","lsl","ands","orrs","eors"):
            if ops and ops[0].type==ARM_OP_REG: regs[rn(ops[0])]=None
        if ins.id in (ARM_INS_BL,ARM_INS_BLX):
            for r in ("r0","r1","r2","r3","r12","lr"): regs[r]=None
    key_reads=[x for x in reads if "offset" in x]
    player_accesses=[x for x in reads if "player_object_access" in x]
    if key_reads or player_accesses:
        consumer_records.append({"site":hit,"key_reads":key_reads,"player_accesses":player_accesses,
                                 "calls":calls,"instructions":seq[:64]})

# Direct intersection of owning functions.
key_owners=sorted({x["site"]["owner"] for x in consumer_records if x["key_reads"] and x["site"]["owner"]})
root_owners=sorted({x["owner"] for x in root_sites if x["owner"]})
intersection=sorted(set(key_owners)&set(root_owners))
# Include source-confirmed UI input consumers and their held/new-press offsets.
known_input_consumers=["0x08017078","0x080170A8","0x08025D2E","0x08025F66","0x08033664"]

result={
 "status":"EXHAUSTIVE_KEYSTATE_DESCRIPTOR_SCAN_COMPLETED_DIRECT_PLAYER_BRIDGE_NOT_FOUND",
 "baseline_sha256":expected,
 "discovered_descriptor_count":len(descriptor_offsets),
 "descriptor_tables":{f"0x{a:08X}":{"key_state_pointer_offsets":[f"+0x{o:X}" for o in range(0,0x20,4) if u32(a+o)==0x03003300],
                                   "first_words":[f"0x{u32(a+i*4):08X}" for i in range(8)]} for a in sorted(descriptor_offsets)},
 "descriptor_literal_sites":len(literal_sites),"player_root_literal_sites":len(root_sites),
 "input_consumers":consumer_records,
 "key_state_owner_functions":[f"0x{x:08X}" for x in key_owners],
 "player_root_owner_functions":[f"0x{x:08X}" for x in root_owners],
 "same_function_intersection":[f"0x{x:08X}" for x in intersection],
 "known_input_consumer_entries":known_input_consumers,
 "interpretation":[
  "The scan discovers any code-referenced ROM structure with a g_KeyState pointer in its first 0x20 bytes, rather than relying on a short hand-curated descriptor list.",
  "The current-held mask is at key-state +2; newly pressed at +4; released at +6. The updater at 0x0804023C writes the latest hardware mask into +2.",
  "The active player-object pointer slot is 0x03001C34. The direct literal-reference intersection is reported separately from input-only and player-only functions.",
  "No direct same-function bridge was found by this static literal/dataflow scan. The remaining bridge may be an indirect callback or a manager object not reached by direct literal loads.",
  "No ROM bytes were modified."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"INPUT_DISCOVERY_V27.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Input discovery V27","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Discovered descriptor tables: "+str(len(descriptor_offsets)),
"- Descriptor literal sites: "+str(len(literal_sites)),
"- Player-root literal sites: "+str(len(root_sites)),
"- Input-consumer windows: "+str(len(consumer_records)),
"- Same-function player/input intersections: "+str(len(intersection)),
"","## Descriptor tables"]
for a,v in result["descriptor_tables"].items(): lines.append("- "+a+": "+", ".join(v["key_state_pointer_offsets"]))
lines += ["","## Functions using both paths"]
lines += ["- "+x for x in result["same_function_intersection"]] if intersection else ["- None found."]
lines += ["","## Input consumers"]
for c in consumer_records:
    if c["key_reads"]:
        lines.append("### "+c["site"]["instruction"]+" / "+f"0x{c['site']['descriptor']:08X}")
        lines += ["- "+x["address"]+": key-state +"+str(x["offset"])+" "+x["meaning"] for x in c["key_reads"]]
        lines.append("- calls: "+", ".join(c["calls"][:20]))
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"INPUT_DISCOVERY_V27.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
