#!/usr/bin/env python3
"""Cross-correlate the active player's global object with key-state descriptor users."""
from pathlib import Path
import bisect,csv,hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_LDR,ARM_INS_LDRH,ARM_INS_STR,ARM_INS_STRH,ARM_INS_BL,ARM_INS_BLX,ARM_OP_MEM,ARM_OP_REG,ARM_OP_IMM
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000; code_end=0x0806D4E0
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

# Map each code address to the nearest upstream function start/unreferenced entry.
bounds=[]
fb=source_root/"tools/research/FUNCTION_BOUNDS.csv"
if fb.exists():
    with fb.open(encoding="utf-8",errors="replace") as f:
        for row in csv.DictReader(f):
            try:
                a=int(row["address"],16)
                if base<=a<code_end and row["kind"] in ("start","unreferenced"):
                    bounds.append(a)
            except Exception: pass
bounds=sorted(set(bounds))
def owner(a):
    i=bisect.bisect_right(bounds,a)-1
    return bounds[i] if i>=0 else None
names={}
idx=source_root/"tools/lint/ASM_INDEX.csv"
if idx.exists():
    with idx.open(encoding="utf-8",errors="replace") as f:
        for row in csv.reader(f):
            if len(row)>=4:
                try: names[int(row[0],16)]={"kind":row[1],"symbol":row[2],"file":row[3]}
                except Exception: pass

# The player object is reached through 0x03001C34. Key-state descriptors point to 0x03003300.
desc_offsets={0x087B5B80:8,0x086B801C:0,0x086B8284:0,0x086B82DC:0,0x086B87FC:0,
              0x087591B8:0,0x0875930C:0,0x08732360:0,0x08732374:0,0x087325F8:0}
desc_addrs=[a for a,o in desc_offsets.items() if base<=a+o<base+len(rom)-4 and u32(a+o)==0x03003300]
targets={0x03001C34:"player_root_slot"}
targets.update({a:"key_descriptor" for a in desc_addrs})
refs=[]
for off in range(0,code_end-base-4,2):
    addr=base+off
    ins=next(md.disasm(rom[off:off+4],addr,count=1),None)
    if not ins or ins.id!=ARM_INS_LDR or len(ins.operands)<2 or ins.operands[1].type!=ARM_OP_MEM or ins.reg_name(ins.operands[1].mem.base)!="pc":
        continue
    lit=((addr+4)&~3)+ins.operands[1].mem.disp
    if base<=lit<base+len(rom)-3:
        val=u32(lit)
        if val in targets:
            refs.append({"instruction":addr,"value":val,"owner":owner(addr),
                         "dest":ins.reg_name(ins.operands[0].reg),"literal":lit})
root_owners=sorted({x["owner"] for x in refs if x["value"]==0x03001C34 and x["owner"]})
key_owners=sorted({x["owner"] for x in refs if x["value"]!=0x03001C34 and x["owner"]})
intersection=sorted(set(root_owners)&set(key_owners))

# Decode function windows and record key-state reads, player-position/command accesses, and direct calls.
def function_end(start):
    i=bisect.bisect_right(bounds,start)
    return min(bounds[i] if i<len(bounds) else start+0x400,start+0x400,code_end)
def analyze_function(start):
    end=function_end(start)
    seq=[]; key_reads=[]; player_offsets=[]; calls=[]
    regs={}
    for ins in md.disasm(rom[start-base:end-base],start):
        ops=ins.operands; m=ins.mnemonic
        row={"address":f"0x{ins.address:08X}","mnemonic":m,"operands":ins.op_str}
        if ins.id in (ARM_INS_BL,ARM_INS_BLX) and ops and ops[-1].type==ARM_OP_IMM:
            row["call_target"]=f"0x{ops[-1].imm & 0xFFFFFFFF:08X}"
            calls.append(row["call_target"])
        seq.append(row)
        def rn(op): return ins.reg_name(op.reg) if op.type==ARM_OP_REG else None
        # Track the global-root slot, actor pointer, key descriptor, and key-state pointer.
        if m=="ldr" and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM:
            dst=rn(ops[0]); mem=ops[1].mem; br=ins.reg_name(mem.base) if mem.base else None
            if br=="pc":
                lit=((ins.address+4)&~3)+mem.disp
                val=u32(lit) if base<=lit<base+len(rom)-3 else None
                if val==0x03001C34: regs[dst]="root_slot"
                elif val in desc_addrs: regs[dst]=("descriptor",val)
                else: regs[dst]=None
            else:
                bv=regs.get(br)
                if bv=="root_slot" and mem.disp==0: regs[dst]="player_object"
                elif isinstance(bv,tuple) and bv[0]=="descriptor" and mem.disp==desc_offsets[bv[1]]:
                    regs[dst]="key_state"
                else: regs[dst]=None
            continue
        if m in ("ldrh","ldrb","ldr","strh","strb","str") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM:
            dst=rn(ops[0]); mem=ops[1].mem; br=ins.reg_name(mem.base) if mem.base else None
            bv=regs.get(br)
            if bv=="key_state" and m=="ldrh":
                key_reads.append({"address":f"0x{ins.address:08X}","offset":mem.disp,
                                  "meaning":{2:"held",4:"newly_pressed",6:"released"}.get(mem.disp,"other")})
            if bv=="player_object":
                player_offsets.append({"address":f"0x{ins.address:08X}","op":m,"offset":mem.disp})
            if m in ("ldr","ldrh","ldrb"): regs[dst]=None
            continue
        if m in ("mov","movs") and len(ops)>=2 and ops[0].type==ARM_OP_REG:
            regs[rn(ops[0])]=regs.get(rn(ops[1])) if ops[1].type==ARM_OP_REG else None
        elif m in ("adds","add","subs","sub","lsls","lsl","ands","orrs","eors"):
            if ops and ops[0].type==ARM_OP_REG: regs[rn(ops[0])]=None
        if ins.id in (ARM_INS_BL,ARM_INS_BLX):
            for r in ("r0","r1","r2","r3","r12","lr"): regs[r]=None
    return {"start":f"0x{start:08X}","symbol":names.get(start,{}),
            "key_state_reads":key_reads,"player_object_accesses":player_offsets,
            "calls":calls,"instructions":seq[:80]}

candidate_starts=sorted(set(root_owners)|set(key_owners))
function_reports=[analyze_function(x) for x in candidate_starts]
# The 0x0803101A method is known from the class table to be a BG scroll class member, not the player object.
class_csv=source_root/"tools/research/CLASS_TABLES.csv"
bg_row=[]
if class_csv.exists():
    bg_row=[x.strip() for x in class_csv.read_text(encoding="utf-8",errors="replace").splitlines()
            if x.startswith("0x0804ABD8,10,") or x.startswith("0x0804ABD8,") and "0803101A" in x]
result={
 "status":"PLAYER_ROOT_AND_INPUT_REFERENCE_FUNCTIONS_CROSS_MAPPED",
 "baseline_sha256":expected,"player_root_slot":"0x03001C34","key_state":"0x03003300",
 "descriptor_tables":{f"0x{a:08X}":{"key_state_offset":f"+0x{o:X}","words":[f"0x{u32(a+i*4):08X}" for i in range(4)]} for a,o in desc_offsets.items() if a in desc_addrs},
 "player_root_reference_count":sum(1 for x in refs if x["value"]==0x03001C34),
 "key_descriptor_reference_count":sum(1 for x in refs if x["value"]!=0x03001C34),
 "player_root_owner_functions":[f"0x{x:08X}" for x in root_owners],
 "key_descriptor_owner_functions":[f"0x{x:08X}" for x in key_owners],
 "same_function_intersection":[f"0x{x:08X}" for x in intersection],
 "function_reports":function_reports,
 "bg_scroll_class_evidence":bg_row,
 "interpretation":[
  "The scan maps PC-relative literal loads to the player-object pointer slot and to descriptor tables that point at g_KeyState. It then compares the owning function sets.",
  "A same-function intersection is stronger evidence of a direct input-to-player link; no intersection means the link may cross an indirect callback or a manager object and needs further tracing.",
  "The routine at 0x0803101A is not accepted as player movement: class-table evidence assigns its containing method to the background-scroll class table 0x0804ABD8.",
  "No ROM bytes were modified."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"PLAYER_INPUT_ACTOR_BRIDGE_V26.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Player input/actor bridge V26","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Player root references: "+str(result["player_root_reference_count"]),
"- Key descriptor references: "+str(result["key_descriptor_reference_count"]),
"- Same-function intersections: "+str(len(intersection)),
"","## Descriptor tables"]
for a,o in desc_offsets.items():
    if a in desc_addrs: lines.append(f"- 0x{a:08X}, key-state pointer at +0x{o:X}")
lines += ["","## Functions using both paths"]
lines += ["- 0x"+f"{x:08X}" for x in intersection] if intersection else ["- None found in the direct literal-reference intersection."]
lines += ["","## Candidate functions"]
for f in function_reports:
    lines.append("### "+f["start"]+" "+str(f["symbol"].get("symbol","")))
    if f["key_state_reads"]: lines += ["- key state "+str(x) for x in f["key_state_reads"]]
    if f["player_object_accesses"]: lines += ["- player object "+str(x) for x in f["player_object_accesses"]]
    lines.append("- calls: "+", ".join(f["calls"][:30]))
lines += ["","## Excluded false lead"]+["- "+x for x in bg_row]
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"PLAYER_INPUT_ACTOR_BRIDGE_V26.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
