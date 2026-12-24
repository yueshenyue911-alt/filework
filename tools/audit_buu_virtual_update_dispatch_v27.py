#!/usr/bin/env python3
"""Locate Thumb virtual-call sites for vtable slot 3 and correlate them to class tables."""
from pathlib import Path
import bisect,csv,hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_LDR,ARM_INS_BLX,ARM_INS_MOV,ARM_INS_ADDS,ARM_INS_ADD,ARM_OP_MEM,ARM_OP_REG,ARM_OP_IMM
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000; code_end=0x0806D4E0
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

# Load the known class tables that expose slot 3 at byte offset 0x0C.
class_csv=source_root/"tools/research/CLASS_TABLES.csv"
class_tables={}
if class_csv.exists():
    with class_csv.open(encoding="utf-8",errors="replace") as f:
        for row in csv.reader(f):
            if len(row)>=5 and row[0].startswith("0x") and row[1]=="3" and row[2]=="0x0C":
                try:
                    table=int(row[0],16); method=int(row[3],16)
                    class_tables[table]={"slot3_method":f"0x{method:08X}","symbol":row[4]}
                except Exception: pass

# Function boundaries and names.
bounds=[]; names={}
fb=source_root/"tools/research/FUNCTION_BOUNDS.csv"
if fb.exists():
    with fb.open(encoding="utf-8",errors="replace") as f:
        for row in csv.DictReader(f):
            try:
                a=int(row["address"],16)
                if base<=a<code_end and row["kind"] in ("start","unreferenced"): bounds.append(a)
            except Exception: pass
idx=source_root/"tools/lint/ASM_INDEX.csv"
if idx.exists():
    with idx.open(encoding="utf-8",errors="replace") as f:
        for row in csv.reader(f):
            if len(row)>=4:
                try: names[int(row[0],16)]={"symbol":row[2],"file":row[3]}
                except Exception: pass
bounds=sorted(set(bounds))
def owner(a):
    i=bisect.bisect_right(bounds,a)-1
    return bounds[i] if i>=0 else None

# Resolve Thumb PC-relative literal loads.
def literal_value(ins):
    if ins.id!=ARM_INS_LDR or len(ins.operands)<2 or ins.operands[1].type!=ARM_OP_MEM:
        return None
    mem=ins.operands[1].mem
    if not mem.base or ins.reg_name(mem.base)!="pc": return None
    lit=((ins.address+4)&~3)+mem.disp
    if base<=lit<base+len(rom)-3: return u32(lit)
    return None

sites=[]
# Disassemble each known code segment and track vtable->slot3->BLX register dataflow.
for i,start in enumerate(bounds):
    end=bounds[i+1] if i+1<len(bounds) else min(code_end,start+0x300)
    if end<=start or end-start>0x800: end=min(code_end,start+0x300)
    regs={}; recent=[]; seq=[]
    for ins in md.disasm(rom[start-base:end-base],start):
        ops=ins.operands; m=ins.mnemonic
        def rn(op): return ins.reg_name(op.reg) if op.type==ARM_OP_REG else None
        # Track values in registers: ("obj", reg), ("vtable", obj-reg), ("slot3", obj-reg).
        if m=="ldr" and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM:
            dst=rn(ops[0]); mem=ops[1].mem; br=ins.reg_name(mem.base) if mem.base else None
            if br=="pc":
                val=literal_value(ins)
                regs[dst]=("class_table",val) if val in class_tables else ("literal",val)
            else:
                bv=regs.get(br)
                if mem.disp==0 and (bv is None or isinstance(bv,tuple) and bv[0] in ("obj","arg")):
                    regs[dst]=("vtable",bv[1] if isinstance(bv,tuple) else br)
                elif mem.disp==0x0C and isinstance(bv,tuple) and bv[0]=="vtable":
                    regs[dst]=("slot3",bv[1])
                else: regs[dst]=None
        elif m in ("mov","adds","add") and len(ops)>=2 and ops[0].type==ARM_OP_REG:
            dst=rn(ops[0]); src=rn(ops[1]) if ops[1].type==ARM_OP_REG else None
            if src and regs.get(src) is not None: regs[dst]=regs[src]
            elif src: regs[dst]=("arg",src)
            else: regs[dst]=None
        elif ins.id==ARM_INS_BLX and ops and ops[0].type==ARM_OP_REG:
            reg=rn(ops[0]); value=regs.get(reg)
            if isinstance(value,tuple) and value[0]=="slot3":
                sites.append({"callsite":f"0x{ins.address:08X}","caller":f"0x{start:08X}",
                              "caller_symbol":names.get(start,{}),"target_kind":"vtable-slot-3",
                              "receiver_register_at_load":value[1],"call_register":reg,
                              "context":[{"address":f"0x{x.address:08X}","mnemonic":x.mnemonic,"operands":x.op_str} for x in recent[-8:]]})
            # Calls clobber caller-saved register provenance.
            for r in ("r0","r1","r2","r3","r12","lr"): regs[r]=None
        elif m in ("str","strh","strb") and ops and ops[0].type==ARM_OP_REG:
            pass
        recent.append(ins)
        if len(recent)>10: recent.pop(0)

# Static xrefs to class-table addresses: these identify code which installs/uses the known vtables.
table_xrefs={}
for table in class_tables:
    needle=struct.pack("<I",table); hits=[]; p=0
    while True:
        p=rom.find(needle,p)
        if p<0: break
        hits.append(f"0x{base+p:08X}"); p+=1
    table_xrefs[f"0x{table:08X}"]=hits[:250]

result={
 "status":"VIRTUAL_SLOT3_DISPATCH_SITES_SCANNED",
 "baseline_sha256":expected,
 "class_tables_slot3":{f"0x{k:08X}":v for k,v in class_tables.items()},
 "class_table_xrefs":table_xrefs,
 "slot3_virtual_callsites":sites,
 "interpretation":[
  "The class-table inventory shows 12 tables whose slot 3 (byte offset +0x0C) points to 0x0801003A. This is a shared object-update method, not uniquely a player controller.",
  "This scan searches function-bounded Thumb code for the pattern object->[vtable], vtable[+0x0C], BLX method-register. Each match includes its caller and nearby instructions.",
  "The player actor class table 0x0804E1B4 also uses slot 3 = 0x0801003A, but that alone does not establish movement input handling. The callsite and caller's scene/object context are required.",
  "No ROM bytes were modified."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"VIRTUAL_UPDATE_DISPATCH_V27.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Virtual update dispatch V27","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Class tables with slot 3: "+str(len(class_tables)),
"- Slot-3 virtual callsites decoded: "+str(len(sites)),
"","## Class tables and slot-3 methods"]
for k,v in result["class_tables_slot3"].items(): lines.append("- "+k+" → "+v["slot3_method"]+" ("+v["symbol"]+")")
lines += ["","## Virtual slot-3 callsites"]
for x in sites:
    lines.append("### "+x["callsite"]+" caller "+x["caller"]+" "+x["caller_symbol"].get("symbol",""))
    lines += ["- "+z["address"]+": "+z["mnemonic"]+" "+z["operands"] for z in x["context"]]
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"VIRTUAL_UPDATE_DISPATCH_V27.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
