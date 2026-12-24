#!/usr/bin/env python3
"""Decode the 12-entry controller/state class table from the pinned baseline."""
from pathlib import Path
import hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_BL,ARM_INS_BLX,ARM_INS_LDR,ARM_OP_MEM,ARM_OP_REG
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True
table=0x08049504
methods=[]
for i in range(12):
    raw=u32(table+4*i); signed=raw if raw<0x80000000 else raw-0x100000000
    target=(table+signed)&0xFFFFFFFE
    seq=[]
    for ins in md.disasm(rom[target-base:min(len(rom),target-base+0x180)],target):
        row={"address":f"0x{ins.address:08X}","bytes":ins.bytes.hex(),
             "mnemonic":ins.mnemonic,"operands":ins.op_str}
        if ins.id in (ARM_INS_BL,ARM_INS_BLX) and ins.operands and ins.operands[-1].type==2:
            row["call_target"]=f"0x{ins.operands[-1].imm & 0xFFFFFFFF:08X}"
        seq.append(row)
        if ins.mnemonic=="bx" and ins.op_str=="lr": break
        if ins.mnemonic=="pop" and "pc" in ins.op_str: break
    methods.append({"slot":i,"offset":f"0x{i*4:02X}","raw":f"0x{raw:08X}",
                    "target":f"0x{target:08X}","instructions":seq})
# Search code for PC-relative loads of the known GBA keypad register or nearby I/O base.
io_refs=[]
for off in range(0,0x80000-4,2):
    addr=base+off
    ins=next(md.disasm(rom[off:off+4],addr,count=1),None)
    if not ins or ins.id!=ARM_INS_LDR or len(ins.operands)<2 or ins.operands[1].type!=ARM_OP_MEM or ins.operands[1].mem.base!=15:
        continue
    lit=((addr+4)&~3)+ins.operands[1].mem.disp
    if base<=lit<base+len(rom)-3:
        val=u32(lit)
        if 0x04000000<=val<0x04000400:
            io_refs.append({"instruction":f"0x{addr:08X}","literal":f"0x{lit:08X}",
                            "value":f"0x{val:08X}","keyinput":val==0x04000130})
# Find constructor and all known class-table literal refs.
constructor=source_root/"asm/sub_0800273A.s"
constructor_text=constructor.read_text(encoding="utf-8",errors="replace") if constructor.exists() else ""
result={
 "status":"CONTROLLER_CLASS_TABLE_DECODED_INPUT_ROUTINE_NOT_YET_PROVEN",
 "baseline_sha256":expected,"controller_class_table":f"0x{table:08X}",
 "method_count":12,"methods":methods,
 "io_literal_references":io_refs,
 "keyinput_literal_found":any(x["keyinput"] for x in io_refs),
 "constructor_source_present":bool(constructor_text),
 "constructor_context":[x.strip() for x in constructor_text.splitlines() if "Object_Construct8" in x or "08049504" in x or "BL" in x][:80],
 "interpretation":[
  "The 12-entry table at 0x08049504 is decoded directly from the pinned baseline ROM. Its constructor callsite is in the scene setup path at 0x0800273A/0x0800278A.",
  "A method is considered an input candidate only if its body or callees establish key-state reads or dispatch; a class-table label alone does not prove that it is the hardware input controller.",
  "No ROM bytes were modified."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"CONTROLLER_VTABLE_V23.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Controller/state vtable V23","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Table: 0x08049504",
"- Methods: 12",
"- Direct KEYINPUT literal found in scanned code: "+str(result["keyinput_literal_found"]),
"","## Constructor source clues"]+["- "+x for x in result["constructor_context"]]
lines += ["","## Virtual methods"]
for m in methods:
    lines.append("### Slot "+str(m["slot"])+" "+m["target"])
    calls=[x["call_target"] for x in m["instructions"] if "call_target" in x]
    lines.append("- Calls: "+(", ".join(calls) if calls else "none identified"))
    lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in m["instructions"][:32]]
lines += ["","## GBA I/O literal references"]
lines += ["- "+x["instruction"]+" → "+x["value"] for x in io_refs]
if not io_refs: lines.append("- None found.")
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"CONTROLLER_VTABLE_V23.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
