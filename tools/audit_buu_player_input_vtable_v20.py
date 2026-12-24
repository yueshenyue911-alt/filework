#!/usr/bin/env python3
"""Baseline-only audit of player-object virtual methods and GBA input-register xrefs."""
from pathlib import Path
import hashlib, json, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH, ARM_OP_MEM

rom_path, source_root, out = map(Path, sys.argv[1:4])
rom=rom_path.read_bytes()
sha=hashlib.sha256(rom).hexdigest()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
BASE=0x08000000
if sha!=expected or len(rom)!=9437184:
    raise SystemExit(f"Wrong baseline: size={len(rom)} sha256={sha}")
def u16(a): return struct.unpack_from("<H",rom,a-BASE)[0]
def u32(a): return struct.unpack_from("<I",rom,a-BASE)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True
table=0x0804E1B4
methods=[]
for i in range(36):
    raw=u32(table+i*4)
    signed=raw if raw<0x80000000 else raw-0x100000000
    target=(table+signed)&0xFFFFFFFE
    ins=[]
    # Decode from the exact entry address; stop at a return when one is found.
    for x in md.disasm(rom[target-BASE:min(len(rom),target-BASE+0x100)],target):
        ins.append({"address":f"0x{x.address:08X}","bytes":x.bytes.hex(),
                    "mnemonic":x.mnemonic,"operands":x.op_str})
        if x.mnemonic=="bx" and x.op_str=="lr": break
        if x.mnemonic=="pop" and "pc" in x.op_str: break
    methods.append({"slot":i,"raw":f"0x{raw:08X}","target":f"0x{target:08X}",
                    "first_halfword":f"0x{u16(target):04X}","disassembly":ins})

# Find literal loads which resolve into the GBA I/O page, especially KEYINPUT.
io_literal_refs=[]
for off in range(0,min(len(rom),0x80000)-4,2):
    x=next(md.disasm(rom[off:off+4],BASE+off,count=1),None)
    if not x or x.id not in (ARM_INS_LDR,ARM_INS_LDRB,ARM_INS_LDRH) or len(x.operands)<2:
        continue
    m=x.operands[1]
    if m.type!=ARM_OP_MEM or m.mem.base!=15:
        continue
    literal=((x.address+4)&~3)+m.mem.disp
    pos=literal-BASE
    if pos<0 or pos+4>len(rom): continue
    value=u32(literal)
    if 0x04000000<=value<0x04000400:
        io_literal_refs.append({"instruction":f"0x{x.address:08X}",
          "mnemonic":x.mnemonic,"operands":x.op_str,
          "literal_address":f"0x{literal:08X}","value":f"0x{value:08X}",
          "is_KEYINPUT":value==0x04000130})
# Search all aligned ROM words for direct IO constants, including non-PC-relative constructions.
io_words=[]
for off in range(0,len(rom)-3,4):
    v=struct.unpack_from("<I",rom,off)[0]
    if 0x04000000<=v<0x04000400:
        io_words.append({"rom_address":f"0x{BASE+off:08X}","value":f"0x{v:08X}",
                         "is_KEYINPUT":v==0x04000130})
# Retain a few exact source excerpts that name the object methods.
class_csv=source_root/"tools/research/CLASS_TABLES.csv"
class_rows=[]
if class_csv.exists():
    for line in class_csv.read_text(encoding="utf-8",errors="replace").splitlines():
        if line.startswith("0x0804E1B4,"):
            class_rows.append(line)
# Confirm object root and key vtable slots from baseline bytes.
checks={
 "baseline_sha256":sha==expected,
 "global_object_slot_literal":u32(0x08010B6C)==0x03001C34,
 "player_class_table_literal":u32(0x08010580)==table,
 "vtable_slot0_destructor_target":methods[0]["target"]=="0x08052DB0",
 "vtable_slot3_world_update_candidate":methods[3]["target"]=="0x0801003A",
 "vtable_slot23_battle_damage_spawn_candidate":methods[23]["target"]=="0x08010BF2",
}
result={
 "status":"PLAYER_VTABLE_DECODED_INPUT_PATH_UNRESOLVED",
 "baseline_sha256":sha,"class_table":f"0x{table:08X}",
 "global_object_pointer":"0x03001C34",
 "checks":checks,"methods":methods,
 "io_literal_references":io_literal_refs,"io_constant_words":io_words,
 "keyinput_literal_found":any(x["is_KEYINPUT"] for x in io_literal_refs) or any(x["is_KEYINPUT"] for x in io_words),
 "class_table_source_rows":class_rows,
 "interpretation":[
  "The class table is decoded from the sixth-perfect ROM bytes, not copied from the upstream disassembly.",
  "Slot 0 resolves to 0x08052DB0 and is the class's teardown/destructor candidate; slot 3 resolves to 0x0801003A and is the leading world-update/collision candidate.",
  "Slot 23 resolves to 0x08010BF2, whose previously audited body invokes Battle_SpawnDamageObject; this is a battle-interaction path, not proof of battle scene handoff.",
  "The direct literal scan reports only explicit PC-relative references to the GBA I/O page. Absence of 0x04000130 does not prove there is no input path; the address may be synthesized or delegated to a runtime library.",
  "No input polling function has been assigned by name in this audit."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"PLAYER_INPUT_VTABLE_V20.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Player vtable and input V20 audit","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+sha,
"- Object global pointer: 0x03001C34",
"- Class table: 0x0804E1B4",
"- Direct KEYINPUT literal found: "+str(result["keyinput_literal_found"]),
"","## Checks"]
lines += ["- ["+("PASS" if v else "FAIL")+"] "+k for k,v in checks.items()]
lines += ["","## Relevant virtual methods"]
for idx in [0,2,3,4,5,6,9,10,11,12,13,22,23,24,31]:
    m=methods[idx]
    lines.append("### Slot "+str(idx)+" → "+m["target"])
    lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in m["disassembly"][:24]]
lines += ["","## GBA I/O literal references"]
lines += ["- "+x["instruction"]+" "+x["mnemonic"]+" "+x["operands"]+" → "+x["value"] for x in io_literal_refs]
if not io_literal_refs: lines.append("- No PC-relative literal loads into 0x04000000–0x040003FF were found in the scanned code window.")
lines += ["","## Aligned I/O constant words"]
lines += ["- "+x["rom_address"]+" → "+x["value"] for x in io_words[:200]]
if not io_words: lines.append("- No aligned ROM words in the GBA I/O page were found.")
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"PLAYER_INPUT_VTABLE_V20.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
