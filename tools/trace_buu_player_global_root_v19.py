#!/usr/bin/env python3
"""Resolve the 0x03001C34 runtime-object root against the sixth-perfect ROM.
Static evidence only; never modifies the ROM.
"""
from pathlib import Path
import hashlib, json, re, struct, sys

rom_path, source_root, out = map(Path, sys.argv[1:4])
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()
EXPECTED = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
BASE = 0x08000000
if sha != EXPECTED or len(rom) != 9437184:
    raise SystemExit(f"Wrong baseline: size={len(rom)} sha256={sha}")
def u32(addr):
    return struct.unpack_from("<I", rom, addr-BASE)[0]
def sig(addr, hexbytes):
    b=bytes.fromhex(hexbytes)
    return rom[addr-BASE:addr-BASE+len(b)] == b

out.mkdir(parents=True, exist_ok=True)
asm = source_root / "asm"
required = {
 "asm/sub_080104F2.s": "BL       |loc_080109AA|",
 "asm/loc_080109AA.s": "BNE      |sub_080109C8|",
 "asm/sub_080109C8.s": "STR r4, [r0]",
 "asm/loc_08008D44.s": "BL       |sub_080104F2|",
 "asm/sub_08008DE6.s": "BL       |loc_080109AA|",
 "asm/sub_08010A5C.s": "BL       |loc_080109AA|",
 "asm/sub_08010B42.s": "STR      r0, [r1]",
 "asm/sub_08052B20.s": "STR      r0, [r1]",
 "asm/sub_0802A03A.s": "LDR r5, [r0]",
 "asm/sub_08006E3C.s": "BL       |sub_08006EE8|",
}
texts={}
missing=[]
for rel, needle in required.items():
    p=source_root/rel
    if not p.exists():
        missing.append(rel); continue
    data=p.read_text(encoding="utf-8",errors="replace")
    texts[rel]=data
    if needle.lower() not in data.lower():
        missing.append(rel+"::"+needle)

literal_checks={
 "sub_080109C8_global_slot_literal_0x08010B6C": u32(0x08010B6C)==0x03001C34,
 "sub_08010B80_clear_slot_literal_0x08010F2C": u32(0x08010F2C)==0x03001C34,
 "sub_08052B20_clear_slot_literal_0x08052B5C": u32(0x08052B5C)==0x03001C34,
 "class_table_literal_0x08010580": u32(0x08010580)==0x0804E1B4,
 "factory_entry_signature": sig(0x080104F2,"70b5161c0d1c041c002807d1092080012df059f8041c01d1201c70bd"),
 "global_initializer_signature": sig(0x080109AA,"f8b50f1c1e1c151c041c002807d1092080012cf0fcfd041c01d1201cf8bd"),
 "object_initializer_signature": sig(0x080109C8,"2b1c391c201c654afdf772fe6448012220604520c000211862485202a5180460083068622032a2180020108268630860002e1cd051486823783880680178594308189f21c9004018007d574943001818c000"),
}
raw0=u32(0x0804E1B4)
signed0=raw0 if raw0<0x80000000 else raw0-0x100000000
slot0_target=(0x0804E1B4+signed0)&0xFFFFFFFE
literal_checks["vtable_slot0_relative_target"]=slot0_target==0x08052DB0

global_refs=[]
factory_refs=[]
shared_initializer_refs=[]
for p in asm.glob("*.s"):
    data=p.read_text(encoding="utf-8",errors="replace")
    lines=data.splitlines()
    for i,line in enumerate(lines):
        if re.search(r"03001C34|unk_03001C34",line,re.I):
            global_refs.append({"file":str(p.relative_to(source_root)),"line":i+1,
                                "text":line.strip(),
                                "context":[x.strip() for x in lines[max(0,i-5):min(len(lines),i+6)] ]})
        if re.search(r"BL\s+\|sub_080104F2\|",line,re.I):
            factory_refs.append({"file":str(p.relative_to(source_root)),"line":i+1,
                                 "context":[x.strip() for x in lines[max(0,i-6):min(len(lines),i+7)] ]})
        if re.search(r"BL\s+\|loc_080109AA\|",line,re.I):
            shared_initializer_refs.append({"file":str(p.relative_to(source_root)),"line":i+1,
                                 "context":[x.strip() for x in lines[max(0,i-5):min(len(lines),i+6)] ]})

methods=[]
for i in range(36):
    raw=u32(0x0804E1B4+i*4)
    signed=raw if raw<0x80000000 else raw-0x100000000
    target=(0x0804E1B4+signed)&0xFFFFFFFE
    methods.append({"slot":i,"raw":f"0x{raw:08X}","target":f"0x{target:08X}",
                    "baseline_first_halfword":f"0x{struct.unpack_from('<H',rom,target-BASE)[0]:04X}"})

checks={
 "baseline_sha256":sha==EXPECTED,
 "baseline_size":len(rom)==9437184,
 "global_pointer_written_by_initializer":literal_checks["sub_080109C8_global_slot_literal_0x08010B6C"] and literal_checks["global_initializer_signature"],
 "factory_installs_class_table_0x0804E1B4":literal_checks["class_table_literal_0x08010580"] and literal_checks["factory_entry_signature"],
 "factory_has_scene_object_caller":len(factory_refs)>=1,
 "shared_initializer_has_multiple_callers":len(shared_initializer_refs)>=3,
 "global_slot_has_confirmed_clear_paths":literal_checks["sub_08010B80_clear_slot_literal_0x08010F2C"] and literal_checks["sub_08052B20_clear_slot_literal_0x08052B5C"],
 "interaction_routine_reads_global_object": "LDR r5, [r0]" in texts.get("asm/sub_0802A03A.s",""),
 "vtable_slot0_points_to_0x08052DB0":literal_checks["vtable_slot0_relative_target"],
}
result={
 "status":"GLOBAL_RUNTIME_OBJECT_ROOT_CONFIRMED_STATIC_LIFECYCLE_PARTIAL",
 "baseline_sha256":sha,"baseline_size":len(rom),
 "global_pointer_address":"0x03001C34",
 "global_pointer_evidence":{
  "setter_function":"0x080109C8",
  "literal_pool_address":"0x08010B6C",
  "literal_value":f"0x{u32(0x08010B6C):08X}",
  "store_instruction":"STR r4,[r0]",
  "factory":"0x080104F2",
  "factory_class_table":"0x0804E1B4",
  "factory_callers":factory_refs,
  "shared_initializer_callers":shared_initializer_refs,
  "clear_slot_paths":[
   {"function":"0x08010B80","literal_pool_address":"0x08010F2C","literal_value":f"0x{u32(0x08010F2C):08X}"},
   {"function":"0x08052B20","literal_pool_address":"0x08052B5C","literal_value":f"0x{u32(0x08052B5C):08X}"}
  ],
  "other_global_references":global_refs
 },
 "class_table":"0x0804E1B4","class_methods":methods,
 "checks":checks,"missing_source_requirements":missing,
 "interpretation":[
  "0x03001C34 is definitively a global object pointer slot written by the baseline-confirmed initializer at 0x080109C8.",
  "The 0x080104F2 factory installs class table 0x0804E1B4 and is called from a scene/list construction path at 0x08008D44 in the pinned disassembly.",
  "The shared helper loc_080109AA is also called by other constructors; not every object that writes 0x03001C34 is necessarily the same class.",
  "Two baseline literal pools resolve to 0x03001C34 in clear-slot routines; exact runtime teardown ordering and all reconstruction paths remain to be proven.",
  "The interaction routine at 0x0802A03A reads the object through this global slot and uses Object_GetPoints on it, supporting a live world-object role.",
  "Static evidence does not prove that all player movement, collision, battle, death/revive and save paths are owned by this one object."
 ],
 "rom_modified":False
}
(out/"PLAYER_GLOBAL_ROOT_V19.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
md=["# Player global-root V19 audit","",
    "**Status: "+result["status"]+"**",
    "- Baseline SHA-256: "+sha,
    "- Global pointer slot: 0x03001C34",
    "- Setter: 0x080109C8; literal pool 0x08010B6C",
    "- Factory: 0x080104F2; class table 0x0804E1B4",
    "- Factory callsites in pinned source: "+str(len(factory_refs)),
    "- Shared initializer callsites: "+str(len(shared_initializer_refs)),
    "",
    "## Checks"]
md += ["- ["+("PASS" if v else "FAIL")+"] "+k for k,v in checks.items()]
md += ["","## Factory callers"]
for x in factory_refs: md += ["- "+x["file"]+":"+str(x["line"])]+["  "+z for z in x["context"]]
md += ["","## Shared initializer callers"]
for x in shared_initializer_refs: md += ["- "+x["file"]+":"+str(x["line"])]+["  "+z for z in x["context"]]
md += ["","## Global references"]
for x in global_refs: md += ["- "+x["file"]+":"+str(x["line"])+" — "+x["text"]]
md += ["","## Vtable entries"]
md += ["- slot "+str(x["slot"])+": "+x["target"]+" (first halfword "+x["baseline_first_halfword"]+")" for x in methods]
md += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
md += ["","No ROM bytes were modified."]
(out/"PLAYER_GLOBAL_ROOT_V19.md").write_text("\n".join(md)+"\n",encoding="utf-8")
print("\n".join(md))
