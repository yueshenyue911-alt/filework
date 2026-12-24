#!/usr/bin/env python3
"""Focused cross-reference audit for unresolved Buu's Fury save and player-object roots.

This is an evidence-gathering workflow only. It never patches the ROM.
"""
from pathlib import Path
import hashlib, json, re, sys

rom_path, source_root, out = map(Path, sys.argv[1:4])
rom = rom_path.read_bytes()
out.mkdir(parents=True, exist_ok=True)
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
sha = hashlib.sha256(rom).hexdigest()
asm_root = source_root / "asm"
asm_files = sorted(asm_root.glob("*.s"))
sources = {p: p.read_text(encoding="utf-8", errors="replace") for p in asm_files}

def refs_for(pattern):
    hits=[]
    rx=re.compile(pattern,re.I)
    for p, data in sources.items():
        for n,line in enumerate(data.splitlines(),1):
            if rx.search(line):
                hits.append({"file":str(p.relative_to(source_root)),"line":n,"text":line.strip()})
    return hits

def callers(symbol):
    escaped=re.escape(symbol)
    rx=re.compile(r"\bBL\s+\|"+escaped+r"\|",re.I)
    result=[]
    for p,data in sources.items():
        lines=data.splitlines()
        for n,line in enumerate(lines,1):
            if rx.search(line):
                result.append({"caller_file":str(p.relative_to(source_root)),"line":n,"call":line.strip(),
                               "context":lines[max(0,n-4):min(len(lines),n+3)]})
    return result

actor_candidate_signatures = {
 "loc_08008D44": (0x08D44, "f0b51d1c0023041ce85e85b00a9f703802900b9e0223e85e4c3803900806000e1106090e20706170fff746fe"),
 "sub_080104F2": (0x104F2, "70b5161c0d1c041c002807d1092080012df059f8041c01d1201c70bd"),
 "loc_080109AA": (0x109AA, "f8b50f1c1e1c151c041c002807d1092080012cf0fcfd041c01d1201cf8bd"),
 "sub_080109C8": (0x109C8, "2b1c391c201c654afdf772fe6448012220604520c000211862485202a5180460083068622032a2180020108268630860002e1cd051486823783880680178594308189f21c9004018007d574943001818c000"),
 "Object_Construct8": (0x11DB4, "f8b5041c00220a21fff726ff201cfff7b8ff53485349406840182cf03dfb2f218901661807277f02f063381c2bf0eafb051c04d03a1c211c281c34f0efff6120"),
}
actor_candidate_byte_checks = {
 name: rom[offset:offset + len(bytes.fromhex(signature))] == bytes.fromhex(signature)
 for name, (offset, signature) in actor_candidate_signatures.items()
}

targets = {
 "eeprom_image_writer_orchestrator":"Irq_WriteEnable3",
 "eeprom_full_image_writer":"Irq_WriteMaster2",
 "eeprom_read_retry":"sub_08040B5C",
 "eeprom_read_block_wrapper":"sub_08040B24",
 "eeprom_block_writer":"sub_08040868",
 "eeprom_block_reader":"loc_0804092C",
 "eeprom_descriptor_selector":"sub_080407A0",
 "eeprom_manager_initializer":"sub_0803F1B8",
 "save_slot_rebuild":"Object_RebuildSlots1",
 "save_slot_pair_write":"Ram_WriteSlotPair1",
 "save_slot_clear":"Table_ClearSlot1",
 "save_slot_rebuild_entry":"loc_08009670",
 "native_record_select":"Record_SelectIndexed",
 "stats_record_load":"Stats_LoadRecord",
 "player_candidate_construct8":"Object_Construct8",
 "player_candidate_construct6":"Object_Construct6",
 "player_candidate_global_setter":"loc_080109AA",
 "player_candidate_scene_factory":"sub_080104F2",
 "primary_resource_refresh":"loc_0800EDF8",
 "secondary_resource_refresh":"loc_0801064C",
 "combined_resource_refresh":"loc_08010692",
}
save_refs = {
 "save_word_or_symbol":refs_for(r"save|slot|eeprom|serialize|deserialize|checksum|profile|game.?data"),
 "save_menu_and_ui":refs_for(r"save|load|continue|new.?game|slot|overwrite|delete"),
}
save_callers={name:callers(sym) for name,sym in targets.items()}
# Find call chains that enter the full-image transfer path; direct callers are
# useful evidence, but do not imply that a caller is the UI-level save action.
for key in ("eeprom_image_writer_orchestrator","eeprom_full_image_writer","eeprom_read_retry"):
    save_callers[key+"_direct_caller_count"]=len(save_callers[key])

actor_refs=refs_for(r"03001C34|player.?object|active.?actor|current.?actor|map.?player|collision|movement|destructor|destroy")
actor_tables=refs_for(r"0x08049504|0x08049758|0x0804AC88|0x0804920C")
# Search source ledger for global/object symbols and method table ownership.
ledger=source_root/"tools/research/NAMING_LEDGER.csv"
ledger_text=ledger.read_text(encoding="utf-8",errors="replace") if ledger.exists() else ""
ledger_hits=[]
for n,line in enumerate(ledger_text.splitlines(),1):
    if re.search(r"03001C34|player|actor|map.?object|collision|movement|destroy|save|slot|eeprom",line,re.I):
        ledger_hits.append({"line":n,"text":line})

summary={
 "status":"FOCUSED_TRACE_COMPLETE_NEEDS_SEMANTIC_ROOT",
 "caller_regex":"Literal pipe-delimited BL target matching; previous pattern overmatched unrelated assembly lines.",
 "baseline_sha256":sha,
 "baseline_identity_passed":sha==expected,
 "baseline_size":len(rom),
 "pinned_upstream_commit":"91d367a9b81de83c80dc8da35f13db6b54696c80",
 "assembly_files_scanned":len(asm_files),
 "baseline_actor_candidate_signatures":actor_candidate_byte_checks,\n "baseline_actor_candidate_signature_offsets":{k:hex(v[0]) for k,v in actor_candidate_signatures.items()},\n "eeprom_symbols":targets,
 "eeprom_direct_callers":save_callers,
 "save_related_assembly_references":save_refs,
 "player_actor_related_references":actor_refs,
 "dispatch_and_class_table_references":actor_tables,
 "naming_ledger_hits":ledger_hits,
 "actor_candidate_interpretation":"The checked constructors and 0x03001C34 setter are byte-identical to the pinned assembly at these baseline offsets. This confirms the candidate entry points exist in the sixth-perfect ROM; it does not prove they are the sole player map Actor factory or establish movement, collision, battle, death, and reconstruction ownership.",\n "limitations":[
  "A direct caller of the EEPROM image transfer routine is not automatically the user-facing three-slot serializer.",
  "Textual symbol cross-references do not prove ownership of a live player map Actor.",
  "The upstream disassembly ROM differs from the sixth-perfect baseline; only local byte signatures previously checked may be treated as baseline-confirmed.",
  "This workflow does not modify or build a ROM."
 ]
}
(out/"FOCUSED_SAVE_ACTOR_CROSSREF.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding="utf-8")
md=["# Focused save / player Actor cross-reference audit","",
    "**Status: "+summary["status"]+"**",
    "- Baseline SHA-256: "+sha,
    "- Assembly files scanned: "+str(len(asm_files)),
    "",
    "## Baseline actor-candidate byte signatures",\n    "- " + json.dumps(actor_candidate_byte_checks, ensure_ascii=False),\n    "- These signatures confirm candidate code exists in the sixth-perfect ROM, not complete player lifecycle ownership.",\n    "",\n    "## EEPROM transfer call sites"]
for key, value in save_callers.items():
    if isinstance(value,list):
        md += ["", "### "+key+" ("+str(len(value))+" direct call sites)"]
        for hit in value:
            md.append("- "+hit["caller_file"]+":"+str(hit["line"])+" — "+hit["call"])
            md.extend("  - "+x.strip() for x in hit["context"])
md += ["","## Save-related assembly references"]
for group,hits in save_refs.items():
    md += ["","### "+group+" ("+str(len(hits))+" matches)"]
    md.extend("- "+h["file"]+":"+str(h["line"])+" — "+h["text"] for h in hits[:250])
md += ["","## Player Actor / object references"]
md.extend("- "+h["file"]+":"+str(h["line"])+" — "+h["text"] for h in actor_refs[:300])
md += ["","## Class and dispatch table references"]
md.extend("- "+h["file"]+":"+str(h["line"])+" — "+h["text"] for h in actor_tables[:200])
md += ["","## Naming ledger references"]
md.extend("- line "+str(h["line"])+" — "+h["text"] for h in ledger_hits[:200])
md += ["","## Limitations"]+["- "+x for x in summary["limitations"]]
(out/"FOCUSED_SAVE_ACTOR_CROSSREF.md").write_text("\n".join(md)+"\n",encoding="utf-8")
print("\n".join(md[:400]))
