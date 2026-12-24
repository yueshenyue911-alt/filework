#!/usr/bin/env python3
"""Consolidated release gate for the seven-Boss Buu's Fury roster."""
from pathlib import Path
import hashlib, json, subprocess, sys
root=Path(__file__).resolve().parents[1]
rom=Path(sys.argv[1]); out=Path(sys.argv[2]); out.mkdir(parents=True,exist_ok=True)
report=[]
def add(name,ok,detail): report.append({"name":name,"passed":bool(ok),"detail":str(detail)})
data=rom.read_bytes(); sha=hashlib.sha256(data).hexdigest()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
add("known sixth-perfect ROM identity",sha==expected,sha)
add("ROM length",len(data)==9437184,len(data))
for label,tool in [("roster architecture",root/"tools/audit_buu_boss_roster_architecture.py"),("spacing and navigation",root/"tools/audit_buu_boss_spacing_navigation.py")]:
    dest=out/label.replace(" ","_")
    p=subprocess.run([sys.executable,str(tool),str(rom),str(dest)],capture_output=True,text=True)
    add(label,p.returncode==0,(p.stdout+"\n"+p.stderr)[-10000:])
required={
 "boss_character_data":["Broly","Evil Buu","Majin Buu","Kid Buu","Super Buu","Dabura","Super Janemba"],
 "virtual_roster_mapper":["virtual_id","record_index","sidecar_index"],
 "boss_state_codec":["serialize","deserialize","round_trip"],
 "menu_scroll_and_labels":["visible_rows","scroll_offset","label"],
 "party_switch_regression":["native_party_switch","confirm","up","down"],
 "rom_builder":["build_buu_boss_roster.py"]}
all_text=[]
for p in root.rglob("*"):
    if p.is_file() and p.suffix.lower() in {".py",".json",".yaml",".yml",".asm",".s",".c",".h",".txt"}:
        try: all_text.append((str(p.relative_to(root)),p.read_text(errors="ignore")))
        except Exception: pass
joined="\n".join(x[1] for x in all_text)
for group,needles in required.items():
    missing=[n for n in needles if n.lower() not in joined.lower()]
    add("implementation input: "+group,not missing,"missing="+repr(missing) if missing else "found")
add("reproducible faulty candidate ROM available",False,"No byte-identical seven-Boss candidate ROM or matching build source was found in repository inputs.")
add("independent seven-Boss save data fits proven storage",False,"No lossless codec plus verified per-slot storage layout and read/write round-trip evidence exists.")
add("native party switch regression can be compared against faulty candidate",False,"The failing user-tested ROM is not available in GitHub; only the sixth-perfect baseline is verified.")
status="READY_FOR_BUILD" if all(x["passed"] for x in report) else "BLOCKED_NO_SAFE_ROM"
md=["# Comprehensive seven-Boss roster analysis","",f"Decision: {status}","",f"Input ROM SHA-256: {sha}","This gate does not patch or overwrite the input ROM.","A green Actions run means the audit completed, not that a playable ROM was built.","","## Checks"]
for x in report: md.append(f"- [{'PASS' if x['passed'] else 'BLOCKED'}] **{x['name']}** — {x['detail']}")
md += ["","## Required implementation before ROM generation",
"1. Seven independent character definitions and verified sprite, portrait, palette and animation resources.",
"2. A virtual roster model separating menu row IDs from native record indices.",
"3. A safe per-Boss state store with lossless encode/decode and three-slot save/load round-trip tests.",
"4. A scrollable menu with stable labels, selection, and one mapping used by navigation, refresh, confirm and actual party activation.",
"5. Native-party regression tests proving all original party members still switch.",
"6. A deterministic ROM builder with exact base hash, patch-site assertions, changed-byte allowlist, header checksum and emulator smoke tests.",
"","## Release policy","Do not publish a ROM unless every check is satisfied and emulator tests pass. Current evidence does not justify a safe seven-Boss patch."]
(out/"COMPREHENSIVE_ANALYSIS.md").write_text("\n".join(md)+"\n")
(out/"COMPREHENSIVE_ANALYSIS.json").write_text(json.dumps({"status":status,"baseline_sha256":sha,"checks":report},indent=2))
print("\n".join(md))
