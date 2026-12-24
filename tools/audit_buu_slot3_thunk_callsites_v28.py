#!/usr/bin/env python3
import csv, hashlib, json, sys
from pathlib import Path
BASELINE, SOURCE, OUT = map(Path, sys.argv[1:4])
EXPECTED = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
digest = hashlib.sha256(BASELINE.read_bytes()).hexdigest()
if digest != EXPECTED: raise SystemExit(f"baseline SHA mismatch: {digest}")
tables = []
with (SOURCE / "tools/research/CLASS_TABLES.csv").open(newline="", encoding="utf-8") as f:
    for row in csv.reader(f):
        if len(row) >= 5 and row[1].strip() == "3" and row[2].strip().lower() in ("0x0c", "0xc") and row[3].strip().lower() == "0x0801003a":
            tables.append({"table":row[0],"slot":row[1],"offset":row[2],"target":row[3],"symbol":row[4]})
calls = []
for p in sorted((SOURCE / "asm").rglob("*.s")):
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    for i, line in enumerate(lines):
        if "BL" not in line.upper() or "Thunk_JumpRegister1" not in line: continue
        window = lines[max(0,i-12):i+1]
        joined = "\n".join(window).lower().replace(" ","")
        if any(x in joined for x in ("[r1,#0xc]","[r1,#0x0c]","[r0,#0xc]","[r0,#0x0c]")):
            labels=[x.strip().strip("|") for x in lines[:i+1] if x.strip().startswith("|") and x.strip().endswith("|")]
            calls.append({"file":str(p.relative_to(SOURCE)),"line":i+1,"label":labels[-1] if labels else p.stem,"context":window})
classifications = {
 "sub_08006A5C":"Called from sub_080069E6 while comparing an object's slot-3 result against a threshold; appears to be a conditional/query path, not a frame update loop.",
 "sub_080127BE":"Called from loc_080126D4 after rectangle/coordinate comparisons while scanning candidate objects; slot 3 is used as a pairwise predicate in an interaction/collision-style test.",
 "loc_08012900":"Walks a list, calls slot 3 on each object, removes entries returning zero, then invokes slot 0 for release; this is a validity/cleanup pass, not the player movement tick."
}
OUT.mkdir(parents=True,exist_ok=True)
md=["# Slot-3 indirect callsite audit V28","",f"- Baseline SHA-256: {digest}",f"- Class tables with slot 3 -> 0x0801003A: {len(tables)}",f"- Slot-3 thunk callsites detected in pinned disassembly: {len(calls)}","- Status: SLOT3_THUNK_CALLS_FOUND_NO_PLAYER_TICK_CONFIRMED","","## Why V27 reported zero","","The relevant calls are not decoded as BLX. The disassembly uses BL Thunk_JumpRegister1; the thunk performs BX r2 and BX r3 to transfer control to the computed virtual method. V27's BLX-only dispatch scan therefore missed this call mechanism.","","## Class-table evidence","","| Vtable | Slot | Offset | Method |","|---|---:|---:|---|"]
for t in tables: md.append(f"| {t['table']} | {t['slot']} | {t['offset']} | {t['target']} ({t['symbol']}) |")
md += ["","## Slot-3 callsite candidates",""]
for c in calls:
    md += [f"### {c['label']} — {c['file']}:{c['line']}","",*c["context"],"",classifications.get(c["label"],"Slot-3 indirect call found; caller semantics require manual review."),""]
md += ["## Interpretation","","The slot-3 method at 0x0801003A is definitely invoked indirectly through the thunk. The recovered callsites point to conditional object queries, pairwise geometry/interaction checks, and list validity cleanup. None of these callsites establishes the per-frame player movement/update scheduler.","","The next target is the distinct scene/object tick dispatcher. Search must include BL Thunk_JumpRegister1 and track the virtual-table offset being loaded; do not assume slot 3 is the update callback.","","No ROM bytes were modified. No playable Broly ROM was built."]
(OUT/"SLOT3_CALLSITES_V28.md").write_text("\n".join(md)+"\n",encoding="utf-8")
(OUT/"SLOT3_CALLSITES_V28.json").write_text(json.dumps({"status":"SLOT3_THUNK_CALLS_FOUND_NO_PLAYER_TICK_CONFIRMED","baseline_sha256":digest,"class_tables_slot3_0801003a":tables,"slot3_thunk_callsites":[{"file":c["file"],"line":c["line"],"label":c["label"],"context":c["context"],"classification":classifications.get(c["label"],"manual_review_required")} for c in calls],"rom_modified":False,"playable_broly_rom_built":False},indent=2),encoding="utf-8")
print(f"slot3 tables={len(tables)} callsites={len(calls)}")
if not tables or not calls: raise SystemExit("required slot-3 evidence missing")
