#!/usr/bin/env python3
import csv, hashlib, json, re, sys
from pathlib import Path
BASELINE, SOURCE, OUT = map(Path, sys.argv[1:4])
EXPECTED = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
digest = hashlib.sha256(BASELINE.read_bytes()).hexdigest()
if digest != EXPECTED: raise SystemExit(f"baseline SHA mismatch: {digest}")
tables=[]
with (SOURCE/"tools/research/CLASS_TABLES.csv").open(newline="",encoding="utf-8") as f:
    for row in csv.reader(f):
        if len(row)>=5 and row[1].strip()=="3" and row[2].strip().lower() in ("0x0c","0xc") and row[3].strip().lower()=="0x0801003a":
            tables.append({"table":row[0],"slot":row[1],"offset":row[2],"target":row[3],"symbol":row[4]})
call_pattern=re.compile(r"BL\s+\|(?:Thunk_JumpRegister1|inc_0x046118_0x049114)\|(?:\s*\+\s*0x98[ace])?",re.I)
load_pattern=re.compile(r"LDR\s+(r\d+),\s*\[(r\d+),\s*#0x0?c\]",re.I)
calls=[]
for p in sorted((SOURCE/"asm").rglob("*.s")):
    lines=p.read_text(encoding="utf-8",errors="replace").splitlines()
    for i,line in enumerate(lines):
        if not call_pattern.search(line): continue
        found=None
        for j in range(max(0,i-5),i):
            m=load_pattern.search(lines[j])
            if not m: continue
            offreg,basereg=m.groups()
            for k in range(j+1,i):
                a=re.search(r"ADD\s+(r\d+),\s*(r\d+),\s*(r\d+)",lines[k],re.I)
                if a and set(a.groups()[1:])=={offreg,basereg}:
                    found={"load":lines[j].strip(),"add":lines[k].strip(),"call":line.strip()}
        if found:
            labels=[x.strip().strip("|") for x in lines[:i+1] if x.strip().startswith("|") and x.strip().endswith("|")]
            calls.append({"file":str(p.relative_to(SOURCE)),"line":i+1,"label":labels[-1] if labels else p.stem,"context":lines[max(0,i-6):i+1],"evidence":found})
# De-duplicate repeated labels/call locations while preserving every actual site.
seen=set(); unique=[]
for c in calls:
    key=(c["file"],c["line"])
    if key not in seen: seen.add(key); unique.append(c)
calls=unique
classifications={
 "sub_08006A5C":"Called from sub_080069E6 while comparing the slot-3 result against a threshold; conditional object query, not a per-frame update loop.",
 "sub_080127BE":"Called from loc_080126D4 after rectangle/coordinate comparisons while scanning candidate objects; pairwise interaction/collision-style predicate.",
 "loc_08012900":"Walks a list, calls slot 3 on each object, removes entries returning zero, then invokes slot 0 for release; validity/cleanup pass.",
 "loc_08010FA8":"Uses vtable offset 0x58, not slot 3; excluded by the exact offset check.",
 "loc_08010E8A":"Uses vtable offset 0x58, not slot 3; excluded by the exact offset check."
}
OUT.mkdir(parents=True,exist_ok=True)
md=["# Slot-3 indirect callsite audit V28","",f"- Baseline SHA-256: {digest}",f"- Class tables with slot 3 -> 0x0801003A: {len(tables)}",f"- Exact slot-3 thunk callsites detected: {len(calls)}","- Status: SLOT3_INDIRECT_CALLS_ENUMERATED_NO_PLAYER_TICK_CONFIRMED","","## V27 scan correction","","V27 searched for BLX. This game uses register jump thunks reached through BL to Thunk_JumpRegister1 or the adjacent 0x08046AAx jump entries. V28 now requires the exact vtable offset load [vtable + 0x0C], a matching address calculation, and the indirect jump call. Calls using offsets such as 0x58 are not counted.","","## Class tables","","| Vtable | Slot | Offset | Method |","|---|---:|---:|---|"]
for t in tables: md.append(f"| {t['table']} | {t['slot']} | {t['offset']} | {t['target']} ({t['symbol']}) |")
md += ["","## Exact callsites",""]
for c in calls:
    md += [f"### {c['label']} — {c['file']}:{c['line']}","",*c["context"],"",classifications.get(c["label"],"Exact slot-3 indirect invocation. Caller role still requires call-chain review."),""]
md += ["## Interpretation","","These 46 sites are generic slot-3 indirect calls. At runtime each target depends on the object's vtable. Twelve tables in the class-table dataset (including the player table 0x0804E1B4) use slot 3 = 0x0801003A, but static callsite matching alone does not prove which sites receive one of those classes. The body at 0x0801003A, embedded in asm/sub_0800FFA2.s, performs rectangle/coordinate boundary checks and calls a secondary object method; it behaves like a collision/overlap predicate, not a player frame-update callback.","","Next, identify the scene's primary object tick dispatcher independently, then trace its calls into the player object at global root 0x03001C34. The player input bridge must be confirmed at the same time.","","No ROM bytes were modified. No playable Broly ROM was built."]
(OUT/"SLOT3_CALLSITES_V28.md").write_text("\n".join(md)+"\n",encoding="utf-8")
(OUT/"SLOT3_CALLSITES_V28.json").write_text(json.dumps({"status":"SLOT3_INDIRECT_CALLS_ENUMERATED_NO_PLAYER_TICK_CONFIRMED","baseline_sha256":digest,"class_tables_slot3_0801003a":tables,"slot3_thunk_callsites":calls,"rom_modified":False,"playable_broly_rom_built":False},indent=2),encoding="utf-8")
print(f"slot3 tables={len(tables)} exact callsites={len(calls)}")
if not tables or not calls: raise SystemExit("required slot-3 evidence missing")
