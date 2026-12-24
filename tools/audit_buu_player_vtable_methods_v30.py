#!/usr/bin/env python3
import csv, hashlib, json, re, sys
from pathlib import Path

BASELINE, SOURCE, OUT = map(Path, sys.argv[1:4])
EXPECTED="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
digest=hashlib.sha256(BASELINE.read_bytes()).hexdigest()
if digest != EXPECTED: raise SystemExit("baseline SHA mismatch: "+digest)

rows=[]
with (SOURCE/"tools/research/CLASS_TABLES.csv").open(newline="",encoding="utf-8") as f:
    for row in csv.reader(f):
        if len(row)>=5 and row[0].strip().lower()=="0x0804e1b4":
            try: slot=int(row[1].strip(),0)
            except ValueError: continue
            try: off=int(row[2].strip(),0)
            except ValueError: off=slot*4
            rows.append({"vtable":row[0].strip(),"slot":slot,"offset":off,
                         "target":row[3].strip(),"symbol":row[4].strip()})
rows.sort(key=lambda x:x["slot"])
if len(rows)!=36: raise SystemExit("expected 36 player vtable rows, got "+str(len(rows)))
by_offset={r["offset"]:r for r in rows}

call_pattern=re.compile(r"BL\s+\|(?:Thunk_JumpRegister1|inc_0x046118_0x049114)\|(?:\s*\+\s*0x98[ace])?",re.I)
load_pattern=re.compile(r"LDR\s+(r\d+),\s*\[(r\d+),\s*#(0x[0-9a-f]+|\d+)\]",re.I)
calls=[]
for p in sorted((SOURCE/"asm").rglob("*.s")):
    lines=p.read_text(encoding="utf-8",errors="replace").splitlines()
    current=p.stem
    for i,line in enumerate(lines):
        if line.strip().startswith("|") and line.strip().endswith("|"):
            current=line.strip().strip("|")
        if not call_pattern.search(line): continue
        evidence=None
        for j in range(max(0,i-7),i):
            m=load_pattern.search(lines[j])
            if not m: continue
            offreg,basereg,offtxt=m.groups()
            for k in range(j+1,i):
                a=re.search(r"ADD\s+(r\d+),\s*(r\d+),\s*(r\d+)",lines[k],re.I)
                if a and set(a.groups()[1:])=={offreg,basereg}:
                    try: offset=int(offtxt,0)
                    except ValueError: continue
                    evidence={"load":lines[j].strip(),"add":lines[k].strip(),"call":line.strip(),"offset":offset}
        if evidence and evidence["offset"] in by_offset:
            slot=by_offset[evidence["offset"]]
            calls.append({"file":str(p.relative_to(SOURCE)),"line":i+1,"caller":current,
                          "slot":slot["slot"],"offset":hex(slot["offset"]),
                          "method_target":slot["target"],"method_symbol":slot["symbol"],
                          "context":lines[max(0,i-7):i+1],"evidence":evidence})
seen=set(); unique=[]
for c in calls:
    k=(c["file"],c["line"])
    if k not in seen: seen.add(k); unique.append(c)
calls=unique

# Direct source-level callers of every method body address/symbol.
direct_callers={r["symbol"]:[] for r in rows}
for p in sorted((SOURCE/"asm").rglob("*.s")):
    lines=p.read_text(encoding="utf-8",errors="replace").splitlines()
    current=p.stem
    for n,line in enumerate(lines,1):
        if line.strip().startswith("|") and line.strip().endswith("|"):
            current=line.strip().strip("|")
        m=re.search(r"\bBL(?:X)?\s+\|([^|]+)\|",line,re.I)
        if m and m.group(1) in direct_callers:
            direct_callers[m.group(1)].append({"caller":current,"file":str(p.relative_to(SOURCE)),"line":n,"instruction":line.strip()})

# References to known global RAM roots, to help correlate lifecycle and input consumers.
roots={"0x03001C34":[],"0x03003300":[]}
for p in sorted((SOURCE/"asm").rglob("*.s")):
    current=p.stem
    for n,line in enumerate(p.read_text(encoding="utf-8",errors="replace").splitlines(),1):
        if line.strip().startswith("|") and line.strip().endswith("|"):
            current=line.strip().strip("|")
        for root in roots:
            if root.lower() in line.lower():
                roots[root].append({"symbol":current,"file":str(p.relative_to(SOURCE)),"line":n,"text":line.strip()})

slot_counts={str(i):sum(1 for c in calls if c["slot"]==i) for i in range(36)}
report={"status":"V30_PLAYER_VTABLE_METHODS_AND_INDIRECT_CALLS_MAPPED",
        "baseline_sha256":digest,"player_vtable":"0x0804E1B4","player_vtable_method_count":len(rows),
        "player_methods":rows,"generic_indirect_callsites_matching_player_slot_offsets":calls,
        "slot_callsite_counts":slot_counts,"direct_callers_by_method_symbol":direct_callers,
        "global_root_source_references":roots,
        "interpretation_limits":[
          "A matching slot offset identifies a generic virtual dispatch shape, not proof that the runtime receiver is the player object.",
          "Direct BL references to a method body do not prove that the receiver is the player actor.",
          "Source assembly is pinned reference material; the user's baseline ROM identity is independently checked, but source-ROM equivalence is not assumed.",
          "This report does not claim that the input-to-player bridge or scene frame tick is proven.",
          "No ROM bytes were modified; no playable Broly ROM was built."]}
OUT.mkdir(parents=True,exist_ok=True)
(OUT/"PLAYER_VTABLE_METHODS_V30.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
md=["# V30 Player Vtable Method and Indirect Callsite Audit","",
    "- Status: "+report["status"],"- Baseline SHA256: "+digest,
    "- Player vtable: 0x0804E1B4","- Player vtable methods: "+str(len(rows)),
    "- Generic indirect callsites matching player slot offsets: "+str(len(calls)),"",
    "## Player vtable methods","","| Slot | Offset | Target | Symbol | Direct callers |","|---:|---:|---|---|---:|"]
for r in rows:
    md.append("| {slot} | {offset:#04x} | {target} | {symbol} | {n} |".format(**r,n=len(direct_callers[r["symbol"]])))
md += ["","## Generic indirect callsites","",
       "These sites use offsets that also occur in the player vtable. This is a structural match only; runtime object identity is not inferred."]
for c in calls:
    md += ["","### Slot {slot} — {caller} ({file}:{line})".format(**c),
           "- Method target: "+c["method_target"]+" ("+c["method_symbol"]+")",
           "- Evidence: "+json.dumps(c["evidence"])]
    md += c["context"]
md += ["","## Direct method-body callers"]
for sym,items in direct_callers.items():
    md += ["","### "+sym+" ("+str(len(items))+" direct callers)"]
    for x in items[:100]: md.append("- "+x["caller"]+" — "+x["file"]+":"+str(x["line"])+" — "+x["instruction"])
md += ["","## Global RAM root references"]
for root,items in roots.items():
    md += ["","### "+root+" ("+str(len(items))+" references)"]
    for x in items: md.append("- "+x["symbol"]+" — "+x["file"]+":"+str(x["line"])+" — "+x["text"])
md += ["","## Interpretation limits"]+["- "+x for x in report["interpretation_limits"]]
(OUT/"PLAYER_VTABLE_METHODS_V30.md").write_text("\n".join(md)+"\n",encoding="utf-8")
print(json.dumps({"status":report["status"],"methods":len(rows),"candidate_callsites":len(calls),"slot_counts":slot_counts}))
if not rows: raise SystemExit("player vtable rows missing")
