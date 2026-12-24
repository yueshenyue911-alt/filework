#!/usr/bin/env python3
import csv, hashlib, json, re, sys
from pathlib import Path
BASELINE,SOURCE,OUT=map(Path,sys.argv[1:4])
EXPECTED="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
sha=hashlib.sha256(BASELINE.read_bytes()).hexdigest()
if sha!=EXPECTED: raise SystemExit("baseline SHA mismatch: "+sha)
ASM=SOURCE/"asm"
label_re=re.compile(r'^\s*\|([^|]+)\|\s*$')
call_re=re.compile(r'\bBL(?:X)?\s+\|([^|]+)\|',re.I)
addr_re=re.compile(r'0x0?3[0-9A-Fa-f]{6}')
funcs={}
calls=[]
refs={"0x03001C34":[],"0x03003300":[]}
for p in sorted(ASM.rglob("*.s")):
    current=p.stem
    for n,line in enumerate(p.read_text(encoding="utf-8",errors="replace").splitlines(),1):
        m=label_re.match(line)
        if m:
            current=m.group(1)
            funcs.setdefault(current,{"file":str(p.relative_to(SOURCE)),"line":n,"refs":[],"calls":[],"lines":[]})
        f=funcs.setdefault(current,{"file":str(p.relative_to(SOURCE)),"line":1,"refs":[],"calls":[],"lines":[]})
        f["lines"].append((n,line))
        for root in refs:
            if root.lower() in line.lower():
                rec={"symbol":current,"file":str(p.relative_to(SOURCE)),"line":n,"text":line.strip()}
                refs[root].append(rec); f["refs"].append(root)
        cm=call_re.search(line)
        if cm:
            target=cm.group(1)
            c={"caller":current,"target":target,"file":str(p.relative_to(SOURCE)),"line":n,"instruction":line.strip()}
            calls.append(c); f["calls"].append(target)

# Build reverse call graph; retain all source-level callers.
reverse={}
for c in calls: reverse.setdefault(c["target"],set()).add(c["caller"])

# Read the 36-entry player vtable and derive target symbols.
rows=[]
with (SOURCE/"tools/research/CLASS_TABLES.csv").open(newline="",encoding="utf-8") as f:
    for row in csv.reader(f):
        if len(row)>=5 and row[0].strip().lower()=="0x0804e1b4":
            try: slot=int(row[1].strip(),0); off=int(row[2].strip(),0)
            except ValueError: continue
            rows.append({"slot":slot,"offset":off,"target":row[3].strip(),"symbol":row[4].strip()})
rows.sort(key=lambda x:x["slot"])
if len(rows)!=36: raise SystemExit("Expected 36 player vtable slots; got "+str(len(rows)))

# For every function that touches the player root or input-state root, walk callers
# backwards up to depth 3. This is a prioritization map, not proof of runtime object identity.
def ancestors(seed,depth=3):
    seen={seed}; frontier={seed}; out=[]
    for d in range(1,depth+1):
        nxt=set()
        for node in frontier:
            for parent in reverse.get(node,()):
                if parent not in seen:
                    seen.add(parent); nxt.add(parent)
                    out.append({"depth":d,"caller":parent,"callee":node})
        frontier=nxt
        if not frontier: break
    return out

root_seeds={}
for root in refs:
    root_seeds[root]=sorted({x["symbol"] for x in refs[root]})
bridge=[]
for root,seeds in root_seeds.items():
    for seed in seeds:
        chain=ancestors(seed,3)
        bridge.append({"root":root,"seed_function":seed,"seed_file":funcs.get(seed,{}).get("file"),
                       "seed_calls":funcs.get(seed,{}).get("calls",[]),"caller_ancestors":chain})

# Find dispatch callsites inside functions that directly reference either RAM root,
# and those within three reverse-call hops of such functions.
seed_set=set(root_seeds["0x03001C34"]+root_seeds["0x03003300"])
near=set(seed_set)
for item in bridge:
    near.update(x["caller"] for x in item["caller_ancestors"])
dispatch_candidates=[]
for c in calls:
    if c["caller"] in near:
        dispatch_candidates.append(c)

# Add direct call graph links for all player vtable method symbols.
method_callers={}
for r in rows:
    method_callers[r["symbol"]]=[
        {"caller":c["caller"],"file":c["file"],"line":c["line"],"instruction":c["instruction"]}
        for c in calls if c["target"]==r["symbol"]]

report={"status":"V31_PLAYER_INPUT_ROOT_CALLGRAPH_PRIORITIZED",
 "baseline_sha256":sha,"player_vtable":"0x0804E1B4","player_method_count":len(rows),
 "player_methods":rows,"global_root_references":refs,"root_seed_functions":root_seeds,
 "reverse_callgraph_depth":3,"root_to_dispatch_candidates":dispatch_candidates,
 "direct_method_body_callers":method_callers,
 "interpretation_limits":[
 "A function referencing a RAM root is not automatically the root object's update function; references may be literal pools or helper data.",
 "Reverse callgraph proximity is static reachability only and does not establish runtime ordering or receiver identity.",
 "Generic virtual dispatch sites are only candidates until object provenance and register dataflow are proven.",
 "The input state root 0x03003300 may be read by UI/background systems; this report does not label every reference as gameplay input.",
 "No ROM bytes modified; no playable Broly ROM built."]}
OUT.mkdir(parents=True,exist_ok=True)
(OUT/"PLAYER_INPUT_ROOT_CALLGRAPH_V31.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
md=["# V31 Player/Input Root Callgraph Prioritization","",
"- Status: "+report["status"],"- Baseline SHA256: "+sha,
"- Player vtable methods: 36","- Root-referencing functions: "+str(len(seed_set)),
"- Dispatch candidates within root functions / 3 caller hops: "+str(len(dispatch_candidates)),"",
"## Player vtable method targets","","| Slot | Offset | Method target | Symbol | Direct callers |","|---:|---:|---|---|---:|"]
for r in rows: md.append("| {slot} | {offset:#04x} | {target} | {symbol} | {n} |".format(**r,n=len(method_callers[r["symbol"]])))
for root,seeds in root_seeds.items():
    md += ["","## "+root+" references ("+str(len(refs[root]))+")"]
    for x in refs[root]: md.append("- "+x["symbol"]+" — "+x["file"]+":"+str(x["line"])+" — "+x["text"])
md += ["","## Root functions and reverse caller chains"]
for b in bridge:
    md += ["","### "+b["root"]+" via "+b["seed_function"]+" ("+str(len(b["caller_ancestors"]))+" ancestors)"]
    for x in b["caller_ancestors"]: md.append("- depth "+str(x["depth"])+": "+x["caller"]+" calls "+x["callee"])
md += ["","## Virtual dispatch candidates near root functions"]
for c in dispatch_candidates:
    md.append("- "+c["caller"]+" calls "+c["target"]+" — "+c["file"]+":"+str(c["line"]))
md += ["","## Interpretation limits"]+["- "+x for x in report["interpretation_limits"]]
(OUT/"PLAYER_INPUT_ROOT_CALLGRAPH_V31.md").write_text("\n".join(md)+"\n",encoding="utf-8")
print(json.dumps({"status":report["status"],"player_methods":len(rows),"root_functions":len(seed_set),"dispatch_candidates":len(dispatch_candidates)}))
