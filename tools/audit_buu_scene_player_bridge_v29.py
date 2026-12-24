#!/usr/bin/env python3
import hashlib, json, re, csv
from pathlib import Path

BASE=Path("baseline/Dragon_Ball_Z_Buus_Fury_xp_gear_level1.gba")
ASM=Path("upstream/asm")
OUT=Path("out")
OUT.mkdir(exist_ok=True)
EXPECTED="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
ROM=BASE.read_bytes()
sha=hashlib.sha256(ROM).hexdigest()
if sha != EXPECTED:
    raise SystemExit(f"BASELINE_SHA_MISMATCH expected={EXPECTED} got={sha}")

files=sorted(ASM.rglob("*.s"))
label_re=re.compile(r'^\s*\|([^|]+)\|\s*$')
call_re=re.compile(r'\bBL(?:X)?\s+(?:\|([^|]+)\||([A-Za-z_][A-Za-z0-9_]*))',re.I)
functions={}
callers={}
for p in files:
    lines=p.read_text(errors="replace").splitlines()
    current=None
    for n,line in enumerate(lines,1):
        m=label_re.match(line)
        if m:
            current=m.group(1)
            functions.setdefault(current,{"file":str(p),"line":n,"body":[]})
        if current:
            functions[current]["body"].append(line)
        cm=call_re.search(line)
        if cm and current:
            target=cm.group(1) or cm.group(2)
            callers.setdefault(target,[]).append({"caller":current,"file":str(p),"line":n,"instruction":line.strip()})

def resolve_label(addr):
    return [{"symbol":name,"file":meta["file"],"line":meta["line"]}
            for name,meta in functions.items() if addr.lower() in name.lower()]

targets=["sub_080115B0","sub_080067D6","loc_080058C6","loc_080067F4","sub_08011A1E",
         "loc_0800664E","sub_080067DC","sub_08005740","sub_0800589C","sub_08005864",
         "sub_08005620","sub_08005E3A","sub_08050A24","sub_0804FCCC"]
target_report={}
for t in targets:
    target_report[t]={"definitions":resolve_label(t),"callers":callers.get(t,[])}

table_hits=[]
for p in files:
    for i,line in enumerate(p.read_text(errors="replace").splitlines(),1):
        if "0804E1B4" in line:
            table_hits.append({"file":str(p),"line":i,"text":line.strip()})
csv_path=Path("upstream/tools/research/CLASS_TABLES.csv")
player_slots=[]
if csv_path.exists():
    with csv_path.open(newline="",errors="replace") as f:
        for row in csv.DictReader(f):
            if "0x0804E1B4" in " ".join(str(v) for v in row.values()):
                player_slots.append(row)

root_refs={"0x03001C34":[],"0x03003300":[]}
for p in files:
    current=""
    for n,line in enumerate(p.read_text(errors="replace").splitlines(),1):
        m=label_re.match(line)
        if m: current=m.group(1)
        for root in root_refs:
            if root.lower() in line.lower():
                root_refs[root].append({"symbol":current,"file":str(p),"line":n,"text":line.strip()})

checks=[]
for off,val,label in [(0x10B6C,0x03001C34,"player_global_root_literal"),
                      (0x10F2C,0x03001C34,"player_global_clear_literal_a"),
                      (0x52B5C,0x03001C34,"player_global_clear_literal_b")]:
    got=int.from_bytes(ROM[off:off+4],"little")
    checks.append({"offset":hex(off),"expected":hex(val),"actual":hex(got),"name":label,"pass":got==val})

report={
 "status":"V29_SCENE_DISPATCH_AND_PLAYER_BRIDGE_ENUMERATED",
 "baseline":{"path":str(BASE),"size":len(ROM),"sha256":sha,"pass":sha==EXPECTED},
 "source":{"repository":"siruiusamory-cmyk/buusfury-disasm","commit":"91d367a9b81de83c80dc8da35f13db6b54696c80","asm_files":len(files)},
 "rom_checks":checks,"target_functions":target_report,
 "player_vtable_table_references":table_hits,"player_vtable_slots":player_slots,
 "global_root_references":root_refs,
 "limitations":[
  "Pinned disassembly is reference source; its ROM hash differs from user's baseline.",
  "A BL reference to a generic helper does not prove runtime object type at that callsite.",
  "Static audit does not prove the full scene frame loop or input-to-player dataflow.",
  "No ROM bytes were modified and no playable Broly ROM was built."
 ]}
Path("out/SCENE_PLAYER_BRIDGE_V29.json").write_text(json.dumps(report,indent=2))
lines=["# V29 Scene Dispatch and Player Bridge Audit","",
 "Status: "+report["status"],"Baseline SHA256: "+sha,"Baseline bytes: "+str(len(ROM)),
 "Upstream ASM files scanned: "+str(len(files)),"","## ROM byte checks"]
for c in checks:
    lines.append(("- PASS " if c["pass"] else "- FAIL ")+c["name"]+" offset "+c["offset"]+" expected "+c["expected"]+" actual "+c["actual"])
lines += ["","## Function definitions and callers"]
for t,v in target_report.items():
    lines += ["","### "+t,"Definitions: "+json.dumps(v["definitions"]),"Caller count: "+str(len(v["callers"]))]
    for c in v["callers"][:80]:
        lines.append("- "+c["caller"]+" — "+c["file"]+":"+str(c["line"])+" — "+c["instruction"])
lines += ["","## Player vtable evidence","Table references: "+json.dumps(table_hits),"Slot rows: "+str(len(player_slots))]
for row in player_slots: lines.append("- "+str(row))
lines += ["","## Global root source references"]
for root,refs in root_refs.items():
    lines.append("### "+root+" ("+str(len(refs))+" references)")
    for x in refs: lines.append("- "+x["symbol"]+" — "+x["file"]+":"+str(x["line"])+" — "+x["text"])
lines += ["","## Interpretation limits"]+["- "+x for x in report["limitations"]]
Path("out/SCENE_PLAYER_BRIDGE_V29.md").write_text("\n".join(lines)+"\n")
if not all(x["pass"] for x in checks): raise SystemExit("ROM signature check failed")
print(json.dumps({"status":report["status"],"asm_files":len(files),"targets":len(targets),
                  "checks_passed":sum(x["pass"] for x in checks),"report":"out/SCENE_PLAYER_BRIDGE_V29.md"}))
