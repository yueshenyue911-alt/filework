#!/usr/bin/env python3
import hashlib,json,re,sys
from pathlib import Path
BASE,SOURCE,OUT=map(Path,sys.argv[1:4])
EXPECTED="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
sha=hashlib.sha256(BASE.read_bytes()).hexdigest()
if sha!=EXPECTED: raise SystemExit("baseline SHA mismatch")
files=sorted((SOURCE/"asm").rglob("*.s"))
records=[]
for p in files:
    lines=p.read_text(encoding="utf-8",errors="replace").splitlines()
    current=p.stem
    for i,line in enumerate(lines):
        if line.strip().startswith("|") and line.strip().endswith("|"):
            current=line.strip().strip("|")
        if re.search(r"DCD\s+0x03001C34\b",line,re.I):
            context=lines[max(0,i-55):min(len(lines),i+5)]
            cited=[]
            for x in lines[max(0,i-5):i+1]:
                m=re.search(r"cited by\s+(0x[0-9a-f]+)",x,re.I)
                if m:cited.append(m.group(1))
            rec={"file":str(p.relative_to(SOURCE)),"data_label":current,"line":i+1,
                 "cited_by":cited,"context":context}
            records.append(rec)
# Include named routines around the confirmed global-root references and key interaction helpers.
wanted=["sub_0802A03A.s","sub_08027B34.s","sub_08006EE8.s","buu.s"]
selected=[]
for rec in records:
    if Path(rec["file"]).name in wanted:
        selected.append(rec)
# Identify functions with explicit references to root data and collect their code before literal pool.
root_xrefs=[]
for rec in selected:
    for addr in rec["cited_by"]:
        root_xrefs.append({"literal_pool_file":rec["file"],"literal_pool_line":rec["line"],
                           "data_label":rec["data_label"],"code_reference":addr})
# Static semantic cues from the known player-root consumer function at 0x0802A03A.
semantics={
 "0x0802A03A":{"role":"player-object geometry/overlap response candidate",
  "evidence":["loads global pointer 0x03001C34","checks player object pointer and an indexed object","calls Object_GetPoints for both objects","compares rectangle/coordinate extents","writes a direction/state byte to the other object"],
  "not_proven":["not a player movement tick","not the input polling bridge","not a scene frame dispatcher"]},
 "0x0802B164":{"role":"indirect object method dispatch candidate",
  "evidence":["uses vtable offset 0x5c and register jump thunk","nearby literal pool includes 0x03001C34"],
  "not_proven":["receiver is not proven to be player actor"]},
 "0x0802DAE2":{"role":"list/geometry and state processing candidate",
  "evidence":["list method call and object bounds comparisons","nearby literal pool includes 0x03001C34"],
  "not_proven":["not proven to be player actor update"]},
 "0x0802E61C":{"role":"record/indexed selection and list processing",
  "evidence":["Record_SelectIndexed","loc_0800ED18","loc_08011944","nearby literal pool includes 0x03001C34"],
  "not_proven":["not a player movement tick"]}
}
report={"status":"V32_PLAYER_ROOT_LITERAL_XREFS_AND_INTERACTION_PATH_REVIEWED",
 "baseline_sha256":sha,"source_commit":"91d367a9b81de83c80dc8da35f13db6b54696c80",
 "root_literal_records":records,"selected_root_xrefs":root_xrefs,
 "function_semantic_review":semantics,
 "findings":["The strongest identified player-root consumer is 0x0802A03A, which uses player geometry in an object interaction/overlap response.",
 "The current root-to-input bridge remains unresolved; V31 found no literal 0x03003300 references in the pinned ASM text.",
 "Nearby 0x03001C34 literal pools do not by themselves prove every neighboring function is a player update."],
 "limitations":["The source disassembly is a pinned reference and has a different ROM hash from the user's baseline.",
 "No runtime trace or emulator instrumentation was performed.",
 "No ROM bytes were modified and no playable Broly ROM was built."]}
OUT.mkdir(parents=True,exist_ok=True)
(OUT/"PLAYER_ROOT_INTERACTION_V32.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
md=["# V32 Player Root Literal Xrefs and Interaction Review","",
"- Status: "+report["status"],"- Baseline SHA256: "+sha,
"- Literal pool records containing 0x03001C34: "+str(len(records)),"",
"## Player-root xref evidence"]
for x in root_xrefs: md.append("- "+x["code_reference"]+" references "+x["data_label"]+" in "+x["literal_pool_file"]+":"+str(x["literal_pool_line"]))
for addr,item in semantics.items():
 md += ["","## "+addr+" — "+item["role"],"Evidence:"]
 md += ["- "+z for z in item["evidence"]]
 md += ["Not proven:"]+["- "+z for z in item["not_proven"]]
md += ["","## Findings"]+["- "+z for z in report["findings"]]
md += ["","## Limitations"]+["- "+z for z in report["limitations"]]
(OUT/"PLAYER_ROOT_INTERACTION_V32.md").write_text("\n".join(md)+"\n",encoding="utf-8")
print(json.dumps({"status":report["status"],"root_literal_records":len(records),"xref_records":len(root_xrefs)}))
