#!/usr/bin/env python3
"""Decode the player class's virtual entry points from the pinned baseline ROM."""
from pathlib import Path
import hashlib,json,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_BL,ARM_INS_BLX,ARM_INS_B,ARM_INS_BX
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

def decode(addr,limit=0x180):
    start=addr-base
    ins=[]
    for x in md.disasm(rom[start:min(len(rom),start+limit)],addr):
        item={"address":f"0x{x.address:08X}","bytes":x.bytes.hex(),
              "mnemonic":x.mnemonic,"operands":x.op_str}
        if x.id in (ARM_INS_BL,ARM_INS_BLX):
            item["call_target"]=f"0x{(x.operands[-1].imm & 0xFFFFFFFF):08X}" if x.operands and x.operands[-1].type==2 else None
        ins.append(item)
        if x.mnemonic=="bx" and x.op_str=="lr": break
        if x.mnemonic=="pop" and "pc" in x.op_str: break
    return ins

table=0x0804E1B4
methods=[]
for i in range(36):
    raw=u32(table+4*i)
    signed=raw if raw<0x80000000 else raw-0x100000000
    target=(table+signed)&0xFFFFFFFE
    methods.append({"slot":i,"byte_offset":f"0x{i*4:02X}","raw":f"0x{raw:08X}",
                    "target":f"0x{target:08X}","instructions":decode(target,0xC0)})
slot3=methods[3]
# Full vtable and class-table references; retain exact ROM addresses for every hit.
xref={}
for value,name in [(table,"player_class_table"),(0x03001C34,"player_global_root"),(0x0801003A,"slot3_entry")]:
    hits=[]
    needle=struct.pack("<I",value)
    pos=0
    while True:
        pos=rom.find(needle,pos)
        if pos<0: break
        hits.append(f"0x{base+pos:08X}")
        pos+=1
    xref[name]=hits
# Direct IO constants and common Thumb literal references to the GBA IO page.
io_words=[]
for off in range(0,len(rom)-3,4):
    v=struct.unpack_from("<I",rom,off)[0]
    if 0x04000000<=v<0x04000400:
        io_words.append({"address":f"0x{base+off:08X}","value":f"0x{v:08X}",
                         "keyinput":v==0x04000130})
# The vtable's slot 3 target is a table entry, not an independently named function
# in the upstream symbol index. Decode from the exact entry address.
result={
 "status":"PLAYER_VTABLE_SLOT3_DECODED_STATIC_INPUT_STILL_UNRESOLVED",
 "baseline_sha256":expected,"class_table":f"0x{table:08X}",
 "global_object_root":"0x03001C34",
 "slot3":slot3,"all_methods":methods,
 "references":xref,"io_constant_words":io_words,
 "keyinput_constant_present":any(x["keyinput"] for x in io_words),
 "interpretation":[
  "Slot 3 is the exact virtual entry 0x0801003A. It lies inside an upstream unreferenced code region beginning at 0x0801000A, so it must be decoded from the exact baseline address rather than inferred from the neighboring function label.",
  "The output lists its actual instructions and direct call targets. Calls to geometry, object, resource or list helpers are evidence to classify the method, not proof by function name alone.",
  "The 36 methods are decoded from relative offsets stored at 0x0804E1B4. Slot 0 remains the destructor/teardown candidate; slot 3 is not assumed to be the movement method until its body supports that interpretation.",
  "A missing direct KEYINPUT constant is not evidence that input is absent: the game may synthesize the I/O address or delegate reads to a library."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"PLAYER_RUNTIME_METHODS_V21.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# Player runtime methods V21","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Class table: 0x0804E1B4",
"- Global object root: 0x03001C34",
"- Slot 3 entry: 0x0801003A",
"- Direct KEYINPUT constant found: "+str(result["keyinput_constant_present"]),
"","## Slot 3 exact disassembly"]
lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in slot3["instructions"]]
lines += ["","## All 36 virtual entries"]
lines += ["- slot "+str(x["slot"])+" ("+x["byte_offset"]+") → "+x["target"] for x in methods]
lines += ["","## Baseline references"]
for k,v in xref.items(): lines.append("- "+k+": "+", ".join(v[:80]))
lines += ["","## GBA I/O constants"]
lines += ["- "+x["address"]+" → "+x["value"] for x in io_words]
if not io_words: lines.append("- No aligned direct I/O constant words.")
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"PLAYER_RUNTIME_METHODS_V21.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
