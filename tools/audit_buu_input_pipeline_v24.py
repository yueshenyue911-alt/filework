#!/usr/bin/env python3
"""Baseline-verified trace of GBA KEYINPUT polling and the key-state event queue."""
from pathlib import Path
import csv,hashlib,json,re,struct,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from capstone.arm import ARM_INS_BL,ARM_INS_BLX,ARM_INS_LDR,ARM_OP_MEM,ARM_OP_IMM,ARM_OP_REG
rom_path,source_root,out=map(Path,sys.argv[1:4])
rom=rom_path.read_bytes()
expected="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
base=0x08000000; code_end=0x0806D4E0
if len(rom)!=9437184 or hashlib.sha256(rom).hexdigest()!=expected:
    raise SystemExit("Baseline mismatch; refusing to analyze.")
def u16(a): return struct.unpack_from("<H",rom,a-base)[0]
def u32(a): return struct.unpack_from("<I",rom,a-base)[0]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB); md.detail=True

def decode(addr,limit=0x100):
    seq=[]
    for ins in md.disasm(rom[addr-base:min(len(rom),addr-base+limit)],addr):
        row={"address":f"0x{ins.address:08X}","bytes":ins.bytes.hex(),
             "mnemonic":ins.mnemonic,"operands":ins.op_str}
        if ins.id in (ARM_INS_BL,ARM_INS_BLX) and ins.operands and ins.operands[-1].type==ARM_OP_IMM:
            row["call_target"]=f"0x{ins.operands[-1].imm & 0xFFFFFFFF:08X}"
        seq.append(row)
        if ins.mnemonic=="bx" and ins.op_str=="lr": break
        if ins.mnemonic=="pop" and "pc" in ins.op_str: break
    return seq

# Find direct callsites to the proven input polling entry and PC-relative references to g_KeyState.
poll_calls=[]
key_state_refs=[]
for off in range(0,code_end-base-4,2):
    addr=base+off
    ins=next(md.disasm(rom[off:off+4],addr,count=1),None)
    if not ins: continue
    if ins.id in (ARM_INS_BL,ARM_INS_BLX) and ins.operands and ins.operands[-1].type==ARM_OP_IMM:
        if (ins.operands[-1].imm & 0xFFFFFFFF)==0x0803D4A0:
            poll_calls.append({"address":f"0x{addr:08X}","mnemonic":ins.mnemonic,"target":"0x0803D4A0"})
    if ins.id==ARM_INS_LDR and len(ins.operands)>=2 and ins.operands[1].type==ARM_OP_MEM and ins.reg_name(ins.operands[1].mem.base)=="pc":
        lit=((addr+4)&~3)+ins.operands[1].mem.disp
        if base<=lit<base+len(rom)-3 and u32(lit)==0x03003300:
            key_state_refs.append({"instruction":f"0x{addr:08X}","literal":f"0x{lit:08X}"})

# Exact frame descriptor bytes and key state global.
frame=0x087B5B80
frame_words=[{"offset":f"+0x{i*4:02X}","value":f"0x{u32(frame+i*4):08X}"} for i in range(12)]
# Find all aligned words which directly name the state and input API entry points.
targets=[0x03003300,0x0803D4A0,0x0804023C,0x08040314,0x08040332,0x08040344,0x08040292,0x080402F0]
word_xrefs={}
for target in targets:
    needle=struct.pack("<I",target); hits=[]; pos=0
    while True:
        pos=rom.find(needle,pos)
        if pos<0: break
        hits.append(f"0x{base+pos:08X}"); pos+=1
    word_xrefs[f"0x{target:08X}"]=hits[:500]

# Source-level corroboration for the IRQ caller and memory layout.
source_paths=["asm/Irq_WriteEnable3.s","asm/sub_0803D478.s","asm/loc_080401F4.s",
              "asm/sub_08040292.s","asm/sub_080402F0.s","asm/sub_08040314.s",
              "asm/Struct_ZeroFields.s","docs/RAM_LEDGER.csv","asm/ram.inc"]
source_evidence={}
for rel in source_paths:
    p=source_root/rel
    if not p.exists(): continue
    lines=p.read_text(encoding="utf-8",errors="replace").splitlines()
    keep=[]
    for i,line in enumerate(lines):
        if any(t in line for t in ("loc_0803D4A0","g_KeyState","03003300","loc_0804023A","sub_08040314","sub_08040292","sub_080402F0","Struct_ZeroFields","KEYINPUT")):
            keep.append({"line":i+1,"text":line.strip(),
                         "context":[x.strip() for x in lines[max(0,i-2):min(len(lines),i+4)] ]})
    if keep: source_evidence[rel]=keep

result={
 "status":"GBA_KEYINPUT_POLL_AND_KEY_EVENT_QUEUE_CONFIRMED_PLAYER_CONSUMER_TRACE_PENDING",
 "baseline_sha256":expected,
 "hardware_input":{
  "poll_entry":"0x0803D4A0","read_instruction":"0x0803D4A6",
  "io_base_literal":"0x04000120","offset":"0x10","resolved_register":"0x04000130",
  "input_is_active_low":True,"normalization_instruction":"MVN r1,r0",
  "update_helper":"0x0804023C","update_helper_label":"loc_0804023A + 2"
 },
 "input_state":{
  "global":"0x03003300","frame_descriptor":"0x087B5B80",
  "frame_descriptor_words":frame_words,
  "layout":{
   "0x00":"ring-buffer event count (byte)","0x02":"previous held-key mask (halfword)",
   "0x04":"newly pressed-key mask (halfword)","0x06":"released-key mask (halfword)",
   "0x08":"64-entry ring buffer of newly pressed masks (halfwords)",
   "0x88":"64-entry timestamp/sequence metadata area (word stride)"
  }
 },
 "poll_callsites":poll_calls,"key_state_literal_refs":key_state_refs,
 "word_xrefs":word_xrefs,
 "input_api_disassembly":{
  "poll":decode(0x0803D4A0,0x50),
  "state_update":decode(0x0804023A,0x60),
  "event_queue_read":decode(0x08040314,0x20),
  "event_bit_scan":decode(0x08040332,0x20),
  "event_time_read":decode(0x08040344,0x20),
  "event_mask_match":decode(0x08040292,0x80),
  "event_sequence_match":decode(0x080402F0,0x40)
 },
 "source_evidence":source_evidence,
 "interpretation":[
  "The LDRH at 0x0803D4A6 reads 0x04000130 exactly: a literal 0x04000120 plus offset 0x10. The MVN instruction converts the active-low hardware bits to the active-high game mask.",
  "The poller passes the normalized mask to 0x0804023C, which updates held/pressed/released masks and appends newly pressed keys to a 64-entry event ring.",
  "Irq_WriteEnable3 is a confirmed caller of the poller. Other poll callsites are listed only when decoded from baseline bytes.",
  "This establishes the hardware input pipeline, but does not yet prove which player movement routine consumes which key bits. That requires tracing the readers/callbacks from the key-state structure into the active map Actor."
 ],
 "rom_modified":False
}
out.mkdir(parents=True,exist_ok=True)
(out/"INPUT_PIPELINE_V24.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
lines=["# GBA input pipeline V24","",
"**Status: "+result["status"]+"**",
"- Baseline SHA-256: "+expected,
"- Poller: 0x0803D4A0",
"- Hardware read: 0x0803D4A6 → 0x04000130",
"- State update helper: 0x0804023C",
"- Key-state global: 0x03003300",
"- Poll callsites found in baseline: "+str(len(poll_calls)),
"- Direct key-state literal references found: "+str(len(key_state_refs)),
"","## Input state layout"]
for k,v in result["input_state"]["layout"].items(): lines.append("- "+k+": "+v)
lines += ["","## Frame descriptor 0x087B5B80"]
lines += ["- "+x["offset"]+": "+x["value"] for x in frame_words]
lines += ["","## Poller callsites"]
lines += ["- "+x["address"]+" → "+x["target"] for x in poll_calls]
lines += ["","## Poller disassembly"]
lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in result["input_api_disassembly"]["poll"]]
lines += ["","## State update disassembly"]
lines += ["- "+x["address"]+": "+x["mnemonic"]+" "+x["operands"] for x in result["input_api_disassembly"]["state_update"]]
lines += ["","## Key-state references"]
lines += ["- "+x["instruction"]+" loads literal "+x["literal"] for x in key_state_refs]
lines += ["","## Interpretation"]+["- "+x for x in result["interpretation"]]
lines += ["","No ROM bytes were modified."]
(out/"INPUT_PIPELINE_V24.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print("\n".join(lines))
