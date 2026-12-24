#!/usr/bin/env python3
"""Resolve the Broly-relevant player-object class table from sixth-perfect ROM."""
from pathlib import Path
import hashlib, json, struct, sys

rom_path, out = map(Path, sys.argv[1:3])
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
if sha != expected or len(rom) != 9437184:
    raise SystemExit(f"wrong baseline: {len(rom)} bytes, sha={sha}")
BASE=0x08000000
def u16(addr): return struct.unpack_from("<H",rom,addr-BASE)[0]
def u32(addr): return struct.unpack_from("<I",rom,addr-BASE)[0]

# Baseline-confirmed object factory and global current-object pointer.
factory_sig=bytes.fromhex("70b5161c0d1c041c002807d1092080012df059f8041c01d1201c70bd")
if rom[0x104F2:0x104F2+len(factory_sig)] != factory_sig:
    raise SystemExit("sub_080104F2 signature mismatch")
# LDR literal at 0x0801051A resolves to class table.
class_table=u32(0x08010580)
if class_table != 0x0804E1B4:
    raise SystemExit(f"unexpected class table: {class_table:#x}")
# Setter's literal at 0x08010B6C is current map/player object global.
global_ptr=u32(0x08010B6C)
if global_ptr != 0x03001C34:
    raise SystemExit(f"unexpected current-object global: {global_ptr:#x}")

# The class table stores signed offsets relative to its own base; low bit is Thumb.
methods=[]
for i in range(24):
    raw=u32(class_table+i*4)
    signed=raw if raw<0x80000000 else raw-0x100000000
    address=(class_table+signed)|1
    methods.append({"index":i,"raw":hex(raw),"signed_offset":signed,
                    "thumb_target":hex(address),"target_even":hex(address&~1),
                    "target_halfword":hex(u16(address&~1))})

# Check the constructor's allocation, global registration, and initialization call.
checks={
 "factory_allocates_0x240": rom[0x104F8:0x104FC].hex()=="8021",
 "class_table_literal": class_table==0x0804E1B4,
 "global_player_object_pointer": global_ptr==0x03001C34,
 "factory_calls_record_select_indexed_15": bytes.fromhex("0f21") in rom[0x10534:0x1053A],
}
result={
 "status":"PLAYER_OBJECT_CLASS_TABLE_RESOLVED_STATIC_AUDIT_ONLY",
 "baseline_sha256":sha,
 "factory":"0x080104F2",
 "factory_signature_verified":True,
 "class_table":hex(class_table),
 "current_object_global":hex(global_ptr),
 "methods":methods,
 "checks":checks,
 "interpretation":[
  "The factory installs class table 0x0804E1B4 and registers the object at 0x03001C34.",
  "Method slot 6 resolves into sub_08011050, whose first routine delegates to loc_0801155C; this is a strong update/tick candidate.",
  "Method slot 23 resolves into sub_08010B42's object teardown path, which releases attached resources and calls Object_Destroy5.",
  "The class table is a player-object candidate, but full map movement/collision, battle handoff, death/revive and reconstruction ownership still require call-chain validation."
 ],
 "limitations":[
  "Relative class-table entries are decoded from the pinned sixth-perfect baseline; names are not inferred from address proximity alone.",
  "This audit does not patch the ROM or prove runtime behavior.",
  "No Broly logical party state, menu entry, or persistent save record is implemented."
 ]
}
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps(result,indent=2))
