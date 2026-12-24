#!/usr/bin/env python3
"""Resolve the Broly-relevant player-object class table from sixth-perfect ROM."""
from pathlib import Path
import hashlib, json, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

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
md=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
methods=[]
for i in range(36):
    raw=u32(class_table+i*4)
    signed=raw if raw<0x80000000 else raw-0x100000000
    address=(class_table+signed)|1
    target_even=address&~1
    window_start=max(BASE,target_even-0x10)
    window_off=window_start-BASE
    window=rom[window_off:window_off+0x30]
    decoded=[]
    for ins in md.disasm(window,window_start):
        decoded.append({"address":hex(ins.address),"bytes":ins.bytes.hex(),
                        "mnemonic":ins.mnemonic,"operands":ins.op_str})
    methods.append({"index":i,"raw":hex(raw),"signed_offset":signed,
                    "thumb_target":hex(address),"target_even":hex(target_even),
                    "target_halfword":hex(u16(target_even)),
                    "disassembly_window":decoded})

# Check the constructor's allocation, global registration, and initialization call.
checks={
 "factory_allocates_0x240": rom[0x104FE:0x10502].hex()=="09208001",
 "class_table_literal": class_table==0x0804E1B4,
 "global_player_object_pointer": global_ptr==0x03001C34,
 "factory_calls_record_select_indexed_15": rom[0x1053C:0x1053E].hex()=="0f21",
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
  "The factory installs class table 0x0804E1B4. Its helper initializes a 9*64-byte object and stores the new object through a global pointer; 0x03001C34 is separately referenced by scene code and is not asserted as this factory global without direct proof.",
  "Method slot 6 resolves to 0x08011050; it wraps loc_0801155C, which returns 2 only for second argument 15. This is a dispatch/type predicate candidate, not a proven movement callback.",
  "Method slot 23 resolves exactly to 0x08010BF2 (Thumb entry begins with PUSH {r3,r4,r5,r6,r7,lr}) and calls Battle_SpawnDamageObject at 0x08010BF8. This is a battle-interaction callback candidate, not the teardown routine.",
  "The class table is installed by the object factory, but the semantic roles of individual virtual slots and the full map movement/collision, battle handoff, death/revive and reconstruction ownership still require call-chain validation."
 ],
 "limitations":[
  "All 36 relative class-table entries are decoded from the pinned sixth-perfect baseline; names are not inferred from address proximity alone.",
  "This audit does not patch the ROM or prove runtime behavior.",
  "No Broly logical party state, menu entry, or persistent save record is implemented."
 ]
}
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps(result,indent=2))
