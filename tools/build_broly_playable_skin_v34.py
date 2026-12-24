#!/usr/bin/env python3
"""Build a minimal Broly playable-skin candidate from the pinned sixth-perfect ROM."""
from pathlib import Path
import hashlib, json, struct, sys

src, out, manifest = map(Path, sys.argv[1:4])
baseline = src.read_bytes()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
actual = hashlib.sha256(baseline).hexdigest()
if actual != expected or len(baseline) != 9437184:
    raise SystemExit(f"baseline mismatch: {actual}, {len(baseline)}")
rom = bytearray(baseline)
table = 0x6B82EC
type_index = 0
record = table + type_index * 24
sprite_field = record + 0x0E
old_sprite = struct.unpack_from("<H", rom, sprite_field)[0]
if old_sprite != 115:
    raise SystemExit(f"type 0 sprite signature mismatch: {old_sprite}")
# Verify the Broly structure via runtime ID 31 -> sprite table index 21.
ptr_table = 0x6B6BDC
ptr_off = ptr_table + 31 * 4 - 0x28
broly_ptr = struct.unpack_from("<I", rom, ptr_off)[0]
if broly_ptr != 0x086A9690:
    raise SystemExit(f"Broly sprite pointer mismatch: {broly_ptr:#x}")
if rom[broly_ptr - 0x08000000:broly_ptr - 0x08000000 + 4] != bytes.fromhex("13000010"):
    raise SystemExit("Broly sprite structure header mismatch")
# Change only the sprite lookup key in character type 0. Keep stats, skills,
# progression, native actor logic, and every other descriptor field unchanged.
struct.pack_into("<H", rom, sprite_field, 31)
if struct.unpack_from("<H", rom, sprite_field)[0] != 31:
    raise SystemExit("patched sprite key failed read-back")
diffs = [i for i,(a,b) in enumerate(zip(baseline,rom)) if a != b]
if diffs != [sprite_field]:
    raise SystemExit(f"unexpected diff set: {[hex(x) for x in diffs]}")
header_complement = (-sum(rom[0xA0:0xBD]) - 0x19) & 0xFF
if rom[0xBD] != header_complement:
    raise SystemExit("GBA header checksum mismatch")
out.parent.mkdir(parents=True, exist_ok=True)
out.write_bytes(rom)
data = {
 "status":"BROLY_PLAYABLE_SKIN_CANDIDATE_NOT_SEPARATE_ROSTER_CHARACTER",
 "baseline_sha256":actual,
 "output_sha256":hashlib.sha256(rom).hexdigest(),
 "rom_size":len(rom),
 "patch":{"character_type_index":0,"rom_offset":hex(sprite_field),"old_runtime_sprite_id":old_sprite,"new_runtime_sprite_id":31},
 "broly_sprite":{"runtime_sprite_id":31,"sprite_table_index":21,"structure_pointer":hex(broly_ptr)},
 "modified_offsets":[hex(x) for x in diffs],
 "checks":{"baseline_sha256":True,"baseline_size":True,"type0_signature":True,"broly_sprite_pointer":True,"single_field_diff":True,"rom_size_preserved":True,"gba_header_checksum":True},
 "scope":"Replaces the sprite key for character type 0 only; retains the original character record, controls, stats, skills, and progression.",
 "limitations":["This is a playable-skin candidate, not an independent Broly roster slot.","Only character type 0 is changed; other forms/types are untouched.","The Broly enemy sprite has four animation groups; in-game animation compatibility must be tested in an emulator before calling it stable.","No separate Broly stats or save data."]
}
manifest.parent.mkdir(parents=True,exist_ok=True)
manifest.write_text(json.dumps(data,indent=2),encoding="utf-8")
print(json.dumps(data,indent=2))
