#!/usr/bin/env python3
"""Build a byte-verified Broly graphics-resource probe ROM.

This is deliberately not advertised as a playable character patch. It redirects
one reserved, unused resource descriptor to the verified Broly sprite table.
"""
from pathlib import Path
import hashlib, json, struct, sys

src, out, manifest = map(Path, sys.argv[1:4])
baseline = src.read_bytes()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
actual = hashlib.sha256(baseline).hexdigest()
if actual != expected or len(baseline) != 9437184:
    raise SystemExit(f"baseline mismatch: sha256={actual}, size={len(baseline)}")
rom = bytearray(baseline)
u16 = lambda off: struct.unpack_from("<H", rom, off)[0]
u32 = lambda off: struct.unpack_from("<I", rom, off)[0]

# Verify the ROM's native header complement before touching anything.
header_complement = (-sum(rom[0xA0:0xBD]) - 0x19) & 0xFF
if rom[0xBD] != header_complement:
    raise SystemExit(f"invalid baseline GBA header complement: stored={rom[0xBD]:02x}, expected={header_complement:02x}")

descriptor_base = u32(0x107E8)
sprite_pointer_base = u32(0x1715C)
if descriptor_base != 0x086B82EC or sprite_pointer_base != 0x086B6BDC:
    raise SystemExit("resource table pointer signature mismatch")
if rom[0x1713C:0x1714A].hex() != "c089074980004018403880697047":
    raise SystemExit("sprite getter signature mismatch")
if rom[0x13442:0x13446].hex() != "8a7a0275":
    raise SystemExit("Stats_LoadRecord descriptor-copy signature mismatch")

descriptor_index, runtime_sprite_id = 45, 31
field = descriptor_base - 0x08000000 + descriptor_index * 24 + 0x0E
if u16(field) != 0:
    raise SystemExit("reserved descriptor 45 is not blank; refusing to overwrite")
sprite_ptr_off = sprite_pointer_base - 0x08000000 + runtime_sprite_id * 4 - 0x28
sprite_struct = u32(sprite_ptr_off)
if sprite_struct != 0x086A9690 or rom[sprite_struct - 0x08000000:sprite_struct - 0x08000000 + 4] != bytes.fromhex("13000010"):
    raise SystemExit("Broly sprite structure verification failed")

rom[field:field+2] = struct.pack("<H", runtime_sprite_id)
if u16(field) != runtime_sprite_id or u32(sprite_ptr_off) != sprite_struct:
    raise SystemExit("patched resource lookup failed")
diffs = [i for i,(a,b) in enumerate(zip(baseline,rom)) if a != b]
if diffs != [field]:
    raise SystemExit(f"unexpected ROM diff: {[hex(x) for x in diffs]}")
if len(rom) != len(baseline):
    raise SystemExit("ROM size changed")
if rom[0xBD] != header_complement:
    raise SystemExit("header complement unexpectedly changed")

out.parent.mkdir(parents=True, exist_ok=True)
out.write_bytes(rom)
result = {
 "status":"BROLY_GRAPHICS_RESOURCE_PROBE_ONLY_NOT_PLAYABLE",
 "baseline_sha256":actual,
 "output_sha256":hashlib.sha256(rom).hexdigest(),
 "rom_size":len(rom),
 "patch":{"descriptor_index":descriptor_index,"rom_offset":hex(field),"old_value":0,"new_value":runtime_sprite_id},
 "broly_sprite":{"runtime_lookup_id":runtime_sprite_id,"structure_pointer":hex(sprite_struct)},
 "modified_offsets":[hex(x) for x in diffs],
 "checks":{"baseline_sha256":True,"baseline_size":True,"gba_header_complement":True,
 "resource_table_pointers":True,"sprite_getter_signature":True,"reserved_descriptor_was_empty":True,
 "broly_sprite_pointer":True,"single_field_diff":True,"rom_size_preserved":True},
 "not_implemented":["selectable roster entry","independent Broly stats/state","map player Actor replacement",
 "movement and collision","battle handoff/actions","death/revive","save/load persistence"]
}
manifest.parent.mkdir(parents=True,exist_ok=True)
manifest.write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps(result,indent=2))
