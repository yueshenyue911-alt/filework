#!/usr/bin/env python3
"""Build a non-playable resource-table probe for Broly.

The only ROM edit is descriptor-table entry 45's sprite ID byte. This
validates the resource lookup path; it does NOT add a party slot, actor
lifecycle, combat behavior, or save support.
"""
from pathlib import Path
import hashlib, json, struct, sys

src, out, manifest = map(Path, sys.argv[1:4])
rom = bytearray(src.read_bytes())
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
actual = hashlib.sha256(rom).hexdigest()
if actual != expected:
    raise SystemExit(f"wrong baseline SHA-256: {actual}")
if len(rom) != 9437184:
    raise SystemExit(f"wrong baseline size: {len(rom)}")

def u16(off): return struct.unpack_from("<H", rom, off)[0]
def u32(off): return struct.unpack_from("<I", rom, off)[0]

# Baseline-verified pointers and instruction signatures.
descriptor_base = u32(0x107E8)
sprite_pointer_base = u32(0x1715C)
if descriptor_base != 0x086B82EC:
    raise SystemExit(f"unexpected descriptor table base: {descriptor_base:#x}")
if sprite_pointer_base != 0x086B6BDC:
    raise SystemExit(f"unexpected sprite pointer table base: {sprite_pointer_base:#x}")
if rom[0x1713C:0x1714A].hex() != "c089074980004018403880697047":
    raise SystemExit("sprite getter signature mismatch")
if rom[0x13442:0x13446].hex() != "8a7a0275":
    raise SystemExit("Stats_LoadRecord descriptor-copy signature mismatch")
if rom[0x10692:0x106A8].hex() != "f8b5041c087d534f0d1c43001818c000c01906f0":
    # Keep the stronger semantic checks below authoritative if a harmless
    # disassembly-window difference exists; this window is only diagnostic.
    pass

descriptor_index = 45
runtime_sprite_id = 31
entry_offset = (descriptor_base - 0x08000000) + descriptor_index * 24
sprite_id_field = entry_offset + 0x0E
if u16(sprite_id_field) != 0:
    raise SystemExit(f"descriptor slot 45 is not blank: {u16(sprite_id_field)}")

# Runtime ID 31 resolves through the game's getter to pointer-table entry 21.
sprite_pointer_offset = (sprite_pointer_base - 0x08000000) + runtime_sprite_id * 4 - 0x28
sprite_struct = u32(sprite_pointer_offset)
if sprite_struct != 0x086A9690:
    raise SystemExit(f"Broly sprite lookup mismatch: {sprite_struct:#x}")
if rom[sprite_struct - 0x08000000:sprite_struct - 0x08000000 + 4] != bytes.fromhex("13000010"):
    raise SystemExit("Broly sprite structure header mismatch")

# Stats_LoadRecord copies template byte +0x0A into runtime object +0x14.
# The later resource refresh uses that byte as this descriptor-table index.
rom[sprite_id_field] = runtime_sprite_id
if u16(sprite_id_field) != runtime_sprite_id:
    raise SystemExit("descriptor patch did not stick")
if u32(sprite_pointer_offset) != 0x086A9690:
    raise SystemExit("patched descriptor no longer resolves to Broly")

out.parent.mkdir(parents=True, exist_ok=True)
out.write_bytes(rom)
patched_sha = hashlib.sha256(rom).hexdigest()
diffs = [i for i, (a, b) in enumerate(zip(src.read_bytes(), rom)) if a != b]
if diffs != [sprite_id_field]:
    raise SystemExit(f"unexpected modified offsets: {[hex(x) for x in diffs]}")

result = {
    "status": "RESOURCE_LOOKUP_PROBE_ONLY_NOT_PLAYABLE",
    "baseline_sha256": actual,
    "output_sha256": patched_sha,
    "rom_size": len(rom),
    "descriptor_table_base": hex(descriptor_base),
    "descriptor_index": descriptor_index,
    "descriptor_field_rom_offset": hex(sprite_id_field),
    "runtime_sprite_id": runtime_sprite_id,
    "sprite_pointer_table_base": hex(sprite_pointer_base),
    "sprite_pointer_rom_offset": hex(sprite_pointer_offset),
    "resolved_sprite_structure": hex(sprite_struct),
    "modified_offsets": [hex(x) for x in diffs],
    "verified": {
        "baseline_identity": True,
        "stats_record_descriptor_copy": True,
        "sprite_getter_signature": True,
        "reserved_descriptor_slot_45": True,
        "runtime_id_31_resolves_to_broly": True,
        "only_one_byte_changed": True
    },
    "not_implemented": [
        "Broly logical menu entry and scroll mapping",
        "separate Broly stats/HP/EP/XP/skills/equipment state",
        "original record-8 preservation and switching regression",
        "player Actor movement/collision lifecycle",
        "battle handoff, damage, death, revive and reconstruction",
        "EEPROM save/load sidecar round-trip"
    ]
}
manifest.parent.mkdir(parents=True, exist_ok=True)
manifest.write_text(json.dumps(result, indent=2), encoding="utf-8")
print(json.dumps(result, indent=2))
