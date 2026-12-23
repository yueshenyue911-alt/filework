#!/usr/bin/env python3
"""Set every Buu's Fury equipment XP-bonus requirement to level 1.

Only the required-level byte (+0x15 in each 0x2C-byte equipment record)
is changed. The actual XP bonus (+0x1C), stats, effect scripts, item names,
and all previous ROM modifications are preserved.
"""
from pathlib import Path
import hashlib, json, sys

BASE = Path(sys.argv[1])
OUT = Path(sys.argv[2])
MANIFEST = Path(sys.argv[3]) if len(sys.argv) > 3 else OUT.with_suffix(".json")
EXPECTED_BASE_SHA256 = "d5cef347b0cc3d4aae0d6635622ec0bd1d1bd7d809eaa4f8e722797a6b14179a"
ROM_SIZE = 9437184
EQUIPMENT_TABLE_VA = 0x086F82EC
ROM_VA_BASE = 0x08000000
ENTRY_SIZE = 0x2C
REQUIRED_LEVEL_OFFSET = 0x15
XP_BONUS_OFFSET = 0x1C

# Every equipment record whose stored XP bonus is nonzero.
# (ID, current required level, item name, XP bonus in 1/256ths)
XP_GEAR = [
    (49, 50, "1 Ton Armbands", 26),
    (52, 70, "2 Ton Armbands", 52),
    (57, 90, "10 Ton Armbands", 85),
    (62, 110, "20 Ton Armbands", 128),
    (67, 130, "100 Ton Armbands", 192),
    (72, 150, "Kiloton Armbands", 256),
    (83, 50, "1 Ton Boots", 26),
    (86, 71, "2 Ton Boots", 52),
    (90, 91, "10 Ton Boots", 85),
    (96, 111, "20 Ton Boots", 128),
    (102, 131, "100 Ton Boots", 192),
    (106, 150, "Kiloton Boots", 256),
    (144, 96, "Polka-Dot Kazoo", 85),
]

def main():
    src = BASE.read_bytes()
    assert len(src) == ROM_SIZE, f"unexpected ROM size: {len(src)}"
    base_sha = hashlib.sha256(src).hexdigest()
    assert base_sha == EXPECTED_BASE_SHA256, (
        f"not the confirmed fifth-perfect ROM: {base_sha}"
    )

    out = bytearray(src)
    changes = []
    table_off = EQUIPMENT_TABLE_VA - ROM_VA_BASE
    for item_id, expected_level, name, expected_bonus in XP_GEAR:
        entry = table_off + item_id * ENTRY_SIZE
        level_off = entry + REQUIRED_LEVEL_OFFSET
        bonus_off = entry + XP_BONUS_OFFSET
        actual_level = src[level_off]
        actual_bonus = int.from_bytes(src[bonus_off:bonus_off + 4], "little")
        assert actual_level == expected_level, (
            f"{name} (ID {item_id}) level mismatch: {actual_level} != {expected_level}"
        )
        assert actual_bonus == expected_bonus, (
            f"{name} (ID {item_id}) XP bonus mismatch: {actual_bonus} != {expected_bonus}"
        )
        out[level_off] = 1
        changes.append({
            "id": item_id,
            "name": name,
            "rom_offset": hex(level_off),
            "old_required_level": actual_level,
            "new_required_level": 1,
            "xp_bonus_256ths": actual_bonus,
            "xp_multiplier": (256 + actual_bonus) / 256,
        })

    changed = [i for i, (a, b) in enumerate(zip(src, out)) if a != b]
    expected = sorted(
        table_off + item_id * ENTRY_SIZE + REQUIRED_LEVEL_OFFSET
        for item_id, _, _, _ in XP_GEAR
    )
    assert changed == expected, [hex(x) for x in changed]

    # Recalculate the GBA header complement checksum.
    out[0xBD] = (-sum(out[0xA0:0xBD]) - 0x19) & 0xFF
    assert (sum(out[0xA0:0xBE]) + 0x19) & 0xFF == 0

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(out)
    manifest = {
        "file": OUT.name,
        "bytes": len(out),
        "sha256": hashlib.sha256(out).hexdigest(),
        "base_sha256": base_sha,
        "change_summary": "All 13 equipment items with a nonzero enemy-kill XP bonus now require level 1 to equip.",
        "items_changed": changes,
        "changed_equipment_level_bytes": len(changes),
        "xp_bonus_values_preserved": True,
        "stats_and_effect_scripts_preserved": True,
        "previous_fifth-perfect_features_preserved": [
            "free-cursor teleport behavior",
            "Instant Transmission usable outside combat",
            "permanent Instant Transmission for every playable character",
            "all eligible enemy equipment and supply drops guaranteed",
            "eight small coins plus one guaranteed large coin per enemy",
            "three-slot save selection and manual confirmation",
            "all other original game logic",
        ],
        "header_checksum": out[0xBD],
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(manifest, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
