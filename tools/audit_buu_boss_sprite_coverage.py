#!/usr/bin/env python3
"""Audit extracted sprite/animation coverage for the 20 requested Buu's Fury Boss indices."""
import csv, json, sys
from pathlib import Path

CSV = Path(sys.argv[1])
OUT = Path(sys.argv[2])
BOSSES = [
    (29, "Broly"), (33, "Evil Buu"), (34, "Fat Buu"), (38, "Kid Buu"),
    (39, "Buu Cocoon"), (40, "Super Buu form 1"), (41, "Super Buu form 2"),
    (42, "Super Buu (Gotenks absorbed)"), (43, "Super Buu (Gohan absorbed) form 1"),
    (44, "Super Buu (Gohan absorbed) form 2"), (64, "Dabura"),
    (137, "Janemba"), (140, "Janemba alternate form"), (145, "Super Janemba"),
    (173, "Purple lizard soldier form 1"), (174, "Purple lizard soldier form 2"),
    (225, "Pui Pui"), (243, "Spopovich"), (291, "Yakon"), (294, "Yamu"),
]

with CSV.open(newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
result = []
failures = []
for idx, name in BOSSES:
    anims = [r for r in rows if int(r["character"]) == idx]
    frames = sum(int(r["frames"]) for r in anims)
    directional_frames = sum(int(r["frames"]) * int(r["directions"]) for r in anims)
    directions = sorted({int(r["directions"]) for r in anims})
    entry = {
        "game_character_index": idx,
        "name": name,
        "runtime_sprite_lookup_id": idx + 10,
        "structure_rom_offset": anims[0]["structure"] if anims else None,
        "animation_count": len(anims),
        "total_frames": frames,
        "total_directional_frame_cells": directional_frames,
        "direction_counts": directions,
        "animations": [
            {"animation": int(r["animation"]), "frames": int(r["frames"]),
             "directions": int(r["directions"]), "pointer": r["animation_pointer"],
             "png": r["png"]}
            for r in anims
        ],
    }
    result.append(entry)
    if not anims:
        failures.append(f"{idx} {name}: no extracted animation")
    elif directions != [4]:
        failures.append(f"{idx} {name}: unexpected direction counts {directions}")

total_animations = sum(x["animation_count"] for x in result)
total_frames = sum(x["total_frames"] for x in result)
total_directional = sum(x["total_directional_frame_cells"] for x in result)
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps({
    "status": "PASS" if not failures else "BLOCKED",
    "source_csv": str(CSV),
    "boss_count": len(BOSSES),
    "bosses_with_animation_data": sum(bool(x["animation_count"]) for x in result),
    "total_animation_records": total_animations,
    "total_animation_frames": total_frames,
    "total_directional_frame_cells": total_directional,
    "failures": failures,
    "entries": result,
}, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"Boss sprite coverage: {len(BOSSES)-len(failures)}/{len(BOSSES)}; "
      f"animation records={total_animations}; frames={total_frames}; "
      f"directional frame cells={total_directional}")
if failures:
    print("\n".join(failures), file=sys.stderr)
    raise SystemExit(2)
