#!/usr/bin/env python3
"""V17 targeted actor-lifecycle audit. Analysis only; never patches the ROM."""
from pathlib import Path
import hashlib, json, re, sys, csv

rom_path, source_root, out = map(Path, sys.argv[1:4])
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
expected_size = 9437184
out.mkdir(parents=True, exist_ok=True)

# The source is pinned by the calling workflow. These are source-level callsites,
# not a claim that the upstream ROM bytes equal the user's sixth-perfect ROM.
asm_root = source_root / "asm"
calls = []
for p in sorted(asm_root.glob("*.s")):
    data = p.read_text(encoding="utf-8", errors="replace")
    for n, line in enumerate(data.splitlines(), 1):
        if re.search(r"\bBL\s+\|Object_Construct8\|", line, re.I):
            calls.append({"file": str(p.relative_to(source_root)), "line": n, "instruction": line.strip()})

def read(rel):
    p = source_root / rel
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

construct8 = read("asm/Object_Construct8.s")
menu = read("asm/sub_0800273A.s")
class_tables = read("tools/research/CLASS_TABLES.csv")
combat = read("docs/COMBAT_RUNTIME.md")
naming = read("tools/lint/NAMING_LEDGER.csv")
checks = {
    "baseline_sha256": sha == expected,
    "baseline_size": len(rom) == expected_size,
    "object_construct8_source_present": "|Object_Construct8|" in construct8,
    "object_construct8_allocates_0xe00": "MOV      r7, #7" in construct8 and "LSL      r7, r7, #9" in construct8,
    "menu_init_calls_object_construct8": "BL       |Object_Construct8|" in menu,
    "menu_handler_calls_primary_refresh": "BL       |loc_0800EDF8|" in menu,
    "menu_handler_calls_secondary_refresh": "BL       |loc_0801064C|" in menu,
    "controller_class_table_08049504_present": "0x08049504,,,,,12,0x08049534" in class_tables,
    "combat_runtime_reference_present": "0x08012A3C..0x08012A7C" in combat and "0x0800FA2A" in combat,
    "enemy_damage_class_not_mislabeled_player": "0x0804C484" in combat and "enemy constructor's init body" in naming,
}
gates = [
    {"name": k, "passed": bool(v)} for k, v in checks.items()
]
gates.extend([
    {"name": "complete_player_actor_lifecycle", "passed": False,
     "detail": "Map Actor creation, movement/collision ownership, battle handoff, death/destruction and reconstruction are not proven."},
    {"name": "combat_chain_matches_sixth_perfect_baseline", "passed": False,
     "detail": "Combat runtime notes describe upstream reference SHA 940ad5f..., not baseline SHA dfaf...; baseline instruction signatures are not yet established."},
    {"name": "three_slot_save_roundtrip", "passed": False,
     "detail": "High-level save-slot serializer and byte-for-byte save/load roundtrip are unknown."},
    {"name": "complete_20_boss_46_ally_templates", "passed": False,
     "detail": "Complete player templates, animations, palettes, skills and battle behaviour are not established."},
])
result = {
    "status": "ANALYSIS_ADVANCED_BUILD_BLOCKED",
    "baseline_sha256": sha,
    "baseline_size": len(rom),
    "source_commit_expected": "91d367a9b81de83c80dc8da35f13db6b54696c80",
    "object_construct8_callers": calls,
    "object_construct8_call_count": len(calls),
    "checks": checks,
    "gates": gates,
    "safety": "No ROM bytes were modified. This audit cannot authorize a playable ROM build."
}
(out / "ACTOR_LIFECYCLE_V17.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
lines = [
    "# Actor lifecycle V17 automated audit",
    "",
    "**Status: " + result["status"] + "**",
    "",
    "- Baseline SHA-256: " + sha,
    "- Baseline size: " + str(len(rom)),
    "- Object_Construct8 source callsites: " + str(len(calls)),
    "",
    "## Checks",
]
lines.extend("- [" + ("PASS" if v else "FAIL") + "] " + k for k, v in checks.items())
lines.extend(["", "## Object_Construct8 callsites"])
lines.extend("- " + c["file"] + ":" + str(c["line"]) + " — " + c["instruction"] for c in calls)
lines.extend(["", "## Blocking gates"])
for g in gates:
    if not g["passed"]:
        lines.append("- [BLOCKED] " + g["name"] + " — " + g.get("detail", ""))
lines.extend(["", "Combat note: class 0x0804C484 is installed by the enemy constructor; its Battle_ApplyDamage slot is a victim damage path, not proof of the player Actor class.", "", "No ROM bytes were modified. The source reference image differs from the sixth-perfect baseline; source findings are leads only."])
(out / "ACTOR_LIFECYCLE_V17.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
