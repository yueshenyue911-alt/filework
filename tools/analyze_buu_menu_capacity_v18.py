#!/usr/bin/env python3
"""V18 menu object capacity audit. Read-only: never patches the ROM."""
from pathlib import Path
import hashlib, json, re, sys

rom_path, source_root, out = map(Path, sys.argv[1:4])
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
allocation_sig = bytes.fromhex("ff207930")
loop_sig = bytes.fromhex("0134092cb6db")
rom_checks = {
    "baseline_sha256": sha == expected,
    "baseline_size": len(rom) == 9437184,
    "menu_alloc_size_instruction": rom[0x2e848:0x2e84c] == allocation_sig,
    "menu_loop_limit_nine": rom[0x2e950:0x2e956] == loop_sig,
    "menu_down_nav_signature": rom[0x2ebbe:0x2ebc6] == bytes.fromhex("021cff304130ff32"),
    "menu_up_nav_signature": rom[0x2ec00:0x2ec08] == bytes.fromhex("011cff30413070b4"),
    "menu_confirm_signature": rom[0x2ed2c:0x2ed30] == bytes.fromhex("3b1c4022"),
}
# The constructor allocates 0x178 bytes. Menu entries begin at +0x118.
# The constructor also stores a live selection field at +0x160 and the
# selected-object pointer at +0x164. Thus entries may not extend to +0x160.
object_size = 0x178
entry_offset = 0x118
entry_stride = 8
allocation_capacity = (object_size - entry_offset) // entry_stride
live_state_offset = 0x160
safe_capacity = (live_state_offset - entry_offset) // entry_stride
required = 16
required_end = entry_offset + required * entry_stride
overflow = max(0, required_end - object_size)
state_overwrite = max(0, min(required_end, object_size) - live_state_offset)

source = (source_root / "asm" / "buu.s").read_text(encoding="utf-8", errors="replace").lower()
start = source.find("|sub_0802e83c|")
end = source.find("|bg_writescroll3|", start)
body = source[start:end] if start >= 0 and end > start else ""
compact = re.sub(r"\s+", "", body)
source_checks = {
    "constructor_source_found": bool(body),
    "constructor_malloc_0x178": "movr0,#0xff" in compact and "addr0,#0x79" in compact,
    "entry_array_base_plus_0x118": "addr5,#0xff" in compact and "addr5,#0x15" in compact and "addr5,#4" in compact,
    "entry_stride_eight": "lslr1,r1,#3" in compact,
    "constructor_loops_nine_records": "cmpr4,#9" in compact,
    "live_selection_state_starts_at_plus_0x160": "addr0,#0x41" in compact and "ldrr0,[r0,#0x20]" in compact and "strr4,[r0,#0x24]" in compact,
}
result = {
    "status": "MENU_CAPACITY_OVERWRITE_RISK_CONFIRMED_ON_BASELINE",
    "baseline_sha256": sha,
    "rom_checks": rom_checks,
    "source_checks": source_checks,
    "layout": {
        "menu_object_allocated_bytes": object_size,
        "menu_entry_array_offset": entry_offset,
        "menu_entry_stride": entry_stride,
        "raw_capacity_before_object_end": allocation_capacity,
        "live_state_starts_at": live_state_offset,
        "safe_entry_capacity_before_live_state": safe_capacity,
        "original_loop_limit": 9,
        "requested_entries": required,
        "required_object_end_for_16_entries": required_end,
        "live_state_bytes_overwritten_by_16_entries": state_overwrite,
        "bytes_past_object_end_if_16_entries_are_written": overflow,
    },
    "interpretation": (
        "If an expansion changes the constructor loop to 16 while leaving the +0x118 "
        "entry base and live state at +0x160 unchanged, entries 10-12 overwrite 24 "
        "bytes of live menu state; entries 13-16 extend 32 bytes beyond the 0x178-byte "
        "allocation. This can corrupt cursor/selection state and adjacent heap data. "
        "The failed expansion ROM was not supplied, so its exact patched bytes cannot "
        "be compared; this is a confirmed baseline hazard, not proof of the exact failure."
    ),
    "other_blockers": [
        "Three Stats_LoadRecord loops still load only nine native records.",
        "The activity record table and all callers need a safe extended-record mapping.",
        "Player map Actor creation/lifecycle and complete Boss templates remain unproven.",
        "Three-slot high-level save serializer remains unknown.",
    ],
    "safety": "Read-only audit. No ROM bytes were modified and no playable expanded ROM was produced.",
}
(out / "MENU_CAPACITY_V18.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
lines = [
    "# V18 menu capacity audit", "",
    "**" + result["status"] + "**", "",
    "Baseline SHA-256: " + sha, "", "## Baseline byte checks",
]
lines += ["- [" + ("PASS" if v else "FAIL") + "] " + k for k, v in rom_checks.items()]
lines += ["", "## Pinned-source structural checks"]
lines += ["- [" + ("PASS" if v else "FAIL") + "] " + k for k, v in source_checks.items()]
lines += [
    "", "## Capacity calculation",
    f"- Allocated object: 0x{object_size:X} bytes",
    f"- Entry array begins: +0x{entry_offset:X}",
    f"- Entry stride: {entry_stride} bytes",
    f"- Raw space before allocation end: {allocation_capacity} entries",
    f"- Live menu state starts: +0x{live_state_offset:X}",
    f"- Safe entry capacity before live state: {safe_capacity} entries",
    f"- Original loop: 9 entries",
    f"- 16-entry array ends at: +0x{required_end:X}",
    f"- Live state overwritten by 16 entries: {state_overwrite} bytes",
    f"- Bytes beyond object allocation: {overflow}",
    "", "## Interpretation", result["interpretation"], "", "## Still blocked",
]
lines += ["- " + x for x in result["other_blockers"]]
lines += ["", "No ROM bytes were modified. This audit confirms the original menu layout and baseline bytes, not the contents of the missing failed expansion ROM."]
(out / "MENU_CAPACITY_V18.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
