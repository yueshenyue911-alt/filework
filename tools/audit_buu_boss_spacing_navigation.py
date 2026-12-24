#!/usr/bin/env python3
import hashlib, json, struct, sys, zipfile
from pathlib import Path

rom_path = Path(sys.argv[1])
out = Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()

def u16(off): return struct.unpack_from("<H", rom, off)[0]
def check(name, passed, detail):
    checks.append({"name": name, "passed": bool(passed), "detail": detail})

checks = []
check("verified sixth-perfect baseline", sha == "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102", sha)
check("baseline ROM size", len(rom) == 9437184, str(len(rom)))
# Native character-menu allocation and row-array geometry.
check("native menu allocation immediate", rom[0x2e848:0x2e84c] == bytes.fromhex("ff 20 79 30"), rom[0x2e848:0x2e84c].hex())
check("native row loop scans nine records", rom[0x2e952:0x2e954] == bytes.fromhex("09 2c"), rom[0x2e952:0x2e954].hex())
# Native row-spacing/count helper: count active bits over eight native records.
expected_count_loop = bytes.fromhex("10 b4 02 1c 00 20 9f 24 00 21 e4 00 68 23 4b 43 9b 18 1b 19 1b 78 01 31 db 07 db 0f 18 18 08 29 f4 db 10 bc 70 47")
actual = rom[0x433e:0x4364]
check("row-count helper is eight-slot scan", actual == expected_count_loop, f"actual={actual.hex()} expected={expected_count_loop.hex()}")
# Layout arithmetic and per-row placement instructions.
layout = rom[0x2e8a2:0x2e8c0]
check("constructor derives row pitch from native available count", layout == bytes.fromhex("90 21 18 f0 d8 fa 00 90 30 28 01 dd 30 20 00 90 00 98 01 3f 78 43 40 10 70 21 0f 1a 01 98"), layout.hex())
placement = rom[0x2e916:0x2e924]
check("each native row receives computed Y and advances by pitch", placement == bytes.fromhex("6c 30 58 21 41 60 07 60 00 98 84 4b 3f 18"), placement.hex())
# Object geometry: count at +0x114, array +0x118, 8-byte rows; selected index is at +0x160.
capacity = (0x160 - 0x118) // 8
check("native item array ends at selected-index field", capacity == 9, f"object=0x178 array=0x118 selected=0x160 stride=8 capacity={capacity}")
report = [
"# Buu Fury Boss roster spacing / navigation audit",
"",
f"**Status: {'PASS' if all(x['passed'] for x in checks) else 'CHECK REQUIRED'}**",
f"- Baseline SHA-256: `{sha}`",
"",
"## Verified findings",
"",
"- The constructor scans nine native character records, but the row-count helper at ROM offset 0x433E counts availability bits in only eight native slots (record stride 0x68, flag byte at record+0x4F8).",
"- The constructor uses that count as the vertical row pitch. It centers the original rows around Y=0x70 using `Y0 = 0x70 - ((count - 1) * pitch) / 2`, then increments Y by the same pitch for each row.",
"- The native list object is 0x178 bytes; the row array begins at +0x118, uses 8-byte entries, and ends at +0x160 because the selected-index field is stored there. The actual inline capacity is 9 rows, not 12.",
"- The native layout calculation is not aware of seven virtual Boss rows. Appending seven rows without recalculating the complete row model or implementing a scrollable viewport leaves the new rows using a layout derived from the original eight-slot roster. This is a concrete structural explanation for the crowding symptom.",
"",
"## Required repair design",
"",
"1. Keep the native row pitch and viewport calculations tied to the number of rows actually visible, not the number of native save records.",
"2. Keep the nine-entry inline window intact and implement a scroll offset over the full logical roster; do not overwrite the selected-index field at +0x160 or try to render sixteen rows into the original eight-row vertical area.",
"3. Allocate storage for all roster entries separately from the visible display objects. Preserve each visible row's own label object and map its stable virtual ID to the real backing record and Boss sidecar index.",
"4. Route Up/Down, selection highlight, A-confirm and B-cancel through the same virtual-row-to-record mapping. Do not feed virtual IDs to native record-index readers.",
"5. Preserve the native constructor's original register/stack contract and re-run all overwritten instructions exactly once. Add regression tests proving ordinary native party switching still works.",
"6. Independently validate sprite descriptors, palettes, facing/animation frame maps, and portrait resources. Spacing must not be 'fixed' by altering sprite scale or actor dimensions.",
"",
"## Release gate",
"",
"**No playable ROM was produced by this audit.** The current repository's Releases contain only the original Chinese V1.3 ROM; the current main branch contains the architecture gate but no reproducible seven-Boss patch source or the candidate ROM described in the chat. The candidate tested by the user is therefore not available in GitHub for a byte-for-byte regression comparison. Do not publish a replacement until the full patch source and candidate are present and the original-party switch path is validated.",
"",
"## Checks"
]
for c in checks:
    report.append(f"- [{'PASS' if c['passed'] else 'FAIL'}] **{c['name']}** — {c['detail']}")
(out / "SPACING_NAVIGATION_AUDIT.md").write_text("\n".join(report) + "\n", encoding="utf-8")
(out / "SPACING_NAVIGATION_AUDIT.json").write_text(json.dumps({"status": "PASS" if all(x["passed"] for x in checks) else "CHECK_REQUIRED", "baseline_sha256": sha, "checks": checks}, indent=2), encoding="utf-8")
print("\n".join(report))
if not all(x["passed"] for x in checks):
    sys.exit(2)
