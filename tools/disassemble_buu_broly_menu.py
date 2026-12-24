#!/usr/bin/env python3
"""Disassemble baseline menu and selector code windows for Broly virtualization."""
from pathlib import Path
import hashlib, json, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

rom_path, out_dir = map(Path, sys.argv[1:3])
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
if sha != expected or len(rom) != 9437184:
    raise SystemExit(f"wrong baseline: size={len(rom)} sha={sha}")

BASE = 0x08000000
regions = [
    ("menu_constructor_and_layout", 0x0802E83C, 0x0802E97A),
    ("menu_down_navigation", 0x0802EBBE, 0x0802EC00),
    ("menu_up_navigation", 0x0802EC00, 0x0802EC9C),
    ("menu_refresh", 0x0802EC9C, 0x0802ECEA),
    ("menu_event_handler", 0x0802ECEA, 0x0802ED2C),
    ("menu_confirm", 0x0802ED2C, 0x0802ED98),
    ("menu_layout_helper", 0x0800433E, 0x0800441E),
    ("menu_return_refresh", 0x0800273A, 0x080028AA),
]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True
out_dir.mkdir(parents=True, exist_ok=True)
report = {"baseline_sha256": sha, "regions": []}
for name, start, end in regions:
    off = start - BASE
    code = rom[off:off + (end - start)]
    lines = [f"; {name}: {start:#010x}..{end:#010x}"]
    cursor = 0
    while cursor < len(code):
        ins = next(md.disasm(code[cursor:cursor + 4], start + cursor, count=1), None)
        if ins is None:
            lines.append(f"{start+cursor:08X}: {code[cursor:cursor+2].hex(' '):<12} .hword")
            cursor += 2
            continue
        raw = code[cursor:cursor + ins.size]
        lines.append(f"{ins.address:08X}: {raw.hex(' '):<12} {ins.mnemonic:<8} {ins.op_str}")
        cursor += ins.size
    report["regions"].append({"name": name, "start": hex(start), "end": hex(end), "bytes": len(code)})
    (out_dir / f"{name}.s").write_text("\n".join(lines) + "\n", encoding="utf-8")

(out_dir / "MENU_DISASSEMBLY_INDEX.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
print(json.dumps(report, indent=2))
