import hashlib, json, os, struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

rom = Path("8.gba").read_bytes()
out = []
out.append(f"ROM size: {len(rom)} bytes")
out.append(f"SHA256: {hashlib.sha256(rom).hexdigest()}")
out.append(f"Header title: {rom[0xA0:0xAC]!r}")
out.append(f"Game code: {rom[0xAC:0xB0]!r}")
out.append(f"Maker: {rom[0xB0:0xB2]!r}")
out.append(f"Entry branch: {rom[0:4].hex(' ')}")
# Scan ARM and Thumb interpretations; retain instruction windows around likely
# state/compare/branch patterns for manual reverse engineering.
for mode, start, step in [(CS_MODE_ARM, 0x08000000, 4), (CS_MODE_THUMB, 0x08000000, 2)]:
    md = Cs(CS_ARCH_ARM, mode | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    hits = []
    for off in range(0xC0, len(rom)-64, step):
        chunk = rom[off:off+64]
        ins = list(md.disasm(chunk, start+off))
        if not ins: continue
        text = " ".join(i.mnemonic + " " + i.op_str for i in ins)
        # Candidate control-flow windows with comparisons and conditional branches.
        if ("cmp" in text or "tst" in text) and any(x in text for x in ("beq", "bne", "bhi", "bls", "bge", "blt")):
            hits.append((off, text[:500]))
    out.append(f"\n[{ 'ARM' if mode == CS_MODE_ARM else 'THUMB' }] candidate windows: {len(hits)}")
    for off, text in hits[:3000]:
        out.append(f"{off:08X} / {start+off:08X}: {text}")
Path("analysis_report.txt").write_text("\n".join(out), encoding="utf-8")
print("\n".join(out[:8]))
