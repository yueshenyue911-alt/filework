import hashlib
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

rom = Path("8.gba").read_bytes()
out = [
    f"ROM size: {len(rom)} bytes",
    f"SHA256: {hashlib.sha256(rom).hexdigest()}",
    f"Header title: {rom[0xA0:0xAC]!r}",
    f"Game code: {rom[0xAC:0xB0]!r}",
    f"Maker: {rom[0xB0:0xB2]!r}",
    f"Entry branch: {rom[0:4].hex(' ')}",
]
for mode, name in [(CS_MODE_ARM, "ARM"), (CS_MODE_THUMB, "THUMB")]:
    md = Cs(CS_ARCH_ARM, mode | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    insns = list(md.disasm(rom[0xC0:], 0x080000C0))
    out.append(f"\n[{name}] decoded instructions: {len(insns)}")
    hits = []
    for i, ins in enumerate(insns):
        if ins.mnemonic not in ("cmp", "cmn", "tst", "teq"):
            continue
        window = insns[max(0, i-3):min(len(insns), i+5)]
        if not any(x.mnemonic.startswith("b") for x in window[1:]):
            continue
        s = " | ".join(f"{x.mnemonic} {x.op_str}" for x in window)
        hits.append((ins.address - 0x08000000, s))
    out.append(f"compare/branch windows: {len(hits)}")
    for off, s in hits[:5000]:
        out.append(f"{off:08X}: {s}")
Path("analysis_report.txt").write_text("\n".join(out), encoding="utf-8")
print("\n".join(out[:10]))
