import hashlib
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

rom = Path("8.gba").read_bytes()
out = [
    f"ROM size: {len(rom)} (0x{len(rom):X})",
    "SHA256: " + hashlib.sha256(rom).hexdigest(),
    "TITLE: " + repr(rom[0xA0:0xAC]),
    "GAME: " + repr(rom[0xAC:0xB0]),
]
word = int.from_bytes(rom[:4], "little")
imm = word & 0xFFFFFF
if imm & 0x800000:
    imm -= 0x1000000
target = 0x08000008 + (imm << 2)
off = target - 0x08000000
out += [f"ENTRY WORD: {word:08X}", f"ENTRY TARGET: {target:08X} FILE OFFSET: {off:08X}"]
for mode, name in [(CS_MODE_ARM, "ARM"), (CS_MODE_THUMB, "THUMB")]:
    md = Cs(CS_ARCH_ARM, mode | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    centers = sorted(set([0xC0, 0x100, 0x200, off-0x100, off, off+0x100, 0x100000, 0x200000, 0x400000, 0x800000, 0xC00000, 0xF00000, 0x1000000]))
    for center in centers:
        if center < 0 or center >= len(rom):
            continue
        size = min(0x800, len(rom)-center)
        code = list(md.disasm(rom[center:center+size], 0x08000000+center))
        out.append(f"\\n[{name}] file offset {center:08X} decoded {len(code)}")
        for ins in code[:180]:
            out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")
Path("analysis_report.txt").write_text("\\n".join(out), encoding="utf-8")
print("\\n".join(out[:10]))
