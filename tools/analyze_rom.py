import hashlib
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_ARCH_THUMB, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
rom = Path('8.gba').read_bytes()
out = ['ROM size: %d' % len(rom), 'SHA256: ' + hashlib.sha256(rom).hexdigest(), 'TITLE: ' + repr(rom[0xA0:0xAC]), 'GAME: ' + repr(rom[0xAC:0xB0])]
word = int.from_bytes(rom[:4], 'little')
imm = word & 0xFFFFFF
if imm & 0x800000: imm -= 0x1000000
target = 0x08000000 + 8 + (imm << 2)
off = target - 0x08000000
out += ['ENTRY WORD: %08X' % word, 'ENTRY TARGET: %08X FILE OFFSET: %08X' % (target, off)]
for mode, name, step in [(CS_MODE_ARM, 'ARM', 4), (CS_MODE_THUMB, 'THUMB', 2)]:
    md = Cs(CS_ARCH_ARM, mode | CS_MODE_LITTLE_ENDIAN)
    for center in [0xC0, off-0x40, off, off+0x100, off+0x400, 0x100000, 0x200000, 0x400000, 0x800000, 0xC00000, 0x1000000]:
        if center < 0 or center + 0x200 > len(rom): continue
        code = list(md.disasm(rom[center:center+0x200], 0x08000000+center))
        out.append('\n[%s] file offset %08X decoded %d' % (name, center, len(code)))
        for ins in code[:80]: out.append('%08X: %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
Path('analysis_report.txt').write_text('\n'.join(out), encoding='utf-8')
print('\n'.join(out[:12]))