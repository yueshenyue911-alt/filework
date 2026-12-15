from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

ROM = Path("bomberman.gba").read_bytes()
BASE = 0x08000000
TARGET = 0x02036268
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
md.detail = True

# Find every Thumb PC-relative literal LDR that loads the suspected global RAM base.
refs = []
for off in range(0x200, min(len(ROM) - 2, 0x800000), 2):
    h = struct.unpack_from("<H", ROM, off)[0]
    if (h & 0xF800) != 0x4800:
        continue
    pc = ((BASE + off + 4) & ~3)
    literal = pc + ((h & 0xFF) * 4)
    lo = literal - BASE
    if 0 <= lo <= len(ROM) - 4 and struct.unpack_from("<I", ROM, lo)[0] == TARGET:
        refs.append(BASE + off)

# Disassemble a wider window around each xref. Merge overlapping windows.
windows = []
for a in refs:
    lo = max(0x200, (a - BASE - 0x80) & ~1)
    hi = min(len(ROM), a - BASE + 0x180)
    if windows and lo <= windows[-1][1]:
        windows[-1] = (windows[-1][0], max(windows[-1][1], hi))
    else:
        windows.append((lo, hi))

out = [f"ROM_SIZE={len(ROM)} RAM_BASE={TARGET:08X} XREF_COUNT={len(refs)}"]
for lo, hi in windows:
    start = BASE + lo
    out.append(f"\n===== WINDOW {start:08X}-{BASE+hi:08X} =====")
    for ins in md.disasm(ROM[lo:hi], start):
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")

Path("bomberman_candidate_disasm.txt").write_text("\n".join(out), encoding="utf-8")
print(f"Found {len(refs)} literal xrefs; wrote {len(out)} lines across {len(windows)} windows.")
