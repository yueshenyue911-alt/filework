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



# Dump raw bytes and disassembly for the confirmed fruit-growth path and tables.
extra = []
def dump(addr, size, label):
    off = addr - BASE
    chunk = ROM[off:off+size]
    extra.append(f"\\n===== {label} {addr:08X}-{addr+len(chunk):08X} =====")
    extra.append("HEX " + chunk.hex())
    for ins in md.disasm(chunk, addr):
        extra.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")
dump(0x0802E8C8, 0xA0, "FRUIT_GROWTH_ROUTINE")
dump(0x08041400, 0x100, "STAGE_LOOKUP_FUNCTION")
dump(0x0826A1B8, 0x100, "FRUIT_COEFFICIENT_TABLE")
dump(0x0826A1BB, 0x100, "STAGE_COEFFICIENT_TABLE")
for addr in [0x0802E970, 0x0802E974, 0x0802E978]:
    off = addr - BASE
    extra.append(f"LITERAL {addr:08X}: {ROM[off:off+4].hex()} value={struct.unpack_from('<I', ROM, off)[0]:08X}")
runs = []
i = 0x200
while i < len(ROM):
    if ROM[i] == 0xFF:
        j = i
        while j < len(ROM) and ROM[j] == 0xFF:
            j += 1
        if j - i >= 32:
            runs.append((j - i, i, j))
        i = j
    else:
        i += 1
for size, lo, hi in sorted(runs, reverse=True)[:30]:
    extra.append(f"FF_RUN size={size} start={BASE+lo:08X} end={BASE+hi:08X}")
with open("bomberman_candidate_disasm.txt", "a", encoding="utf-8") as f:
    f.write("\\n".join(extra))
