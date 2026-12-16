from pathlib import Path
import struct
from collections import Counter, defaultdict
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

ROM = Path("bomberman.gba").read_bytes()
BASE = 0x08000000
CODE_END = min(len(ROM), 0x80000)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
md.detail = True

insns = list(md.disasm(ROM[0x200:CODE_END], BASE + 0x200))
calls = defaultdict(list)
for ins in insns:
    if ins.mnemonic == "bl":
        try:
            target = int(ins.op_str.split("#")[-1], 16)
            calls[target].append(ins.address)
        except Exception:
            pass

out = []
out.append(f"ROM_SIZE={len(ROM)} CODE_SCAN={BASE+0x200:08X}-{BASE+CODE_END:08X} INSTRUCTIONS={len(insns)}")
out.append("\n===== MOST CALLED BL TARGETS =====")
for target, sites in sorted(calls.items(), key=lambda x: (-len(x[1]), x[0]))[:240]:
    out.append(f"TARGET {target:08X} CALLS {len(sites)} SITES " + ",".join(f"{x:08X}" for x in sites[:30]))

out.append("\n===== TARGET FUNCTION WINDOWS =====")
# Dump targets that are called repeatedly and targets whose callsites are clustered in gameplay code.
selected = []
for target, sites in sorted(calls.items(), key=lambda x: (-len(x[1]), x[0])):
    if len(sites) >= 3:
        selected.append((target, sites))
    if len(selected) >= 120:
        break
for target, sites in selected:
    off = (target & ~1) - BASE
    if not (0x200 <= off < CODE_END):
        continue
    lo = max(0x200, off - 8)
    hi = min(CODE_END, off + 0x90)
    out.append(f"\n--- TARGET {target:08X} CALLS={len(sites)} ---")
    for ins in md.disasm(ROM[lo:hi], BASE + lo):
        out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")

out.append("\n===== RAM/ROM LITERAL LOADS IN CODE SCAN =====")
for ins in insns:
    if ins.mnemonic != "ldr" or not ins.op_str.startswith("r"):
        continue
    if "[pc" not in ins.op_str:
        continue
    try:
        # Thumb literal LDR: immediate is encoded in low 8 bits of instruction halfword.
        off = ins.address - BASE
        h = struct.unpack_from("<H", ROM, off)[0]
        if (h & 0xF800) != 0x4800:
            continue
        pc = ((ins.address + 4) & ~3)
        lit = pc + ((h & 0xFF) * 4)
        lo = lit - BASE
        if 0 <= lo <= len(ROM)-4:
            val = struct.unpack_from("<I", ROM, lo)[0]
            if 0x02000000 <= val < 0x02050000 or 0x08000000 <= val < 0x09000000:
                out.append(f"{ins.address:08X}: {ins.mnemonic} {ins.op_str} -> {val:08X}")
    except Exception:
        pass

Path("bomberman_drop_scan.txt").write_text("\n".join(out), encoding="utf-8")
print(f"Disassembled {len(insns)} instructions; found {sum(map(len,calls.values()))} BL calls across {len(calls)} targets.")
