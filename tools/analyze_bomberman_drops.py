from pathlib import Path
import struct
from collections import defaultdict
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

ROM = Path("bomberman.gba").read_bytes()
BASE = 0x08000000
CODE_END = min(len(ROM), 0x80000)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
md.detail = True
md.skipdata = True
insns = list(md.disasm(ROM[0x200:CODE_END], BASE + 0x200))
calls = defaultdict(list)
for ins in insns:
    if ins.mnemonic == "bl":
        try: calls[int(ins.op_str.split("#")[-1], 16)].append(ins.address)
        except Exception: pass

out = [f"ROM_SIZE={len(ROM)} CODE_SCAN={BASE+0x200:08X}-{BASE+CODE_END:08X} INSTRUCTIONS={len(insns)}"]
out.append("\n===== MOST CALLED BL TARGETS =====")
for target, sites in sorted(calls.items(), key=lambda x: (-len(x[1]), x[0]))[:300]:
    out.append(f"TARGET {target:08X} CALLS {len(sites)} SITES " + ",".join(f"{x:08X}" for x in sites[:40]))

out.append("\n===== TARGET FUNCTION WINDOWS =====")
selected = [(t,s) for t,s in sorted(calls.items(), key=lambda x: (-len(x[1]), x[0])) if len(s) >= 2][:180]
for target, sites in selected:
    off = (target & ~1) - BASE
    if 0x200 <= off < CODE_END:
        lo, hi = max(0x200, off - 8), min(CODE_END, off + 0xA0)
        out.append(f"\n--- TARGET {target:08X} CALLS={len(sites)} ---")
        for ins in md.disasm(ROM[lo:hi], BASE + lo):
            out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")

out.append("\n===== DIVISION HELPER CALLSITE CONTEXTS =====")
for target in [0x080562F0, 0x08056368, 0x08056188]:
    for site in calls.get(target, []):
        off = site - BASE
        lo, hi = max(0x200, off - 0x30), min(CODE_END, off + 0x30)
        out.append(f"\n--- CALL {site:08X} -> {target:08X} ---")
        for ins in md.disasm(ROM[lo:hi], BASE + lo):
            out.append(f"{ins.address:08X}: {ins.mnemonic:<8} {ins.op_str}")

out.append("\n===== HARDWARE TIMER REGISTER REFERENCES =====")
for ins in insns:
    if ins.mnemonic != "ldr" or "[pc" not in ins.op_str: continue
    try:
        off = ins.address - BASE
        h = struct.unpack_from("<H", ROM, off)[0]
        if (h & 0xF800) != 0x4800: continue
        pc = (ins.address + 4) & ~3
        lit = pc + ((h & 0xFF) * 4)
        lo = lit - BASE
        if not 0 <= lo <= len(ROM)-4: continue
        val = struct.unpack_from("<I", ROM, lo)[0]
        if 0x04000100 <= val <= 0x0400010F:
            out.append(f"\n--- TIMER LDR {ins.address:08X} -> {val:08X} ---")
            siteoff = ins.address - BASE
            for x in md.disasm(ROM[max(0x200,siteoff-0x30):min(CODE_END,siteoff+0x50)], BASE+max(0x200,siteoff-0x30)):
                out.append(f"{x.address:08X}: {x.mnemonic:<8} {x.op_str}")
    except Exception: pass

out.append("\n===== FOCUSED GAMEPLAY CODE WINDOWS =====")
for addr, size in [(0x0802F300,0x220),(0x0802F400,0x100),(0x0802F560,0x120),(0x0802F800,0x100),(0x08008100,0x360),(0x08007F80,0x1A0),(0x08007380,0x100),(0x08007480,0x200),(0x080075EC,0x340),(0x08008060,0x100),(0x0802EA00,0x300),(0x0802E900,0x180),(0x08026A00,0x100),(0x08003F00,0x180),(0x08003D60,0x100),(0x08003C80,0x100),(0x08033880,0x180),(0x08046600,0x180),(0x08053C80,0x180),(0x08056200,0x170)]:
    lo, hi = addr-BASE, addr-BASE+size
    out.append(f"\n--- DUMP {addr:08X}-{addr+size:08X} ---")
    for x in md.disasm(ROM[lo:hi], addr):
        out.append(f"{x.address:08X}: {x.mnemonic:<8} {x.op_str}")

out.append("\n===== DROP CANDIDATE CALL REFERENCES =====")
for target in [0x0802eac4,0x0802e4b8,0x08003f50,0x08008290,0x08008234,0x0800806c,0x080075ec,0x080075a4]:
    out.append(f"TARGET {target:08X} SITES " + ",".join(f"{x:08X}" for x in calls.get(target, [])))

out.append("\n===== RNG CALLSITE CONTEXTS (0x080039DC) =====")
for site in calls.get(0x080039DC, []):
    off = site - BASE
    lo, hi = max(0x200, off - 0x38), min(CODE_END, off + 0x50)
    out.append(f"\n--- RNG CALL {site:08X} ---")
    for x in md.disasm(ROM[lo:hi], BASE + lo):
        out.append(f"{x.address:08X}: {x.mnemonic:<8} {x.op_str}")

Path("bomberman_drop_scan.txt").write_text("\n".join(out), encoding="utf-8")
print(f"Disassembled {len(insns)} instructions; found {sum(map(len,calls.values()))} BL calls across {len(calls)} targets.")
