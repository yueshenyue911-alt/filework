from pathlib import Path
import hashlib
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

src = Path("bomberman.gba")
rom = bytearray(src.read_bytes())
BASE = 0x08000000
EXPECTED_SHA = "40835f95321bfab34afe323316cae37ae1badddd9d50b8d79d9795738e87fbd6"
assert hashlib.sha256(rom).hexdigest() == EXPECTED_SHA, "Unexpected ROM revision; refusing to patch."
def off(addr): return addr - BASE

# Redirect the original multiply/add block through a literal trampoline.
# The overwritten instructions occupy 0x0802E8FA..0x0802E903;
# resume at 0x0802E904 (Thumb pointer 0x0802E905).
site = 0x0802E8FA
# Select a genuinely erased 36-byte ROM cave (the previous 32-byte region
# is too short for this corrected trampoline).
need = 36
candidates = []
i = 0x100000
while i < len(rom):
    if rom[i] == 0xFF:
        j = i
        while j < len(rom) and rom[j] == 0xFF:
            j += 1
        if j - i >= need:
            candidates.append((j - i, i))
        i = j
    else:
        i += 1
assert candidates, "No erased ROM cave of sufficient size."
_, cave_off = max(candidates)
cave = BASE + cave_off
trampoline = bytes.fromhex("01 48 00 47 C0 46") + (cave | 1).to_bytes(4, "little")
expected = bytes.fromhex("20 1C 50 43 19 88 40 18 00 04")
assert rom[off(site):off(site)+len(expected)] == expected, "Fruit routine bytes do not match."
cave_code = bytes.fromhex(
    "20 1C"      # adds r0,r4,#0
    "50 43"      # muls r0,r2,r0
    "64 21"      # movs r1,#100
    "48 43"      # muls r0,r1
    "19 88"      # ldrh r1,[r3]
    "40 18"      # adds r0,r0,r1
    "C1 21"      # movs r1,#193
    "49 00"      # lsls r1,r1,#1 => 386
    "49 1C"      # adds r1,#1 => 387 (maximum minus one)
    "88 42"      # cmp r0,r1
    "00 DD"      # ble skip saturation
    "08 1C"      # adds r0,r1,#0
    "04 1C"      # adds r4,r0,#0
    "01 49"      # ldr r1,[pc,#4] -> literal at +32
    "08 47"      # bx r1
    "00 00"      # alignment/padding
    "09 E9 02 08" # resume at 0x0802E908, after original halfword conversion
)
assert len(cave_code) == 36
assert rom[off(cave):off(cave)+len(cave_code)] == b"\xFF"*len(cave_code), "Chosen code cave is not empty."
rom[off(site):off(site)+len(trampoline)] = trampoline
rom[off(cave):off(cave)+len(cave_code)] = cave_code

# Verify both modified code regions disassemble cleanly.
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
print("TRAMPOLINE:")
for i in md.disasm(bytes(rom[off(site):off(site)+10]), site):
    print(hex(i.address), i.mnemonic, i.op_str)
print("CAVE:")
for i in md.disasm(cave_code, cave):
    print(hex(i.address), i.mnemonic, i.op_str)
assert len(list(md.disasm(cave_code[:32], cave))) == 16

out = Path("bomberman_fruit_x100.gba")
out.write_bytes(rom)
print("PATCHED_SHA256", hashlib.sha256(rom).hexdigest())

# My Boy / GBA GameShark 16-bit ROM writes (one line per halfword).
writes = []
def emit(addr, data):
    for k in range(0, len(data), 2):
        value = int.from_bytes(data[k:k+2], "little")
        writes.append(f"8{(addr+k) & 0x0FFFFFFF:07X} {value:04X}")
emit(site, trampoline)
emit(cave, cave_code)
Path("myboy_fruit_x100_codes.txt").write_text(
    "Bomberman Legend - fruit growth x100 (all fruit types/stages)\n"
    "CodeBreaker 16-bit writes; enable all lines together. ROM-write support depends on My Boy version; patched ROM is the reliable fallback.\n\n" +
    "\n".join(writes) + "\n", encoding="utf-8")
print("CHEAT_LINES", len(writes))
