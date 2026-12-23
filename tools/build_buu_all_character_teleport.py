#!/usr/bin/env python3
"""Grant Buu's Fury Instant Transmission (skill 14) permanently to every playable character.

The nine character records are shared by all 54 forms.  The ROM's field GameData tick
(0x0800425C) runs once per field frame, including after Continue/save loads.  A small Thumb
hook scans all nine persistent records and appends skill 14 if missing.  The nine new-game
records are patched too, so it is available immediately in a fresh game.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys

BASE = Path(sys.argv[1])
OUT = Path(sys.argv[2])
MANIFEST = Path(sys.argv[3]) if len(sys.argv) > 3 else OUT.with_name("ALL_CHARACTER_TELEPORT_MANIFEST.json")

EXPECTED_BASE_SHA256 = "02324fc1d22d9c584b0eacff343fee2d0238b2d7d46b2f395dbffbda386fcf77"
ROM_SIZE = 9437184
SKILL_INSTANT_TRANSMISSION = 14
INIT_RECORDS = 0x6FDA4C
FORM_TABLE = 0x6B82EC
HOOK_SITE = 0x425C
HOOK_CONTINUE = 0x08004265
HOOK_CAVE = 0x7BD000
CHARACTER_COUNT = 9
RECORD_SIZE = 0x68
RECORDS_IN_GAMEDATA = 0x4F8
SKILL_COUNT_OFF = 0x0C
SKILL_LIST_OFF = 0x0D
SKILL_LEVELS_OFF = 0x2E
MAX_SKILL_SLOTS = 7

NAMES = [
    "Goku", "Gohan", "Goten", "Trunks", "Vegeta",
    "Gotenks", "Vegito", "Gogeta", "Other playable characters",
]

def build_thumb_hook():
    """Thumb-1 routine: add skill 14 to each of the nine GameData character records."""
    code, labels, fixups = [], {}, []

    def op(value):
        code.append(value & 0xFFFF)

    def label(name):
        labels[name] = len(code) * 2

    def branch(condition, name):
        pos = len(code) * 2
        code.append(0xD000 | ((condition & 0xF) << 8))
        fixups.append((pos, name, condition))

    # Save all incoming registers. r0 is the GameData pointer.
    op(0xB5FF)  # push {r0-r7,lr}
    op(0x1C04)  # adds r4,r0,#0
    op(0x2504)  # movs r5,#4
    op(0x022D)  # lsls r5,r5,#8
    op(0x1964)  # adds r4,r4,r5
    op(0x34F8)  # adds r4,#0xF8 -> GameData + 0x4F8
    op(0x2509)  # movs r5,#9

    label("loop")
    op(0x1C20)  # adds r0,r4,#0
    op(0x300C)  # adds r0,#0x0C
    op(0x7802)  # ldrb r2,[r0] = known skill count
    op(0x2A07)  # cmp r2,#7
    branch(2, "next")  # BHS: fixed record has no spare skill slot

    op(0x1C21)  # adds r1,r4,#0
    op(0x310D)  # adds r1,#0x0D = first skill id
    op(0x1C13)  # adds r3,r2,#0
    op(0x2B00)  # cmp r3,#0
    branch(0, "append")

    label("scan")
    op(0x780E)  # ldrb r6,[r1]
    op(0x2E0E)  # cmp r6,#14
    branch(0, "next")  # already present: do not duplicate
    op(0x3101)  # adds r1,#1
    op(0x3B01)  # subs r3,#1
    branch(1, "scan")

    label("append")
    op(0x260E)  # movs r6,#14
    op(0x700E)  # strb r6,[r1]
    op(0x1C13)  # adds r3,r2,#0 (old slot index)
    op(0x005B)  # lsls r3,r3,#1
    op(0x332E)  # adds r3,#0x2E
    op(0x191B)  # adds r3,r3,r4
    op(0x2600)  # movs r6,#0
    op(0x701E)  # strb r6,[r3]   (fixed skill level = 0)
    op(0x705E)  # strb r6,[r3,#1]
    op(0x3201)  # adds r2,#1
    op(0x7002)  # strb r2,[r0]   (known skill count++)

    label("next")
    op(0x3468)  # adds r4,#0x68 (next character record)
    op(0x3D01)  # subs r5,#1
    branch(1, "loop")

    # Restore the caller's registers, discard our saved LR, and replay the
    # original eight bytes displaced at 0x0800425C before returning to +8.
    op(0xBCFF)  # pop {r0-r7}
    op(0xB001)  # add sp,#4
    result = bytearray().join(x.to_bytes(2, "little") for x in code)

    for pos, name, condition in fixups:
        delta = labels[name] - (pos + 4)
        assert delta % 2 == 0
        imm = delta // 2
        assert -128 <= imm <= 127, (name, delta)
        result[pos:pos + 2] = (0xD000 | (condition << 8) | (imm & 0xFF)).to_bytes(2, "little")

    result += bytes.fromhex("70 b5 41 78 04 1c 13 22")  # original function prologue
    while len(result) % 4:
        result += bytes.fromhex("00 bf")  # Thumb NOP, align the literal load
    result += bytes.fromhex("00 4b 18 47")  # ldr r3,[pc,#0] ; bx r3
    result += struct.pack("<I", HOOK_CONTINUE)
    return bytes(result)

def main():
    src = BASE.read_bytes()
    assert len(src) == ROM_SIZE, f"unexpected ROM size: {len(src)}"
    base_sha = hashlib.sha256(src).hexdigest()
    assert base_sha == EXPECTED_BASE_SHA256, f"not the confirmed second-perfect base: {base_sha}"

    # Preserve the already-tested free-cursor teleport entry points and trampoline.
    def lj(target):
        return struct.pack("<HHHI", 0x4B01, 0x4718, 0x46C0, target | 1)
    assert src[0x222C2:0x222CC] == lj(0x087BCF30)
    assert src[0x1BAE6:0x1BAF0] == lj(0x087BCF9C)
    assert src[0x7BCF30:0x7BCFF0] != b"\xFF" * 192

    # Every form in the game's 54-entry form table maps to one of these nine records.
    form_characters = []
    for i in range(54):
        _, _, _, _, character_index, _, _ = struct.unpack_from("<HHIIBBH", src, FORM_TABLE + 24 * i)
        assert 0 <= character_index < CHARACTER_COUNT
        form_characters.append(character_index)
    assert set(form_characters) == set(range(CHARACTER_COUNT))

    out = bytearray(src)
    initial_records = []
    allowed_changes = set(range(HOOK_SITE, HOOK_SITE + 8))
    for ci, name in enumerate(NAMES):
        off = INIT_RECORDS + 18 * ci
        count = out[off + 11]
        skills = list(out[off + 12:off + 12 + count])
        if SKILL_INSTANT_TRANSMISSION not in skills:
            assert count < 6, f"{name} new-game record has no free skill byte: {skills}"
            out[off + 12 + count] = SKILL_INSTANT_TRANSMISSION
            out[off + 11] = count + 1
            allowed_changes.add(off + 11)
            allowed_changes.add(off + 12 + count)
            skills.append(SKILL_INSTANT_TRANSMISSION)
        initial_records.append({"character_index": ci, "character_group": name,
                                "skill_count": out[off + 11], "skills": skills})
        assert SKILL_INSTANT_TRANSMISSION in skills

    hook = build_thumb_hook()
    assert len(hook) <= 0x100
    assert src[HOOK_SITE:HOOK_SITE + 8] == bytes.fromhex("70 b5 41 78 04 1c 13 22")
    assert src[HOOK_CAVE:HOOK_CAVE + len(hook)] == b"\xFF" * len(hook)
    out[HOOK_CAVE:HOOK_CAVE + len(hook)] = hook
    out[HOOK_SITE:HOOK_SITE + 8] = (
        bytes.fromhex("00 4b 18 47") + struct.pack("<I", 0x087BD001)
    )
    allowed_changes.update(range(HOOK_CAVE, HOOK_CAVE + len(hook)))

    # GBA header complement checksum.
    out[0xBD] = (-sum(out[0xA0:0xBD]) - 0x19) & 0xFF
    allowed_changes.add(0xBD)

    changed = {i for i, (a, b) in enumerate(zip(src, out)) if a != b}
    assert changed <= allowed_changes, f"unexpected modified offsets: {[hex(x) for x in sorted(changed - allowed_changes)[:20]]}"
    assert out[HOOK_SITE:HOOK_SITE + 4] == bytes.fromhex("00 4b 18 47")
    assert struct.unpack_from("<I", out, HOOK_SITE + 4)[0] == 0x087BD001
    assert out[HOOK_CAVE:HOOK_CAVE + 2] == bytes.fromhex("ff b5")
    assert out[HOOK_CAVE + len(hook) - 4:HOOK_CAVE + len(hook)] == struct.pack("<I", HOOK_CONTINUE)
    assert (sum(out[0xA0:0xBE]) + 0x19) & 0xFF == 0

    # Check every fresh-game record and all existing teleport/drop patch bytes.
    for ci in range(CHARACTER_COUNT):
        off = INIT_RECORDS + 18 * ci
        count = out[off + 11]
        skills = list(out[off + 12:off + 12 + count])
        assert SKILL_INSTANT_TRANSMISSION in skills
    for start, end in ((0x222C2, 0x222CC), (0x1BAE6, 0x1BAF0),
                       (0x7BCF30, 0x7BCFF0),
                       (0x798E1B, 0x799D17), (0x799D17, 0x799F00)):
        assert out[start:end] == src[start:end], (hex(start), hex(end))

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(out)
    manifest = {
        "file": OUT.name,
        "bytes": len(out),
        "sha256": hashlib.sha256(out).hexdigest(),
        "base_sha256": base_sha,
        "skill_id": SKILL_INSTANT_TRANSMISSION,
        "skill_name": "Instant Transmission",
        "character_record_groups": initial_records,
        "form_count": len(form_characters),
        "forms_by_character_record": {str(i): form_characters.count(i) for i in range(CHARACTER_COUNT)},
        "runtime_hook": {
            "site": "0x0800425C",
            "cave": "0x087BD000",
            "routine_bytes": len(hook),
            "records_scanned_each_field_frame": CHARACTER_COUNT,
            "behaviour": "append skill 14 once if missing; keep all existing skills; no duplicate",
            "save_load_coverage": "runs from the field GameData tick, so existing Continue saves are updated too",
        },
        "preserved": [
            "second-perfect free-cursor teleport behaviour",
            "enemy drop eligibility and guaranteed equipment/supply drops",
            "eight small coins plus one guaranteed large coin per enemy",
        ],
        "changed_offsets": [hex(x) for x in sorted(changed)],
        "header_checksum": out[0xBD],
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))

if __name__ == "__main__":
    main()
