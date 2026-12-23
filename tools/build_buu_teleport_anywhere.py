#!/usr/bin/env python3
"""Allow only Instant Transmission (skill 14) to start in non-combat field areas.

The game's skill-14 canUse routine at 0x0801A217 reads the area manager's
+0x0C flag (0x03001988). In areas where that flag is zero it currently returns
false before checking the other conditions. Replace that conditional rejection
with an unconditional branch past it. The separate 0x03002C04 restriction and
the 40-EP check remain intact.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys

BASE = Path(sys.argv[1])
OUT = Path(sys.argv[2])
MANIFEST = Path(sys.argv[3]) if len(sys.argv) > 3 else OUT.with_suffix(".json")
EXPECTED_BASE_SHA256 = "01ceec455c597b6b34194eaf4f6abc0ebab8d52bde7dc0f03f05b891bdff26e5"
ROM_SIZE = 9437184
CHECK_OFFSET = 0x1A216
PATCH_OFFSET = 0x1A220
EXPECTED_FUNCTION = bytes.fromhex("3e 49 08 b5 49 69 c9 68 00 29 01 d1 00 20 08 bd")
ORIGINAL_BRANCH = bytes.fromhex("01 d1")
PATCHED_BRANCH = bytes.fromhex("01 e0")

def main():
    src = BASE.read_bytes()
    assert len(src) == ROM_SIZE, f"unexpected ROM size: {len(src)}"
    base_sha = hashlib.sha256(src).hexdigest()
    assert base_sha == EXPECTED_BASE_SHA256, f"not the confirmed third-perfect ROM: {base_sha}"
    assert src[CHECK_OFFSET:CHECK_OFFSET + len(EXPECTED_FUNCTION)] == EXPECTED_FUNCTION, (
        "skill 14 canUse function does not match the verified build"
    )
    assert src[PATCH_OFFSET:PATCH_OFFSET + 2] == ORIGINAL_BRANCH

    out = bytearray(src)
    # BNE (return false when the area flag is zero) -> B (always continue).
    # All other checks in canUse, including the 0x03002C04 lock and 40 EP,
    # remain unchanged.
    out[PATCH_OFFSET:PATCH_OFFSET + 2] = PATCHED_BRANCH
    out[0xBD] = (-sum(out[0xA0:0xBD]) - 0x19) & 0xFF

    changed = {i for i, (a, b) in enumerate(zip(src, out)) if a != b}
    assert changed == {PATCH_OFFSET + 1, 0xBD}, [hex(x) for x in sorted(changed)]
    assert out[CHECK_OFFSET:CHECK_OFFSET + len(EXPECTED_FUNCTION)] == (
        EXPECTED_FUNCTION[:PATCH_OFFSET - CHECK_OFFSET] + PATCHED_BRANCH +
        EXPECTED_FUNCTION[PATCH_OFFSET - CHECK_OFFSET + 2:]
    )
    assert (sum(out[0xA0:0xBE]) + 0x19) & 0xFF == 0
    # Ensure all pre-existing teleport, all-character skill, and drop edits
    # are byte-for-byte preserved outside this one branch and the header sum.
    for start, end in ((0x222C2, 0x222CC), (0x1BAE6, 0x1BAF0),
                       (0x7BCF30, 0x7BCFF0), (0x7BD000, 0x7BD100),
                       (0x798E1B, 0x799D17), (0x799D17, 0x799F00)):
        assert out[start:end] == src[start:end], (hex(start), hex(end))

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(out)
    manifest = {
        "file": OUT.name,
        "bytes": len(out),
        "sha256": hashlib.sha256(out).hexdigest(),
        "base_sha256": base_sha,
        "skill_id": 14,
        "skill_name": "Instant Transmission",
        "patch": {
            "function": "0x0801A217",
            "offset": hex(PATCH_OFFSET),
            "old_bytes": ORIGINAL_BRANCH.hex(" "),
            "new_bytes": PATCHED_BRANCH.hex(" "),
            "meaning": "ignore only the non-combat-area flag at [0x0300197C + 0x0C]",
            "preserved_checks": [
                "0x03002C04 must remain zero",
                "at least 40 EP must remain available",
            ],
        },
        "preserved": [
            "third-perfect free-cursor teleport behavior",
            "permanent Instant Transmission for every playable character",
            "all eligible enemy equipment and supply guaranteed drops",
            "eight small coins plus one guaranteed large coin per enemy",
            "all other skill and attack restrictions",
        ],
        "changed_offsets": [hex(x) for x in sorted(changed)],
        "header_checksum": out[0xBD],
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))

if __name__ == "__main__":
    main()
