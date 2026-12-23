#!/usr/bin/env python3
"""Restore the full three-slot save flow in Buu's Fury.

Two original behaviors combine to cause the reported bug:
1. Save::new calls GameList::new with arrows=false, disabling UP/DOWN.
2. The idle/done check at 0x08005A50 immediately writes the current slot
   on the first frame with no input.

Enable the save list's arrows and turn only the idle check into a no-op.
The explicit A-confirm handler, B-cancel handler, and slot navigation logic
remain in place.
"""
from pathlib import Path
import hashlib
import json
import sys

BASE = Path(sys.argv[1])
OUT = Path(sys.argv[2])
MANIFEST = Path(sys.argv[3]) if len(sys.argv) > 3 else OUT.with_suffix(".json")
EXPECTED_BASE_SHA256 = "ad839d67233f798f1dcc3c0ff25d34fce4e8b3dbfa3353e5a3b26180a7037da7"
ROM_SIZE = 9437184

# 0x0800277A: movs r3,#0 passed as GameList::new(..., arrows).
ARROWS_FLAG_OFFSET = 0x277A
OLD_ARROWS_FLAG = bytes.fromhex("00 23")
NEW_ARROWS_FLAG = bytes.fromhex("01 23")

# 0x08005A50: idle/done check originally calls 0x080058C6 (save write).
IDLE_CHECK_OFFSET = 0x5A50
OLD_IDLE_CHECK = bytes.fromhex("08 b5 ff f7 38 ff 00 20 08 bd")
# movs r0,#0; bx lr; three Thumb NOPs to preserve the 10-byte function.
NEW_IDLE_CHECK = bytes.fromhex("00 20 70 47 c0 46 c0 46 c0 46")

# The explicit A handler remains a separate BL to 0x080058C6.
A_CONFIRM_OFFSET = 0x597C
A_CONFIRM = bytes.fromhex("ff f7 a3 ff 01 20 10 bd")
NAV_HANDLER_OFFSET = 0x5948
NAV_HANDLER_SIZE = 0x38

def main():
    src = BASE.read_bytes()
    assert len(src) == ROM_SIZE, f"unexpected ROM size: {len(src)}"
    base_sha = hashlib.sha256(src).hexdigest()
    assert base_sha == EXPECTED_BASE_SHA256, (
        f"not the confirmed fourth-perfect ROM: {base_sha}"
    )
    assert src[ARROWS_FLAG_OFFSET:ARROWS_FLAG_OFFSET + 2] == OLD_ARROWS_FLAG, (
        "save-list arrows constructor argument does not match the verified fourth-perfect ROM"
    )
    assert src[IDLE_CHECK_OFFSET:IDLE_CHECK_OFFSET + len(OLD_IDLE_CHECK)] == OLD_IDLE_CHECK, (
        "save menu idle-check routine does not match the verified fourth-perfect ROM"
    )
    assert src[A_CONFIRM_OFFSET:A_CONFIRM_OFFSET + len(A_CONFIRM)] == A_CONFIRM, (
        "explicit A-confirm save routine changed; refusing to patch"
    )

    out = bytearray(src)
    out[ARROWS_FLAG_OFFSET:ARROWS_FLAG_OFFSET + 2] = NEW_ARROWS_FLAG
    out[IDLE_CHECK_OFFSET:IDLE_CHECK_OFFSET + len(NEW_IDLE_CHECK)] = NEW_IDLE_CHECK

    changed = [i for i, (a, b) in enumerate(zip(src, out)) if a != b]
    expected_changed = [ARROWS_FLAG_OFFSET, ARROWS_FLAG_OFFSET + 1] + list(
        range(IDLE_CHECK_OFFSET, IDLE_CHECK_OFFSET + len(OLD_IDLE_CHECK))
    )
    assert changed == expected_changed, [hex(x) for x in changed]
    assert out[A_CONFIRM_OFFSET:A_CONFIRM_OFFSET + len(A_CONFIRM)] == A_CONFIRM
    assert out[NAV_HANDLER_OFFSET:NAV_HANDLER_OFFSET + NAV_HANDLER_SIZE] == src[
        NAV_HANDLER_OFFSET:NAV_HANDLER_OFFSET + NAV_HANDLER_SIZE
    ]
    assert (sum(out[0xA0:0xBE]) + 0x19) & 0xFF == 0

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(out)
    manifest = {
        "file": OUT.name,
        "bytes": len(out),
        "sha256": hashlib.sha256(out).hexdigest(),
        "base_sha256": base_sha,
        "bug_cause": [
            "save-list constructor disabled UP/DOWN navigation",
            "save menu idle/done check wrote the current slot on its first frame with no input",
        ],
        "patches": [
            {
                "function": "0x08002720",
                "offset": hex(ARROWS_FLAG_OFFSET),
                "old_bytes": OLD_ARROWS_FLAG.hex(" "),
                "new_bytes": NEW_ARROWS_FLAG.hex(" "),
                "meaning": "pass arrows=true to the three-slot save list so UP/DOWN can change the selected slot",
            },
            {
                "function": "0x08005A50",
                "offset": hex(IDLE_CHECK_OFFSET),
                "old_bytes": OLD_IDLE_CHECK.hex(" "),
                "new_bytes": NEW_IDLE_CHECK.hex(" "),
                "meaning": "return without saving on an idle frame; keep the slot selection screen open",
            },
        ],
        "preserved_handlers": {
            "A_confirm_save": "0x0800597C -> 0x080058C6",
            "B_cancel": "unchanged",
            "UP_DOWN_slot_navigation": "existing event handler unchanged; buttons now enabled by arrows=true",
        },
        "preserved": [
            "third-perfect free-cursor teleport behavior",
            "fourth-perfect Instant Transmission available in non-combat field areas",
            "permanent Instant Transmission for every playable character",
            "all eligible enemy equipment and supply guaranteed drops",
            "eight small coins plus one guaranteed large coin per enemy",
            "all other game logic and prior modifications",
        ],
        "changed_offsets": [hex(x) for x in changed],
        "header_checksum": out[0xBD],
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))

if __name__ == "__main__":
    main()
