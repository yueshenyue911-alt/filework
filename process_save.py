#!/usr/bin/env python3
import gzip
import io
import zipfile
from collections import Counter
from pathlib import Path

SOURCE = Path("default.zip")
OUTPUT = Path("default_processed.zip")
BASE = 0x80B8
CARD_INV = 0x1F2B1
DECK_SIZE = 0x1F758
DECK = 0x1F75A
SRAM_INV = 0x4A
SRAM_DECK = 0x36A
SRAM_COPY_DELTA = 0x3FE0
SRAM_BLOCK_START = 0x40
SRAM_BLOCK_END = 0x800
SRAM_COPY_START = 0x4020
SRAM_COPY_END = 0x47E0
SRAM_CHECKSUM = 0x401E
SRAM_SIZE = 0x8000

# Card IDs from the Japanese AY8J DM8 card list.
# A few names in the earlier proposed list do not exist in this game's 800-card database:
# Hammer Shot, Pure Soul, Sakuretsu Armor, and Infinite Dismissal.
# They are replaced by real in-game equivalents: Thunder Bolt, Monster Reborn,
# Widespread Ruin, and Torrential Tribute.
NEW_DECK = (
    # 13 monsters: compact tribute curve, control, draw and strong level-4 bodies.
    [138, 138] +
    [140, 140, 140] +
    [540, 540, 540] +
    [752] +
    [772, 772] +
    [517] +
    [679] +
    # 18 spells: unrestricted power spells use the full 3-copy allowance.
    [336, 336] +
    [337, 337, 337] +
    [672, 672, 672] +
    [784, 784, 784] +
    [601, 601, 601] +
    [789, 789, 789] +
    [335] +
    # 9 traps: obey the game's semi/limited counts.
    [686, 686] +
    [692] +
    [685, 685, 685] +
    [694, 694, 694]
)
assert len(NEW_DECK) == 40
assert all(1 <= card <= 800 for card in NEW_DECK)
# Explicitly verify the DM8 restriction counts used by this build.
counts = Counter(NEW_DECK)
assert all(counts[c] <= 3 for c in (336, 337, 601, 672, 784, 789))
assert counts[686] <= 2
assert counts[692] <= 1
assert len(NEW_DECK) == 40 and len(counts) == 18

def u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], "little")

def set_deck(data, offset):
    data[offset:offset + 80] = b"".join(card.to_bytes(2, "little") for card in NEW_DECK)

def process_state(compressed, replace_deck):
    raw = bytearray(gzip.decompress(compressed))
    if raw[:8] != b"GBASTATE" or raw[24:28] != b"AY8J":
        raise ValueError("Not a My Boy! AY8J save state")
    sram_marker = b"\x00" + b"021024_DM8_KCEJ"
    sram_offset = raw.find(sram_marker)
    if sram_offset < 0 or sram_offset + SRAM_SIZE > len(raw):
        raise ValueError("Embedded SRAM not found in save state")
    sram = bytearray(raw[sram_offset:sram_offset + SRAM_SIZE])

    deck_count = u16(raw, BASE + DECK_SIZE)
    if deck_count != 40:
        raise ValueError(f"Expected 40 live deck cards, got {deck_count}")
    live_deck = [u16(raw, BASE + DECK + 2*i) for i in range(40)]
    saved_deck = [u16(sram, SRAM_DECK + 2*i) for i in range(40)]
    if any(card < 1 or card > 800 for card in live_deck + saved_deck):
        raise ValueError("Invalid card ID found in original deck")

    # Return the original cards to the trunk, preserving the greater count
    # found in the live state or the embedded battery save.
    old_counts = Counter(live_deck)
    for card, count in Counter(saved_deck).items():
        old_counts[card] = max(old_counts[card], count)

    inv = bytearray(raw[BASE + CARD_INV:BASE + CARD_INV + 800])
    for card, count in old_counts.items():
        inv[card - 1] = min(255, inv[card - 1] + count)

    if replace_deck:
        for card, count in Counter(NEW_DECK).items():
            inv[card - 1] = max(0, inv[card - 1] - count)
        raw[BASE + DECK_SIZE:BASE + DECK_SIZE + 2] = (40).to_bytes(2, "little")
        set_deck(raw, BASE + DECK)
        set_deck(sram, SRAM_DECK)
    else:
        # Slot 0 keeps its original live deck.
        raw[BASE + DECK_SIZE:BASE + DECK_SIZE + 2] = (40).to_bytes(2, "little")

    raw[BASE + CARD_INV:BASE + CARD_INV + 800] = inv
    sram[SRAM_INV:SRAM_INV + 800] = inv

    # Mirror the save block and update its 16-bit additive checksum.
    sram[SRAM_COPY_START:SRAM_COPY_END] = sram[SRAM_BLOCK_START:SRAM_BLOCK_END]
    checksum = sum(sram[SRAM_COPY_START:SRAM_COPY_END]) & 0xFFFF
    sram[SRAM_CHECKSUM:SRAM_CHECKSUM + 2] = checksum.to_bytes(2, "little")
    raw[sram_offset:sram_offset + SRAM_SIZE] = sram

    # Round-trip checks before writing.
    live_after = [u16(raw, BASE + DECK + 2*i) for i in range(40)]
    if replace_deck and live_after != list(NEW_DECK):
        raise ValueError("Live deck verification failed")
    if not replace_deck and live_after != live_deck:
        raise ValueError("Slot 0 deck changed unexpectedly")
    if raw[BASE + CARD_INV:BASE + CARD_INV + 800] != inv:
        raise ValueError("Trunk verification failed")
    if sram[SRAM_BLOCK_START:SRAM_BLOCK_END] != sram[SRAM_COPY_START:SRAM_COPY_END]:
        raise ValueError("SRAM mirror verification failed")
    if u16(sram, SRAM_CHECKSUM) != checksum:
        raise ValueError("SRAM checksum verification failed")

    return gzip.compress(bytes(raw), compresslevel=9, mtime=0), bytes(sram)

def main():
    if not SOURCE.exists():
        raise SystemExit("default.zip is missing")
    with zipfile.ZipFile(SOURCE, "r") as src:
        entries = {info.filename: src.read(info.filename) for info in src.infolist() if not info.is_dir()}

    sav_names = [n for n in entries if n.lower().endswith(".sav")]
    state_names = {n.rsplit(".", 1)[-1].lower(): n for n in entries if n.lower().endswith((".st0", ".st1", ".st2"))}
    if len(sav_names) != 1 or not all(k in state_names for k in ("st0", "st1", "st2")):
        raise ValueError(f"Unexpected archive contents: saves={sav_names}, states={state_names}")

    outputs = {}
    srams = {}
    for slot in ("st0", "st1", "st2"):
        replace = slot in ("st1", "st2")
        outputs[state_names[slot]], srams[slot] = process_state(entries[state_names[slot]], replace)

    # The ordinary battery save follows the new deck in slots 1 and 2.
    entries[sav_names[0]] = srams["st1"]
    for slot, name in state_names.items():
        entries[name] = outputs[name]

    with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name, data in entries.items():
            out.writestr(name, data)

    # Verify archive and the three final deck states.
    with zipfile.ZipFile(OUTPUT, "r") as check:
        for slot in ("st0", "st1", "st2"):
            name = state_names[slot]
            raw = gzip.decompress(check.read(name))
            ids = [u16(raw, BASE + DECK + 2*i) for i in range(40)]
            if slot == "st0" and len(ids) != 40:
                raise ValueError("ST0 original deck size mismatch")
            if slot != "st0" and ids != list(NEW_DECK):
                raise ValueError(f"{slot} deck mismatch")
        if len(check.read(sav_names[0])) != SRAM_SIZE:
            raise ValueError("Output .sav size mismatch")

    print("OUTPUT", OUTPUT.name, OUTPUT.stat().st_size)
    print("DECK_COUNT", len(NEW_DECK))
    print("DECK_PLAN", "13 monsters; 18 spells; 9 traps")
    print("MONSTERS", "Dark Necrofear x2; Toad Master x3; Skelengel x3; Jinzo x1; Chiron the Mage x2; Zombyra the Dark x1; Nuvia the Wicked x1")
    print("SPELLS", "Dark Hole x2; Raigeki x3; Harpie's Feather Duster x3; Change of Heart x3; Monster Reborn x3; Pot of Greed x3; Yami x1")
    print("TRAPS", "Widespread Ruin x2; Torrential Tribute x1; Acid Trap Hole x3; Infinite Dismissal x3")
    print("ST0", "original deck preserved; original deck cards returned to trunk")
    print("ST1_ST2", "40-card replacement deck installed; original cards returned to trunk")
    print("BATTERY_SAVE", "updated to match ST1/ST2")

if __name__ == "__main__":
    main()
