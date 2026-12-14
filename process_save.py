#!/usr/bin/env python3
import gzip
import zipfile
from pathlib import Path

SOURCE = Path("default.zip")
OUTPUT = Path("default_inventory_x3.zip")
BASE = 0x80B8
CARD_INV = 0x1F2B1
SRAM_INV = 0x4A
SRAM_BLOCK_START = 0x40
SRAM_BLOCK_END = 0x800
SRAM_COPY_START = 0x4020
SRAM_COPY_END = 0x47E0
SRAM_CHECKSUM = 0x401E
SRAM_SIZE = 0x8000

def process_state(compressed, fill_inventory):
    raw = bytearray(gzip.decompress(compressed))
    if raw[:8] != b"GBASTATE" or raw[24:28] != b"AY8J":
        raise ValueError("Not a My Boy! AY8J save state")
    marker = b"\x00" + b"021024_DM8_KCEJ"
    sram_offset = raw.find(marker)
    if sram_offset < 0 or sram_offset + SRAM_SIZE > len(raw):
        raise ValueError("Embedded SRAM not found")
    sram = bytearray(raw[sram_offset:sram_offset + SRAM_SIZE])
    if fill_inventory:
        inv = bytes([3]) * 800
        raw[BASE + CARD_INV:BASE + CARD_INV + 800] = inv
        sram[SRAM_INV:SRAM_INV + 800] = inv
    sram[SRAM_COPY_START:SRAM_COPY_END] = sram[SRAM_BLOCK_START:SRAM_BLOCK_END]
    checksum = sum(sram[SRAM_COPY_START:SRAM_COPY_END]) & 0xFFFF
    sram[SRAM_CHECKSUM:SRAM_CHECKSUM + 2] = checksum.to_bytes(2, "little")
    raw[sram_offset:sram_offset + SRAM_SIZE] = sram
    if fill_inventory:
        if raw[BASE + CARD_INV:BASE + CARD_INV + 800] != bytes([3]) * 800:
            raise ValueError("Live inventory verification failed")
        if sram[SRAM_INV:SRAM_INV + 800] != bytes([3]) * 800:
            raise ValueError("Battery inventory verification failed")
    if sram[SRAM_BLOCK_START:SRAM_BLOCK_END] != sram[SRAM_COPY_START:SRAM_COPY_END]:
        raise ValueError("SRAM mirror verification failed")
    if int.from_bytes(sram[SRAM_CHECKSUM:SRAM_CHECKSUM + 2], "little") != checksum:
        raise ValueError("SRAM checksum verification failed")
    return gzip.compress(bytes(raw), compresslevel=9, mtime=0), bytes(sram)

def main():
    if not SOURCE.exists():
        raise SystemExit("default.zip is missing")
    with zipfile.ZipFile(SOURCE, "r") as src:
        entries = {i.filename: src.read(i.filename) for i in src.infolist() if not i.is_dir()}
    savs = [n for n in entries if n.lower().endswith(".sav")]
    states = {n.rsplit(".", 1)[-1].lower(): n for n in entries if n.lower().endswith((".st0", ".st1", ".st2"))}
    if len(savs) != 1 or not all(k in states for k in ("st0", "st1", "st2")):
        raise ValueError(f"Unexpected archive: sav={savs}, states={states}")
    srams = {}
    for slot in ("st0", "st1", "st2"):
        entries[states[slot]], srams[slot] = process_state(entries[states[slot]], slot in ("st1", "st2"))
    entries[savs[0]] = srams["st1"]
    with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name, data in entries.items():
            out.writestr(name, data)
    with zipfile.ZipFile(OUTPUT, "r") as check:
        for slot in ("st1", "st2"):
            raw = gzip.decompress(check.read(states[slot]))
            if raw[BASE + CARD_INV:BASE + CARD_INV + 800] != bytes([3]) * 800:
                raise ValueError(f"{slot} inventory count check failed")
        raw0 = gzip.decompress(check.read(states["st0"]))
        # Slot 0 is deliberately preserved, not filled.
        if raw0[BASE + CARD_INV:BASE + CARD_INV + 800] == bytes([3]) * 800:
            raise ValueError("ST0 unexpectedly changed")
        if len(check.read(savs[0])) != SRAM_SIZE:
            raise ValueError("Battery save size mismatch")
    print("OUTPUT", OUTPUT.name, OUTPUT.stat().st_size)
    print("ST1_ST2", "all 800 card IDs set to 3 copies")
    print("ST0", "preserved unchanged")
    print("DECKS", "preserved unchanged")
    print("BATTERY_SAVE", "updated to match ST1/ST2")
if __name__ == "__main__":
    main()
