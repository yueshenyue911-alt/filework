# Buu's Fury — 20 Boss sprite extraction coverage (2026-12-24)

Baseline: sixth-perfect ROM SHA-256 `dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102`.

Source: GitHub Actions artifact `17733514840` (`buu-fury-character-assets`), extracted from the verified baseline ROM. The nested extraction report states: 295 decoded character structures, 1,562 animations and 20,768 directional frames. The CSV records four directions for each listed animation.

## Requested 20 Boss sprite coverage

| Game character index | Runtime sprite lookup ID* | Structure ROM offset | Animations | Total frames |
|---:|---:|---:|---:|---:|
| 29 Broly | 39 | 0x06A9D24 | 4 | 13 |
| 33 Evil Buu | 43 | 0x06A9F24 | 12 | 49 |
| 34 Fat Buu | 44 | 0x06A9FCC | 2 | 7 |
| 38 Kid Buu | 48 | 0x06AA24C | 4 | 6 |
| 39 Buu Cocoon | 49 | 0x06AA2F0 | 15 | 58 |
| 40 Super Buu form 1 | 50 | 0x06AA4A0 | 15 | 58 |
| 41 Super Buu form 2 | 51 | 0x06AA550 | 10 | 37 |
| 42 Super Buu (Gotenks absorbed) | 52 | 0x06AA5F0 | 15 | 61 |
| 43 Super Buu (Gohan absorbed) form 1 | 53 | 0x06AA7A0 | 15 | 61 |
| 44 Super Buu (Gohan absorbed) form 2 | 54 | 0x06AA850 | 1 | 3 |
| 64 Dabura | 74 | 0x06AB2FC | 2 | 6 |
| 137 Janemba | 147 | 0x06AEC4C | 3 | 12 |
| 140 Janemba alternate/back form | 150 | 0x06AEE30 | 3 | 14 |
| 145 Super Janemba | 155 | 0x06AF164 | 2 | 6 |
| 173 Purple lizard soldier form 1 | 183 | 0x06B0770 | 3 | 8 |
| 174 Purple lizard soldier form 2 | 184 | 0x06B08D8 | 4 | 13 |
| 225 Pui Pui | 235 | 0x06B34AC | 5 | 14 |
| 243 Spopovich | 253 | 0x06B43FC | 1 | 1 |
| 291 Yakon | 301 | 0x06B6898 | 4 | 11 |
| 294 Yamu | 304 | 0x06B6A50 | 3 | 8 |

*Runtime sprite lookup ID is reported as extracted character-table index + 10, consistent with the game's sprite pointer lookup convention. This is a graphics lookup key only; it is not a party-record index or Stats_LoadRecord template ID.

## Implementation implications

- All 20 requested Boss indices have an extractable sprite structure and at least one decoded animation in this baseline extraction. This corrects the earlier assumption that only seven had usable extracted sprite assets.
- The raw extraction proves the graphics structures and directional frame data are present. It does **not** prove that the animations map to the player's expected idle/walk/attack/damage/death animation slots, nor that the Boss has a valid player movement/collision profile, portrait, palette selection, skills, stat-growth template, battle behavior or save-state mapping.
- The shortest assets are especially risky as complete player templates: index 243 has only one animation/one frame; index 44 has one animation/three frames; indices 38 and 145 have only six total frames each. These cannot be assumed to support every player action without mapping or deriving compatible animations.
- The extracted sprite index must never be written into menu item +0x04. That field remains a native backend record index 0–8. The nine-row scrolling window and separate logical Boss IDs are still required.
- This report is asset coverage only. It does not modify the ROM and is not a playable Boss build.

## Next engineering gate

For each Boss, classify the extracted animation IDs by actual frame content and compare them against the native playable character animation contract; then establish a complete per-Boss runtime template and actor lifecycle mapping. In parallel, trace the user-triggered three-slot serializer rather than assuming the EEPROM block writer is the save format. Only after those mappings are proven should the virtual roster and lossless per-slot state codec be implemented.
