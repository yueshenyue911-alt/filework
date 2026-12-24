# Buu's Fury — native party-switch contract

Baseline: sixth-perfect ROM, SHA-256 `dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102`.

This note records the contracts established by disassembling the baseline. The failed seven-Boss candidate ROM is not available, so the precise regression byte sequence in that candidate cannot be proven.

## Separate identifiers — never mix these

| Identifier | Meaning | Location / contract |
|---|---|---|
| Backend party-record index | Selects one of the nine 0x68-byte runtime records | Menu item `+0x04`; valid native indices are 0–8 |
| Character-type index | Selects one of the 54 current character-type definitions | GameData party record `+0x14`; table base ROM `0x6B82EC`, stride `0x18` |
| Runtime sprite ID | Sprite key stored in a character-type definition | Character-type record `+0x0E` |
| Sprite-table index | Zero-based entry in the 297-entry sprite pointer table | `runtime_sprite_id - 10`; pointer table at ROM `0x6B6BDC` |
| Visible menu-row index | Which of the currently displayed rows is highlighted | Menu object `+0x160`; not a party-record index |

The sprite lookup routine at ROM `0x01713C` reads a 16-bit runtime sprite ID from input object `+0x0E`, then resolves it through the pointer table using the `-10` adjustment.

## Menu object layout

- Allocation size: `0x178` bytes; allocation immediate at ROM `0x2E848`.
- Item count: menu object `+0x114`.
- Item array: menu object `+0x118`.
- Item stride: `8` bytes.
- Each item:
  - `+0x00`: pointer to resolved sprite structure.
  - `+0x04`: backend party-record index.
- Selected visible-row index: menu object `+0x160`.

**Corrected capacity:** the item array occupies `[+0x118, +0x160)`, because `+0x160` is actively read/written as the selected-row index by the Up/Down functions. Therefore there are **9 inline rows**, not 12. The earlier calculation based only on object size incorrectly counted the selection field and tail state as extra array entries.

The native menu constructor at ROM `0x2E83C` scans nine party records. It checks bit 7 of each record's first byte before creating a row. The row-count/layout helper at `0x0433E` scans eight native slots for vertical spacing.

## Navigation and confirmation contract

- Down: ROM `0x2EBBE`.
- Up: ROM `0x2EC00`.
- Refresh: ROM `0x2EC9C`.
- Event handler: ROM `0x2ECEA`.
- Confirm branch: ROM `0x2ED2C`.

The Up/Down functions read the selected menu item's `+0x04` backend index, compute `GameData + 0x4F8 + index * 0x68`, and test bit 1 of that record's first byte. The confirm branch also reads menu item `+0x04` and writes that value to `GameData[0]` as the current backend record index.

Therefore:

1. `menu_item + 0x04` must remain a valid backend record index (0–8). Never put a Boss sprite ID, sprite-table index, or virtual character ID there.
2. Multiple Boss rows may share backend record 8, but each row's `+0x00` sprite pointer must be built from its own character-type definition.
3. If record 8 is the shared Boss backend, its visibility/navigation flags must satisfy the native checks. Its `+0x14` character-type field must be updated to the active Boss type when loading that Boss's state.
4. Confirming a Boss row cannot be implemented by merely writing the row's virtual ID to `GameData[0]`; the native confirm code expects the backend index. The Boss type and sidecar state must be selected separately.
5. Up/Down can only navigate the nine visible rows safely. The full logical roster needs an external roster list and a scroll-window rebuild that preserves the nine-row object layout and the selected-index field at `+0x160`.

## Seven Boss sprite mapping

The seven Boss sprite-table indices and runtime sprite IDs are recorded in `assets/buu_boss/sprite_index_map.json`. They are graphics lookup keys only; they are not party-record indices or character-type indices.

## Likely cause of the reported regression

The user reported that the added Broly appeared in the save/list, but neither new Bosses nor original teammates could be switched. Because the original Up/Down routines interpret menu item `+0x04` strictly as a 0–8 backend record index, placing a virtual Boss ID or sprite ID in that field would make the routines read outside the nine-record array. That is a strong, testable failure hypothesis, but it is not a byte-for-byte diagnosis of the missing candidate ROM.

## Safe implementation sequence

1. Extend/relocate the 54-entry character-type table and add seven new 24-byte type records, with verified runtime sprite IDs at `+0x0E`. Clone/derive the other fields only after their semantics are confirmed.
2. Keep the menu item `+0x04` field as backend record index 8 for virtual Boss rows.
3. Keep nine visible rows and implement a bounded scroll window over native rows plus virtual Boss rows.
4. On Boss selection, save the currently loaded Boss state, load the selected Boss sidecar into backend record 8, set record 8 `+0x14` to that Boss's character-type index, and leave `GameData[0]` equal to 8.
5. Prove the slot-8 availability/ownership semantics before using it; preserve its original contents if it is ever used by a native character.
6. Implement a lossless three-save-slot codec and round-trip tests before publishing.
7. Test native-to-native, native-to-Boss, Boss-to-native, Boss-to-Boss, repeated Up/Down, confirm, cancel, save/load, and reset paths. Do not release until every original teammate remains switchable.
