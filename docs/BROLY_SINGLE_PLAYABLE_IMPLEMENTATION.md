# 单角色可玩版实施方案：布罗利

## 本轮唯一交付目标

以第六次完美版 ROM 为基准，只新增 **布罗利** 一个可玩角色。邪恶布欧、胖布欧、小布欧、超级布欧、达普拉、超级邪念波以及其余 Boss 全部暂不处理。

必须保留第六次完美版原有功能和所有原版队友。

## 已确认的布罗利资源

来自 `assets/buu_boss/sprite_index_map.json`：

- sprite table index：21
- runtime sprite ID 候选：31（公式为 index + 10）
- 资源结构 ROM offset：`0x06A9690`
- 动画记录：4
- 总帧数：14
- 方向/动作帧数据已由资源提取工作流识别。

这些值只确认图像资源位置和查表 ID，**不能直接当作玩家角色记录索引或 Actor 模板 ID**。

## 最小实现架构

1. 保留原生九条角色记录和菜单对象容量，不扩写原生记录数组。
2. 只增加一个逻辑角色：Broly；逻辑 ID 与原生 record index、sprite ID 分开保存。
3. 菜单只增加一个可见入口。选中后必须解析为 Broly 逻辑 ID，不能将 sprite ID 31 写入原生角色记录下标。
4. 切换时更新完整玩家资源上下文，而非只改最终 sprite 指针；必须覆盖主/副资源、动画、调色板及对象状态。
5. 布罗利的 HP/EP、等级、经验、属性、技能和装备必须有独立状态。若尚未证明安全持久化，先不得覆盖原版存档或声称存档完成。
6. 所有原版九个角色仍走未经破坏的原生路径。

## 必须完成的验证

- 原版所有队友仍可切换。
- 菜单能选中布罗利，并实际切换地图 Actor，而非只显示名字或存档图标。
- 布罗利四方向移动、待机、行走、攻击、受击、地图碰撞正常。
- 进入战斗、战斗结束返回地图、死亡/复活、场景切换均正常。
- 原版角色与布罗利的状态不会互相覆盖。
- ROM 长度、基准 SHA、补丁字节白名单和 GBA header checksum 检查通过。
- 在 mGBA 完成冒烟测试后才发布。

## 当前阻塞

目前尚未从第六次完美版的机器码证实完整玩家 Actor 创建/更新/销毁链，也未确认安全的角色状态持久化入口。布罗利的 4 组动画/14 帧资源并不能单独证明其覆盖玩家所需的全部状态。

因此不能仅凭 sprite ID 31 写入角色记录就发布 ROM。下一阶段只追踪布罗利一个角色的最短运行时路径；不再扩展到七个 Boss。

## 2026-12-24: baseline-confirmed player-object class-table trace

A dedicated GitHub Actions audit now pins the sixth-perfect ROM SHA-256
`dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102`
and resolves the object factory's class table from baseline bytes:

- Factory candidate: `0x080104F2`, byte signature verified against the sixth-perfect ROM.
- Class table literal: `0x0804E1B4`.
- Current-object global: `0x03001C34`.
- Factory allocates `0x240` bytes, installs the class table, and initializes a child object through `loc_0800ED18`.
- The initialization path invokes `Record_SelectIndexed` with immediate `15`.
- Relative class-table entries resolve to 24 Thumb method targets. Slot 6 resolves to `0x08011050`; slot 23 resolves to `0x08010BF2`, inside the object teardown path that releases attached resources and calls `Object_Destroy5`.

This is materially stronger evidence for the live map-object class than the previously inspected generic constructors. It still does not prove that this is the only player Actor constructor, nor does it close movement/collision, battle handoff, death/revive/reconstruction, or persistent save ownership. The class-table report is static evidence only and is not a playable patch.

The native selector remains a separate constraint: its constructor loops over exactly nine backend records and builds menu items from those records. The menu item stores a backend record index, so an additional Broly row cannot safely be represented by writing sprite ID 31 or a sentinel into the active-record byte. A correct patch needs a logical Broly identity mapped to an independently owned runtime/save record, with every consumer of the active-record index audited.


## 2026-12-24: exact virtual-entry disassembly correction

The first vtable summary over-interpreted the semantic roles of slots 6 and 23. A follow-up Capstone disassembly, run against the pinned sixth-perfect ROM, corrected that:

- Slot 6 enters at `0x08011050`, whose short wrapper calls `loc_0801155C`; this alone does not prove it is the map update/tick callback.
- Slot 23 enters exactly at `0x08010BF2` (Thumb instruction `PUSH {r3,r4,r5,r6,r7,lr}`) and calls `Battle_SpawnDamageObject` at `0x08010BF8`. This is a battle-interaction callback candidate, not the teardown entry.
- The teardown code that calls `Object_Destroy5` is a separate path in the same broader disassembly region; proximity in the source listing is not enough to equate it with slot 23.

The audit script now emits Capstone instruction windows around every virtual slot and avoids claiming an unproven role for slot 6. This narrows the next work: trace the factory's `Record_SelectIndexed(15)` semantics, the vtable movement/collision callbacks, and the battle callback's object inputs before designing Broly's mapping.


## 2026-12-24: clarify Record_SelectIndexed(15)

The name `Record_SelectIndexed` was easy to misread as selecting party member 15. Its actual Thumb body shows otherwise: it reads the object field at `+0x58`, indexes a 4-byte dispatch table with `index * 4`, loads the selected descriptor/function entries, and writes the resolved pointers into object fields `+0x50` and `+0x4C`. The call with immediate 15 in `sub_080104F2` therefore selects an object sub-dispatch entry, not GameData party record 15.

This is important: the `0x240` object and its `0x0804E1B4` class table are a generic scene/object framework path whose callback dispatch must be mapped before it can be asserted as the sole controllable player Actor. It does not prove the Broly party record or player identity.

Exact virtual-slot evidence now available:
- Slot 6: `0x08011050` delegates to `loc_0801155C`, which returns 2 only when its second argument is 15, otherwise 0. This looks like a type/dispatch predicate; its caller contract still needs confirmation.
- Slot 23: `0x08010BF2` is a real Thumb entry and invokes `Battle_SpawnDamageObject` at `0x08010BF8`, making it a battle-interaction callback candidate.


## 2026-12-24: full 36-slot object table and allocator correction

The class-table research index identifies `0x0804E1B4` as a **36-entry** table, spanning offsets `0x00..0x8C`. The previous audit loop inspected only 24 entries. The audit script has now been corrected to decode all 36 entries from the pinned baseline; the new GitHub Actions run is `51541705192`.

The table entries are concrete and useful:
- Slot 4 (`0x0800EF94`) is a rendering/cell-grid callback.
- Slot 5 (`0x0800F3F8`) reads a descriptor index at object `+0x0C`, resolves a 32-byte record, and copies resource fields into the object.
- Slot 6 (`0x08011050`) delegates to a predicate returning 2 only for argument 15; it is not established as a movement callback.
- Slot 8 (`0x0800F4E6`) acquires a handle, releases resource handles referenced through `+0x58` and `+0x5C`, clears `+0x30`, and releases the handle. This is a cleanup/resource callback.
- Slot 23 (`0x08010BF2`) calls `Battle_SpawnDamageObject`, making it a battle-interaction callback candidate.
- Slot 31 (`0x08010C9C`) and slots 32–35 are still to be decoded and classified.

The factory at `0x080104F2` allocates `0x240` bytes when passed a null object, calls `loc_080109AA`, installs class table `0x0804E1B4`, creates a 0x10-byte child, invokes `loc_0800ED18`, then selects object dispatch entry 15. The helper `loc_080109AA` allocates `9 * 64` bytes when its first argument is null and continues into `sub_080109C8`; that continuation stores the created object through a PC-relative global and, when a non-null context is supplied, resolves a resource descriptor using a record index and stride 0x68. The exact global literal must be resolved from baseline bytes before assigning it the name `0x03001C34`.

This is a stronger description of the object framework, but still not enough to claim the object is the only player controller. Movement and collision callbacks, the scene's ownership of the object, battle handoff, and death/reconstruction remain open. The 36-slot audit is static analysis, not a playable ROM.


## 2026-12-24: retract unproven global-pointer identification

The 36-slot artifact still carried an old check that read the literal at `0x08010B6C` and labeled its value `0x03001C34` as the player-object global. That identification is not established by the factory's own `sub_080109C8` store, whose PC-relative literal has not yet been resolved against the baseline. The audit has been corrected to report the factory global as unresolved and no longer treats `0x03001C34` as a verified player pointer. The address `0x03001C34` is present in other scene code, but that is insufficient to assign ownership.

The earlier summary's statement that the factory registers the object specifically at `0x03001C34` should therefore be treated as retracted pending direct literal/caller validation. This correction does not change the confirmed 36-entry class-table address or the 0x240-byte allocation.


## 2026-12-24: additional class-table callbacks identified

The complete 36-entry disassembly shows several further roles that should guide the next ownership trace:

- Slot 9 `0x08010DDE` is a large operation dispatcher. It branches on its second argument (including cases 0, 1, 2, 9, 10 and a greater-than-10 path), and uses a secondary object passed in its third argument. This is a stronger candidate for an object lifecycle/operation interface than a simple per-frame update, but its individual cases still need to be traced.
- Slot 11 `0x08010974` branches on its second argument; its zero-argument path reaches code that reads a 0x7C-byte structure through `loc_08004098` and EEPROM-related helpers. This is evidence of a persistence/serialization callback associated with this object class. It does not by itself prove that it is the game's per-character save serializer.
- Slot 13 `0x08010D26` checks an embedded object at `this + 0x200`, follows a nested handle and descriptor, and compares a resource identity against `this + 0x14`; it then invokes `loc_0800EEB0` for a secondary check. This appears resource/descriptor validation rather than movement.
- Slot 14 `0x0800FFA2` computes a position/offset using object fields `+0x50`, `+0x58`, `+0x10`, `+0x11` and a global camera/scene structure; it is a spatial/render calculation candidate, not enough to call it collision or player movement.
- Slot 32 `0x0804F840` reads the active character record using stride `0x68` and offset `0x4F8`, then resolves an entry at record offset `+0x14`. This directly ties the class's callback family to the active character's GameData record, and makes record ownership a key dependency for a safe Broly extension.
- Slot 26–28 and 34 are thin wrappers around object fields at `+0x238` / `+0x228` and generic resource/property routines; they look like accessors or property operations rather than actor movement.

No slot has yet been proven to be the map movement/collision tick. The next useful trace is to resolve slot 9's operation cases and slot 11's serialization contract, then connect both to callers that pass the active GameData record index.


## 2026-12-24: audit-table target address caveat

The 36-entry JSON is the authoritative decoded target list. A correction is needed to avoid over-interpreting the earlier slot-32 note: slot 32's raw target is `0x0804F840`, whose first halfword is `0x4804` (a PC-relative literal load), not a self-describing function prologue. The earlier description that this entry "reads the active character record using stride 0x68" is not sufficiently established by the table dump alone and must be treated as an unresolved thunk/indirect accessor until its literal and branch destination are resolved. Likewise, slots 30–35 include several short or data-like entries; do not assign them actor lifecycle semantics from nearby code or address proximity.

For the next implementation decision, the safe facts remain: the class table has 36 entries; slot 9 is a multi-case operation dispatcher; slot 11 has a persistence-related path candidate; slot 23 invokes the battle damage-object routine; and the factory's global pointer is unresolved. The active-character GameData record model (base `0x03001068`, stride `0x68`) is separately established, but no proof yet shows that a new Broly record can safely be attached to this class without changing every consumer.



## 2026-12-24: slot-9 dispatcher branch trace (corrected interpretation)

The complete adjacent assembly for `0x08010DDE` was followed into `asm/sub_08010E1A.s` and `asm/loc_08010F1A.s`. This narrows its role and retracts the earlier broad "lifecycle/operation interface" interpretation:

- The dispatcher compares its second argument against `0x0A`; values above that enter `sub_08010E1A`.
- Case `0x28` obtains object points/bounds via `Object_GetPoints`, compares the supplied rectangle/shape values, then calls `Battle_ComputeDamage` and dispatches through the object's virtual table. This is a combat hit/range operation, not actor construction or map movement.
- Cases `0x0B` and `0x1A` branch to distinct shared-code offsets; their full semantics still need caller-side confirmation.
- Cases `0`, `1`, and `2` branch to separate shared-code offsets. They are not yet safe to label as create/destroy/tick without tracing the call sites and shared-code targets.
- The dispatcher uses a secondary object argument and reads its points/bounds; several branches return a boolean-like result through a shared epilogue.

Consequently, slot 9 must not be patched as the Broly lifecycle hook. Doing so risks altering hit detection and battle damage. The next valid route is caller tracing for the constructor/factory and for the object vtable's actual map-scene owner, while independently resolving the slot-11 persistence callback and its caller contract.


## 2026-12-24: slot-11 exact-entry correction

The missing assembly for slot 11 was located: `0x08010974` is an entry inside `asm/sub_080108E8.s`, immediately after the preceding function's return. Its own body is short and does **not** contain the EEPROM transfer path:

- It saves `this` in r4 and branches on the second argument.
- With second argument zero, it follows `this + 0x200`, then `+0x2C`, resolves a nested descriptor at `+4`, invokes a virtual method at descriptor-vtable offset `+0x0C`, and calls `loc_0800ED18`.
- With a nonzero second argument, it indexes a pointer table using `arg * 4`, resolves the entry through a PC-relative table base, and also calls `loc_0800ED18`.
- Both paths return directly. There is no EEPROM API call in this function.

The earlier slot-11 statement that its zero-argument path was the 0x7C-byte EEPROM serializer was a function-boundary mix-up and is retracted. The 0x7C-byte stack buffer and `loc_08004098` call belong to the preceding function beginning at `0x080108E8`, not slot 11. That preceding function calculates bounds/level-related values and calls `loc_08004098`; its save/persistence meaning is not established by that call alone.

Updated interpretation: slot 11 is a descriptor/resource callback, not a proven per-character save serializer. Save ownership remains unresolved and must be traced separately through actual save-menu/slot callers.


## 2026-12-24: factory caller audit — 0x080104F2 is not the player-actor factory

A repository-wide symbol search found a single direct assembly caller of `sub_080104F2`: `loc_08008D44`. That routine is itself called by multiple unrelated object-spawn paths, including:

- `loc_08005BFE`
- `sub_080075AC`
- `sub_080071F8`
- `sub_080020DA`

The common caller passes a template/resource descriptor and map-relative coordinates, then appends the returned object to a list (`List_Append`) and also registers a small companion node with another list/container. The constructor allocates `0x240` bytes, installs class table `0x0804E1B4`, creates a child descriptor object, and calls `Record_SelectIndexed(15)`.

This proves the factory is a generic scene/list object factory used by several object-creation subsystems; it does **not** prove that it creates the controlled player actor. The earlier hypothesis that this was the player map-actor factory is retracted. Patching it to add Broly would risk changing unrelated scene objects and enemy/effect/resource objects.

The class table `0x0804E1B4` is shared with another table family in the disassembly and its slot 9 is the collision/damage dispatcher described above. Therefore this factory + vtable is not sufficient evidence for player-control integration.

Next target: trace the player-controlled actor's unique root from map input/update and player sprite animation, then connect that root to party record selection and battle handoff. Do not patch `0x080104F2` or expand the generic object list.
