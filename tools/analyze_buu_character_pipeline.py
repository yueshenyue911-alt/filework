#!/usr/bin/env python3
"""Inventory the complete character-related source surface of Buu's Fury.
This is an analysis-only tool: it never modifies the input ROM.
"""
from pathlib import Path
import csv, hashlib, json, re, sys

rom_path=Path(sys.argv[1])
source_root=Path(sys.argv[2])
out=Path(sys.argv[3]); out.mkdir(parents=True,exist_ok=True)
rom=rom_path.read_bytes()
sha=hashlib.sha256(rom).hexdigest()
EXPECTED="dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
EXPECTED_SIZE=9437184

# Categories deliberately overlap: a source file can participate in multiple
# stages of the character lifecycle.
patterns={
 "menu_and_party":r"character.?menu|party|roster|switch|select|menu|active.?character|current.?character",
 "record_and_template":r"stats.?load|load.?record|character.?record|template|gamedata|record.?index|0x68",
 "player_actor_creation":r"player.?create|create.?player|create.?actor|actor.?init|player.?actor|spawn.?player",
 "sprite_animation_portrait":r"sprite|portrait|animation|frame.?table|palette|oam|tileset|direction",
 "combat_and_ai":r"battle|combat|enemy|boss|ai.?node|attack|skill|ability",
 "stats_progression_equipment":r"level|experience|\bexp\b|hp|energy|equipment|weapon|armor|item|stat",
 "save_load_persistence":r"save|load|eeprom|sram|flash|serialize|deserialize|slot|checksum",
 "text_and_labels":r"string|text|font|dialog|label|name.?table|character.?name",
}
exts={".s",".inc",".h",".c",".cpp",".csv",".md",".json",".py",".txt"}
files=[]
for p in source_root.rglob("*"):
    if p.is_file() and p.suffix.lower() in exts:
        try: data=p.read_text(encoding="utf-8",errors="replace")
        except Exception: continue
        files.append((p,data))
files.sort(key=lambda x:str(x[0]))

rows=[]
for p,data in files:
    rel=str(p.relative_to(source_root))
    lower=(rel+"\n"+data).lower()
    cats=[k for k,v in patterns.items() if re.search(v,lower,re.I)]
    if not cats: continue
    defs=[]
    refs=[]
    for line_no,line in enumerate(data.splitlines(),1):
        s=line.strip()
        if re.search(r"^(?:[A-Za-z_.$][\w.$]*:|(?:\.global|\.type)\s+)",s):
            defs.append({"line":line_no,"text":s[:220]})
        if re.search(r"\b(?:bl|blx|call|b)\s+[A-Za-z_.$][\w.$]*",s,re.I):
            refs.append({"line":line_no,"text":s[:220]})
    rows.append({"path":rel,"categories":cats,"bytes":p.stat().st_size,
                 "symbol_definitions":defs[:500],"branch_or_call_refs":refs[:1000]})

# Exact baseline anchors already confirmed in the US ROM build. They are
# treated as evidence checkpoints, not as permission to patch blindly.
anchors={
 "menu_down_file_offset":"0x2EBBE",
 "menu_up_file_offset":"0x2EC00",
 "menu_refresh_file_offset":"0x2EC9C",
 "menu_event_file_offset":"0x2ECEA",
 "menu_constructor_file_offset":"0x2E83C",
 "menu_layout_helper_file_offset":"0x0433E",
 "stats_load_record_gba":"0x0801339C",
 "sprite_getter_gba":"0x0801713C",
 "gamedata_base":"0x03001068",
 "native_character_records":"0x03001560",
 "native_record_stride":"0x68",
 "native_menu_item_capacity":9,
}
bosses=[
 {"name":"布罗利","sprite_index":21,"sprite_struct_rom":"0x06A9690"},
 {"name":"邪恶布欧","sprite_index":32,"sprite_struct_rom":"0x06A9E84","caveat":"现有证据只确认过场资源，需补齐完整可操作动画/模板"},
 {"name":"魔人布欧（胖布欧）","sprite_index":33,"sprite_struct_rom":"0x06A9F24"},
 {"name":"小布欧","sprite_index":37,"sprite_struct_rom":"0x06AA1AC"},
 {"name":"超级布欧","sprite_index":39,"sprite_struct_rom":"0x06AA2F0"},
 {"name":"达普拉","sprite_index":63,"sprite_struct_rom":"0x06AB24C"},
 {"name":"超级邪念波","sprite_index":144,"sprite_struct_rom":"0x06AF0BC"},
]
# These gates intentionally remain blocked until a matching player-side actor
# creation path, lossless sidecar codec, and save-slot call chain are evidenced.
gates=[
 ("verified_baseline_identity",sha==EXPECTED,sha),
 ("verified_baseline_size",len(rom)==EXPECTED_SIZE,str(len(rom))),
 ("upstream_disassembly_checkout",bool(files),f"{len(files)} source/document files scanned"),
 ("character_related_source_inventory",bool(rows),f"{len(rows)} source files matched lifecycle categories"),
 ("player_actor_sprite_field_origin",False,"Need a proven player actor creation path that writes runtime actor +0x0E; a generic sprite getter is not enough."),
 ("stats_load_record_callers",False,"Inventory locates source candidates but does not prove the complete runtime caller chain."),
 ("save_slot_serialization_roundtrip",False,"Need high-level slot selection, serialization bounds and read/write call chain, plus round-trip tests."),
 ("lossless_seven_boss_state_storage",False,"No verified storage allocation and lossless per-Boss state codec yet."),
 ("original_party_switch_regression",False,"Need executable tests proving every original party member switches before and after virtual roster insertion."),
 ("seven_boss_complete_actor_templates",False,"Sprite indices alone do not supply player actor templates, animations, palettes, skills or combat behavior."),
]
status="ANALYSIS_COMPLETE_BUILD_BLOCKED" if any(not x[1] for x in gates) else "READY_FOR_IMPLEMENTATION"
(out/"CHARACTER_REFERENCE_MATRIX.json").write_text(json.dumps({
 "status":status,"baseline_sha256":sha,"anchors":anchors,"bosses":bosses,
 "source_files_scanned":len(files),"matched_files":rows,"gates":[{"name":n,"passed":ok,"detail":d} for n,ok,d in gates]
},ensure_ascii=False,indent=2),encoding="utf-8")
with (out/"CHARACTER_SYMBOL_INDEX.csv").open("w",newline="",encoding="utf-8-sig") as f:
    w=csv.writer(f); w.writerow(["path","categories","bytes","symbol_definitions","branch_or_call_refs"])
    for r in rows:
        w.writerow([r["path"],";".join(r["categories"]),r["bytes"],len(r["symbol_definitions"]),len(r["branch_or_call_refs"])])
md=[
 "# Buu's Fury — 全角色生命周期综合分析",
 "",
 f"**状态：{status}**",
 f"- 基准 ROM SHA-256：`{sha}`",
 f"- 扫描源码/文档文件：{len(files)}",
 f"- 命中角色生命周期的文件：{len(rows)}",
 "",
 "## 分析范围",
]
for k in patterns: md.append(f"- {k}")
md += ["","## 基准地址与结构锚点"]
for k,v in anchors.items(): md.append(f"- **{k}**：`{v}`")
md += ["","## 七个 Boss 资源索引（仅图像资源索引，不是角色记录编号）"]
for b in bosses: md.append(f"- **{b['name']}**：sprite index {b['sprite_index']}，结构地址 `{b['sprite_struct_rom']}`"+(f"；注意：{b['caveat']}" if b.get("caveat") else ""))
md += ["","## 阻断门禁"]
for n,ok,d in gates: md.append(f"- [{'PASS' if ok else 'BLOCKED'}] **{n}** — {d}")
md += [
 "",
 "## 扩展实现必须遵守的架构",
 "1. 保留原版角色记录和原版切换路径，不覆盖原生记录。",
 "2. 建立独立的逻辑角色 ID；菜单行 ID、原生记录索引、模板 ID、精灵索引彼此分离。",
 "3. 菜单使用完整逻辑列表和有限可视窗口；上下键、刷新、确认和实际激活统一调用同一个映射器。",
 "4. 每个 Boss 必须有完整玩家 Actor 模板，而不只是敌人精灵：属性、技能、动画、方向帧、调色板、碰撞/移动参数和战斗行为都需验证。",
 "5. 每个 Boss 的状态必须独立且无损；三个存档槽要经过保存—退出—重载—再次保存的往返测试。",
 "6. 只有所有原版队友切换回归测试通过后，才允许生成候选 ROM。",
 "",
 "## 证据边界",
 "该工作流执行的是全源码静态清点和地址锚点核验。它不会把关键词命中当作调用链证明，也不会自动写入 ROM。当前证据仍不足以安全构建七 Boss 可玩版，因此不会输出伪装成修复版的 ROM。",
 "",
 "## 匹配文件索引",
]
for r in rows:
 md.append(f"- `{r['path']}` — {', '.join(r['categories'])}; {len(r['symbol_definitions'])} symbol definitions; {len(r['branch_or_call_refs'])} call/branch references")
(out/"CHARACTER_PIPELINE_AUDIT.md").write_text("\n".join(md)+"\n",encoding="utf-8")
print("\n".join(md))
