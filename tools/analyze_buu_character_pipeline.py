#!/usr/bin/env python3
"""Full static inventory of the Buu's Fury character lifecycle. Never patches ROM."""
from pathlib import Path
import csv, hashlib, json, re, sys

rom_path, source_root, out = map(Path, sys.argv[1:4])
out.mkdir(parents=True, exist_ok=True)
rom = rom_path.read_bytes()
sha = hashlib.sha256(rom).hexdigest()
baseline_signatures = {
 'menu_constructor_entry_0x2E83C': (0x2E83C, 'f0b50f1c061c002883b0'),
 'menu_constructor_nine_record_loop_0x2E950': (0x2E950, '0134092cb6db'),
 'menu_down_navigation_0x2EBBE': (0x2EBBE, '021cff304130ff32'),
 'menu_up_navigation_0x2EC00': (0x2EC00, '011cff30413070b4'),
 'menu_event_handler_0x2ECEA': (0x2ECEA, 'f8b5244e051c041c'),
 'menu_confirm_branch_0x2ED2C': (0x2ED2C, '3b1c4022'),
 'post_menu_handler_block_0x27DE': (0x27DE, '5f4870b50468'),
 'active_character_handler_0x273A': (0x273A, '00268748006800284ad0ff30a13002c80068091200120290081c019102990390002004914df015ff3bf09df87b4fb8690ff023fbc12080003af021ff041c19d0'),
 'player_object_construct8_0x11DB4': (0x11DB4, 'f8b5041c00220a21fff726ff201cfff7b8ff53485349406840182cf03dfb2f218901661807277f02f063381c2bf0eafb051c04d03a1c211c281c34f0efff6120'),
 'primary_resource_refresh_0x0EDF8': (0x0EDF8, 'f8b5041c806d0d1c006d'),
 'alternate_record_refresh_0x1058A': (0x1058A, '10b58068682301785943'),
 'secondary_resource_refresh_0x1064C': (0x1064C, '70b5016880225258'),
 'resource_handle_setter_0x1183E': (0x1183E, '38b5c1818189'),
 'stats_load_record_0x1339C': (0x1339C, '30b44a8812041214151cc2821623c45e'),
 'stats_template_dispatch_0x1341C': (0x1341C, '7c4bc82a04dd092292019a18926904e0'),
 'record_loader_loop_0x42FC': (0x42FC, 'f8b5051c00218b4a44f012ff00249f26894ff600e0000019'),
 'record_loader_loop_0x4850': (0x4850, 'e42100200851452040019f26f60021186822a019a04b42f0'),
 'record_loader_loop_0x48EC': (0x48EC, '321c0021281c44f01bfc00249f267c4ff600e00000194000'),
 'paired_resource_refresh_0x10692': (0x10692, 'f8b5041c087d534f0d1c43001818c000'),
 'eeprom_write_block_0x40868': (0x40868, '70b5a2b00d1c0004030c034800688088834205d3014844e0'),
 'eeprom_read_block_0x4092C': (0x4092C, 'f0b5acb00d1c0004010c1206170e034800688088814205d3'),
 'eeprom_descriptor_selector_0x407A0': (0x407A0, '00b50004000c0022042807d101490248'),
 'record_object_constructor_0x17160': (0x17160, '10b50c1c002805d1ff202d3026f024fa002818d0d649002206c00838011cff310131ca608a60d34b0a6103600a624c616823ca61d04a6343d2689a189f23db00d218127b8a6110bd'),
 'record_object_factory_callsite_0x15556': (0x15556, 'e16a081c096c4c304b005918890008188168002001f0f9fd28f097f9022840d0'),
 'record_object_factory_call_0x1556A': (0x1556A, '01f0f9fd'),
 'event_dispatch_callback_0x15516': (0x15516, 'f0b50e1c051c9f499e4849682c1c0f189e49ff34013483b00291062a47d02fdc211c30310191002a69d0012a68d0032a3bd10026331c4022381c029928f011ffe16a081c096c4c304b005918890008188168002001f0f9fd'),
 'record_object_vtable_literal_0x174D0': (0x174D0, '0c920408'),
 'active_record_xp_helper_0x043D8': (0x043D8, '08b5027868235a4310189f22d20080180ff094fa08bd'),
 'xp_reward_callback_0x033E0': (0x033E0, '1948406900f0f8ff08bd1749'),
 'xp_reward_callback_0x4F82C': (0x4F82C, '08b5816802484068b4f7d0fd08bd'),
 'xp_award_routine_0x13924': (0x13924, '207d9d4943001818c00040180078c206d20f01d10020f2e7'),
 'eeprom_full_image_writer_0x3FB7C': (0x3FB7C, 'f8b5041c402000f00dfe002801d1012000e000202060002822d001204003fdf70dfd051c4048056040480068fff766fb00f015fb3e4e002030810024770be010'),
 'eeprom_full_image_reader_0x3FC12': (0x3FC12, '39193019c0100004000c00f09eff0834ac42f5db21490120088100f0e2fa1d480068fff72bfbf8bd'),
}
baseline_signature_checks = {
 name: rom[offset:offset + len(bytes.fromhex(signature))] == bytes.fromhex(signature)
 for name, (offset, signature) in baseline_signatures.items()
}
baseline_character_anchor_signatures_verified = all(baseline_signature_checks.values())
expected = 'dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102'
expected_size = 9437184

patterns = {
 'menu_and_party': r'character.?menu|party|roster|switch|select|menu|active.?character|current.?character',
 'record_and_template': r'stats.?load|load.?record|character.?record|template|gamedata|record.?index|0x68',
 'player_actor_creation': r'player.?create|create.?player|create.?actor|actor.?init|player.?actor|spawn.?player',
 'sprite_animation_portrait': r'sprite|portrait|animation|frame.?table|palette|oam|tileset|direction',
 'combat_and_ai': r'battle|combat|enemy|boss|ai.?node|attack|skill|ability',
 'stats_progression_equipment': r'level|experience|\bexp\b|hp|energy|equipment|weapon|armor|item|stat',
 'save_load_persistence': r'save|load|eeprom|sram|flash|serialize|deserialize|slot|checksum',
 'text_and_labels': r'string|text|font|dialog|label|name.?table|character.?name',
}
exts = {'.s','.inc','.h','.c','.cpp','.csv','.md','.json','.py','.txt'}
files = []
for p in source_root.rglob('*'):
    if not p.is_file() or p.suffix.lower() not in exts:
        continue
    # Exclude raw data carriers from code-symbol parsing; their payload text
    # otherwise creates false positives in the source inventory.
    if p.name.startswith(('rawlabeled_', 'assetdir3_', 'fill_')):
        continue
    try:
        data = p.read_text(encoding='utf-8', errors='replace')
    except Exception:
        continue
    files.append((p, data))
files.sort(key=lambda x: str(x[0]))

rows = []
for p, data in files:
    rel = str(p.relative_to(source_root))
    lower = (rel + '\n' + data).lower()
    cats = [k for k, pattern in patterns.items() if re.search(pattern, lower, re.I)]
    if not cats:
        continue
    defs, refs = [], []
    for line_no, line in enumerate(data.splitlines(), 1):
        s = line.strip()
        # Upstream assembly labels use |symbol| syntax.
        if re.search(r'^\|[^|]+\|', s) or re.search(r'^(?:\.global|\.type|EXPORT|IMPORT)\s+', s, re.I):
            defs.append({'line': line_no, 'text': s[:220]})
        if re.search(r'\b(?:bl|blx|call|b)\s+(?:\|[A-Za-z_.$][\w.$]*\||[A-Za-z_.$][\w.$]*)', s, re.I):
            refs.append({'line': line_no, 'text': s[:220]})
    rows.append({'path': rel, 'categories': cats, 'bytes': p.stat().st_size,
                 'symbol_definitions': defs[:500], 'branch_or_call_refs': refs[:1000]})

anchors = {
 'menu_down_file_offset': '0x2EBBE',
 'menu_up_file_offset': '0x2EC00',
 'menu_refresh_file_offset': '0x2EC9C',
 'menu_event_file_offset': '0x2ECEA',
 'menu_constructor_file_offset': '0x2E83C',
 'menu_layout_helper_file_offset': '0x0433E',
 'stats_load_record_gba': '0x0801339C',
 'sprite_getter_gba': '0x0801713C',
 'gamedata_base': '0x03001068',
 'native_character_records': '0x03001560',
 'native_record_stride': '0x68',
 'native_menu_item_capacity': 9,
}
bosses = [
 {'name':'布罗利','sprite_index':21,'sprite_struct_rom':'0x06A9690'},
 {'name':'邪恶布欧','sprite_index':32,'sprite_struct_rom':'0x06A9E84','caveat':'目前只确认过场资源；完整玩家模板仍需验证'},
 {'name':'魔人布欧（胖布欧）','sprite_index':33,'sprite_struct_rom':'0x06A9F24'},
 {'name':'小布欧','sprite_index':37,'sprite_struct_rom':'0x06AA1AC'},
 {'name':'超级布欧','sprite_index':39,'sprite_struct_rom':'0x06AA2F0'},
 {'name':'达普拉','sprite_index':63,'sprite_struct_rom':'0x06AB24C'},
 {'name':'超级邪念波','sprite_index':144,'sprite_struct_rom':'0x06AF0BC'},
]
requested_bosses = [
 {'id':29,'name':'布罗利'}, {'id':33,'name':'邪恶布欧'}, {'id':34,'name':'魔人布欧'},
 {'id':38,'name':'小布欧'}, {'id':39,'name':'布欧茧'}, {'id':40,'name':'超级布欧（形态一）'},
 {'id':41,'name':'超级布欧（形态二）'}, {'id':42,'name':'吸收悟天克斯的超级布欧'},
 {'id':43,'name':'吸收悟饭的超级布欧（形态一）'}, {'id':44,'name':'吸收悟饭的超级布欧（形态二）'},
 {'id':64,'name':'达布拉'}, {'id':137,'name':'邪念波'}, {'id':140,'name':'邪念波背面形态'},
 {'id':145,'name':'超级邪念波'}, {'id':173,'name':'紫色蜥蜴蛮兵（形态一）'},
 {'id':174,'name':'紫色蜥蜴蛮兵（形态二）'}, {'id':225,'name':'普伊'}, {'id':243,'name':'斯波波维奇'},
 {'id':291,'name':'亚康'}, {'id':294,'name':'亚木'},
]
requested_allies = [
 '孙悟空','孙悟饭','孙悟天','特兰克斯','贝吉塔','悟天克斯','贝吉特','悟吉塔',
 '短笛','克林','人造人18号','天津饭','饺子','雅木茶','排骨饭','乌布','撒旦先生','维黛儿',
 '大特兰克斯／少年特兰克斯其他形态','琪琪','牛魔王','布尔玛','布里夫博士','布里夫夫人',
 '玛伦','乌龙','普尔','龟仙人','亚奇洛贝','猫仙人','波波先生','丹迪','北界王','巴布鲁斯',
 '格雷','阎王','阎王助手','巴巴','大界王','西界王','界王神','基比特','杰比特神',
 '天下第一武道会主持人','艾丽莎','夏普纳',
]
source_map = {str(p.relative_to(source_root)): data for p, data in files}
all_asm_text = '\n'.join(data for p, data in files if p.suffix.lower() == '.s').lower()
runtime_refresh_sources = {
 'menu_return_handler': source_map.get('asm/sub_0800273A.s', ''),
 'resource_update_primary': source_map.get('asm/loc_0801064C.s', ''),
 'resource_update_secondary': source_map.get('asm/loc_08010692.s', ''),
 'alternate_refresh_entry': source_map.get('asm/sub_0801058A.s', ''),
}
runtime_refresh_checks = {
 'menu_builder_call': 'sub_0802e83c' in runtime_refresh_sources['menu_return_handler'].lower(),
 'active_record_stride': '0x68' in runtime_refresh_sources['menu_return_handler'].lower(),
 'primary_descriptor_refresh': 'loc_0800edf8' in runtime_refresh_sources['menu_return_handler'].lower(),
 'secondary_descriptor_refresh': 'loc_0801064c' in runtime_refresh_sources['menu_return_handler'].lower(),
 'secondary_refresh_uses_record_14': '[r5, #0x14]' in runtime_refresh_sources['resource_update_primary'].lower(),
 'paired_refresh_routine': 'loc_0800edf8' in runtime_refresh_sources['resource_update_secondary'].lower() and 'loc_0801064c' in runtime_refresh_sources['resource_update_secondary'].lower(),
}
runtime_refresh_chain_verified = all(runtime_refresh_checks.values())
record_sources = {
 'loader': source_map.get('asm/Stats_LoadRecord.s', ''),
 'loader_template_tail': source_map.get('asm/sub_0801341C.s', '') + source_map.get('asm/sub_0801342C.s', ''),
 'loop_042fc': source_map.get('asm/loc_080042FC.s', ''),
 'loop_04850': source_map.get('asm/sub_08004850.s', ''),
 'loop_048ec': source_map.get('asm/sub_080048EC.s', ''),
 'primary_refresh': source_map.get('asm/loc_0800EDF8.s', ''),
 'secondary_refresh': source_map.get('asm/loc_0801064C.s', ''),
 'paired_refresh': source_map.get('asm/loc_08010692.s', ''),
 'sprite_resource_setter': source_map.get('asm/loc_0801183E.s', ''),
 'eeprom_write': source_map.get('asm/sub_08040868.s', '') + source_map.get('asm/sub_08040882.s', ''),
 'eeprom_read': source_map.get('asm/loc_0804092C.s', ''),
 'eeprom_read_protocol': source_map.get('asm/loc_08040950.s', ''),
 'eeprom_descriptor_select': source_map.get('asm/sub_080407A0.s', ''),
 'record_object_constructor': source_map.get('asm/Object_Construct6.s', ''),
 'record_object_factory_caller': source_map.get('asm/sub_08015472.s', ''),
 'record_object_vtable_method0': source_map.get('asm/loc_08006618.s', ''),
 'xp_active_helper': source_map.get('asm/Stats_AwardXpToActive.s', ''),
 'xp_award_routine': source_map.get('asm/Stats_AwardXp.s', ''),
 'xp_if_alive': source_map.get('asm/Stats_AwardXpIfAlive.s', ''),
 'xp_reward_callback': source_map.get('asm/loc_08003348.s', ''),
 'xp_secondary_reward_callback': source_map.get('asm/sub_0804F82C.s', ''),
 'eeprom_image_writer': source_map.get('asm/Irq_WriteMaster2.s', ''),
 'eeprom_image_writer_caller': source_map.get('asm/Irq_WriteEnable3.s', ''),
 'eeprom_image_reader_retry': source_map.get('asm/sub_08040B5C.s', ''),
 'eeprom_image_reader_block': source_map.get('asm/sub_08040B24.s', ''),
}
record_loader_checks = {
 'hp_ep_fields': '[r1, #2]' in record_sources['loader'].lower() and '[r1, #4]' in record_sources['loader'].lower(),
 'four_status_bytes': all(f'[r1, #{n}]' in record_sources['loader'].lower() for n in (6,7,8,9)),
 'template_selector_byte0': '[r1]' in record_sources['loader'].lower() and '0x32' in record_sources['loader'].lower(),
 'resource_descriptor_index': '[r1, #0xa]' in record_sources['loader_template_tail'].lower(),
 'skill_count_and_entries': '[r1, #0xb]' in record_sources['loader_template_tail'].lower() and '[r3, #0xc]' in record_sources['loader_template_tail'].lower(),
}
nine_record_loop_checks = {
 '0x080042FC': 'cmp      r4, #9' in record_sources['loop_042fc'].lower() and 'stats_loadrecord' in record_sources['loop_042fc'].lower() and '0x68' in record_sources['loop_042fc'].lower(),
 '0x08004850': 'cmp r5, #9' in record_sources['loop_04850'].lower() and 'stats_loadrecord' in record_sources['loop_04850'].lower() and '0x68' in record_sources['loop_04850'].lower(),
 '0x080048EC': 'cmp r4, #9' in record_sources['loop_048ec'].lower() and 'stats_loadrecord' in record_sources['loop_048ec'].lower() and '0x68' in record_sources['loop_048ec'].lower(),
}
actor_resource_checks = {
 'primary_refresh_calls_resource_setter': 'loc_0801183e' in record_sources['primary_refresh'].lower(),
 'descriptor_size_field_used': '[r5, #2]' in record_sources['primary_refresh'].lower(),
 'setter_writes_actor_resource_id': 'strh     r1, [r0, #0xe]' in record_sources['sprite_resource_setter'].lower(),
 'setter_updates_resource_handle': 'strh     r0, [r4, #0xc]' in record_sources['sprite_resource_setter'].lower(),
 'paired_refresh_calls_primary': 'loc_0800edf8' in record_sources['paired_refresh'].lower(),
 'paired_refresh_calls_secondary': 'loc_0801064c' in record_sources['paired_refresh'].lower(),
}
xp_progression_checks = {
 'active_index_byte_drives_record_lookup': 'ldrb     r2, [r0]' in record_sources['xp_active_helper'].lower(),
 'active_record_stride_is_0x68': 'mov      r3, #0x68' in record_sources['xp_active_helper'].lower(),
 'active_record_array_base_is_0x4f8': 'mov      r2, #0x9f' in record_sources['xp_active_helper'].lower() and 'lsl      r2, r2, #3' in record_sources['xp_active_helper'].lower(),
 'active_award_calls_alive_guard': 'stats_awardxpifalive' in record_sources['xp_active_helper'].lower(),
 'reward_callback_calls_active_award': 'stats_awardxptoactive' in record_sources['xp_reward_callback'].lower(),
 'secondary_reward_callback_calls_active_award': 'inc_0x0158_0x143f2| + 0x4280' in record_sources['xp_secondary_reward_callback'].lower(),
 'award_standard_path_updates_xp_and_levels': '[r4, #0x24]' in record_sources['xp_award_routine'].lower() and 'stats_applylevelup' in record_sources['xp_award_routine'].lower(),
 'award_special_path_decodes_two_record_nibbles': '[r4, #2]' in record_sources['xp_award_routine'].lower() and 'stats_fuserecord' in record_sources['xp_award_routine'].lower(),
}
xp_progression_verified = all(xp_progression_checks.values())
object_factory_checks = {
 'event_three_branch_calls_constructor': 'cmp      r2, #3' in record_sources['record_object_factory_caller'].lower() and 'bl       |object_construct6|' in record_sources['record_object_factory_caller'].lower(),
 'event_callback_loads_record_index_from_entry_plus_8': 'ldr      r1, [r0, #8]' in record_sources['record_object_factory_caller'].lower(),
 'object_vtable_pointer_0x4920c_present_in_baseline': baseline_signature_checks.get('record_object_vtable_literal_0x174D0', False),
 'callback_shared_by_two_class_dispatch_tables': '0x08049758,8,0x20,0x08015516' in source_map.get('tools/research/CLASS_TABLES.csv', '') and '0x0804AC88,8,0x20,0x08015516' in source_map.get('tools/research/CLASS_TABLES.csv', ''),
 'vtable_method0_is_child_list_release': 'ldr      r0, [r5, #4]' in record_sources['record_object_vtable_method0'].lower() and 'ldr      r0, [r0, #4]' in record_sources['record_object_vtable_method0'].lower() and 'inc_0x046118_0x049114| + 0x98c' in record_sources['record_object_vtable_method0'].lower(),
 'vtable_method0_matches_class_table_slot_zero': '0x0804920C,0,0x00,0x08006618' in source_map.get('tools/research/CLASS_TABLES.csv', ''),
 'allocates_0x12c_byte_object': 'mov      r0, #0xff' in record_sources['record_object_constructor'].lower() and 'add      r0, #0x2d' in record_sources['record_object_constructor'].lower(),
 'stores_record_index_in_object': 'str      r4, [r1, #0x14]' in record_sources['record_object_constructor'].lower(),
 'resolves_record_by_0x68_stride': 'mov      r3, #0x68' in record_sources['record_object_constructor'].lower() and 'mul      r3, r4' in record_sources['record_object_constructor'].lower(),
 'reads_record_skill_count': '[r2, #0xc]' in record_sources['record_object_constructor'].lower(),
 'caller_invokes_constructor': 'bl       |object_construct6|' in all_asm_text,
 'caller_passes_record_index': 'ldr      r1, [r0, #8]' in all_asm_text,
 'dispatch_table_0x49758_references_callback': '0x08049758,8,0x20,0x08015516' in source_map.get('tools/research/CLASS_TABLES.csv', ''),
 'dispatch_table_0x4AC88_references_callback': '0x0804AC88,8,0x20,0x08015516' in source_map.get('tools/research/CLASS_TABLES.csv', ''),
}
eeprom_transfer_checks = {
 'write_orchestration_calls_descriptor_selector': 'bl       |sub_080407a0|' in all_asm_text,
 'write_orchestration_calls_block_writer': 'bl       |sub_08040868|' in all_asm_text,
 'writer_advances_eight_bytes': 'add      r4, #8' in all_asm_text,
 'writer_caller_invokes_full_image_path': 'bl       |irq_writemaster2|' in all_asm_text,
 'read_retry_calls_block_reader': 'bl       |sub_08040b24|' in all_asm_text,
 'block_reader_calls_eeprom_read': 'bl       |loc_0804092c|' in all_asm_text,
 'init_path_prepares_manager_before_transfer': 'inc_0x03d784_0x041118| + 0x1a34' in all_asm_text,
}
eeprom_io_checks = {
 'write_path_present': 'loc_080407e8' in record_sources['eeprom_write'].lower(),
 'read_path_present': 'loc_080407e8' in record_sources['eeprom_read_protocol'].lower(),
 'block_count_guard': '[r0, #4]' in record_sources['eeprom_write'].lower() and '[r0, #4]' in record_sources['eeprom_read'].lower(),
 'descriptor_size_0x2000_documented': '0x2000' in source_map.get('docs/RAM_LEDGER.csv','').lower(),
}
player_refresh_sources = {
 'handler': source_map.get('asm/sub_0800273A.s', ''),
 'object_setup': source_map.get('asm/Object_Construct8.s', ''),
 'primary_refresh': source_map.get('asm/loc_0800EDF8.s', ''),
 'secondary_refresh': source_map.get('asm/loc_0801064C.s', ''),
 'paired_refresh': source_map.get('asm/loc_08010692.s', ''),
}
player_refresh_checks = {
 'handler_calls_character_menu': 'bl       |sub_0802e83c|' in player_refresh_sources['handler'].lower(),
 'handler_tests_menu_success_status_2': 'cmp      r6, #2' in player_refresh_sources['handler'].lower(),
 'handler_uses_active_record_stride_0x68': 'mov      r3, #0x68' in player_refresh_sources['handler'].lower(),
 'handler_calls_primary_resource_refresh': 'bl       |loc_0800edf8|' in player_refresh_sources['handler'].lower(),
 'handler_calls_secondary_resource_refresh': 'bl       |loc_0801064c|' in player_refresh_sources['handler'].lower(),
 'primary_refresh_updates_descriptor_and_sprite_buffer': 'str      r0, [r4, #0x3c]' in player_refresh_sources['primary_refresh'].lower() and 'bl       |loc_0801183e|' in player_refresh_sources['primary_refresh'].lower(),
 'secondary_refresh_uses_record_descriptor_index_14': 'ldrb     r0, [r5, #0x14]' in player_refresh_sources['secondary_refresh'].lower() and 'str      r0, [r6, #0x2c]' not in player_refresh_sources['secondary_refresh'].lower(),
 'paired_refresh_calls_both_resource_refreshers': 'bl       |loc_0800edf8|' in player_refresh_sources['paired_refresh'].lower() and 'bl       |loc_0801064c|' in player_refresh_sources['paired_refresh'].lower(),
 'handler_class_table_entry_is_present': '0x08049504,,,,,12,0x08049534,sub_0800273A@0800278A' in source_map.get('tools/research/CLASS_TABLES.csv', ''),
}
player_refresh_verified = all(player_refresh_checks.values())
record_loader_verified = all(record_loader_checks.values())
nine_record_loaders_verified = all(nine_record_loop_checks.values())
actor_resource_path_verified = all(actor_resource_checks.values())
eeprom_block_io_verified = all(eeprom_io_checks.values())
object_factory_verified = all(object_factory_checks.values())
eeprom_transfer_verified = all(eeprom_transfer_checks.values())
source_image_sha = '940ad5f01db4465b8877dfe739510cbf34f4ea3d390f3df13519808bc36f059e'
verified_findings = [
 {'area':'post-menu active-character resource refresh','sites':['0x0800273A','0x0800EDF8','0x0801064C','0x08010692'],
  'evidence':'The asm/sub_0800273A.s code region contains a menu-processing block near 0x080027DE that calls the roster menu builder. On return status 2 it resolves the active record using 0x68 stride, reads record +0x14, then updates primary and secondary resource descriptors through loc_0800EDF8 and loc_0801064C. This block is not safely attributed to the named entry sub_0800273A without a separate function-boundary proof. loc_08010692 performs paired resource refresh for an explicitly supplied record.',
  'source_checks':runtime_refresh_checks,
  'confidence':'source-static control-flow evidence; upstream reference ROM SHA differs from the user baseline'},
 {'area':'Stats_LoadRecord caller sites','sites':['0x080042FC','0x08004850','0x080048EC','0x08021950 (two calls)'],
  'evidence':'Three sites loop over nine 0x68-byte records and call Stats_LoadRecord. The 0x08021950 path loads two temporary records for a pair comparison. The upstream naming ledger records five call instructions total.',
  'confidence':'static source evidence only; upstream reference ROM SHA differs from the user baseline'},
 {'area':'Stats_LoadRecord template dispatch','sites':['0x0801339C','0x0801341C','0x0801342C'],
  'evidence':'Record byte +0 selects the template path: values below 0x32 use the default path; 0x32..0xC8 index the template table; values above 0xC8 select a special table entry. Virtual menu IDs must not be passed as template IDs.',
  'confidence':'static source evidence only; upstream reference ROM SHA differs from the user baseline'},
 {'area':'record loader field mapping','sites':['0x0801339C','0x0801341C','0x0801342C'],
  'evidence':'Stats_LoadRecord copies record +0x02/+0x04 into paired HP/EP runtime halfwords, +0x06..+0x09 into four runtime bytes; its continuation uses +0x00 for template dispatch, +0x0A for resource descriptor index, +0x0B for skill count and +0x0C onward for skill entries.',
  'source_checks':record_loader_checks,
  'confidence':'upstream static assembly evidence; exact full record schema and baseline byte identity remain incomplete'},
 {'area':'player actor resource refresh','sites':['0x080027DE','0x0800EDF8','0x0801064C','0x08010692','0x0801183E'],
  'evidence':'The menu return block refreshes both resource families. loc_0800EDF8 calls loc_0801183E, which writes actor resource ID at +0x0E and updates handle +0x0C. loc_08010692 pairs the primary and secondary refresh routines.',
  'source_checks':actor_resource_checks,
  'confidence':'upstream static assembly control-flow evidence; actor allocation and complete player template are not yet proven'},
 {'area':'fixed nine-record loaders','sites':['0x080042FC','0x08004850','0x080048EC'],
  'evidence':'All three loops call Stats_LoadRecord using stride 0x68 and terminate at index 9. Separate temporary record loads at 0x08021950 are not the main player roster.',
  'source_checks':nine_record_loop_checks,
  'confidence':'upstream static assembly evidence; caller roots and baseline identity remain to be verified'},
 {'area':'record-indexed runtime object construction','sites':['0x08015516','0x0801556A','0x08017160'],
  'evidence':'The callback at 0x08015516 is referenced by entries in upstream dispatch tables 0x08049758 and 0x0804AC88; its branch path loads a record index from a table entry and calls Object_Construct6 at 0x0801556A. Object_Construct6 allocates 0x12C bytes, stores the supplied record index at object +0x114, resolves GameData record base +0x4F8 plus index*0x68, reads record +0x0C and stores it at object +0x118. This proves a record-indexed runtime object factory exists; it does not alone prove this is the unique initial player Actor constructor or establish every actor lifecycle path.',
  'source_checks':object_factory_checks,
  'confidence':'upstream Thumb assembly evidence; all three entry signatures are checked against the user baseline ROM; semantic identity remains provisional'},
 {'area':'EEPROM full-image transfer orchestration','sites':['0x0803D7BE','0x0803FB7C','0x0803FBBA','0x0803FC12','0x08040B24','0x0804092C'],
  'evidence':'Irq_WriteEnable3 calls Irq_WriteMaster2. The writer selects the 0x40 descriptor, allocates a 0x2000-byte buffer, iterates in 8-byte increments and calls sub_08040868 for each block. The read-side loop calls sub_08040B5C, which retries block reads through sub_08040B24 and loc_0804092C. This establishes an 8KB EEPROM image transfer backend. Its caller first initializes a manager through sub_0803F1B8; this path is not proven to be the user-triggered save serializer, the three-slot record serializer, or the logical ownership of bytes within the image.',
  'source_checks':eeprom_transfer_checks,
  'confidence':'upstream Thumb assembly evidence; writer/reader entry signatures checked against the user baseline; high-level slot layout remains unknown'},
 {'area':'EEPROM block-level I/O','sites':['0x080407A0','0x080407E8','0x08040868','0x0804092C','0x087B797C'],
  'evidence':'The EEPROM descriptor at 0x087B797C encodes 0x2000 bytes, 0x0400 blocks and 14 address bits (8 bytes per block). sub_08040868 and loc_0804092C are block-level write/read paths, not high-level save-slot serializers.',
  'source_checks':eeprom_io_checks,
  'confidence':'upstream static assembly plus direct descriptor-byte inspection in the user baseline; high-level save layout not established'},
 {'area':'active-character menu return and in-place resource refresh','sites':['0x0800273A','0x080027DE','0x0800EDF8','0x0801064C','0x08010692','0x08011DB4'],
  'evidence':'The active-character handler calls sub_0802E83C and branches on result status 2. On success it reads the active record byte, computes record_base + index*0x68, reads record +0x14 as a resource descriptor index, then calls loc_0800EDF8 and loc_0801064C on the existing object pointer. loc_0800EDF8 updates the primary descriptor and may replace its sprite/tile buffer; loc_0801064C updates a secondary resource reference using the record descriptor index. loc_08010692 is a paired refresh wrapper. The surrounding initialization path calls Object_Construct8 on a shared object and allocates a 0x304-byte controller/state structure. This is the clearest identified active-character menu-to-object refresh path. It still does not prove every map Actor creation, movement, collision, battle handoff or reconstruction path.',
  'source_checks':player_refresh_checks,
  'confidence':'upstream assembly and class-table cross-reference; handler and Object_Construct8 entry signatures checked against sixth-perfect baseline ROM; resource helper entry signatures are separately baseline-checked'},
 {'area':'event-dispatched record-object construction','sites':['0x08015516','0x0801556A','0x08017160','0x080174D0'],
  'evidence':'The callback at 0x08015516 is referenced at method offset +0x20 by two dispatch tables (0x08049758 and 0x0804AC88). It branches on event code r2; the r2==3 branch reads an indexed entry from a manager-owned table (entry field +8) and calls Object_Construct6. The constructor allocates 0x12C bytes, installs vtable pointer 0x0804920C, stores the supplied record index at object +0x114, computes GameData record base + index*0x68, reads record +0x0C and stores it at object +0x118. The vtable slot 0 method at 0x08006618 walks a child-pointer list (count at object +4, entries at +8) and releases each child reference. This suggests the allocated structure is a composite/child-owning object, not by itself proof of a player-controlled map Actor. It proves a specific event-gated, record-indexed object creation path, but not the unique player Actor creation/rebuild route.',
  'source_checks':object_factory_checks,
  'confidence':'upstream dispatch-table and Thumb source evidence; callback, constructor and vtable literal bytes checked against the sixth-perfect baseline ROM'},
 {'area':'XP award and active-record progression chain','sites':['0x080033E4','0x08004F834','0x080043D8','0x08013914','0x08013924','0x08013A20','0x08013A24'],
  'evidence':'Two separate reward callbacks at 0x080033E4 and 0x0804F834 call Stats_AwardXpToActive. That helper reads GameData active-character byte [r0], computes active_record_base + index*0x68 + 0x4F8, then calls Stats_AwardXpIfAlive. The normal Stats_AwardXp path adds XP to runtime object +0x24, checks the level curve and invokes Stats_ApplyLevelUp. A special branch extracts two 4-bit record indices from the packed halfword at runtime object +0x02, awards XP to both records if alive, and calls Stats_FuseRecord. This is direct evidence that progression logic is record-indexed and that extending only the roster menu cannot create independent XP progression for virtual characters.',
  'source_checks':xp_progression_checks,
  'confidence':'upstream Thumb assembly control-flow evidence; active XP helper and reward callsite entry signatures checked against the user baseline; exact caller roots for all reward types remain incomplete'},

 {'area':'native record initialization','sites':['0x080042FC','0x08004850','0x080048EC'],
  'evidence':'Each identified loop visits nine records at stride 0x68 and calls Stats_LoadRecord. Expanding only the menu does not expand the initialization loops.',
  'confidence':'static source evidence only; verify bytes against the baseline before patching'},
]
gates = [
 ('baseline_character_anchor_signatures', baseline_character_anchor_signatures_verified, json.dumps(baseline_signature_checks, ensure_ascii=False)),
 ('upstream_post_menu_resource_refresh_chain', runtime_refresh_chain_verified, json.dumps(runtime_refresh_checks, ensure_ascii=False)),
 ('active_character_menu_refresh_path', player_refresh_verified, json.dumps(player_refresh_checks, ensure_ascii=False)),
 ('player_actor_sprite_field_origin', actor_resource_path_verified, json.dumps(actor_resource_checks, ensure_ascii=False)),
 ('native_nine_record_loaders', nine_record_loaders_verified, json.dumps(nine_record_loop_checks, ensure_ascii=False)),
 ('record_loader_field_map', record_loader_verified, json.dumps(record_loader_checks, ensure_ascii=False)),
 ('eeprom_low_level_block_io', eeprom_block_io_verified, json.dumps(eeprom_io_checks, ensure_ascii=False)),
 ('baseline_record_object_constructor_signatures', baseline_signature_checks.get('record_object_constructor_0x17160', False) and baseline_signature_checks.get('record_object_factory_callsite_0x15556', False), json.dumps({k:v for k,v in baseline_signature_checks.items() if k.startswith('record_object_')}, ensure_ascii=False)),
 ('record_indexed_object_factory_source', object_factory_verified, json.dumps(object_factory_checks, ensure_ascii=False)),
 ('active_record_xp_progression_source', xp_progression_verified, json.dumps(xp_progression_checks, ensure_ascii=False)),
 ('eeprom_full_image_transfer_path', eeprom_transfer_verified, json.dumps(eeprom_transfer_checks, ensure_ascii=False)),
 ('eeprom_transfer_is_user_save_serializer', False, 'The traced Irq_WriteEnable3 path initializes a manager through sub_0803F1B8 before transferring the 8KB EEPROM image; no user save action or three-slot payload serializer is proven.'),
 ('verified_baseline_identity', sha == expected, sha),
 ('verified_baseline_size', len(rom) == expected_size, str(len(rom))),
 ('upstream_disassembly_checkout', bool(files), str(len(files)) + ' source/document files scanned'),
 ('character_related_source_inventory', bool(rows), str(len(rows)) + ' source files matched lifecycle categories'),
 ('source_rom_matches_user_baseline', sha == source_image_sha, 'upstream reference SHA=' + source_image_sha + '; baseline SHA=' + sha),
 ('player_actor_creation_path', False, 'The active-character menu-to-resource refresh path is now identified and baseline-byte-checked, and a separate event-dispatched record/skill object factory is known. The actual player map Actor construction, movement/collision ownership, battle handoff, destruction and every reconstruction route are still not fully established.'),
 ('full_stats_load_record_caller_chain', False, 'Three fixed nine-record loader loops and two temporary-record loads are identified; complete root caller chain and byte identity for every site are not established.'),
 ('save_slot_serialization_roundtrip', False, 'The full 8KB EEPROM image writer and retrying reader are now identified; high-level three-slot boundaries, per-slot payload schema, checksums/version handling and record round-trip tests remain unknown.'),
 ('lossless_seven_boss_state_storage', False, 'No verified storage allocation and lossless per-Boss codec yet.'),
 ('original_party_switch_regression', False, 'Need executable tests proving every original party member still switches.'),
 ('seven_boss_complete_actor_templates', False, 'Sprite indices alone do not provide complete player templates, animations, palettes, skills or combat behavior.'),
]
status = 'ANALYSIS_COMPLETE_BUILD_BLOCKED' if any(not x[1] for x in gates) else 'READY_FOR_IMPLEMENTATION'

matrix = {
 'status': status, 'baseline_sha256': sha, 'upstream_reference_image_sha256': source_image_sha,
 'upstream_reference_matches_baseline': sha == source_image_sha,
 'anchors': anchors, 'bosses': bosses, 'requested_bosses': requested_bosses, 'requested_allies': requested_allies, 'verified_source_findings': verified_findings,
 'source_files_scanned': len(files), 'matched_files': rows,
 'gates': [{'name': n, 'passed': ok, 'detail': d} for n, ok, d in gates]
}
(out/'CHARACTER_REFERENCE_MATRIX.json').write_text(json.dumps(matrix, ensure_ascii=False, indent=2), encoding='utf-8')
with (out/'CHARACTER_SYMBOL_INDEX.csv').open('w', newline='', encoding='utf-8-sig') as f:
    w = csv.writer(f)
    w.writerow(['path','categories','bytes','symbol_definitions','branch_or_call_refs'])
    for r in rows:
        w.writerow([r['path'], ';'.join(r['categories']), r['bytes'], len(r['symbol_definitions']), len(r['branch_or_call_refs'])])

md = [
 '# Buu Fury — 全角色生命周期综合分析', '',
 '**状态：' + status + '**',
 '- 基准 ROM SHA-256：' + sha,
 '- 上游反汇编参考 ROM SHA-256：' + source_image_sha,
 '- 扫描源码/文档文件：' + str(len(files)),
 '- 命中角色生命周期的文件：' + str(len(rows)),
 '', '## 分析范围'
]
md.extend('- ' + k for k in patterns)
md.extend(['', '## 基准地址与结构锚点'])
md.extend('- ' + k + '：' + str(v) for k, v in anchors.items())
md.extend(['', '## 用户最终要求的完整角色范围'])
md.append('### 全部 20 个 Boss（以下 ID 是游戏角色/资源表编号，不是菜单记录编号）')
for b in requested_bosses:
    md.append('- ID ' + str(b['id']) + '：' + b['name'])
md.append('### 全部主角团、家人、伙伴和重要 NPC')
md.extend('- ' + name for name in requested_allies)
md.extend([
 '- 用户确认排除名单为空；所有这些角色都要求可在存档点切换、地图正常行走、参战、攻击、受伤和释放技能。',
 '- 每个角色均须有独立等级、属性、HP/EP、EXP、装备和技能状态；保留第六次完美版已有瞬移、100%掉落、存档位选择及经验/装备等级功能。',
 '- 目前只有下方七个 Boss 图像索引得到既有资源提取结果支持；其余 Boss 和 NPC 的完整玩家资源/动画/模板仍未逐一确认。',
])
md.extend(['', '## 七个 Boss 图像资源索引（不是角色记录编号）'])
for b in bosses:
    line = '- ' + b['name'] + '：sprite index ' + str(b['sprite_index']) + '，结构地址 ' + b['sprite_struct_rom']
    if b.get('caveat'):
        line += '；注意：' + b['caveat']
    md.append(line)
md.extend(['', '## 第六次完美版机器码锚点核对'])
md.extend([
 '- 本轮直接读取第六次完美版 ROM，并核对菜单构造、九记录循环、上下导航、事件处理、确认分支、菜单返回处理块及资源刷新函数入口。',
 '- 机器码签名核对结果：' + json.dumps(baseline_signature_checks, ensure_ascii=False),
 '- 这只验证所列入口的字节签名，不等于完整函数逐指令同源验证，也不证明虚拟 Boss 扩展已经实现。',
])
md.extend(['', '## 菜单返回后的角色资源刷新链'])
md.extend([
 '- asm/sub_0800273A.s 中约 0x080027DE 的菜单处理代码块调用 sub_0802E83C；返回状态为 2 时读取活动角色记录。该代码块的独立函数符号尚未确认。',
 '- 活动记录按 0x68 步长定位，读取 +0x14 作为角色描述表索引。',
 '- 随后调用 loc_0800EDF8 和 loc_0801064C 更新两组角色资源引用；loc_08010692 也对传入记录执行成对资源刷新。',
 '- 本轮源文件静态检查：' + json.dumps(runtime_refresh_checks, ensure_ascii=False),
 '- 这些是上游源码结构证据，不代表已在第六次完美版中逐字节验证。',
])
md.extend(['', '## 玩家资源刷新、九记录加载和 EEPROM 低层接口'])
md.extend([
 '- 玩家菜单返回后调用 loc_0800EDF8 和 loc_0801064C 更新两组资源；loc_0800EDF8 经 loc_0801183E 写对象 +0x0E 资源编号并更新 +0x0C 资源句柄。',
 '- Stats_LoadRecord 的已识别字段包括记录 +0x00 模板选择、+0x02/+0x04 HP/EP、+0x06..+0x09 四个状态字节、+0x0A 资源描述索引、+0x0B 技能数量和 +0x0C 起技能条目。',
 '- 三处固定九条记录加载循环分别位于 0x080042FC、0x08004850、0x080048EC，均按 0x68 步长调用 Stats_LoadRecord。',
 '- EEPROM 描述符 0x087B797C：容量 0x2000 bytes、0x400 blocks、14-bit block addressing；即 1024 个 8-byte 块。sub_08040868 和 loc_0804092C 是块级写/读，不是高层三槽序列化器。',
 '- 字段核对：' + json.dumps(record_loader_checks, ensure_ascii=False),
 '- 九记录循环核对：' + json.dumps(nine_record_loop_checks, ensure_ascii=False),
 '- 玩家资源刷新核对：' + json.dumps(actor_resource_checks, ensure_ascii=False),
 '- EEPROM 低层 I/O 核对：' + json.dumps(eeprom_io_checks, ensure_ascii=False),
])
md.extend(['', '## 已确认的角色数据加载证据'])
md.extend([
 '- Stats_LoadRecord 位于上游反汇编的 0x0801339C；记录首字节参与模板选择，不能把虚拟菜单 ID 直接当模板 ID。',
 '- 0x080042FC、0x08004850、0x080048EC 三处循环均按 0x68 字节步长遍历 9 条记录并调用 Stats_LoadRecord。',
 '- 0x08021950 有两次 Stats_LoadRecord 调用，用于准备两份临时角色记录进行比较，不是已经证实的菜单切换入口。',
 '- 上游参考 ROM 与第六次完美版 SHA 不同；上述调用点是结构证据，未经基准机器码核对不能直接用于补丁。',
 '', '## 阻断门禁'
])
for n, ok, detail in gates:
    md.append('- [' + ('PASS' if ok else 'BLOCKED') + '] **' + n + '** — ' + detail)
md.extend([
 '', '## 七 Boss 扩展架构要求',
 '1. 保留原版角色记录和原版切换路径，不覆盖原生记录。',
 '2. 逻辑角色 ID、菜单行 ID、原生记录索引、模板 ID、精灵索引必须分离。',
 '3. 菜单采用完整逻辑列表和有限可视窗口；上下键、刷新、确认、实际激活统一使用同一映射器。',
 '4. 每个 Boss 必须具备完整玩家 Actor 模板：属性、技能、动画、方向帧、调色板、碰撞/移动参数和战斗行为。',
 '5. 每个 Boss 状态必须独立且无损；三个存档槽要经过保存、退出、重载、再次保存的往返测试。',
 '6. 原版所有队友切换回归测试通过后，才允许生成候选 ROM。',
 '', '## 证据边界',
 '该工作流执行全源码静态清点和地址锚点核验。关键词命中不等于调用链证明；上游反汇编 ROM 与本次基准 SHA 不同；本工作流不会自动修改 ROM。当前证据不足以安全构建七 Boss 可玩版。',
 '', '## 匹配文件索引'
])
for r in rows:
    md.append('- ' + r['path'] + ' — ' + ', '.join(r['categories']) + '; symbols=' + str(len(r['symbol_definitions'])) + '; calls=' + str(len(r['branch_or_call_refs'])))
(out/'CHARACTER_PIPELINE_AUDIT.md').write_text('\n'.join(md) + '\n', encoding='utf-8')
print('\n'.join(md))
