#!/usr/bin/env python3
import sys, json, hashlib
from pathlib import Path
base=Path(sys.argv[1]).read_bytes()
out=Path(sys.argv[2]); out.mkdir(parents=True,exist_ok=True)
sha=hashlib.sha256(base).hexdigest()
expected='dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102'
checks=[]
def ck(n,ok,d): checks.append({'name':n,'passed':bool(ok),'detail':d})
ck('sixth-perfect baseline identity',sha==expected,sha)
ck('ROM size',len(base)==9437184,str(len(base)))
alloc=base[0x2e848:0x2e84c]
ck('native menu object allocation',alloc==bytes.fromhex('ff 20 79 30'),f'bytes={alloc.hex()} expected 0x178')
size=0x178; items=0x118; selected=0x160; capacity=(selected-items)//8
ck('menu item array ends before selected-index field',capacity==9,f'object=0x{size:x}, item array=0x{items:x}, selected index=0x{selected:x}, usable rows={capacity}, required logical entries=16')
ck('menu object cannot hold all logical rows inline',capacity<16,f'usable rows={capacity}, required logical entries=16; a scroll window or external roster buffer is required')
loop=base[0x2e952:0x2e954]
ck('native roster loop expanded',loop==bytes.fromhex('10 2c'),f'cmp bytes={loop.hex()} (09 2c means 9 entries)')
free=0x2000-0x1a20
need=3*(16+7*0x68)
ck('full 104-byte Boss records fit EEPROM tail',need<=free,f'free={free}, raw need={need}')
report=['# Buu Fury Boss roster architecture gate','',f'**Status: {"PASS" if all(x["passed"] for x in checks) else "BLOCKED"}**', '',f'- Baseline SHA-256: `{sha}`','', '## Checks']
for x in checks: report.append(f'- [{"PASS" if x["passed"] else "FAIL"}] **{x["name"]}** — {x["detail"]}')
report += ['', '## Confirmed implementation requirements','',
'The native character-menu constructor allocates a 0x178-byte object at ROM offset 0x2E848. Its item count is at menu+0x114 and 8-byte items begin at menu+0x118, the item array begins at +0x118 and ends at +0x160, where the selected-index field is stored. Therefore the real inline capacity is 9 rows, not 12. The native loop at 0x2E952 also iterates 9 records.',
'',
'The previous patch adds seven form descriptors but assigns all seven to character record 8. Its menu hook changes the selected shared record form; it does not create seven independent menu rows or seven label objects. Therefore it cannot display all seven Boss names together.',
'',
'The existing 64-byte sidecar codec omits 40 bytes of the 104-byte runtime record and truncates equipment IDs to 16 bits. A lossless raw representation would need 744 bytes per slot including a 16-byte header, 2232 bytes for three slots; the unused EEPROM tail is only 1504 bytes.',
'',
'Do not publish a release ROM until the menu object/list is expanded safely, seven virtual menu entries and label objects are constructed, per-Boss state is lossless or proven reconstructible, names/resources are resolved, and three-slot save/load plus gameplay tests pass.',
'']
(out/'ARCHITECTURE_GATE.md').write_text('\n'.join(report),encoding='utf-8')
(out/'ARCHITECTURE_GATE.json').write_text(json.dumps({'status':'PASS' if all(x['passed'] for x in checks) else 'BLOCKED','baseline_sha256':sha,'checks':checks},indent=2))
print('\n'.join(report))
if not all(x['passed'] for x in checks): sys.exit(2)
