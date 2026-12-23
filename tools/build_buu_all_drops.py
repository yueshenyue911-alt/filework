from pathlib import Path
import re, hashlib, json, sys

BASE=Path(sys.argv[1]); SRC=Path(sys.argv[2]); OUT=Path(sys.argv[3])
# Build-time patch: keep all original enemy level and inventory eligibility rules.
rom=bytearray(BASE.read_bytes())
assert len(rom)==9437184

def parse_items(event_no, kind):
    lines=(SRC / f"s{event_no}.rhai").read_text().splitlines()
    stack=[]; items=[]
    for line in lines:
        s=line.strip()
        if s.startswith("}"):
            if stack: stack.pop()
            if s.startswith("} else {"): stack.append(("else",))
            continue
        if s.endswith("{") and s.startswith("if "):
            stack.append(("if",s[3:-1].strip())); continue
        m=re.search(rf"drop_{kind}\((\d+)\)",s)
        if not m: continue
        active=[x[1] for x in stack if len(x)>1 and x[0]=="if"]
        ranges=[]; caps=[]
        for c in active:
            z=re.fullmatch(r"(\d+) >= g\(0\) && (\d+) <= g\(0\)",c)
            if z: ranges.append((int(z.group(2)),int(z.group(1))))
            z=re.fullmatch(r"equipment_count\((\d+)\) < (\d+)",c)
            if z: caps.append((int(z.group(1)),int(z.group(2))))
            z=re.fullmatch(r"equipment_count\((\d+)\) == 0",c)
            if z: caps.append((int(z.group(1)),1))
        items.append({"id":int(m.group(1)),"range":ranges[-1] if ranges else None,"cap":caps[-1] if caps else None})
    return items

equip=parse_items(496,"equipment"); supplies=parse_items(499,"item")
assert len(equip)==71 and len(supplies)==20,(len(equip),len(supplies))
for x in equip:
    if x["cap"]: assert x["cap"][0]==x["id"],x

class Asm:
    def __init__(self): self.b=bytearray()
    def push(self,v): assert 0<=v<=255; self.b.extend((0x00,v))
    def native(self,n): self.b.extend((0x02,n))
    def op(self,n): self.b.append(n)
    def jz(self):
        p=len(self.b); self.b.extend((0x13,0,0)); return p
    def patch(self,p,target):
        d=target-(p+1); assert 0<=d<=65535
        self.b[p+1:p+3]=d.to_bytes(2,"big")
    def finish(self): self.op(0x11); return bytes(self.b)

def compile_table(items, is_equipment):
    a=Asm()
    for x in items:
        if x["range"]:
            lo,hi=x["range"]
            a.native(4); a.push(lo); a.op(0x0e) # P0 >= min
            a.native(4); a.push(hi); a.op(0x10) # P0 <= max
            a.op(0x04); j1=a.jz()
        else: j1=None
        j2=None
        if is_equipment and x["cap"]:
            item,cap=x["cap"]
            a.push(item); a.native(146); a.push(cap); a.op(0x0f) # count < cap
            j2=a.jz()
        a.push(x["id"]); a.native(134 if is_equipment else 133)
        end=len(a.b)
        if j1 is not None: a.patch(j1,end)
        if j2 is not None: a.patch(j2,end)
    return a.finish()

eq=compile_table(equip,True); it=compile_table(supplies,False)
assert len(eq)<3154 and len(it)<836,(len(eq),len(it))
rom[0x798e1b:0x798e1b+len(eq)]=eq
rom[0x799d17:0x799d17+len(it)]=it

# Event 497 dispatcher: force any enemy-specific item, then run the three complete drop routines.
def enc_varint(v):
    z=(((-v)&0xffffffff)<<1|1) if v<0 else (v<<1)
    groups=[z&0x7f]; z >>= 7
    while z:
        groups.append((z&0x7f)|0x80); z >>= 7
    return bytes(reversed(groups))
master=bytearray()
def push(v):
    if 0<=v<=255: master.extend((0x00,v))
    else: master.append(0x01); master.extend(enc_varint(v))
def native(n): master.extend((0x02,n))
def op(n): master.append(n)
def jz():
    p=len(master); master.extend((0x13,0,0)); return p
def patch_jz(p,target):
    d=target-(p+1); assert 0<=d<=65535
    master[p+1:p+3]=d.to_bytes(2,"big")
# P1 != -1 && P1 != -2: enemy-specific forced equipment.
native(5); push(-1); op(0x0c)
native(5); push(-2); op(0x0c); op(0x04)
skip_forced=jz()
# Only drop the forced item if it is not already owned.
native(5); native(146); push(0); op(0x0b)
skip_forced_drop=jz()
native(5); native(134)
forced_done=len(master)
patch_jz(skip_forced,forced_done); patch_jz(skip_forced_drop,forced_done)
# Guaranteed loot categories are processed independently.
# Restore a visible pile of small coins (8 drops), then add one guaranteed
# top-denomination coin. Event 500 uses P0 to select denomination:
# P0=48 forces drop_zenie(0); P0=448 forces drop_zenie(3).
for script_id in (496,499):
    push(script_id); native(4); native(0xD7)
for _ in range(8):
    push(500); push(48); native(0xD7)
push(500); push(448); native(0xD7)
op(0x11)
master_code=bytes(master)
assert len(master_code)<668,len(master_code)
rom[0x799a7b:0x799a7b+len(master_code)]=master_code

rom[0xbd]=(-sum(rom[0xa0:0xbd])-0x19)&0xff
OUT.parent.mkdir(parents=True,exist_ok=True); OUT.write_bytes(rom)
print(json.dumps({"output":str(OUT),"bytes":len(rom),"sha256":hashlib.sha256(rom).hexdigest(),
 "equipment_rules":len(equip),"equipment_code_bytes":len(eq),"supply_rules":len(supplies),
 "supply_code_bytes":len(it),"event497_dispatcher_bytes":len(master_code),"header_checksum":rom[0xbd]},indent=2))
