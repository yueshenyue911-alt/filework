#!/usr/bin/env python3
"""Find candidate Thumb code caves in the sixth-perfect Buu's Fury ROM.

This is a read-only allocator reconnaissance pass. A zero-reference blank run
is only a candidate; computed pointers, overlays, DMA ranges and compressed
asset formats can still make it unsafe.
"""
from pathlib import Path
from bisect import bisect_right
import hashlib, json, sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

rom_path, out_dir = map(Path, sys.argv[1:3])
rom = rom_path.read_bytes()
expected = "dfaf367e4b7634a019678c498b30d82c15e15c5e8a0cb1d97ad8fac334e73102"
sha = hashlib.sha256(rom).hexdigest()
if sha != expected or len(rom) != 9437184:
    raise SystemExit(f"wrong sixth-perfect baseline: size={len(rom)} sha={sha}")

BASE = 0x08000000
MAX_CODE_SCAN = min(len(rom), 0x54000)
runs = []
for fill in (0x00, 0xFF):
    i = 0
    while i < len(rom):
        if rom[i] != fill:
            i += 1
            continue
        j = i + 1
        while j < len(rom) and rom[j] == fill:
            j += 1
        if j - i >= 32:
            runs.append((BASE + i, BASE + j, fill, j - i))
        i = j
runs.sort()
starts = [r[0] for r in runs]
raw_refs = [[] for _ in runs]
rel_refs = [[] for _ in runs]
literal_refs = [[] for _ in runs]
raw_targets = [[] for _ in runs]
rel_targets = [[] for _ in runs]
literal_targets = [[] for _ in runs]

def run_for(address):
    k = bisect_right(starts, address) - 1
    if k >= 0 and address < runs[k][1]:
        return k
    return -1

# Aligned and unaligned absolute pointer references.
for off in range(0, len(rom) - 4, 2):
    src = BASE + off
    value = int.from_bytes(rom[off:off + 4], "little")
    k = run_for(value)
    if k >= 0:
        raw_refs[k].append(src)
        raw_targets[k].append(value)
    # Relative pointer scan is limited to the known Thumb code region.
    if off < MAX_CODE_SCAN:
        dest = (src + value) & 0xFFFFFFFF
        k = run_for(dest)
        if k >= 0:
            rel_refs[k].append(src)
            rel_targets[k].append(dest)

# Thumb PC-relative literal loads that point into a candidate blank run.
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True
for off in range(0, MAX_CODE_SCAN, 2):
    ins = next(md.disasm(rom[off:off + 4], BASE + off, count=1), None)
    if not ins or not ins.mnemonic.lower().startswith("ldr"):
        continue
    for op in ins.operands:
        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
            literal_off = ((ins.address + 4) & ~3) + op.mem.disp - BASE
            if 0 <= literal_off <= len(rom) - 4:
                value = int.from_bytes(rom[literal_off:literal_off + 4], "little")
                k = run_for(value)
                if k >= 0:
                    literal_refs[k].append(ins.address)
                    literal_targets[k].append(value)

candidates = []
for i, (lo, hi, fill, size) in enumerate(runs):
    refs = raw_refs[i] + rel_refs[i] + literal_refs[i]
    if not refs and size >= 64:
        candidates.append({
            "start": hex(lo), "end_exclusive": hex(hi),
            "size": size, "fill": hex(fill),
            "raw_pointer_refs": 0, "relative_pointer_refs": 0,
            "pc_relative_literal_refs": 0,
        })
candidates.sort(key=lambda x: x["size"], reverse=True)

# Split large blank runs around referenced targets. This avoids rejecting an
# entire FF-filled region merely because it contains pointers to unrelated
# empty-resource placeholders elsewhere in that same run.
subgaps = []
for i, (lo, hi, fill, size) in enumerate(runs):
    if fill != 0xFF or size < 0x1000:
        continue
    targets = sorted(set(raw_targets[i] + rel_targets[i] + literal_targets[i]))
    guarded = []
    for target in targets:
        a, z = max(lo, target - 8), min(hi, target + 64)
        if guarded and a <= guarded[-1][1]:
            guarded[-1] = (guarded[-1][0], max(guarded[-1][1], z))
        else:
            guarded.append((a, z))
    cursor = lo
    for a, z in guarded:
        if a - cursor >= 0x100:
            start = (cursor + 3) & ~3
            end = a & ~3
            if end - start >= 0x100:
                subgaps.append({"start": hex(start), "end_exclusive": hex(end),
                                "size": end - start, "parent_run": [hex(lo), hex(hi)]})
        cursor = max(cursor, z)
    if hi - cursor >= 0x100:
        start = (cursor + 3) & ~3
        end = hi & ~3
        if end - start >= 0x100:
            subgaps.append({"start": hex(start), "end_exclusive": hex(end),
                            "size": end - start, "parent_run": [hex(lo), hex(hi)]})
subgaps.sort(key=lambda x: x["size"], reverse=True)

out_dir.mkdir(parents=True, exist_ok=True)
result = {
    "status": "CANDIDATE_CAVES_ONLY_NOT_PROVEN_SAFE",
    "baseline_sha256": sha,
    "baseline_size": len(rom),
    "code_scan_bytes": MAX_CODE_SCAN,
    "blank_runs_at_least_32_bytes": len(runs),
    "unreferenced_candidates_at_least_64_bytes": len(candidates),
    "large_ff_run_subgaps_after_reference_guards": len(subgaps),
    "ff_subgaps": subgaps,
    "candidates": candidates,
    "limitations": [
        "No-reference scans cannot prove a blank run is unused by computed pointers or DMA.",
        "The scan does not model compressed graphics, overlays, or runtime-generated addresses.",
        "Each chosen cave still requires local disassembly, baseline byte checks and post-patch control-flow validation."
    ]
}
(out_dir / "BROLY_PATCH_CAVE_CANDIDATES.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
lines = ["# Sixth-perfect ROM candidate code caves", "", f"Baseline SHA-256: {sha}", f"Candidates: {len(candidates)}", f"Large FF subgaps after reference guards: {len(subgaps)}", "", "## Large FF subgaps (candidate ranges only)"]
for g in subgaps[:100]:
    lines.append(f"- {g['start']}–{g['end_exclusive']} ({g['size']} bytes)")
lines += ["", "## Unreferenced blank runs"]
for c in candidates[:200]:
    lines.append(f"- {c['start']}–{c['end_exclusive']} ({c['size']} bytes, fill {c['fill']})")
lines += ["", "## Safety limits"] + ["- " + x for x in result["limitations"]]
(out_dir / "BROLY_PATCH_CAVE_CANDIDATES.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines[:210]))
