#!/usr/bin/env python3
"""
Elsword HK 2014-03-13 protocol extractor.
Parses x2.exe.h (struct defs) + x2.exe.c (serializer bodies) into a machine-readable
packet catalog JSON. All wire-format rules below were verified against disassembly
(see PROTOCOL_SPEC.md for the verification trail).
"""
import re, json, sys, bisect
from collections import OrderedDict

H_PATH = '/home/user/Els_HK_2014-03-13/data/x2.exe.h'
C_PATH = '/home/user/Els_HK_2014-03-13/data/x2.exe.c'
OUT_DIR = '/home/user/Els_HK_2014-03-13/analysis'

print('reading files...', flush=True)
H = open(H_PATH, encoding='utf-8', errors='replace').read()
C = open(C_PATH, encoding='utf-8', errors='replace').read()
CLINES = C.split('\n')

# ---------------------------------------------------------------- struct DB
def parse_structs(h):
    """Parse all 'struct [mods] NAME { fields };' definitions."""
    structs = {}
    for m in re.finditer(r'^struct\s+([^\n;{]*?)\s*(?:\n\s*)?\{', h, re.M):
        head = m.group(1)
        # drop modifiers / inheritance
        head = re.sub(r'__declspec\([^)]*\)', ' ', head)
        head = re.sub(r'__cppobj|__unaligned|final', ' ', head)
        head = re.sub(r'\s+:\s+[^:]*$', ' ', head).strip()
        parts = [p for p in re.split(r'[\s,]+', head) if p]
        if not parts:
            continue
        name = parts[-1]
        if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', name):
            continue
        # locate body braces
        start = m.end() - 1  # at '{'
        if h[start] != '{':
            continue
        depth = 0
        i = start
        while i < len(h):
            if h[i] == '{': depth += 1
            elif h[i] == '}':
                depth -= 1
                if depth == 0: break
            i += 1
        body = h[start+1:i]
        # split fields on top-level ';'
        fields = []
        depth2 = 0
        cur = ''
        for ch in body:
            if ch == '<': depth2 += 1
            elif ch == '>': depth2 -= 1
            if ch == ';' and depth2 == 0:
                seg = cur.strip()
                cur = ''
                if not seg: continue
                # remove comments
                seg = re.sub(r'/\*.*?\*/', ' ', seg, flags=re.S).strip()
                seg = re.sub(r'//[^\n]*', '', seg).strip()
                if not seg: continue
                # array field?  TYPE NAME[N]  — keep the size (was dropped before)
                am = re.match(r'^(.*?)\s([A-Za-z_][A-Za-z0-9_]*)\s*\[(.*)\]$', seg, re.S)
                if am:
                    size = am.group(3).strip()
                    fields.append((am.group(2).strip(), am.group(1).strip() + '[' + size + ']'))
                    continue
                fm = re.match(r'^(.*?)([A-Za-z_][A-Za-z0-9_]*)$', seg, re.S)
                if fm and fm.group(1).strip():
                    fields.append((fm.group(2).strip(), fm.group(1).strip()))
                elif fm:
                    fields.append((fm.group(2).strip(), ''))  # anon (vftable etc.)
            else:
                cur += ch
        if name not in structs:
            structs[name] = fields
    return structs

print('parsing structs...', flush=True)
STRUCTS = parse_structs(H)
print('  structs parsed:', len(STRUCTS), flush=True)
kegs_n = sum(1 for k in STRUCTS if k.startswith('KEGS_'))
print('  KEGS_ structs:', kegs_n, flush=True)

# ---------------------------------------------------------------- event id table
TAB = OrderedDict()
for line in open(f'{OUT_DIR}/event_id_table.txt'):
    v, hx, n = line.strip().split('\t')
    TAB[n] = int(v)
print('event ids:', len(TAB), flush=True)

json.dump({'structs': {k: v for k, v in list(STRUCTS.items())[:5]}, }, open('/tmp/structsample.json','w'))
# save struct DB for next stage
import pickle
pickle.dump(STRUCTS, open(f'{OUT_DIR}/structs.pkl','wb'))
print('stage 1 done')
