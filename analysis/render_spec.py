#!/usr/bin/env python3
"""Render analysis/PROTOCOL_SPEC.md (and analysis/protocol_types.d.ts) from:
  - analysis/protocol_catalog.json   (extract3.py output: 772 KEGS_* packets)
  - analysis/structs.pkl             (extract_protocols.py output: 9057 struct layouts)
  - analysis/event_id_table.txt      (enum SERVER_EVENT_ID, 1305 entries)
  - data/x2.exe.h                    (supplementary parsing of `const struct` defs the
                                      stage-1 parser missed: KRoomSlotInfo, KBuffFactor, ...)

Run from the repo root:  python3 analysis/render_spec.py
"""
import json, pickle, re, hashlib, collections, datetime

OUT = 'analysis'

CAT = json.load(open(f'{OUT}/protocol_catalog.json'))
DISPATCH = json.load(open(f'{OUT}/event_dispatch.json'))
STRUCTS = pickle.load(open(f'{OUT}/structs.pkl','rb'))
EVENT_ROWS = [l.strip().split('\t') for l in open(f'{OUT}/event_id_table.txt') if l.strip()]
H = open('data/x2.exe.h', encoding='utf-8', errors='replace').read()

# ---------------------------------------------------------------- supplementary struct parse
# The stage-1 parser missed definitions prefixed with `const struct` (8 protocol-relevant
# structs). Parse those directly from the header so vector element expansion works.
SUPP_NAMES = {}
for m in re.finditer(r'const struct [^;{}]*?\b(\w+)\s*\{(.*?)\n\};', H, re.S):
    name, body = m.group(1), m.group(2)
    fields = []
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
    for stmt in body.split(';'):
        stmt = ' '.join(stmt.split())
        if not stmt or stmt.startswith('//'):
            continue
        mm = re.match(r'^(.*?)[\s\*](\w+)(\[\s*(\d+)\s*\])?$', stmt)
        if not mm:
            continue
        typ, fname, _, arrn = mm.groups()
        typ = ' '.join(typ.split())
        if fname.startswith('gap') or '_BYTE' in typ or typ.startswith('_'):
            continue
        if arrn:
            typ = f'{typ}[{arrn}]'
        fields.append((fname, typ))
    if fields:
        SUPP_NAMES[name] = fields
        if name not in STRUCTS:
            STRUCTS[name] = fields

# ---------------------------------------------------------------- type mapping helpers
PRIM = {  # canonical wire type -> (label, size note)
    'CHAR':   ('CHAR',   '1 byte'),
    'UCHAR':  ('UCHAR',  '1 byte'),
    'SHORT':  ('SHORT',  '2 bytes LE'),
    'USHORT': ('USHORT', '2 bytes LE'),
    'INT':    ('INT',    '4 bytes LE'),
    'UINT':   ('UINT',   '4 bytes LE'),
    'INT64':  ('INT64',  '8 bytes LE'),
    'UINT64': ('UINT64', '8 bytes LE'),
    'FLOAT':  ('FLOAT',  '4 bytes LE (IEEE-754)'),
    'DOUBLE': ('DOUBLE', '8 bytes LE (IEEE-754)'),
    'BOOL':   ('BOOL',   '1 byte (0/1)'),
    'STRING': ('STRING', 'u32 byteLen + bytes'),
    'WSTRING':('WSTRING','u32 byteLen + UTF-16LE'),
}
DECL2PRIM = [
    (r'^unsigned __int8$|^unsigned char$|^_Ui1$', 'UCHAR'),
    (r'^char$|^signed char$|^__int8$', 'CHAR'),
    (r'^unsigned __int16$|^unsigned short$|^_Ui2$', 'USHORT'),
    (r'^short$|^signed short$|^__int16$', 'SHORT'),
    (r'^unsigned __int32$|^unsigned int$|^unsigned$', 'UINT'),
    (r'^__int32$|^int$|^long$', 'INT'),
    (r'^unsigned __int64$', 'UINT64'),
    (r'^__int64$|^long long$', 'INT64'),
    (r'^float$', 'FLOAT'),
    (r'^double$|^long double$', 'DOUBLE'),
    (r'^bool$|^_Bool$', 'BOOL'),
]
def clean_decl(t):
    t = ' '.join(t.split())
    t = re.sub(r'__unaligned\s*', '', t)
    t = re.sub(r'__declspec\s*\(\s*align\s*\(\s*\d+\s*\)\s*\)\s*', '', t)
    t = re.sub(r'__ptr32\b|__w64\b|__restrict\b|\bconst\b', '', t)
    return t.strip()
def decl_prim(t):
    t = clean_decl(t)
    for pat, p in DECL2PRIM:
        if re.match(pat, t):
            return p
    return None

def is_wstring(t): return 'basic_string<wchar_t' in t or t == 'std::wstring'
def is_string(t):  return ('basic_string<char' in t and 'wchar' not in t) or t == 'std::string'

# ---- member -> wire-type index (resolves UNKNOWN fields by member name) -------------
def _prim_of_decl(t):
    t = ' '.join(t.split())
    p = decl_prim(t)
    if p: return p
    if is_wstring(t): return 'WSTRING'
    if is_string(t): return 'STRING'
    return None

MEMBER_WIRE = {}
_mt = collections.defaultdict(set)
for _n, _fs in STRUCTS.items():
    for _fname, _ftype in _fs:
        if not re.match(r'^[a-z][A-Za-z0-9_]*$', _fname) or _fname.startswith('gap'):
            continue
        _p = _prim_of_decl(_ftype)
        if _p:
            _mt[_fname].add(_p)
for _m, _ps in _mt.items():
    if len(_ps) == 1:
        MEMBER_WIRE[_m] = next(iter(_ps))

def split_tmpl(s):
    """Split 'A<B,C>' -> ('A', ['B','C']) respecting nested angle brackets. s has no outer <>."""
    depth = 0; cur = ''; parts = []
    for ch in s:
        if ch == '<': depth += 1; cur += ch
        elif ch == '>':
            depth -= 1; cur += ch
        elif ch == ',' and depth == 0:
            parts.append(cur.strip()); cur = ''
        else: cur += ch
    parts.append(cur.strip())
    return parts

def grab_tmpl(s, i):
    """s[i] == '<'; return (inner, end_index_after '>')"""
    depth = 0
    for j in range(i, len(s)):
        if s[j] == '<': depth += 1
        elif s[j] == '>':
            depth -= 1
            if depth == 0:
                return s[i+1:j], j+1
    return s[i+1:], len(s)

MAXD = 10

class R:
    """Renderer state."""
    def __init__(self):
        self.lines = []
    def add(self, s=''):
        self.lines.append(s)

def member_from_expr(expr):
    if not expr: return None
    m = re.search(r'\b\w+\s*->\s*([A-Za-z_]\w*(?:\.\w+)?)', expr)
    if m: return m.group(1)
    return None

def resolve_unknown_prim(f):
    """Best-effort resolution of prim==UNKNOWN using decl/expr/member. Returns type label or None."""
    expr = f.get('expr') or ''
    decl = f.get('decl') or ''
    if 'basic_string<wchar_t' in expr or 'wstring' in decl: return 'WSTRING'
    if 'basic_string<char' in expr or is_string(decl): return 'STRING'
    if 'LODWORD(' in expr or 'HIDWORD(' in expr:
        # ByteOrder-cast float component writes (e.g. m_vPos.x)
        return 'FLOAT'
    # value casts in the expression (pointer casts like (unsigned int *) carry no type info)
    if re.search(r'\(unsigned __int16\)\s*[^(]*$', expr) and '*' not in expr.split('(unsigned __int16)')[1][:2]:
        return 'USHORT'
    if re.search(r'\(unsigned __int8\)', expr) and '*' not in expr.split('(unsigned __int8)')[1][:2]:
        return 'UCHAR'
    if decl:
        p = decl_prim(decl.strip())
        if p: return p
        if is_wstring(decl): return 'WSTRING'
        if is_string(decl): return 'STRING'
    mem = f.get('member') or member_from_expr(expr)
    if mem:
        last = mem.split('.')[-1]
        if last in MEMBER_WIRE: return MEMBER_WIRE[last]
    return None

def render_prim_line(f, indent, seen):
    p = f.get('prim')
    if p == 'CHAR?':  p = 'UCHAR'
    if p == 'SHORT?': p = 'USHORT'
    member = f.get('member') or member_from_expr(f.get('expr'))
    an = f.get('array_note')
    if an and not member and f.get('expr'):
        member = f'{member_from_expr(f["expr"]) or "?"} [{an}]'
    note = ''
    if p == 'UNKNOWN':
        rp = resolve_unknown_prim(f)
        if rp:
            p = rp
            note = '  (resolved)'
        else:
            ex = ' '.join((f.get('expr') or '?').split())
            return ' ' * indent + f'?        {member or ""}  UNKNOWN  ; {ex[:70]}'.rstrip()
    label, size = PRIM.get(p, (p, ''))
    nm = member or ''
    if not nm and f.get('expr'):
        nm = '?  ; ' + ' '.join(f['expr'].split())[:56]
    return ' ' * indent + f'{label:<8} {nm}{note}'.rstrip()

def elem_type_label(e):
    if 'prim' in e:
        p = e['prim']
        return {'CHAR?':'UCHAR','SHORT?':'USHORT'}.get(p, p)
    if 'struct' in e: return e['struct']
    if 'unknown_type' in e: return e['unknown_type']
    if 'container' in e:
        c = e['container']
        els = e.get('elements') or []
        if c == 'vector' and els: return f"vector<{elem_type_label(els[0])}>"
        if c == 'std::map':
            ks = e.get('key') or []; vs = e.get('value') or []
            return f"map<{elem_type_label(ks[0]) if ks else '?'},{elem_type_label(vs[0]) if vs else '?'}>"
        if c == 'std::set' and els: return f"set<{elem_type_label(els[0])}>"
        return c
    if 'pair' in e:
        return f'pair<{elem_type_label(e["pair"][0])},{elem_type_label(e["pair"][1])}>'
    if 'nested' in e: return e['nested'][:30]
    return '?'

def render_elem(e, indent, seen, depth):
    """Render one container element / nested field dict; returns lines."""
    out = []
    pad = ' ' * indent
    if 'prim' in e:
        out.append(render_prim_line(e, indent, seen))
        return out
    if 'struct' in e:
        name = e['struct']
        mname = e.get('member')
        an = e.get('array_note')
        label = f'{mname}: {name}' if mname else name
        if an:
            label += f'  ; {an}'
        if name in seen:
            out.append(f'{pad}{label}  (recursive — see its definition)')
            return out
        out.append(f'{pad}{label}')
        if depth >= MAXD:
            out.append(f'{pad}    … (depth limit)')
            return out
        seen2 = seen | {name}
        for f in e.get('fields') or []:
            out.extend(render_wire_field(f, indent + 4, seen2, depth + 1))
        return out
    if 'unknown_type' in e:
        name = e['unknown_type']
        flds = STRUCTS.get(name)
        if flds is None:
            out.append(f'{pad}{name}  (layout not found in x2.exe.h)')
            return out
        if name in seen:
            out.append(f'{pad}{name}  (recursive — see its definition)')
            return out
        out.append(f'{pad}{name}')
        if depth >= MAXD:
            out.append(f'{pad}    … (depth limit)')
            return out
        seen2 = seen | {name}
        for fname, ftype in flds:
            out.extend(render_decl_field(fname, ftype, indent + 4, seen2, depth + 1))
        return out
    if 'container' in e:
        return render_container(e, indent, seen, depth)
    if 'wrapper' in e:
        name = e['wrapper']
        mname = e.get('member') or e.get('decl_member')
        if mname and mname not in (name, '?'):
            out.append(f'{pad}{mname}: {name}   (inline nested struct)')
        else:
            out.append(f'{pad}{name}   (inline nested struct)')
        if depth >= MAXD:
            out.append(f'{pad}    … (depth limit)')
            return out
        seen2 = seen | {name}
        for f in e.get('fields') or []:
            out.extend(render_wire_field(f, indent + 4, seen2, depth + 1))
        return out
    if 'container_tmpl' in e:
        out.append(f'{pad}; container template: {e["container_tmpl"]}')
        return out
    if 'tag_const' in e:
        out.append(f'{pad}; ── WriteTag({e["tag_const"]}) — no-op on the wire (tags disabled)')
        return out
    if 'raw' in e:
        out.append(f'{pad}RAWBYTES  (length-prefixed raw blob)')
        return out
    if 'pair' in e:
        mname = e.get('member') or e.get('decl_member')
        out.append(f'{pad}{mname + ": " if mname else ""}pair')
        k, v = e['pair']
        out.extend(render_elem(k, indent + 4, seen, depth + 1))
        out.extend(render_elem(v, indent + 4, seen, depth + 1))
        return out
    if 'nested' in e:
        out.extend(render_nested(e['nested'], indent, seen, depth))
        return out
    if e.get('raw'):
        out.append(f'{pad}RAWBYTES  (length-prefixed raw blob)')
        return out
    out.append(f'{pad}? {json.dumps(e)[:70]}')
    return out

MEMBER_DECL = {}
_md = collections.defaultdict(set)
for _n, _fs in STRUCTS.items():
    for _fname, _ftype in _fs:
        if re.match(r'^[a-z][A-Za-z0-9_]*$', _fname):
            _md[_fname].add(' '.join(_ftype.split()))
for _m, _ts in _md.items():
    if len(_ts) == 1:
        MEMBER_DECL[_m] = next(iter(_ts))

def _find_type_in_text(txt):
    """Pull a std::map<...>/std::vector<...>/std::set<...> type out of decompiler text."""
    for kw in ('std::map<', 'std::vector<', 'std::set<'):
        i = txt.find(kw)
        if i >= 0:
            inner, _ = grab_tmpl(txt, txt.index('<', i))
            return kw[: -1] + '<' + inner + '>'
    return None

def render_nested(txt, indent, seen, depth):
    out = []
    pad = ' ' * indent
    t = _find_type_in_text(txt)
    if t:
        out.extend(render_elem(decl_to_elem(t), indent, seen, depth))
        return out
    m = re.search(r'->\s*(\w+(?:\.\w+)?)', txt) or re.search(r'\b(m_\w+(?:\.\w+)?)', txt)
    if m:
        last = m.group(1).split('.')[-1]
        if last in MEMBER_DECL:
            dt = MEMBER_DECL[last]
            if 'basic_string<wchar_t' in dt or dt == 'std::wstring':
                out.append(f'{pad}WSTRING  {last}  (via member path)')
                return out
            if 'basic_string<char' in dt or dt == 'std::string':
                out.append(f'{pad}STRING  {last}  (via member path)')
                return out
            out.extend(render_elem(decl_to_elem(dt, last), indent, seen, depth))
            return out
    out.append(f'{pad}? nested: {txt[:70]}')
    return out

def render_container(e, indent, seen, depth):
    out = []
    pad = ' ' * indent
    c = e['container']
    els = e.get('elements') or []
    mname = e.get('member')
    # header line: "<member>  VECTOR<...>  ; comment" (member prefix only when known)
    def hdr(tok, comment):
        pre = f'{mname}  ' if mname else ''
        full = f'{pad}{pre}{tok}'
        out.append(full.ljust(indent + max(24, len(full) - indent + 2)) + comment)
    if c == 'vector':
        et = elem_type_label(els[0]) if els else '?'
        hdr(f'VECTOR<{et}>', '; i32 count, then count × element, in order')
        for el in els:
            out.extend(render_elem(el, indent + 4, seen, depth + 1))
        return out
    if c == 'std::set':
        et = elem_type_label(els[0]) if els else '?'
        hdr(f'SET<{et}>', '; i32 count, then count × element (ascending key order)')
        for el in els:
            out.extend(render_elem(el, indent + 4, seen, depth + 1))
        return out
    if c == 'std::map':
        ks = e.get('key') or []; vs = e.get('value') or []
        kt = elem_type_label(ks[0]) if ks else '?'
        vt = elem_type_label(vs[0]) if vs else '?'
        hdr(f'MAP<{kt},{vt}>', '; i32 count, then count × (key, value), ascending key order')
        out.append(f'{pad}    key:')
        for kf in ks: out.extend(render_elem(kf, indent + 8, seen, depth + 1))
        out.append(f'{pad}    value:')
        for vf in vs: out.extend(render_elem(vf, indent + 8, seen, depth + 1))
        return out
    out.append(f'{pad}? container {c}')
    return out

def render_wire_field(f, indent, seen, depth):
    if 'prim' in f:
        return [render_prim_line(f, indent, seen)]
    if 'container' in f:
        return render_container(f, indent, seen, depth)
    return render_elem(f, indent, seen, depth)

# ---- declared-field (structs.pkl) rendering ----------------------------------------
def decl_to_elem(t, name=None):
    """Convert a declared C type string to a wire-field dict (for STRUCTS expansion)."""
    t = ' '.join(t.split())
    t = clean_decl(t)
    t = re.sub(r'^(struct|class)\s+', '', t)
    # array
    m = re.match(r'^(.*?)\s*\[\s*(\d+)\s*\]$', t)
    if m:
        inner, n = m.group(1), m.group(2)
        d = decl_to_elem(inner, name)
        d['array_note'] = f'{n} consecutive elements, no count prefix'
        return d
    if t.endswith('[]'):
        d = decl_to_elem(t[:-2], name)
        d['array_note'] = 'array (length unknown — serialized as raw or with count; see caveat)'
        return d
    if '*' in t:
        return {'prim': 'UNKNOWN', 'expr': t, 'member': name, 'note': 'pointer — not serialized directly'}
    # containers
    m = re.match(r'^std::vector<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        return {'container': 'vector', 'count': 'INT', 'elements': [decl_to_elem(inner)], 'member': name}
    m = re.match(r'^std::map<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        parts = split_tmpl(inner)
        ks, vs = parts[0], (parts[1] if len(parts) > 1 else parts[0])
        return {'container': 'std::map', 'count': 'INT', 'member': name,
                'key': [decl_to_elem(ks)], 'value': [decl_to_elem(vs)]}
    m = re.match(r'^std::set<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        return {'container': 'std::set', 'count': 'INT', 'elements': [decl_to_elem(inner)], 'member': name}
    m = re.match(r'^std::pair<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        parts = split_tmpl(inner)
        return {'pair': [decl_to_elem(parts[0].strip()),
                         decl_to_elem(parts[1].strip() if len(parts) > 1 else '?')],
                'member': name}
    # strings
    if is_wstring(t): return {'prim': 'WSTRING', 'member': name}
    if is_string(t):  return {'prim': 'STRING',  'member': name}
    p = decl_prim(t)
    if p: return {'prim': p, 'member': name, 'decl': t}
    # struct reference
    base = t.split('<')[0].strip()
    if base in STRUCTS or re.match(r'^K[A-Z]', base):
        return {'struct': base, 'fields': decl_fields_to_wire(base), 'member': name}
    if t.startswith('enum ') or t.startswith('_'):
        return {'prim': 'UNKNOWN', 'expr': t, 'member': name}
    return {'prim': 'UNKNOWN', 'expr': t, 'member': name}

def decl_fields_to_wire(sname, _depth=0):
    if _depth > 3 or sname not in STRUCTS:
        return None
    flds = STRUCTS[sname]
    out = []
    for fname, ftype in flds:
        if fname == '__vftable' or ftype.endswith('_vtbl *') or ftype.endswith('_vtbl*'):
            continue
        if fname.startswith('gap'):
            continue
        out.append(decl_to_elem(ftype, fname))
    return out

def render_decl_field(fname, ftype, indent, seen, depth):
    d = decl_to_elem(ftype, fname)
    return render_elem(d, indent, seen, depth)

# ---------------------------------------------------------------- packet rendering
NOTES = {
    'KEGS_BOSS_FIELD_LOG_NOT':
        'Verified end-to-end: the sender `SendPacket<KEGS_BOSS_FIELD_LOG_NOT>` @`0x32E50F00` calls '
        '`SerializeHelper::PutInto` @`0x32A40440`, which is '
        '`KSerializer::Put<std::map<__int64,__int64>>` applied twice — `m_mapGivenDamage` then '
        '`m_mapAttackDamage`, in declaration order (each map: i32 count + count x (i64,i64)). IDA types '
        'the argument as `std::_Tree_node<std::pair<__int64,__int64>> *`, so no `const KEGS_*` overload '
        'exists for the catalog to index (`analysis/audit_wire_order.py` HANDLER_EVIDENCE).',
    'KEGS_CHANGE_RANDOM_QUEST_NOT':
        'Verified end-to-end: handler `Handler_EGS_CHANGE_RANDOM_QUEST_NOT` @`0x329C6E40` calls '
        '`SerializeHelper::GetFrom` @`0x32A53A70` = `ReadAndCheckTag(eTAG_MAP)` + '
        '`GetFrom<int,int,std::less<int>>` — `m_mapRandomQuestList` (i32 count + count x (i32,i32)). '
        'IDA types the argument as `std::set<int> *`.',
    'KEGS_CHECK_MACHINE_ID_REQ':
        'PutInto body writes the string member inline (u32 byte length + raw bytes), which the '
        'helper scan did not capture; layout below is from the struct definition — '
        'std::string m_strMachineID via the string path.',
    'KEGS_CUBE_IN_ITEM_MAPPING_NOT':
        'Verified end-to-end: handler @`0x32BFD610` calls `SerializeHelper::GetFrom` @`0x32A5A660` = '
        '`eTAG_MAP` + tree reset + `GetRange<pair<int,map<int,kRandomItemMappingToInfoClient>>>` — '
        '`m_mapCubeInItemMapping`, nested map path. IDA types the argument as '
        '`std::allocator<_Tree_node<...>> *`.',
    'KEGS_ENTRY_POINT_GET_CHANNEL_LIST_ACK':
        'Verified end-to-end: handler @`0x32DB1AA0` calls `SerializeHelper::GetFrom` @`0x32A425C0`, '
        'which reads all four declared maps in declaration order at obj+0/+8/+16/+24 — '
        '`GetRange<pair<int,KChannelInfo>>` twice (Soles, Gaia) then '
        '`KSerializer::Get<map<int,KChannelBonusInfo>>` twice.',
    'KEGS_EXPAND_BANK_SLOT_NOT':
        'Verified end-to-end: handler @`0x32BDC250` calls `SerializeHelper::GetFrom` @`0x32A4F5E0` = '
        '`eTAG_MAP` + `map<int,int>` at obj+0, then `KSerializer::Get<int>` at obj+8 (`m_iOK`) and '
        'obj+12 (`m_iED`) — all three declared members in declaration order. The +8/+12 anchors show '
        'the map object is 8 bytes in this build (head pointer + inline size), which is what the '
        'handler `._Mypair._Myval2._Myval2._Myhead/_Mysize` accesses imply.',
    'KEGS_FRIEND_POSITION_UPDATE_NOT':
        'Verified end-to-end: handler @`0x32BB9E80` calls `SerializeHelper::GetFrom` @`0x32A4F450` = '
        '`eTAG_MAP` + `GetFrom<__int64,char,std::less<__int64>>` — `m_mapFriendPosition` (i32 count + '
        'count x (i64,char)). IDA types the same object as `_Tree_val<pair<int,D3DXVECTOR3>>`, which is '
        'stale.',
    'KEGS_GET_MY_BANK_INFO_ACK':
        'Verified end-to-end: handler @`0x3321DD60` calls `SerializeHelper::GetFrom` @`0x32A4F550` = '
        '`eTAG_MAP` + tree reset + `GetRange<pair<__int64,KInventoryItemInfo>>` — `m_mapItem` (i32 '
        'count + count x (i64,KInventoryItemInfo)).',
    'KEGS_GET_WISH_LIST_ACK':
        'Verified end-to-end: handler @`0x32C97440` calls `SerializeHelper::GetFrom` @`0x32A4D3F0` = '
        '`ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,int,std::less<int>>` — `m_mapWishList` (i32 count + '
        'count x (i32,i32)). IDA types the argument as `std::set<int> *`.',
    'KEGS_PVP_NPC_UNIT_INFO_TO_SERVER_REQ':
        'Both directions verified: the sender @`0x32F15CF0` calls `SerializeHelper::PutInto` '
        '@`0x32A53960` = `KSerializer::Put<std::map<__int64,float>>`, and the GetFrom @`0x32A53970` '
        'recorded in the catalog (an adjacent sibling overload IDA did type as the packet) reads '
        '`eTAG_MAP` + `GetFrom<__int64,float,std::less<__int64>>` into the same `m_mapPvpNpcInfo`. The '
        'wire payload is one map either way (i32 count + count x (i64,float)); the catalog only records '
        'the GET side, which is why the audit reports it GET-ONLY.',
    'KEGS_UPDATE_AUTO_PARTY_BONUS_INFO_NOT':
        'Verified end-to-end: handler @`0x32BA0490` calls `SerializeHelper::GetFrom` @`0x32A54BA0` = '
        '`eTAG_MAP` + tree reset + `GetRange<pair<int,KAutoPartyDungeonBonusInfo>>` — '
        '`m_mapDungeonBonusList` (i32 count + count x (i32,KAutoPartyDungeonBonusInfo)).',
    'KEGS_UPDATE_CODE_EVENT_NOT':
        'Verified end-to-end: handler @`0x329DC690` calls `SerializeHelper::GetFrom` @`0x32A5A380` = '
        '`ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,bool,std::less<int>>` — `m_mapEnableCodeEnum` is a '
        '**map<int,bool>** (i32 count + count x (i32,bool)), not a set.',
    'KEGS_UPDATE_DUNGEON_STATUS_NOT':
        'Verified end-to-end: handler @`0x32B9DE80` calls `SerializeHelper::GetFrom` @`0x32A5A340` = '
        '`ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,bool,std::less<int>>` — `m_mapEnableDungeon` is a '
        '**map<int,bool>** (i32 count + count x (i32,bool)), not a set as an earlier note guessed.',
    'KEGS_JOIN_PARTY_INVITE_DENY_NOT':
        'Dead entry: the name occurs nowhere in `data/x2.exe.c` and there is no SERVER_EVENT_ID for it '
        '— only the `x2.exe.h` struct declaration exists. No serializer, handler or sender was compiled '
        'in, so the layout below cannot be confirmed against the binary.',
    'KEGS_BUFF_SKILL_INFO_CONVEY_NOT':
        'Dead entry: the name occurs nowhere in `data/x2.exe.c`; only the sibling '
        '`KEGS_BUFF_SKILL_INFO_CONVEY_REQ` (event id 780) is implemented (PutInto @`0x32A3D270` / '
        'GetFrom @`0x32A3D2F0`). This `_NOT` variant carries event id 782 and a struct declaration '
        'only.',
    'KEGS_RELEASE_PET_REQ':
        'No SERVER_EVENT_ID match found for this struct (send site may use a variable event id).',
    'KEGS_PVP_KILL_DIE_INFO_NOT':
        'No SERVER_EVENT_ID match found for this struct (send site may use a variable event id).',
    'KEGS_RECEIVE_LETTER_NOT':
        'The unnamed leading `WSTRING` is `m_wstrNickName`. Verified serializer deviation: '
        'PutInto @0x32A4C710 writes `m_cScriptType` **before** `m_wstrLetterTitle`, the '
        'reverse of the `x2.exe.h` declaration order — the payload order above follows the '
        'serializer body (authoritative).',
    'KEGS_REPAIR_ITEM_REQ':
        'Verified serializer deviation: PutInto @0x32A49E80 / GetFrom @0x32A49E90 serialize '
        'only `m_vecItemUID`; the declared `__int64 m_iItemUID` never reaches the wire.',
    'KEGS_SELECT_UNIT_1_NOT':
        'IDA type confusion in PutInto @0x32A3DB40 / GetFrom @0x32A3DDC0: 8 declared members '
        '(`m_iRealDataED`, `m_mapInventorySlotSize`, `m_mapItem`, `m_iNumAutoPaymentResStone`, '
        '`m_vecUserSkillPageData`, `m_cSkillNoteMaxPageNum`, `m_bIsNewUnitTradeBlock`, '
        '`m_iNewUnitTradeBlockDay`) are serialized through offset-anchored casts tied to the '
        'wrong neighbours (element types match exactly — e.g. `PutRange<KUserSkillPageData>` '
        'with 40-byte elements = `m_vecUserSkillPageData`, `map<int,int>` = '
        '`m_mapInventorySlotSize`, `BYTE2(…)` = `m_cSkillNoteMaxPageNum`). Both bodies were '
        'verified member-by-member: all 18 declared members are written in declaration order '
        'and the layout below is correct (`analysis/audit_wire_order.py` REVIEWED entry).',
}

DIR_LABEL = {
    'C2S': 'C2S — client→server (a `SendPacket<KEGS_X>(...)` call site, or a '
           '`SerializeHelper::PutInto` on a declared packet local, found in the binary)',
    'S2C': 'S2C — server→client (a handler/dispatch function reads a declared packet local '
           'through `SerializeHelper::GetFrom`)',
    'BOTH': 'BOTH — send and receive call sites both found',
    '?': '? — no send/receive call-site evidence in the client binary; payload documented '
         'from `x2.exe.h`',
}

def va(x):
    return f'`0x{int(x,16):08X}`' if x else '—'

def iter_wire_fields(fs):
    for f in fs or []:
        yield f
        for e in f.get('elements') or []: yield from iter_wire_fields([e])
        for e in (f.get('key') or []) + (f.get('value') or []): yield from iter_wire_fields([e])
        if f.get('fields'): yield from iter_wire_fields(f['fields'])
        if f.get('pair'): yield from iter_wire_fields(f['pair'])

def wire_member_names(fs):
    names = []
    for f in iter_wire_fields(fs):
        m = f.get('member') or member_from_expr(f.get('expr'))
        if m: names.append(m.split('.')[-1])
    return names

def is_artifact(fs):
    """True when the extracted wire_fields contain decompiler artifacts (manual loops /
    inlined nested structs) that make the flat rendering misleading."""
    allf = list(iter_wire_fields(fs))
    n_tag = sum(1 for f in allf if 'tag_const' in f)
    prims = [f for f in allf if 'prim' in f]
    n_unk = sum(1 for f in prims if f.get('prim') == 'UNKNOWN' and not resolve_unknown_prim(f))
    # fully-unresolved payload (e.g. only a `(ByteOrder **)obj` cast captured) -> artifacts
    all_unk = bool(prims) and n_unk == len(prims)
    return n_tag > 0 or n_unk > 2 or all_unk

def declared_member_names(sname):
    flds = decl_fields_to_wire(sname)
    if not flds: return set()
    return set(wire_member_names(flds))

# ---------------------------------------------------------------- verified serializer deviations
# The wire format follows the SerializeHelper::PutInto/GetFrom bodies in x2.exe.c,
# NOT the member declaration order in x2.exe.h.  These packets are verified
# exceptions (each checked line-by-line against the cited decompiled body); the
# remaining 768 serialize every declared member once, in declaration order
# (cross-checked by `analysis/protocol_ref.py --self-test` T11).
WIRE_ORDER = {
    # PutInto @0x32A4C710 — m_cScriptType written before m_wstrLetterTitle
    'KEGS_RECEIVE_LETTER_NOT': (
        ['m_wstrNickName', 'm_cScriptType', 'm_wstrLetterTitle',
         'm_iScriptIndex', 'm_iFromUnitUID'],
        'PutInto @0x32A4C710 writes m_cScriptType before m_wstrLetterTitle'),
    # Put @0x32A565F0 / Get @0x32A56740 — m_cMyPosition before m_wstrMyChannelName
    'KEGS_RELATIONSHIP_INFO_ACK': (
        ['m_iOK', 'm_iRequestGSUID', 'm_iRequestUnitUID', 'm_iAcceptUnitUID',
         'm_ucMyLevel', 'm_cMyUnitClass', 'm_iMyMapID', 'm_cMyPosition',
         'm_wstrMyChannelName', 'm_mapOtherUnitEquippedItem', 'm_ucLevel',
         'm_cUnitClass', 'm_iMapID', 'm_tLastLogOutTime', 'm_bIsConnect',
         'm_wstrChannelName', 'm_cPosition'],
        'PutInto @0x32A565F0 / GetFrom @0x32A56740 write m_cMyPosition before '
        'm_wstrMyChannelName'),
    # Put @0x32A4D2A0 / Get @0x32A4D310 — m_iActiveSkillPageNumber second
    'KEGS_RESET_SKILL_ACK': (
        ['m_iOK', 'm_iActiveSkillPageNumber', 'm_iDelSkillID', 'm_iSPoint',
         'm_iCSPoint', 'm_vecInventorySlotInfo'],
        'PutInto @0x32A4D2A0 / GetFrom @0x32A4D310 write '
        'm_iActiveSkillPageNumber second, not last'),
}
WIRE_EXCLUDE = {
    # Put @0x32A49E80 / Get @0x32A49E90 serialize only the vector
    'KEGS_REPAIR_ITEM_REQ': (
        ['m_iItemUID'],
        'PutInto @0x32A49E80 / GetFrom @0x32A49E90 serialize only m_vecItemUID'),
}

def render_declared_block(r, name, note):
    flds = STRUCTS.get(name) or []
    excl = WIRE_EXCLUDE.get(name)
    if excl:
        skip = set(excl[0])
        flds = [ft for ft in flds if ft[0] not in skip]
        note += (f' **Verified serializer deviation:** {excl[1]} — declared field '
                 + ', '.join(f'`{f}`' for f in excl[0])
                 + ' never reaches the wire and is omitted below.')
    order = WIRE_ORDER.get(name)
    if order:
        want, why = order
        by = {f: t for f, t in flds}
        if all(n in by for n in want):
            rest = [ft for ft in flds if ft[0] not in set(want)]
            flds = [(n, by[n]) for n in want] + rest
            note += (f' **Verified serializer deviation:** {why}; the layout below '
                     'follows the serializer-body order, not the `x2.exe.h` '
                     'declaration order.')
    r.add(note)
    r.add('```text')
    seen = {name}
    for fname, ftype in flds:
        if fname == '__vftable' or fname.startswith('gap') or ftype.endswith('_vtbl *'):
            continue
        r.lines.extend(render_decl_field(fname, ftype, 0, seen, 0))
    r.add('```')

def render_packet(name, v):
    r = R()
    ev = v.get('event_id'); evn = v.get('event_name')
    head = f'#### `{name}`'
    r.add(head)
    meta = []
    if ev is not None:
        meta.append(f'event **`0x{ev:X}`** (`{evn}`)' if evn else f'event **`0x{ev:X}`**')
    else:
        meta.append('event **id not resolved**')
    meta.append(f'direction **{v.get("direction","?")}**')
    if v.get('putinto_va'): meta.append(f'PutInto {va(v["putinto_va"])}')
    if v.get('getfrom_va'): meta.append(f'GetFrom {va(v["getfrom_va"])}')
    r.add(' · '.join(meta))
    r.add()
    wire = v.get('wire_fields')
    if wire and not is_artifact(wire):
        r.add('Payload (inside `KEvent.m_kbuff`, after the envelope — §4):')
        r.add('```text')
        seen = {name}
        for f in wire:
            r.lines.extend(render_wire_field(f, 0, seen, 0))
        r.add('```')
    elif wire and is_artifact(wire):
        wm = {x for x in wire_member_names(wire) if re.match(r'^[msv]_', x)}
        dm = declared_member_names(name)
        cov = (len(wm & dm) / len(wm) * 100) if wm else -1
        order_claim = ('field order = wire order' if name not in WIRE_ORDER else
                       'member set from the declaration; field order verified against the '
                       'serializer body (see deviation note)')
        if cov >= 0:
            note = (f'_The serializer body writes some members through manual loops / inlined '
                    f'nested structs (extraction artifacts); layout below is the struct definition '
                    f'from `x2.exe.h`, {order_claim}. Member cross-check: '
                    f'{cov:.0f}% of serializer member names occur in this layout._')
        else:
            note = ('_The serializer body writes some members through manual loops / inlined '
                    f'nested structs (extraction artifacts); layout below is the struct definition '
                    f'from `x2.exe.h`, {order_claim}._')
        real = [x for x in wm if not re.search(r'_high$|_low$|_Myval|^first$|^second$', x)]
        if cov >= 0 and cov < 60 and dm and len(real) >= 3:
            note += ' **Warning:** low cross-check coverage — verify against the PutInto body.'
        render_declared_block(r, name, note)
        global n_fallback
        n_fallback += 1
    else:
        dec = v.get('declared_fields') or []
        if dec:
            render_declared_block(r, name,
                '_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout '
                'below is inferred from the struct definition in `x2.exe.h` (field order = wire '
                'order, §5) — see the note below for where the payload is actually read or '
                'written, if anywhere:_')
        else:
            r.add('_No serializer body and no struct layout found — payload unknown._')
    note = NOTES.get(name)
    if note:
        r.add()
        r.add(f'> **Note:** {note}')
    r.add()
    return r.lines

# ---------------------------------------------------------------- main document
def sha(p, n=16):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()[:n]

today = '2026-12-03'
stats = collections.Counter(v.get('direction') for v in CAT.values())
n_noget = sum(1 for v in CAT.values() if not v.get('getfrom_va'))
n_noid  = [k for k, v in CAT.items() if not v.get('event_id')]
n_unknown_prims = 0
n_fallback = 0
def count_unknown(fields):
    global n_unknown_prims
    for f in iter_wire_fields(fields):
        if f.get('prim') == 'UNKNOWN' and not resolve_unknown_prim(f):
            n_unknown_prims += 1
for v in CAT.values():
    wf = v.get('wire_fields')
    if wf and not is_artifact(wf):
        count_unknown(wf)

doc = []
A = doc.append

A(f'# Elsword HK (build 2014-03-13) — Client/Server Network Protocol Specification')
A('')
A(f'*Reverse-engineered from static analysis of `data/x2.exe` (PE i386, 14,793,728 bytes, '
  f'ImageBase `0x32830000`) and its Hex-Rays decompilation (`data/x2.exe.c` / `data/x2.exe.h`). '
  f'Generated {today} by `analysis/render_spec.py`.*')
A('')
A('| input | sha256/16 |')
A('|---|---|')
A(f'| `analysis/protocol_catalog.json` | `{sha(f"{OUT}/protocol_catalog.json")}` |')
A(f'| `analysis/structs.pkl` | `{sha(f"{OUT}/structs.pkl")}` |')
A(f'| `analysis/event_id_table.txt` | `{sha(f"{OUT}/event_id_table.txt")}` |')
A('')
A('**How to read this document.** Every packet on the wire is a TCP frame (§1) carrying one '
  'encrypted blob (§3) which decrypts to one serialized `KEvent` envelope (§4) whose nested '
  'buffer holds one `KEGS_*` payload packet (§6, catalog of all 772). All multi-byte numbers '
  'are **little-endian**. Type tags exist in the serializer but are **disabled on the wire** '
  '(§2.1); the tag table is included for reference only.')
A('')
A('## Contents')
A('')
A('1. [Transport framing](#1-transport-framing)')
A('2. [Serialization layer (KSerializer / KSerBuffer)](#2-serialization-layer-kserializer--kserbuffer)')
A('3. [Security layer (KncSecurity)](#3-security-layer-kncsecurity)')
A('4. [KEvent envelope and send/receive flow](#4-kevent-envelope-and-sendreceive-flow)')
A('5. [Type system and field notation](#5-type-system-and-field-notation)')
A('6. [Packet catalog (772 packets)](#6-packet-catalog)')
A('7. [Caveats and known gaps](#7-caveats-and-known-gaps)')
A('8. [Appendix A — full SERVER_EVENT_ID table](#appendix-a--full-server_event_id-table)')
A('9. [Appendix B — key function address map](#appendix-b--key-function-address-map)')
A('10. [Appendix C — tooling and reproduction](#appendix-c--tooling-and-reproduction)')
A('11. [Appendix D — event dispatch and payload-less events](#appendix-d--event-dispatch-and-payload-less-events)')
A('')
A('---')
A('')

# ---------------------------------------------------------------- 1. transport
A('## 1. Transport framing')
A('')
A('The protocol runs over **TCP**. Each application message is one frame:')
A('')
A('```')
A('+------------------+-------------------------------------------+')
A('| u16 LE frameLen  | secure blob (frameLen − 2 bytes)          |')
A('+------------------+-------------------------------------------+')
A('```')
A('')
A('* `frameLen` = total frame size **including the 2-byte header** (= secure blob length + 2). '
  'Send side: `KSession::SendPacket` writes `*(u16*)buf = GetSize(&kSecBuff) + 2` then appends '
  'the blob (decompiled at `x2.exe.c:2545533` ff.).')
A('* Receive side: `KSkSession::OnRecvCompleted` (`x2.exe.c:2544556`) accumulates bytes in '
  '`m_ovlRecv`; while `m_dwLeft >= 2` it reads `usLen = *(u16*)buf`, waits until `m_dwLeft >= usLen`, '
  'then hands `KSecureBuffer(&kSecBuff, session->m_nSPIndex, &buf[2], usLen − 2)` the blob and '
  'consumes `usLen` bytes (`memmove` of the remainder).')
A('* The secure blob layout is defined in §3.1.')
A('* Session-level control messages use event ids **0** (heartbeat) and **1** (security '
  'association handshake) — §3.7.')
A('* The largest packet ever sent is tracked in `KSession::ms_kMaxPacketInfo` (session name, '
  'event-id string via `KEvent::GetIDStr`, timestamp, payload size, frame size) under a '
  '`CRITICAL_SECTION` — useful as an upper-bound sanity check.')
A('')

# ---------------------------------------------------------------- 2. serializer
A('## 2. Serialization layer (KSerializer / KSerBuffer)')
A('')
A('`KSerializer` (`x2.exe.h:282287`) is `{ vtbl; KSerBuffer* m_buffer; bool m_tagsEnabled; }`. '
  '`KSerBuffer` is `{ bool m_bCompress; std::vector<char> m_buf; unsigned m_readOffset; }`. '
  'All `Put`/`Get` overloads funnel into `KSerBuffer::Write` / `KSerBuffer::Read` '
  '(`0x333C52C0`; Read asserts `dataOut != 0 && len > 0` and bounds-checks — '
  '`__wassert` at `SerBuffer.cpp:0x27/0x28`).')
A('')
A('### 2.1 Type tags are disabled on the wire')
A('')
A('Every `SerializeHelper`/`KEvent`/SA serializer begins with `WriteTag(eTAG_USERCLASS)` etc., '
  'but `WriteTag` is `if (!m_tagsEnabled) return 1;` and `ReadAndCheckTag` is '
  '`!m_tagsEnabled || (Read(&v,1) && v == tag)`. A scan of all 1,099 `BeginWriting`/`BeginReading` '
  'call sites in the binary shows **every one passes `false`**. Therefore:')
A('')
A('* **No tag bytes appear on the wire.** The payload is a flat, tagless sequence of '
  'primitives and containers in schema order.')
A('* The `SerializeTag` enum (`x2.exe.h:31033`) and the per-type tag constants below are '
  '**reference only** — they document the serializer\'s internal type ids, not wire bytes.')
A('')
A('### 2.2 Primitive wire encodings')
A('')
A('All multi-byte values are **little-endian** (each Put/Get calls `ByteOrder::Swap*`, '
  '`0x333C53D0`–`0x333C54C0`).')
A('')
A('| type | wire bytes | tag const (ref) | Put VA | Get VA |')
A('|---|---|---|---|---|')
A('| `CHAR` (char) | 1 byte | 0 | `0x333C4880` | `0x333C3D40` |')
A('| `UCHAR` (unsigned char) | 1 byte | 2 | `0x333C48D0` | `0x333C3DB0` |')
A('| `SHORT` (int16) | 2 LE | 3 | `0x333C4920` | `0x333C3E20` |')
A('| `USHORT` (uint16) | 2 LE | 4 | `0x333C4980` | `0x333C3EA0` |')
A('| `INT` (int32) | 4 LE | 5 | `0x333C49E0` | `0x333C3F20` |')
A('| `UINT` (uint32) | 4 LE | 6 | `0x333C4A40` | `0x333C3F90` |')
A('| `INT64` (int64) | 8 LE | 7 | `0x333C4B80` | `x2.exe.c:2555489` |')
A('| `UINT64` | 8 LE | 8 | — | — |')
A('| `FLOAT` (float32) | 4 LE | 9 | `0x333C4AA0` | `0x333C4000` |')
A('| `DOUBLE` (float64) | 8 LE | 10 | `0x333C4B10` | `0x333C4080` |')
A('| `BOOL` | 1 byte (0/1) | 11 | `0x333C4BF0` | `x2.exe.c:2555513` |')
A('| `STRING` | u32 byteLen + bytes | 12 | `0x333C4760` | `x2.exe.c:2555238` |')
A('| `WSTRING` | u32 byteLen + UTF-16LE | 13 | `0x333C47E0` | `x2.exe.c:2555367` |')
A('| `RAWBYTES` | raw | 15 | `0x333C4C40` (PutRaw) | `0x333C4690` (GetRaw) |')
A('')
A('* **STRING** = `Put(u32 len)` where `len = s.length()` (bytes), then the raw bytes.')
A('* **WSTRING** = `Put(u32 len)` where `len = 2 × s.length()` (bytes), then UTF-16LE; '
  'odd lengths are rejected on read.')
A('* `Put(u32)` itself is at `0x333C4A40`; container counts use the same `INT` encoding.')
A('')
A('### 2.3 Containers')
A('')
A('All three container kinds encode as **`i32 count` followed by `count` items** '
  '(count comes from the MSVC `_Tree_val::_Mysize` / `_Vector_val` size):')
A('')
A('| container | tag const (ref) | wire layout |')
A('|---|---|---|')
A('| `std::vector<T>` | 17 (VECTOR) | `i32 count`, then `count × T` in memory order |')
A('| `std::set<T>` | 20 (SET) | `i32 count`, then `count × T` in **ascending** order (in-order tree walk) |')
A('| `std::map<K,V>` | 22 (MAP) | `i32 count`, then `count × (K, V)` pairs in **ascending key** order |')
A('')
A('Verified from the template bodies: `Put<std::set<int>>` (`x2.exe.c:629587`) writes the '
  'tree size then each `_Myval` via in-order iteration; `Get<std::set<int>>` (`x2.exe.c:607918`) '
  'clears the tree, reads the count, then reads elements and `_Find_hint`-inserts them. '
  '`Put<std::map<int,int>>` (`x2.exe.c:628749`) and `Put<std::vector<KRoomSlotInfo>>` '
  '(`x2.exe.c:630524`, stride 425) follow the same count+items pattern. '
  'Because tags are off, SET and VECTOR are **byte-identical in shape**; only semantics '
  '(ordering/uniqueness) differ.')
A('')
A('### 2.4 Nested serializers (BUFFER path)')
A('')
A('A struct embedded by value (e.g. the `KEvent` payload buffer, or a `KByteStream`) is '
  'serialized through the helper pair `SerializeHelper::PutInto(KSerializer*, KSerializer*)` '
  '`0x333C50C0` / `GetFrom` `0x333C5040`: **`u32 byteLen` + `byteLen` raw bytes** of a complete '
  'inner serializer stream. The reader bounds-checks, resizes and `GetRaw`s the blob.')
A('')
A('### 2.5 Compression (optional, off by default)')
A('')
A('`KSerBuffer::Compress` (`0x333C4EB0`) = zlib `compressBound` + `compress2(level=1)`, '
  'producing `[u32 uncompressed_len][deflate stream]` and setting `m_bCompress = true`. '
  '`UnCompress` (`0x333C5190`) requires ≥ 4 bytes, reads the leading `u32` and rejects a '
  'mismatch. `KSession::SendPacket` uses `m_bCompress = false`; the templated '
  '`SendPacket<KEGS_X>` wrapper has an optional compress step. A received frame whose payload '
  'begins with a valid uncompressed-len header may be deflated — in practice the shipped '
  'client sends uncompressed packets.')
A('')
A('### 2.6 SerializeTag enum (reference only — never on the wire)')
A('')
A('```')
A(' 0 CHAR    1 WCHAR   2 UCHAR   3 SHORT   4 USHORT  5 INT     6 DWORD')
A(' 7 INT64   8 UINT64  9 FLOAT  10 DOUBLE 11 BOOL   12 STRING 13 WSTRING')
A('14 ARRAY  15 RAWBYTES 16 PAIR 17 VECTOR 18 LIST   19 DEQUE  20 SET')
A('21 MULTISET 22 MAP   23 MULTIMAP 24 BUFFER 25 KEYEDSERIALIZER 26 USERCLASS 27 LAST')
A('```')
A('')

# ---------------------------------------------------------------- 3. security
A('## 3. Security layer (KncSecurity)')
A('')
A('The KNC SDK security layer (**Crypto++ 5.6.x statically linked** — RTTI strings for '
  '`DES::Base`, `CipherModeFinalTemplate_CipherHolder<…DES…>`, `CBC_Encryption`/`CBC_Decryption`, '
  '`HMAC_Base`, `HMAC<MD5<…>>`, `MD5` present at file offsets `0xE05660`, `0xE05B90`, `0xE05F3E`, '
  '`0xE061F8` ff., `0xC9DC80`, `0xD50AFC` ff.) wraps every frame blob.')
A('')
A('### 3.1 Secure blob layout')
A('')
A('```')
A('offset  size  field')
A('0       2     u16 LE  SPIndex        security-association index (peer/session id)')
A('2       4     u32 LE  sequence       packet sequence number (starts at 1, +1 per packet)')
A('6       8     bytes   IV             DES-CBC initial value (see §3.5 — weak)')
A('14      N     bytes   ciphertext     DES-CBC(payload ‖ padding), N ≡ 0 mod 8, N ≥ 8')
A('14+N    10    bytes   ICV            HMAC-MD5(authKey, bytes[0 .. 14+N)) truncated to 10')
A('```')
A('')
A('* Assembly (send side): `KSecureBuffer::Create_Local` (`x2.exe.c:2564715`) appends, in order: '
  'SPIndex (2 B), `GetSequenceNum(SA)` (4 B), `GenerateIV_Local` output (8 B), '
  '`GenerateCrypt_Local` output (ciphertext), then `GenerateICV(SA, &icv, &m_bsBuf)` over '
  '**everything appended so far** (10 B), then `IncrSequenceNum(SA)`.')
A('* Minimum valid blob: 2 + 4 + 8 + 8 + 10 = **32 bytes** (one DES block of payload+padding).')
A('* Verification (receive side): `IsAuthentic_Local` (`0x333CFFC0`) checks `size ≥ 2`, '
  '`KSADatabase::Find(SPIndex)`, `size ≥ 0x19`, `IsValidICV_Local` (`0x333D0040`: recompute '
  'HMAC-MD5 over `bytes[0..size−10)` and compare with the trailing 10 bytes), then '
  '`IsValidSequenceNum` on the u32 at offset +2 — **without decrypting**. '
  '`GetPayload_Local` (`x2.exe.c:2565282`) repeats the checks, decrypts and unpads.')
A('')
A('### 3.2 Cipher — raw DES-CBC')
A('')
A('* `KSecurityAssociation::Encryption` (`x2.exe.c:2563253`) / `Decryption` (`x2.exe.c:2563128`) '
  'instantiate CryptoPP `CipherModeFinalTemplate_CipherHolder<DES::Encryption, '
  'ConcretePolicyHolder<Empty, CBC_Encryption>>` (and the decryption counterparts) with '
  '`CipherModeBase::SetKey` (`0x333CDB60`, `NullNameValuePairs`).')
A('* **DES, 8-byte key** (`DES::GetValidKeyLength` = 8, `0x333CDB50`), key = `m_bsCryptoKey`. '
  'CBC mode with the per-packet IV from the blob. CryptoPP\'s `CBC_Encryption` here performs '
  '**no automatic padding** (`RequireAlignedInput`, block-multiple input only) — padding is '
  'added manually by the KNC layer (§3.4).')
A('')
A('### 3.3 Integrity — HMAC-MD5 truncated to 10 bytes')
A('')
A('* `KSecurityAssociation::GenerateICV` (`x2.exe.c:2563367`): `HMAC_Base::Update` over the '
  'authenticated data, then `HMAC_Base::TruncatedFinal(out, 0xA)` — **10-byte ICV** '
  '(result stream `_Mysize = 10`). Key = `m_bsAuthKey` (distinct from the crypto key).')
A('* The ICV covers SPIndex ‖ sequence ‖ IV ‖ ciphertext (i.e. every byte before the ICV).')
A('')
A('### 3.4 Padding — KNC "1..n ‖ n" scheme (not PKCS#7)')
A('')
A('* `GeneratePadding_Local` (`x2.exe.c:2564962`) / `GetMaxPadSize_Local` (`x2.exe.c:2565151`): '
  '`n = 8 − ((payloadLen + 1) & 7)`, so `n ∈ [1..8]` and `(payloadLen + 1 + n) ≡ 0 (mod 8)`; '
  'pads `≥ 0xFF` are rejected.')
A('* `GenerateCrypt_Local` (`x2.exe.c:2564865`): `padded = payload ‖ byte(1) ‖ byte(2) ‖ … ‖ '
  'byte(n) ‖ byte(n)` — the padding bytes count **up** from 1 to n, followed by one final '
  'byte equal to n. (Contrast PKCS#7, which repeats n.) Padding bytes are generated with SSE '
  'vector ops.')
A('* `IsValidPadding` (`x2.exe.c:2565821`): last byte = n; requires `n + 1 ≤ size`; the n bytes '
  'before it must equal `1, 2, …, n` exactly. Unpad = `payload.resize(size − n − 1)`.')
A('')
A('### 3.5 IV generation — 40 possible values')
A('')
A('* `GenerateIV_Local` (`x2.exe.c:2564920`): `r = rand() % 40` (CRT `rand`, **not** the MT '
  'engine); the IV is **8 copies of the byte `r + 0x41`** — i.e. one of only 40 distinct IVs '
  '(`0x4141414141414141` … `0x6868686868686868`). The IV is transmitted in clear (§3.1). '
  'This is cryptographically weak; it is reproduced here for fidelity, not as a recommendation.')
A('')
A('### 3.6 Sequence numbers and replay window')
A('')
A('* Sender: `GetSequenceNum` (`0x333CDB40`) reads `m_nSequenceNum` (starts at **1**); '
  '`IncrSequenceNum` (`0x333CDB70`) increments it after a successful `Create_Local`.')
A('* Receiver: `IsValidSequenceNum` (`0x333CDB80`):')
A('')
A('```c')
A('if (seq == 0) return false;')
A('if (seq > m_nLastSequenceNum) return true;')
A('delta = m_nLastSequenceNum - seq;')
A('if (delta >= 0x20) return false;')
A('return ((1u << delta) & m_nReplayWindowMask) == 0;   // bit set = already seen')
A('```')
A('')
A('* **Static-analysis finding:** no code path in the binary ever *writes* `m_nLastSequenceNum` '
  'or `m_nReplayWindowMask` outside the constructors and SA deserialization (§3.7). The '
  'receiver\'s replay state therefore never advances past the values installed with the SA; '
  'in practice every packet with `seq > lastSeq` is accepted and the 32-bit window is inert. '
  'Replay protection is present in code but not activated on the receive path.')
A('')
A('### 3.7 Security associations (SA) and the handshake')
A('')
A('* `KSecurityAssociation` (`x2.exe.h`): `{ KByteStream m_bsAuthKey; KByteStream m_bsCryptoKey; '
  'u32 m_nSequenceNum; u32 m_nLastSequenceNum; u32 m_nReplayWindowMask; }` — 68 bytes; '
  '`KByteStream : std::basic_string<unsigned char>` with a vftable = 28 bytes '
  '(vftable 4 + `_String_val` 24).')
A('* Default-constructed SA (both ctors, `x2.exe.c:2562501`/`2562514`): '
  '`m_bsAuthKey = EC 9E 84 EC 8B 9C EB A1`, `m_bsCryptoKey = ED 95 B4 EC BB A4 EB 93`, '
  '`seq = 1`, `lastSeq = 0`, `mask = 0`.')
A('* `KSADatabase::CreateNewSA` (`x2.exe.c:2563980`): default-construct → '
  '**`ResetRandomizeKey`** (`x2.exe.c:2563553`) → `Insert(db, &newSPIndex, &sa)`. '
  '`ResetRandomizeKey` refills both 8-byte keys from a global Boost.Random **MT19937** engine '
  '(`mersenne_twister<u32,32,624,397,31,2567483615,11,7,2636928640,15,4022730752,18,3346425566>`, '
  'singleton at `off_3362D3A0`), one `uniform_int` draw per key byte. So live SAs use '
  'randomized keys, **not** the constructor defaults.')
A('* `KSADatabase` (`x2.exe.c:2563860`): 36-byte object = `{ CRITICAL_SECTION; '
  'std::map<u16, KSecurityAssociation>; }`, created lazily per session via '
  '`operator new(0x24)` + `_InterlockedCompareExchange` publish (both `SendPacket` and '
  '`OnRecvCompleted`).')
A('* **Handshake (event id 1):** the accepting side (`OnAcceptConnection`, `0x333B43F0`) calls '
  '`CreateNewSA(db, &nSpiNew)`, builds a `KEvent` with `m_usEventID = 1`, serializes '
  '`Put(u16 nSpiNew)` + the new SA, `SendPacket`s it, then sets its own `m_nSPIndex = nSpiNew`. '
  'The peer deserializes the SA and installs it under the transmitted SPIndex. SA wire format '
  '(PutInto `0x333CDBD0` / GetFrom `0x333CDAC0`, tags off):')
A('')
A('```text')
A('u16    spIndex            (payload prefix, written by the handshake packet itself)')
A('STRING authKey            (u32 len + 8 bytes)')
A('STRING cryptoKey          (u32 len + 8 bytes)')
A('UINT   sequenceNum')
A('UINT   lastSequenceNum')
A('UINT   replayWindowMask')
A('```')
A('')
A('* **Heartbeat (event id 0):** `KSession::Tick` (`x2.exe.c:2545700`) — for proxy sessions '
  'with a live socket, once `GetTickCount() − m_dwHBTick > 15000` and after the auth key has '
  'been received — sends `m_usEventID = 0` with an **empty payload**.')
A('')
A('### 3.8 Failure policy')
A('')
A('* Receive: **10 consecutive** authentic failures (`IsAuthentic_Local`/`GetPayload_Local` '
  'returning false) → `OnAuthenticFailed` → session disconnect (`x2.exe.c:2544832` ff.: '
  '`else if (++iCount >= 10) { … OnAuthenticFailed … }`).')
A('* Send: `Create_Local` failure (no SA / encryption error) drops the packet silently.')
A('* Socket error / zero-byte recv → `OnSocketError`.')
A('')

# ---------------------------------------------------------------- 4. envelope
A('## 4. KEvent envelope and send/receive flow')
A('')
A('`KEvent : BlockAllocator<KEvent, 2000, 4>` = `{ vtbl; KPerformerInfo m_kDestPerformer; '
  'i64 m_anTrace[2]; u16 m_usEventID; KSerBuffer m_kbuff; }`; '
  '`KPerformerInfo = { vtbl; u32 m_dwPerformerID; std::set<i64> m_setUID; }`.')
A('')
A('### 4.1 Envelope wire layout')
A('')
A('`SerializeHelper::PutInto(KSerializer*, const KEvent*)` @ `0x333B1F80` / '
  '`GetFrom` @ `0x333B1D90` (tags off — `WriteTag`/`ReadAndCheckTag` calls are no-ops):')
A('')
A('```text')
A('UINT     m_kDestPerformer.m_dwPerformerID     destination performer id (server-bound')
A('                                              packets typically use 0x202)')
A('SET<i64> m_kDestPerformer.m_setUID            i32 count + count × u64 target UIDs, ascending')
A('INT64    m_anTrace[0]                         trace / routing id')
A('INT64    m_anTrace[1]                         trace / routing id')
A('USHORT   m_usEventID                          the SERVER_EVENT_ID (§5, Appendix A)')
A('BUFFER   m_kbuff                              u32 byteLen + the KEGS_* payload (§2.4)')
A('```')
A('')
A('### 4.2 Send flow')
A('')
A('1. Template `KSession::SendPacket<KEGS_X>(…)` (e.g. body @ `0x32E50F00`; 301 distinct '
  'template instantiations, including non-KEGS payloads such as `std::wstring` @ `x2.exe.c:520073`): '
  'build `KEvent`, `SetData`, stack `KSerializer`+`KSerBuffer` (`m_bCompress = false`), '
  '`BeginWriting(false)`, `WriteTag(USERCLASS)` (no-op), `PutInto(KEvent)`, '
  '`AddUID(&m_kDestPerformer, nTo)`, optional `Compress`.')
A('2. `KSession::SendPacket(KEvent*)` (`x2.exe.c:2545339`): asserts not-a-proxy and `m_sock != −1` '
  '(`Trunk\\X2ServerProtocol\\Socket\\Session.cpp`); copies the serialized bytes into a '
  '`KncSecurity::KByteStream`; constructs `KSecureBuffer(&kSecBuff, m_nSPIndex)`; lazily creates '
  'the `KSADatabase`; `Create_Local` encrypts+signs (§3.1); on success clears the plaintext '
  'buffer, writes the `u16 frameLen` header and appends the blob; updates `ms_kMaxPacketInfo`; '
  'calls `KSocketObject::SendData` (`x2.exe.c:2545653`).')
A('')
A('### 4.3 Receive flow')
A('')
A('1. `KSkSession::OnRecvCompleted` (§1) frames the stream, authenticates and decrypts each '
  'blob into a plaintext payload (§3).')
A('2. The payload is parsed as a `KEvent`: `BeginReading(&ks, buf, false)` → '
  '`ReadAndCheckTag(USERCLASS)` (no-op) → `GetFrom(KEvent)` (§4.1).')
A('3. Dispatch on `m_usEventID`: client-side `CX2Main::MsgProc` (`x2.exe.c:530498`) and '
  '`CX2ChatBox::UICustomEventProc` (`x2.exe.c:470380`); server-side handlers are named '
  '`CX2*::Handler_EGS_<NAME>`. The binary statically contains both client and server sides of '
  'the protocol stack, which is why direction inference (§6) is call-site based.')
A('')

# ---------------------------------------------------------------- 5. notation
A('## 5. Type system and field notation')
A('')
A('Packet entries in §6 use the following notation. Each line is one wire item, in order; '
  'indentation shows nesting.')
A('')
A('| token | meaning |')
A('|---|---|')
A('| `CHAR` / `UCHAR` | 1 byte (signed / unsigned) |')
A('| `SHORT` / `USHORT` | 2 bytes LE (signed / unsigned) |')
A('| `INT` / `UINT` | 4 bytes LE (signed / unsigned) |')
A('| `INT64` / `UINT64` | 8 bytes LE (signed / unsigned) |')
A('| `FLOAT` / `DOUBLE` | 4/8 bytes LE IEEE-754 |')
A('| `BOOL` | 1 byte, 0/1 |')
A('| `STRING` | `u32 byteLen` + raw bytes |')
A('| `WSTRING` | `u32 byteLen` (= 2×chars) + UTF-16LE |')
A('| `VECTOR<T>` | `i32 count` + `count × T`, in order |')
A('| `SET<T>` | `i32 count` + `count × T`, ascending |')
A('| `MAP<K,V>` | `i32 count` + `count × (K,V)`, ascending key |')
A('| `Name` (bare) | nested struct: its fields follow, indented |')
A('| `?` / `(resolved)` / `(recursive)` | extractor uncertainty — see §7 |')
A('')
A('Field names are the C++ member names from `x2.exe.h` where available; they are *not* on the '
  'wire (tags disabled) but identify each value for cross-reference. Types marked '
  '`(resolved)` were `UNKNOWN` in the raw extractor output and were re-typed from the '
  'decompiler expression or the declared field type (e.g. `LODWORD(...)` float casts, '
  '`basic_string<wchar_t>` arguments). Remaining `?` items are genuinely ambiguous in the '
  'static data — see §7.')
A('')

# ---------------------------------------------------------------- 6. catalog
A('## 6. Packet catalog')
A('')
A(f'**{len(CAT)} packets** extracted from `KEGS_*` struct serializers (stage-3 extractor '
  '`analysis/extract3.py`, catalog `analysis/protocol_catalog.json`). Direction distribution:')
A('')
A('| direction | count | meaning |')
A('|---|---|---|')
A(f'| C2S | {stats["C2S"]} | `SendPacket<KEGS_X>(...)` call site, or `SerializeHelper::PutInto` '
  'on a declared packet local |')
A(f'| S2C | {stats["S2C"]} | handler/dispatch function reads a declared packet local through '
  '`SerializeHelper::GetFrom` |')
A(f'| BOTH | {stats["BOTH"]} | send and receive call sites both found |')
A(f'| ? | {stats["?"]} | no call-site evidence — payload still documented from `x2.exe.h` |')
A('')
A('Payloads below are the **decrypted, decompressed `KEvent.m_kbuff` contents** — i.e. what '
  'follows the envelope of §4.1 on the wire. `PutInto`/`GetFrom` VAs point at the '
  '`SerializeHelper` bodies in `x2.exe`.')
A('')

order = {'C2S': 0, 'S2C': 1, 'BOTH': 2, '?': 3}
groups = collections.OrderedDict()
for name, v in sorted(CAT.items()):
    groups.setdefault(v.get('direction', '?'), []).append((name, v))
for d in sorted(groups, key=lambda x: order.get(x, 9)):
    A(f'### 6.{order.get(d,9)+1} Direction `{d}` ({len(groups[d])} packets)')
    A('')
    A(DIR_LABEL.get(d, d))
    A('')
    for name, v in groups[d]:
        doc.extend(render_packet(name, v))

# ---------------------------------------------------------------- 7. caveats
A('---')
A('')
A('## 7. Caveats and known gaps')
A('')
A(f'1. **Direction `?` ({stats["?"]} packets).** No send or receive call-site evidence exists '
  'for these. Most are named in `data/x2.exe.c` only inside their own `SerializeHelper` '
  'definitions — the client compiles the serializer but never builds nor parses the packet, so '
  'they are server-side payloads kept in the binary for symmetry; one (`KEGS_ADD_ON_STAT_REQ`) '
  'is referenced only through its nested enum `KEGS_ADD_ON_STAT_REQ::ADD_ON_STAT` and log '
  'printers; and two — `KEGS_BUFF_SKILL_INFO_CONVEY_NOT`, `KEGS_JOIN_PARTY_INVITE_DENY_NOT` — '
  'are named nowhere at all, i.e. dead struct/enum entries (`DEAD_PACKETS` in '
  '`analysis/audit_wire_order.py`). Layouts are still fully documented from `x2.exe.h`. '
  'Direction is inferred from call sites alone (§6): a `SendPacket<KEGS_X …>(...)` invocation '
  '(the template argument may carry `const` or nest a container) or a `SerializeHelper::PutInto` '
  'on a declared packet local counts as C2S evidence; a `SerializeHelper::GetFrom` on a declared '
  'packet local counts as S2C evidence. A function that *is* the packet serializer body is never '
  'counted as evidence for it, so IDA type confusion at the call site (`(std::set<int> *)&kEvent`, '
  '`(KSerializer *)&g`, …) no longer hides the packet. The send side of this inference is '
  'complete: every non-template `SendPacket(` reference in `data/x2.exe.c` is either the '
  '`KSession::SendPacket(KSession*, KEvent*)` definition, one of the 302 call sites inside its '
  '`SendPacket<T>` instantiation bodies, or one of the three session-level control sends '
  '(`OnAcceptConnection`, `SendID`, `Tick` — the handshake and heartbeat of §3.7), so there is no '
  'hand-rolled path by which this client could send a `KEGS_*` payload without a typed '
  '`SendPacket<KEGS_X>` instantiation; a missing instantiation is therefore conclusive evidence '
  'that the client never sends the packet. '
  f'{stats["BOTH"]} packets are marked `BOTH` — the client both builds and parses them '
  '(internal relay, GM tooling, or a shared request/notify struct).')
A('2. **14 packets without a `SerializeHelper::PutInto` body** (map/set/string-heavy; written '
  'inline via `KSerializer::Put<container>` or raw member writes): '
  + ', '.join(f'`{k}`' for k in sorted(
      k for k, v in CAT.items() if not v.get('putinto_va') and not v.get('wire_fields')))
  + '. Layouts are documented from `x2.exe.h` where available; per-packet notes give the '
  'container shape. `KEGS_BOSS_FIELD_LOG_NOT` is written by `SerializeHelper::PutInto` '
  '@`0x32A40440` as two consecutive `KSerializer::Put<std::map<__int64,__int64>>` calls '
  '(verified at its send site @`0x32E50F00`).')
A(f'3. **{n_noget} packets without a located `GetFrom` body** — the send-side layout is '
  'authoritative; the receive path deserializes identically (the serializer is symmetric). '
  'Names include the GM `KEGS_ADMIN_*_REQ` family and several `*_NOT` packets.')
A('4. **3 packets without a resolved event id:** '
  + ', '.join(f'`{k}`' for k in n_noid)
  + ' — no `SERVER_EVENT_ID` enumerator maps to their struct name; their send sites likely '
  'pass a variable event id.')
if n_unknown_prims == 0:
    A(f'5. **Field typing.** {n_fallback} packets whose serializer bodies write members through '
      'manual loops or inlined nested structs are rendered from their `x2.exe.h` struct layout '
      'instead (member cross-check noted per packet). In the extractor-clean payloads every '
      'field slot resolves to a known wire type after expression/member-based re-typing '
      '(e.g. `LODWORD(...)` → FLOAT, `basic_string<wchar_t>` → WSTRING, member-name index). '
      'Fields that could not be tied to a declaration remain positional and ordered, so a '
      'byte-level parser can still walk them given the struct layouts.')
else:
    A(f'5. **Type-`?` fields.** {n_fallback} packets whose serializer bodies write members through '
      'manual loops or inlined nested structs are rendered from their `x2.exe.h` struct layout '
      'instead (member cross-check noted per packet). Across the remaining extractor-clean '
      f'payloads, **{n_unknown_prims} field slots stay type-`?`** after resolution — mostly '
      'GetFrom-side casts like `(unsigned int *)obj` and vector-internal temporaries. They are '
      'positional and ordered, so a byte-level parser can still walk them given the struct layouts.')
A('6. **Parser coverage.** The stage-1 struct parser missed 8 definitions written with a '
  '`const struct` prefix (`KRoomSlotInfo`, `KBuffFactor`, `KRoomInfo`, `KStat`, `KState`, '
  '`KEGS_LEAVE_BATTLE_FIELD_NOT`, `KTETFormatTextureUV`, `KXETFormatAniData`). '
  '`render_spec.py` re-parses them from `x2.exe.h` at render time, so element expansion works '
  'in §6; `KEGS_LEAVE_BATTLE_FIELD_NOT` is therefore **not** one of the 772 catalog entries '
  '(its layout: `KRoomSlotInfo m_JoinSlot; gap199[16]; int m_StartPosIndex;`).')
A('7. **IDA artifacts.** Some decompiled functions are mislabeled or merged (e.g. calls into '
  '`0x33363xxx` appear under `CxImageJPG::CxExifInfo`); several `KncSecurity` parameter types '
  'are wrong (e.g. `KSADatabase::GetSA` typed with a `_Tree_node<pair<u16,LanguageInfo>*>`). '
  'Offsets and usage were trusted over type names throughout. Opcode-level spot checks were '
  'done against `objdump -D -b binary -m i386` output '
  '(`file_offset = VA − 0x32830C00`).')
A('8. **No dynamic verification.** Everything here is static. The crypto constants '
  '(default SA keys, IV alphabet, padding scheme, ICV length) were double-checked at the '
  'decompilation and (for the serializer primitives) disassembly level, but no live capture '
  'was available to confirm.')
A('9. **Strings.** `STRING`/`WSTRING` lengths are byte counts; `WSTRING` is UTF-16LE with the '
  'byte length transmitted (odd byte lengths are rejected by the reader).')
A('10. **Serializer order is authoritative, and it deviates from declaration order in 4 '
    'packets.** The wire layout follows the `SerializeHelper::PutInto`/`GetFrom` bodies, which '
    'normally visit every declared member once in `x2.exe.h` declaration order — but four '
    'packets were verified (line-by-line against the decompiled bodies) to deviate: '
    '`KEGS_RECEIVE_LETTER_NOT` (PutInto `0x32A4C710` writes `m_cScriptType` before '
    '`m_wstrLetterTitle`), `KEGS_RELATIONSHIP_INFO_ACK` (Put `0x32A565F0` / Get `0x32A56740` '
    'write `m_cMyPosition` before `m_wstrMyChannelName`), `KEGS_RESET_SKILL_ACK` (Put '
    '`0x32A4D2A0` / Get `0x32A4D310` write `m_iActiveSkillPageNumber` second, not last), and '
    '`KEGS_REPAIR_ITEM_REQ` (Put `0x32A49E80` / Get `0x32A49E90` serialize only '
    '`m_vecItemUID` — the declared `m_iItemUID` never reaches the wire). §6 renders these '
    'four in serializer-body order with per-packet deviation notes; the remaining 768 were '
    'cross-checked programmatically (`analysis/protocol_ref.py --self-test`, T11: 533 '
    'payload-compatible / 0 conflicting / 239 artifact-skipped) and follow declaration order. '
    'A whole-binary body audit (`analysis/audit_wire_order.py`, also self-test T12) then '
    'verified the first-occurrence member order of every located `PutInto`/`GetFrom` body '
    'against its declared layout — handling IDA\'s first-member whole-object casts and '
    'offset-0 folding: **753 exact matches, the 4 deviations re-confirmed, 1 reviewed false '
    'positive** (`KEGS_SELECT_UNIT_1_NOT`: IDA type confusion hides 8 members behind '
    'offset-anchored casts of the wrong neighbours; both bodies were verified member-by-member '
    '— all 18 are serialized in declaration order), 1 GetFrom-only packet, 11 packets the '
    'catalog never indexed a serializer VA for but which are proven present through their '
    'handler/sender call sites (`HANDLER_EVIDENCE`), and 2 dead struct/enum entries with no '
    'serializer at all (`DEAD_PACKETS`). Zero unexplained discrepancies.')
A('11. **Function and handler names do not identify the payload type.** Every packet attribution '
    'here — direction included — is inferred from the *type at the serializer call site*, never '
    'from a function name. Five verified counterexamples show a client event handler whose name '
    'implies one packet while its `SerializeHelper::GetFrom` call target is another (call targets '
    'resolved from the disassembly, `file_offset = VA − 0x32830C00`):')
A('')
A('| handler name in `x2.exe.c` | handler VA | `GetFrom` target VA | payload actually read |')
A('|---|---|---|---|')
for _h, _hva, _tva, _pkt in (
        ('CX2PetManager::Handler_EGS_CHANGE_PET_NAME_ACK', '32B4B900', '32A51DF0',
         'KEGS_CREATE_PET_ACK'),
        ('CX2PartyManager::Handler_EGS_DEFENCE_DUNGEON_GAME_START_NOT', '32B9A740', '32A49170',
         'KEGS_PARTY_GAME_START_NOT'),
        ('CX2StatePvPLobby::Handler_EGS_QUICK_JOIN_ACK', '32EF5620', '32A42FA0',
         'KEGS_JOIN_ROOM_ACK'),
        ('CX2RidingPetManager::Handler_EGS_UNSUMMON_RIDING_PET_NOT', '32C74230', '32A57D00',
         'KEGS_SUMMON_RIDING_PET_NOT'),
        ('CX2Game::Handler_EGS_NPC_UNIT_DIE_ACK', '32B5E6C0', '32A32DB0', 'KPacketOK')):
    A(f'| `{_h}` | `0x{_hva}` | `0x{_tva}` | `{_pkt}` |')
A('')
A('The four non-`KPacketOK` payloads are already catalogued as S2C on type-based evidence, while '
  'the four packets their handler names suggest correctly stay `?` — nothing in this binary builds '
  'or parses them. `KPacketOK` and `KEGS_NPC_UNIT_DIE_ACK` do happen to share an identical layout '
  '(`int m_iOK`), so `CX2Game::Handler_EGS_NPC_UNIT_DIE_ACK` — registered in four vtables — reads '
  'one int for event `EGS_NPC_UNIT_DIE_ACK`; its label is still left `?` rather than inferred from '
  'a name that the rows above show to be unreliable.')
A('')
A('An independent channel confirms this. The client\'s event dispatchers (Appendix D) are keyed by '
  'event id, so they say what each *event* carries without regard to names: four of the five rows '
  'above are events the client does dispatch, and at every one of those dispatch sites the payload '
  'read is the *other* struct — `EGS_QUICK_JOIN_ACK` reads `KEGS_JOIN_ROOM_ACK`, '
  '`EGS_CHANGE_PET_NAME_ACK` reads `KEGS_CREATE_PET_ACK`, '
  '`EGS_DEFENCE_DUNGEON_GAME_START_NOT` reads `KEGS_PARTY_GAME_START_NOT`, '
  '`EGS_UNSUMMON_RIDING_PET_NOT` reads `KEGS_SUMMON_RIDING_PET_NOT` (Appendix D.6). Each of those '
  'four structs still has a `SerializeHelper::GetFrom` that no call site reaches, which is exactly '
  'why §6 leaves the event name\'s own struct `?`: the event is received, the struct is unused.')
A('')

# ---------------------------------------------------------------- appendix A
A('## Appendix A — full SERVER_EVENT_ID table')
A('')
A(f'`enum SERVER_EVENT_ID : __int32` at `x2.exe.h:42967` — {len(EVENT_ROWS)} enumerators, '
  '`0x14`–`0x52C` contiguous. Ids `0x0` (heartbeat) and `0x1` (SA handshake) are reserved by '
  'the security layer and do not appear in the enum. Prefixes: `EGS_` (game), `ECH_` (chat), '
  '`ENX_` (nx/cash), `ELG_` (lg); suffixes `_REQ` (client→server request), `_ACK` (response), '
  '`_NOT` (notification). `KEGS_ADMIN_*` = GM commands.')
A('')
A('| id | name | id | name | id | name |')
A('|---|---|---|---|---|---|')
rows = [(int(v), h, n) for v, h, n in EVENT_ROWS]
per = (len(rows) + 2) // 3
cols = [rows[i*per:(i+1)*per] for i in range(3)]
for i in range(per):
    cells = []
    for c in cols:
        if i < len(c):
            v, h, n = c[i]
            cells.append(f'`{h}` {n}')
        else:
            cells.append('')
    A('| ' + ' | '.join(cells) + ' |')
A('')

# ---------------------------------------------------------------- appendix B
A('## Appendix B — key function address map')
A('')
A('VA = virtual address in `x2.exe` (ImageBase `0x32830000`). For raw-file disassembly: '
  '`file_offset = VA − 0x32830C00`. Line refs are into `data/x2.exe.c`.')
A('')
A('| component | function | VA / line |')
A('|---|---|---|')
B = [
 ('framing', 'KSession::SendPacket (KEvent*)', 'x2.exe.c:2545339–2545700'),
 ('framing', 'SendPacket<KEGS_X> template (example)', '0x32E50F00'),
 ('framing', 'KSocketObject::SendData (call)', 'x2.exe.c:2545653'),
 ('framing', 'KSkSession::OnRecvCompleted', 'x2.exe.c:2544556'),
 ('framing', 'KSkSession::OnAcceptConnection (SA handshake, event 1)', '0x333B43F0'),
 ('framing', 'KSession::Tick (heartbeat, event 0)', 'x2.exe.c:2545700'),
 ('serializer', 'SerializeHelper::PutInto (nested/BUFFER)', '0x333C50C0'),
 ('serializer', 'SerializeHelper::GetFrom (nested/BUFFER)', '0x333C5040'),
 ('serializer', 'KSerBuffer::Write / Read', '0x333C52C0 / asserts SerBuffer.cpp:0x27-28'),
 ('serializer', 'KSerBuffer::Compress / UnCompress', '0x333C4EB0 / 0x333C5190'),
 ('serializer', 'WriteTag / ReadAndCheckTag', '0x333C4D40 / 0x333C4D00'),
 ('serializer', 'BeginWriting / BeginReading / EndReading', '0x333C3CF0 / 0x333C3CB0 / 0x333C3D30'),
 ('serializer', 'GetRaw / GetReadLength / Put(u32)', '0x333C4690 / 0x333C4750 / 0x333C4A40'),
 ('serializer', 'ByteOrder::Swap* helpers', '0x333C53D0–0x333C54C0'),
 ('serializer', 'primitive Put/Get overloads', 'see §2.2 table'),
 ('serializer', 'Put<map<i64,i64>> / Put<map<int,int>>', 'x2.exe.c:628749 / 628924'),
 ('serializer', 'Put<set<i64>> / Put<vector<short>> / Put<vector<int>>', 'x2.exe.c:629626 / 629665 / 629730'),
 ('serializer', 'Put<vector<KRoomSlotInfo>> (stride 425)', 'x2.exe.c:630524'),
 ('serializer', 'Put<set<int>> / Get<set<int>>', 'x2.exe.c:629587 / 607918'),
 ('envelope', 'SerializeHelper::PutInto(KEvent*)', '0x333B1F80'),
 ('envelope', 'SerializeHelper::GetFrom(KEvent*)', '0x333B1D90'),
 ('dispatch', 'CX2Main::MsgProc (client)', 'x2.exe.c:530498'),
 ('dispatch', 'CX2ChatBox::UICustomEventProc (client)', 'x2.exe.c:470380'),
 ('security', 'KSecureBuffer::Create_Local (blob assembly)', 'x2.exe.c:2564715'),
 ('security', 'KSecureBuffer::GenerateCrypt_Local / GeneratePadding_Local', 'x2.exe.c:2564865 / 2564962'),
 ('security', 'KSecureBuffer::GenerateIV_Local', 'x2.exe.c:2564920'),
 ('security', 'KSecureBuffer::GetMaxPadSize_Local / GetDataPtr', 'x2.exe.c:2565151 / 2565140'),
 ('security', 'KSecureBuffer::GetPayload_Local (decrypt+unpad)', 'x2.exe.c:2565282'),
 ('security', 'KSecureBuffer::GetSize / IsAuthentic_Local', '0x333CFFB0 / 0x333CFFC0'),
 ('security', 'KSecureBuffer::IsValidICV_Local / IsValidPadding', '0x333D0040 / x2.exe.c:2565821'),
 ('security', 'KSecurityAssociation::Decryption / Encryption', 'x2.exe.c:2563128 / 2563253'),
 ('security', 'KSecurityAssociation::GenerateICV (HMAC-MD5, 10 B)', 'x2.exe.c:2563367'),
 ('security', 'KSecurityAssociation::GetSequenceNum / IncrSequenceNum', '0x333CDB40 / 0x333CDB70'),
 ('security', 'KSecurityAssociation::IsValidSequenceNum', '0x333CDB80'),
 ('security', 'KSecurityAssociation::ResetRandomizeKey (MT19937)', 'x2.exe.c:2563553'),
 ('security', 'KSecurityAssociation ctors / dtor', 'x2.exe.c:2562501 / 2562514 / 2562788'),
 ('security', 'SerializeHelper::PutInto / GetFrom (KSecurityAssociation)', '0x333CDBD0 / 0x333CDAC0'),
 ('security', 'CipherModeBase::SetKey / DES::GetValidKeyLength', '0x333CDB60 / 0x333CDB50'),
 ('security', 'KSADatabase ctor / CreateNewSA', 'x2.exe.c:2563860 / 2563980'),
]
for comp, fn, loc in B:
    A(f'| {comp} | {fn} | `{loc}` |')
A('')
A('CryptoPP RTTI/name strings (file offsets in `data/x2.exe`): `0xE05660`, `0xE05B90`, '
  '`0xE05F3E`, `0xE061F8`, `0xE062B8`, `0xE06336`, `0xE01E58`, `0xC9DC80`, `0xD50AFC`, '
  '`0xD50D60`, `0xD52070`. Leaked source paths: `KncSecurity\\SecureBuffer.cpp`, '
  '`KncSecurity\\SADatabase.cpp`, `Trunk\\X2ServerProtocol\\Socket\\Session.cpp(.h:153)`, '
  '`Serializer\\Serializer.cpp`, `Serializer\\SerBuffer.cpp` (all under `KNCSDK\\Include_2010`).')
A('')

# ---------------------------------------------------------------- appendix C
A('## Appendix C — tooling and reproduction')
A('')
A('| step | tool | output |')
A('|---|---|---|')
A('| 1. struct layouts | `analysis/extract_protocols.py` (parses `x2.exe.h`) | `analysis/structs.pkl` (9,057 structs) |')
A('| 2. event ids | enum scan of `x2.exe.h:42967` | `analysis/event_id_table.txt` (1,305), `analysis/enum_struct_map.json` |')
A('| 3. serializers | `analysis/extract3.py` (indexes `//----- (ADDR)` bodies, PutInto/GetFrom/Put<T>/Get<T>, SendPacket call sites) | `analysis/protocol_catalog.json` (772), `analysis/sendpacket_ids.json` |')
A('| 4. this document | `analysis/render_spec.py` | `analysis/PROTOCOL_SPEC.md`, `analysis/protocol_types.d.ts` |')
A('| 5. reference codec | `analysis/protocol_ref.py` (stdlib-only: DES, KNC padding, HMAC-MD5, framing, serializer, schema, `encode_packet`/`decode_packet`) | `--self-test` T1–T13 (13/13) |')
A('| 6. wire-order audit | `analysis/audit_wire_order.py` (first-occurrence member order of all 1,463 located decompiled bodies vs declared layouts; handles first-member whole-object casts; re-checks the HANDLER_EVIDENCE / DEAD_PACKETS tables) | 753 match · 3 known-order · 1 known-exclude · 1 reviewed · 1 get-only · 11 handler-verified · 2 dead · **0 unexplained** |')
A('| 7. event dispatch | `analysis/extract_dispatch.py` (validates each `switch` as an event dispatcher by requiring the called handler\'s event id to equal the case label, then reads the payload type at the serializer call site) | `analysis/event_dispatch.json` (1,305 ids → 41 dispatchers, 679 case blocks) |')
A('')
A('Reference disassembly: `analysis/text_disasm.txt` (full `objdump -D -b binary -m i386` of '
  '`.text`, 0x400–0xC5DB7F; ~195 MB — grep, don\'t open). PE layout: `.text` RVA `0x1000` '
  'raw `0x400` vsize `0xC5D77F`; `.rdata` `0xC5F000`/`0xC5DC00`; `.data` `0xDF5000`/`0xDF3600`; '
  '`.rsrc` `0xE22000`/`0xE07000`.')
# ---------------------------------------------------------------- appendix D
EV = DISPATCH['events']
BY_ID = {v['event_id']: k for k, v in CAT.items() if v.get('event_id') is not None}
CAT_IDS = set(BY_ID)
DISP_IDS = {int(k, 16) for k, v in EV.items() if v['dispatched']}
CLS = collections.Counter(v['payload_class'] for v in EV.values())
DIRX = collections.Counter()
for _eid, _pkt in BY_ID.items():
    DIRX[(CAT[_pkt]['direction'], _eid in DISP_IDS)] += 1


def _sorted(cls):
    return sorted(((int(k, 16), k, v) for k, v in EV.items() if v['payload_class'] == cls))


A('## Appendix D — event dispatch and payload-less events')
A('')
A('§6 is keyed by `KEGS_*` **struct**, so it can only describe events that own a dedicated '
  'payload struct. `enum SERVER_EVENT_ID` declares **{:,}** event ids; `analysis/extract_dispatch.py` '
  'recovers what this client does with each of them from its own `switch` statements and records '
  'the result per id in `analysis/event_dispatch.json`.'.format(len(EV)))
A('')
A('### D.1 How a `switch` was qualified as an event dispatcher')
A('')
A('A `case <const>:` label counts only when the handler it calls agrees on the same event id — '
  '`case 0x68u: … Handler_EGS_LEAVE_ROOM_ACK`, with `EGS_LEAVE_ROOM_ACK == 0x68`. '
  '**{0}** of the 67 `*::UIServerEventProc` functions pass that test (at least 2 agreeing blocks, '
  'or at least 1 in a function with 3 or more cases); together they hold **{1}** case blocks. '
  'The `UICustomEventProc` family scores zero agreements and is excluded: its case values are UI '
  'event codes that merely collide with the id range (`case 0x659a:` sitting beside '
  '`Handler_EGS_GET_CONNECTION_UNIT_INFO_REQ`, whose id is `0x120`).'.format(
      len(DISPATCH['dispatchers']), sum(d['cases'] for d in DISPATCH['dispatchers'])))
A('')
A('Three extraction rules matter:')
A('')
A('* a case block ends at the next `case`, at `default:`, or at the end of the function. Without '
  'the `default:` cut, the tail of the function — usually a second, non-switch dispatch path — '
  'leaks into the last block and contributes payload types that belong to no event;')
A('* payload types are taken from the serializer call site (explicit IDA cast, the declared type '
  'of the local passed to `GetFrom`, or `KSerializer::Get<T>`) and scanned statement by statement, '
  'because IDA often casts the serializer argument itself: '
  '`GetFrom((KSerializer *)&v92[0].m_handle.m_uiMagic, (KPacketOK *)&ks.m_tagsEnabled)`;')
A('* a block that only forwards the raw window message is followed into the handler body '
  '(**{0}** such follows). Handler *names* are never used as the payload type — caveat 11.'.format(
      DISPATCH['handler_follows']))
A('')
A('### D.2 Dispatchers')
A('')
A('| class::function | VA | `x2.exe.c` | cases | agreeing | blocks also calling another event\'s handler |')
A('|---|---|---|---|---|---|')
for _d in sorted(DISPATCH['dispatchers'], key=lambda d: -d['cases']):
    A('| `{0}::{1}` | `{2}` | {3} | {4} | {5} | {6} |'.format(
        _d['cls'], _d['fn'], _d['va'], _d['line'], _d['cases'], _d['agree'], _d['disagree'] or '—'))
A('')
A('The last column is not a contradiction: receiving an ACK and then sending the follow-up request '
  'happens in the same block (`case 0x1BE` `EGS_BUY_PERSONAL_SHOP_ITEM_ACK` also calls '
  '`Handler_EGS_LEAVE_PERSONAL_SHOP_REQ`). '
  '{0} of {1} blocks carry such an extra call.'.format(
      sum(d['disagree'] for d in DISPATCH['dispatchers']),
      sum(d['cases'] for d in DISPATCH['dispatchers'])))
A('')
A('### D.3 What the wire carries, per event id')
A('')
A('| payload class | events | meaning |')
A('|---|---|---|')
A('| `own-struct` | {0} | the event\'s own `KEGS_*` struct, catalogued in §6 |'.format(CLS['own-struct']))
A('| `shared-struct` | {0} | a generic payload with no event of its own: {1} read `KPacketOK` '
  '(one `int`), 2 `KQuestAck`, 1 `KPacketReason`, 1 `KTutorialUnitInfo` |'.format(
      CLS['shared-struct'],
      sum(1 for v in EV.values() if v['payload_class'] == 'shared-struct'
          and v['payload_type'] == 'KPacketOK')))
A('| `aliased-struct` | {0} | another event\'s `KEGS_*` struct is read instead — D.4 |'.format(
      CLS['aliased-struct']))
A('| `primitive` | {0} | a bare scalar read straight off the wire — D.4 |'.format(CLS['primitive']))
A('| `empty-packet` | {0} | dispatched, nothing read: the envelope alone carries the event — D.5 |'.format(
      CLS['empty-packet']))
A('| `unread-at-dispatch` | {0} | a catalogued struct exists but no read is reachable from the '
  'dispatch site (IDA renamed the handler, or the call goes through a vtable slot) |'.format(
      CLS['unread-at-dispatch']))
A('| `not-dispatched` | {0} | no validated dispatch site in this client |'.format(CLS['not-dispatched']))
A('')
A('### D.4 Events whose payload is not their own struct')
A('')
_mult = collections.Counter(v['payload_type'] for v in EV.values()
                            if v['payload_class'] in ('aliased-struct', 'own-struct')
                            and v['payload_type'])
_top = [t for t, n in _mult.most_common(3) if n > 1]
A('These are the cases a struct-keyed catalog cannot express: the event id and the payload type '
  'disagree. One struct can serve several events — '
  + '; '.join('`{0}` is read for {1} event ids'.format(_t, _mult[_t]) for _t in _top)
  + ' — and a single event can be answered with the request struct it belongs to '
    '(`EGS_PARTY_CHANGE_DUNGEON_NOT` reads `KEGS_PARTY_CHANGE_DUNGEON_REQ`).')
A('')
A('| event id | event | §6 struct for this event | payload actually read |')
A('|---|---|---|---|')
for _eid, _k, _v in _sorted('aliased-struct'):
    A('| `{0:#06x}` | `{1}` | `{2}` | `{3}` |'.format(
        _eid, _v['name'], _v['catalog_packet'] or '—', _v['payload_type']))
for _eid, _k, _v in _sorted('primitive'):
    A('| `{0:#06x}` | `{1}` | `{2}` | `{3}` (bare scalar) |'.format(
        _eid, _v['name'], _v['catalog_packet'] or '—', _v['payload_type']))
A('')
A('### D.5 Empty-packet events')
A('')
A('Dispatched, and nothing is read from the payload: the block acts on the fact of the event '
  'alone (`EGS_BAN_USER_NOT` calls `SetBan(true)`, `EGS_START_REWARD_BOX_SELECT_NOT` sets a flag, '
  '`EGS_USER_UNIT_RE_BIRTH_POS_ACK` only drops the queued packet). The server may still write '
  'fields here; this client does not read them.')
A('')
A('| event id | event | states dispatching it |')
A('|---|---|---|')
for _eid, _k, _v in _sorted('empty-packet'):
    A('| `{0:#06x}` | `{1}` | {2} |'.format(_eid, _v['name'], len(_v['dispatch_sites'])))
A('')
A('### D.6 Coverage, and an independent check on the §6 directions')
A('')
A('| | events |')
A('|---|---|')
A('| event ids declared | {0:,} |'.format(len(EV)))
A('| with a catalogued `KEGS_*` struct | {0} |'.format(len(CAT_IDS)))
A('| dispatched by this client | {0} |'.format(len(DISP_IDS)))
A('| dispatched **and** catalogued | {0} |'.format(len(DISP_IDS & CAT_IDS)))
A('| **dispatched but not catalogued** | **{0}** |'.format(len(DISP_IDS - CAT_IDS)))
A('| catalogued but not dispatched | {0} |'.format(len(CAT_IDS - DISP_IDS)))
A('')
_new = collections.Counter(EV[hex(e)]['payload_class'] for e in DISP_IDS - CAT_IDS)
A('The {0} dispatched-but-uncatalogued events are new protocol surface: {1} `shared-struct`, '
  '{2} `empty-packet`, {3} `aliased-struct`, {4} `primitive`, {5} `own-struct`.'.format(
      len(DISP_IDS - CAT_IDS), _new['shared-struct'], _new['empty-packet'],
      _new['aliased-struct'], _new['primitive'], _new['own-struct']))
A('')
A('Cross-tabulating that result against the §6 direction labels is an independent check on them:')
A('')
A('| §6 direction | dispatched | not dispatched |')
A('|---|---|---|')
for _dirn in ('C2S', 'S2C', 'BOTH', '?'):
    A('| `{0}` | {1} | {2} |'.format(_dirn, DIRX[(_dirn, True)], DIRX[(_dirn, False)]))
A('')
A('All {0} C2S packets are absent from the dispatch tables, as a client-built packet must be. '
  '{1} of {2} S2C packets are dispatched; the {3} that are not have a serializer but no handler — '
  'the client ships the struct for packets it never acts on.'.format(
      DIRX[('C2S', False)], DIRX[('S2C', True)], DIRX[('S2C', True)] + DIRX[('S2C', False)],
      DIRX[('S2C', False)]))
A('')
A('The {0} dispatched `?` packets are exactly the five handler-name counterexamples of caveat 11, '
  'and the dispatcher channel explains them from the other side:'.format(DIRX[('?', True)]))
A('')
A('| event id | event | §6 struct | what the dispatch site reads |')
A('|---|---|---|---|')
for _eid, _pkt in sorted(BY_ID.items()):
    if CAT[_pkt]['direction'] != '?':
        continue
    _r = EV[hex(_eid)]
    if not _r['dispatched']:
        continue
    _read = ('`{0}`'.format(_r['payload_type']) if _r['payload_type']
             else 'no read reachable from the dispatch site')
    A('| `{0:#06x}` | `{1}` | `{2}` | {3} |'.format(_eid, _r['name'], _pkt, _read))
A('')
A('Each of those five structs has a `SerializeHelper::GetFrom` in the binary that no call site '
  'reaches, which is why §6 leaves them `?`. The event *is* received; the struct is what goes '
  'unused, so `?` stays the correct label for the struct. The other {0} `?` packets have neither a '
  'send site nor a dispatch site: {1} are not dispatched and {2} carry no event id at all '
  '(`KEGS_JOIN_PARTY_INVITE_DENY_NOT`, `KEGS_PVP_KILL_DIE_INFO_NOT`, `KEGS_RELEASE_PET_REQ`).'
  .format(DIRX[('?', False)] + sum(1 for v in CAT.values() if v.get('event_id') is None),
          DIRX[('?', False)],
          sum(1 for v in CAT.values() if v.get('event_id') is None)))
A('')

A('')
A('*Supervised static reverse engineering for interoperability/research purposes. '
  'Generated ' + today + '.*')

open(f'{OUT}/PROTOCOL_SPEC.md', 'w', encoding='utf-8').write('\n'.join(doc) + '\n')
print(f'wrote {OUT}/PROTOCOL_SPEC.md: {len(doc)} lines')

# ---------------------------------------------------------------- TS stubs
TS_PRIM = {
    'CHAR': 'number', 'UCHAR': 'number', 'SHORT': 'number', 'USHORT': 'number',
    'INT': 'number', 'UINT': 'number', 'FLOAT': 'number', 'DOUBLE': 'number', 'BOOL': 'boolean',
    'INT64': 'string', 'UINT64': 'string',
    'STRING': 'string', 'WSTRING': 'string',
}
def ts_ident(s):
    return re.sub(r'[^A-Za-z0-9_]', '_', s).strip('_') or 'T'

def decl_to_ts(t, depth=0):
    t = ' '.join(t.split())
    t = clean_decl(t)
    t = re.sub(r'^(struct|class)\s+', '', t)
    m = re.match(r'^(.*?)\s*\[\s*\d+\s*\]$', t)
    if m:
        return f'{decl_to_ts(m.group(1), depth+1)}[]'
    if t.endswith('[]'):
        return f'{decl_to_ts(t[:-2], depth+1)}[]'
    if '*' in t or 'void' in t or (t.startswith('_') and not t.startswith('__int')):
        return 'any'
    m = re.match(r'^std::vector<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        return f'{decl_to_ts(inner, depth+1)}[]'
    m = re.match(r'^std::set<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        return f'{decl_to_ts(inner, depth+1)}[]'
    m = re.match(r'^std::map<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        parts = split_tmpl(inner)
        ks, vs = parts[0], (parts[1] if len(parts) > 1 else parts[0])
        return f'Array<[{decl_to_ts(ks, depth+1)}, {decl_to_ts(vs, depth+1)}]>'
    m = re.match(r'^std::pair<(.*)>$', t)
    if m:
        inner, _ = grab_tmpl(t, t.index('<'))
        parts = split_tmpl(inner)
        ks, vs = parts[0], (parts[1] if len(parts) > 1 else parts[0])
        return f'[{decl_to_ts(ks, depth+1)}, {decl_to_ts(vs, depth+1)}]'
    if is_wstring(t) or is_string(t):
        return 'string'
    p = decl_prim(t)
    if p:
        return TS_PRIM[p]
    base = t.split('<')[0].strip()
    if base and (base in STRUCTS or base[0].isupper() or base.startswith('K')):
        return ts_ident(base)
    return 'any'

# collect reachable structs from KEGS_ roots
roots = [k for k in CAT if k.startswith('KEGS_')]
need = collections.OrderedDict()
def visit(sname, depth=0):
    if sname in need or depth > 12:
        return
    flds = STRUCTS.get(sname)
    if flds is None:
        need[sname] = None
        return
    need[sname] = []
    for fname, ftype in flds:
        if fname == '__vftable' or fname.startswith('gap') or ftype.endswith('_vtbl *') or ftype.endswith('_vtbl*'):
            continue
        need[sname].append((fname, ftype))
        base = ' '.join(ftype.split())
        base = clean_decl(base)
        base = re.sub(r'^(struct|class)\s+', '', base)
        if re.match(r'^std::(vector|set)<', base):
            inner, _ = grab_tmpl(base, base.index('<'))
            ib = ' '.join(inner.split()).split('<')[0].strip()
            if ib and (ib in STRUCTS or ib[0].isupper()): visit(ib, depth+1)
        elif re.match(r'^std::map<', base):
            inner, _ = grab_tmpl(base, base.index('<'))
            for x in split_tmpl(inner):
                xb = ' '.join(x.split()).split('<')[0].strip()
                if xb and (xb in STRUCTS or xb[0].isupper()): visit(xb, depth+1)
        else:
            bb = base.split('[')[0].split('<')[0].strip()
            if bb and (bb in STRUCTS or bb[0].isupper() or bb.startswith('K')) and bb not in TS_PRIM.values():
                p = decl_prim(base)
                if not p and not is_string(base) and not is_wstring(base) and '*' not in base:
                    visit(bb, depth+1)

for r in sorted(roots):
    visit(r)

ts = []
ts.append('// TypeScript stubs for Elsword HK (2014-03-13) protocol structs.')
ts.append('// Generated by analysis/render_spec.py from data/x2.exe.h layouts (analysis/structs.pkl).')
ts.append('// Wire semantics: all integers little-endian; INT64/UINT64 as decimal strings;')
ts.append('// map<K,V> as array of [K,V] pairs in ascending key order; set/vector as arrays.')
ts.append('// Field order = wire order. Tags are disabled on the wire (see PROTOCOL_SPEC.md §2.1).')
ts.append(f'// {len(need)} structs reachable from {len(roots)} KEGS_* packet roots.')
ts.append('')
for sname in sorted(need):
    flds = need[sname]
    if flds is None:
        ts.append(f'// struct {ts_ident(sname)}: layout not present in x2.exe.h')
        ts.append('')
        continue
    ts.append(f'export interface {ts_ident(sname)} {{')
    for fname, ftype in flds:
        ts.append(f'  /** declared: {ftype} */')
        ts.append(f'  {ts_ident(fname)}: {decl_to_ts(ftype)};')
    ts.append('}')
    ts.append('')
open(f'{OUT}/protocol_types.d.ts', 'w', encoding='utf-8').write('\n'.join(ts) + '\n')
print(f'wrote {OUT}/protocol_types.d.ts: {len(need)} structs, {len(ts)} lines')