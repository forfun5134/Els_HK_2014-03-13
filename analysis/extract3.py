#!/usr/bin/env python3
"""
extract3.py — Phase A: build the Elsword HK protocol catalog from the IDA export.

Inputs:  data/x2.exe.h (struct defs), data/x2.exe.c (decompiler output),
         analysis/structs.pkl (parsed struct DB), analysis/event_id_table.txt,
         analysis/enum_struct_map.json
Output:  analysis/protocol_catalog.json

Wire rules encoded here were verified against disassembly (see PROTOCOL_SPEC.md):
  primitive Put/Get overload -> SerializeTag; vector = TAG_VECTOR+Put(int count)+elems;
  map/set = TAG_MAP+Put(int count)+count x (TAG_PAIR+key+value); struct member of a
  container element gets TAG_USERCLASS per element; nested serializer blobs use
  TAG_USERCLASS + u32 length + raw bytes.
"""
import re, json, pickle, sys
from collections import OrderedDict

OUT = '/home/user/Els_HK_2014-03-13/analysis'
C = open('/home/user/Els_HK_2014-03-13/data/x2.exe.c', encoding='utf-8', errors='replace').read()
STRUCTS = pickle.load(open(f'{OUT}/structs.pkl', 'rb'))

# ---------------------------------------------------------------- function index
def index_funcs(text):
    starts = [m.start() for m in re.finditer(r'(?m)^//----- \(', text)]
    ends = starts[1:] + [len(text)]
    out = []
    for s, e in zip(starts, ends):
        seg = text[s:e]
        va = int(re.match(r'//----- \(([0-9A-Fa-f]+)\)', seg).group(1), 16)
        seg = seg[seg.index('\n') + 1:]
        nl = seg.find('\n{')
        if nl < 0:
            out.append((va, '', seg))
        else:
            out.append((va, seg[:nl], seg[nl:]))
    return out

FUNCS = index_funcs(C)
print('functions:', len(FUNCS), flush=True)

# ---------------------------------------------------------------- tag/type maps
TAG_OF_TYPE = [
    (r'^(unsigned\s+)?char$|__int8', None),  # handled below with sign
]
def prim_tag_of(decl):
    """Map a declared C type (IDA form) to a tentative SerializeTag name."""
    if decl is None: return None
    d = ' '.join(decl.split())
    unsigned = d.startswith('unsigned')
    base = d.replace('unsigned', '').strip()
    m = {
        'char': 'CHAR', '__int8': 'CHAR', 'signed char': 'CHAR',
        'unsigned char': 'UCHAR', '__uint8': 'UCHAR',
        'short': 'SHORT', '__int16': 'SHORT', 'signed short': 'SHORT',
        'unsigned short': 'USHORT', '__uint16': 'USHORT',
        'int': 'INT', '__int32': 'INT', 'signed int': 'INT', 'long': 'INT',
        'unsigned int': 'UINT', 'long unsigned': 'UINT',
        '__int64': 'INT64', 'long long': 'INT64', 'signed __int64': 'INT64',
        'unsigned __int64': 'UINT64', 'unsigned long long': 'UINT64',
        'float': 'FLOAT', 'double': 'DOUBLE', 'bool': 'BOOL',
        'std::string': 'STRING',
        'std::wstring': 'WSTRING',
    }
    if d in m: return m[d]
    if base in m and not unsigned: return m[base]
    if unsigned and base in m: return m[base] + '?'  # ambiguous sign
    if 'basic_string<wchar_t' in d: return 'WSTRING'
    if 'basic_string<char' in d or d == 'std::string': return 'STRING'
    return None

CONT_TAGS = {'std::vector': 'VECTOR', 'std::set': 'MAP', 'std::multiset': 'MULTISET',
             'std::map': 'MAP', 'std::multimap': 'MULTIMAP', 'std::list': 'LIST',
             'std::deque': 'DEQUE'}

def cont_kind(t):
    t = ' '.join(t.split())
    for k, v in CONT_TAGS.items():
        if t.startswith(k + '<'):
            return k, t[len(k) + 1:-1].strip(), v
    return None, None, None

# ---------------------------------------------------------------- balanced helpers
def grab_template(s, i):
    """s[i] == '<'; return (INNER, next_i) with balanced <>."""
    depth = 0; out = ''
    while i < len(s):
        ch = s[i]
        if ch == '<':
            depth += 1
            if depth == 1:
                i += 1; continue
        elif ch == '>':
            depth -= 1
            if depth == 0: return out, i + 1
        elif ch == '-' and i + 1 < len(s) and s[i+1] == '>':
            i += 2; continue
        out += ch; i += 1
    return out, i

def grab_arg(s, i):
    """s[i] is first char of an argument; return (arg, next_i) balanced over ()[].
    `->` must not count as an angle bracket; nested parens are fine."""
    depth = 0; out = ''
    while i < len(s):
        ch = s[i]
        if ch in '([': depth += 1
        elif ch in ')]':
            if depth == 0: return out, i
            depth -= 1
        elif ch == '-' and i + 1 < len(s) and s[i+1] == '>':
            out += '->'; i += 2; continue
        out += ch; i += 1
    return out, i

OP_RE = re.compile(
    r'KSerializer::(?P<fn>Put|Get|PutRaw|GetRaw|WriteTag|ReadAndCheckTag|Write|Read)'
    r'(<)?|SerializeHelper::(?P<fn2>PutInto|GetFrom)(<)?')

OP_RE2 = re.compile(r'(?:KSerializer|SerializeHelper)::(PutInto|GetFrom|PutRaw|GetRaw|WriteTag|ReadAndCheckTag|Put|Get|Write|Read)\b')

def scan_ops(body):
    """Ordered list of serialization operations in a PutInto/GetFrom/Put<T> body."""
    ops = []
    i = 0
    n = len(body)
    while i < n:
        m = OP_RE2.search(body, i)
        if not m: break
        fn = m.group(1)
        tmpl = None
        k = m.end()
        if k < n and body[k] == '<':
            tmpl, k = grab_template(body, k)
            tmpl = ' '.join(tmpl.split())
        if k >= n or body[k] != '(':
            i = m.end(); continue
        argtext, k2 = grab_arg(body, k + 1)
        i = k2
        at = ' '.join(argtext.split())
        args = split_args(at)
        ops.append({'fn': fn, 'tmpl': ' '.join(tmpl.split()) if tmpl else None, 'args': args})
    return ops

def split_args(at):
    """Split an argument list at top-level commas, tracking ()[] and <> (skipping ->)."""
    args = []; d = 0; cur = ''; i = 0
    while i < len(at):
        ch = at[i]
        if ch in '([': d += 1
        elif ch in ')]': d -= 1
        elif ch == '-' and i + 1 < len(at) and at[i+1] == '>':
            cur += '->'; i += 2; continue
        elif ch == '<': d += 1
        elif ch == '>': d -= 1
        if ch == ',' and d == 0:
            args.append(cur.strip()); cur = ''
        else:
            cur += ch
        i += 1
    if cur.strip(): args.append(cur.strip())
    return args

def member_of(expr):
    e = ' '.join(expr.split())
    e = re.sub(r'^\(ByteOrder \*\)', '', e)
    e = re.sub(r'^&', '', e)
    m = re.search(r'(?:->|\.)\s*(m_[A-Za-z0-9_]+)$', e)
    if m: return m.group(1)
    m = re.search(r'^(m_[A-Za-z0-9_]+)$', e)
    if m: return m.group(1)
    return None

# ---------------------------------------------------------------- struct field types
def field_type(struct, member):
    for fn, ft in STRUCTS.get(struct, []):
        if fn == member: return ft
    return None

# ---------------------------------------------------------------- collect per-type info
PUTINTO = {}; GETFROM = {}; PUT_T = {}; GET_T = {}
SEND_CALLS = set()   # types with client->server SendPacket call sites
RECV_CALLS = set()   # types with client-side GetFrom call sites
for va, sig, body in FUNCS:
    if not sig: continue
    s = ' '.join(sig.split())
    m = re.search(r'SerializeHelper::PutInto\(KSerializer \*ks,\s*(?:const\s+)?(.+?)\s*\*obj\)$', s)
    if m and 'KSerializer' not in m.group(1):
        PUTINTO.setdefault(m.group(1), (va, body)); continue
    m = re.search(r'SerializeHelper::GetFrom\(KSerializer \*ks,\s*(.+?)\s*\*obj\)$', s)
    if m and 'KSerializer' not in m.group(1):
        GETFROM.setdefault(m.group(1), (va, body)); continue
    m = re.search(r'KSerializer::Put<', s)
    if m:
        tmpl, _ = grab_template(s, s.index('<', m.start()))
        PUT_T.setdefault(' '.join(tmpl.split()), (va, body)); continue
    m = re.search(r'KSerializer::Get<', s)
    if m:
        tmpl, _ = grab_template(s, s.index('<', m.start()))
        GET_T.setdefault(' '.join(tmpl.split()), (va, body)); continue

# direction detection over all function segments
#
# Evidence channels, each anchored in one decompiled function:
#   send: `KSession::SendPacket<T>(...)` (legacy) or `SendPacket<KEGS_X>(...)`
#         from any class; plus a `SerializeHelper::PutInto(<args> var)` whose
#         `KEGS_X var` is a local/parameter of that function
#   recv: `SerializeHelper::GetFrom(&ks, &var)` with a declared `KEGS_X var`
#         (legacy), an explicit `(KEGS_X *)` cast (legacy), or any
#         `SerializeHelper::GetFrom(<args> var)` in a function declaring the
#         packet
# A function that IS a packet serializer definition is never evidence for its
# own packet (IDA types the argument as the packet there by construction), and
# the `this`/`obj` parameter names are ignored.  The added channels exist
# because IDA frequently types the packet argument as something else at the
# call site — `std::set<int> *`, `std::allocator<_Tree_node<...>>`,
# `(KSerializer *)&g`, … — which the legacy regexes miss (12 such packets are
# documented in analysis/audit_wire_order.py HANDLER_EVIDENCE).
#
# Deliberately NOT used as evidence: function/handler *names*.  A
# `Handler_EGS_X` does not imply the `KEGS_X` payload — five were checked at
# the disassembly level and their GetFrom target is a different struct
# (PROTOCOL_SPEC.md caveat 11).  Names also collide between packet handlers
# and UI/state handlers (`CX2StateCreateUnit::Handler_EGS_CREATE_UNIT_REQ`
# sends `KEGS_CREATE_NEW_UNIT_REQ`, event 0x487).
SER_DEF_RE = re.compile(r'SerializeHelper::(GetFrom|PutInto)\s*[<(]')
SEND_OPEN_RE = re.compile(r'\bSendPacket<')
CALL_RE = re.compile(r'SerializeHelper::(GetFrom|PutInto)\s*\((.*?)\)\s*;', re.S)
DECL_RE = re.compile(r'\b(KEGS_\w+)\s*\**\s*(\w+)\s*[;=)]')


def send_packet_types(body):
    """Packet types passed to `SendPacket<T>(...)` inside one function body.

    The template argument carries qualifiers or nests containers
    (`KEGS_X const`, `std::vector<KEGS_X>`), so the angle brackets are matched
    by depth instead of by regex and the first `KEGS_*` name inside is used.
    Only bodies are scanned: the `KSession::SendPacket<T>` instantiation *is*
    a function, and its own signature is not a call site.
    """
    out = set()
    for m in SEND_OPEN_RE.finditer(body):
        i, depth = m.end(), 1
        while i < len(body) and depth:
            c = body[i]
            if c == '<':
                depth += 1
            elif c == '>':
                depth -= 1
            i += 1
        tmpl = body[m.end():i - 1]
        if 'usEventID_' in tmpl:
            continue                      # template declaration, not a call
        qm = re.search(r'\b(KEGS_\w+)\b', tmpl)
        if qm:
            out.add(qm.group(1))
    return out


for va, sig, body in FUNCS:
    seg = sig + body
    for m in re.finditer(r'KSession::SendPacket<([A-Za-z_][\w:, <>]*?)>\(', seg):
        t = ' '.join(m.group(1).split())
        # exclude template declarations: they contain 'usEventID_' in args
        k = seg.find('(', m.end() - 1)
        argtext = seg[k:k + 400]
        if 'usEventID_' in argtext.split(')')[0] or 'KSession *this' in argtext[:200]:
            continue
        SEND_CALLS.add(t)
    # GetFrom call sites with local var of KEGS type
    for m in re.finditer(r'SerializeHelper::GetFrom\(\s*&?\w+\s*,\s*&?(\w+)\s*\)', seg):
        var = m.group(1)
        dm = re.search(r'\b(KEGS_[A-Za-z0-9_]+)\s+' + re.escape(var) + r'\s*;', seg)
        if dm: RECV_CALLS.add(dm.group(1))
    # GetFrom call sites with explicit cast
    for m in re.finditer(r'SerializeHelper::GetFrom\([^;]*?\((KEGS_[A-Za-z0-9_]+)\s*\*\)', seg):
        RECV_CALLS.add(m.group(1))
    # SendPacket<KEGS_X ...> from any class (KSession, CX2ServerProtocol, ...)
    SEND_CALLS |= send_packet_types(body)
    if SER_DEF_RE.search(sig):
        continue                      # this body IS the packet's serializer
    decls = {}
    for m in DECL_RE.finditer(seg):
        if m.group(2) not in ('this', 'obj'):
            decls.setdefault(m.group(2), m.group(1))
    if decls:
        for m in CALL_RE.finditer(seg):
            kind, args = m.group(1), m.group(2)
            for var, pkt in decls.items():
                if re.search(r'\b' + re.escape(var) + r'\b', args):
                    (RECV_CALLS if kind == 'GetFrom' else SEND_CALLS).add(pkt)

print('PutInto:', len(PUTINTO), 'GetFrom:', len(GETFROM),
      'Put<T>:', len(PUT_T), 'Get<T>:', len(GET_T), flush=True)
print('SEND_CALLS:', len(SEND_CALLS), 'RECV_CALLS:', len(RECV_CALLS), flush=True)

# ---------------------------------------------------------------- event ids & enum map
TAB = OrderedDict()
for line in open(f'{OUT}/event_id_table.txt'):
    v, hx, n = line.strip().split('\t')
    TAB[n] = int(v)
enummap = json.load(open(f'{OUT}/enum_struct_map.json'))

# literal send ids
SP_CALL = re.compile(r'KSession::SendPacket<([A-Za-z_][\w:, <>]*?)>\(([^;]*?)\);', re.S)
lit = {}
for m in SP_CALL.finditer(C):
    t = ' '.join(m.group(1).split())
    args = m.group(2)
    if 'usEventID_' in args: continue  # declaration
    parts = []; d = 0; cur = ''
    for ch in args:
        if ch in '<([': d += 1
        elif ch in '>)]': d -= 1
        if ch == ',' and d == 0: parts.append(cur.strip()); cur = ''
        else: cur += ch
    parts.append(cur.strip())
    if len(parts) >= 5:
        ev = parts[4]
        if re.match(r'^(0x[0-9A-Fa-f]+|\d+)[uUlL]*$', ev):
            lit.setdefault(t, int(ev.rstrip('uUlL'), 0))
print('literal send ids:', len(lit), flush=True)

# ---------------------------------------------------------------- field expansion
def expand_type(t, depth, ctx):
    """Recursively describe how type t is serialized. Returns list of wire entries."""
    if depth > 6: return [{'error': 'depth'}]
    kind, inner, tag = cont_kind(t)
    if kind:
        if kind == 'std::vector':
            elem = expand_type(inner, depth + 1, ctx)
            return [{'container': 'vector', 'tag': tag, 'count': 'INT', 'elements': elem}]
        if kind in ('std::set', 'std::multiset'):
            elem = expand_type(inner, depth + 1, ctx)
            return [{'container': kind, 'tag': tag, 'count': 'INT',
                     'pair_value': 'see-note', 'elements': elem}]
        if kind in ('std::map', 'std::multimap'):
            # split K,V at top-level comma
            d = 0; cut = None
            for idx, ch in enumerate(inner):
                if ch in '<([': d += 1
                elif ch in '>)]': d -= 1
                elif ch == ',' and d == 0: cut = idx; break
            k_t = inner[:cut].strip() if cut else inner
            v_t = inner[cut + 1:].strip() if cut else ''
            return [{'container': kind, 'tag': tag, 'count': 'INT',
                     'key': expand_type(k_t, depth + 1, ctx),
                     'value': expand_type(v_t, depth + 1, ctx)}]
    # struct type?
    if t in STRUCTS:
        return [{'struct': t, 'fields': struct_fields(t, depth + 1)}]
    # primitives
    tag = prim_tag_of(t)
    if tag: return [{'prim': tag, 'decl': t}]
    return [{'unknown_type': t}]

def struct_fields(sname, depth):
    """Fields of struct sname as ordered wire entries, using its PutInto body if available."""
    va, body = PUTINTO.get(sname, (None, None))
    if body is None:
        # fall back to declared field order
        return [{'decl_member': fn, 'decl_type': ft} for fn, ft in STRUCTS.get(sname, [])]
    return ops_to_fields(scan_ops(body), sname, depth)

def ops_to_fields(ops, sname, depth):
    fields = []
    for op in ops:
        fn, tmpl, args = op['fn'], op['tmpl'], op['args']
        if fn == 'WriteTag':
            fields.append({'tag_const': args[-1] if args else '?'}); continue
        if fn == 'ReadAndCheckTag':
            fields.append({'expect_tag': args[-1] if args else '?'}); continue
        if fn in ('Put', 'Get'):
            if tmpl:
                kind, inner, tag = cont_kind(tmpl)
                if kind:
                    fields.append(expand_type(tmpl, depth, sname)[0])
                elif tmpl in STRUCTS or tmpl.startswith('K'):
                    # struct wrapper: USERCLASS + fields (or nested blob)
                    sub = None
                    if fn == 'Put':
                        sub_va, sub_body = PUT_T.get(tmpl, (None, None))
                        if sub_body:
                            sub = ops_to_fields(scan_ops(sub_body), tmpl, depth)
                    if sub is None:
                        sub = [{'struct': tmpl, 'fields': struct_fields(tmpl, depth)}]
                    fields.append({'wrapper': tmpl, 'tag': 'USERCLASS', 'fields': sub})
                else:
                    fields.append({'container_tmpl': tmpl})
                continue
            # primitive
            arg = args[1] if len(args) > 1 else (args[0] if args else '')
            mem = member_of(arg)
            decl = field_type(sname, mem) if mem else None
            tag = prim_tag_of(decl)
            fields.append({'prim': tag or 'UNKNOWN', 'member': mem, 'decl': decl,
                           'expr': ' '.join(arg.split())[:80]})
            continue
        if fn in ('PutInto', 'GetFrom'):
            arg = args[1] if len(args) > 1 else (args[0] if args else '')
            mem = member_of(arg)
            decl = field_type(sname, mem) if mem else None
            if decl:
                fields.append(expand_type(decl, depth, sname)[0])
            else:
                fields.append({'nested': ' '.join(arg.split())[:80]})
            continue
        if fn in ('PutRaw', 'GetRaw'):
            fields.append({'raw': True})
            continue
    return fields

# ---------------------------------------------------------------- build catalog
kegs = sorted(k for k in STRUCTS if k.startswith('KEGS_'))
catalog = OrderedDict()
stats = {'no_putinto': [], 'no_getfrom': [], 'c2s': 0, 's2c': 0, 'both': 0, 'neither': 0}
for t in kegs:
    put = PUTINTO.get(t)
    get = GETFROM.get(t)
    wire = ops_to_fields(scan_ops(put[1]), t, 0) if put else None
    wire_get = ops_to_fields(scan_ops(get[1]), t, 0) if get else None
    is_send = t in SEND_CALLS
    is_recv = t in RECV_CALLS
    if is_send and is_recv: direction = 'BOTH'; stats['both'] += 1
    elif is_send: direction = 'C2S'; stats['c2s'] += 1
    elif is_recv: direction = 'S2C'; stats['s2c'] += 1
    else: direction = '?'; stats['neither'] += 1
    if not put: stats['no_putinto'].append(t)
    if not get: stats['no_getfrom'].append(t)
    ev = None; evname = None
    for en, k in enummap.items():
        if k == t and en in TAB:
            ev = TAB[en]; evname = en; break
    if ev is None and t in lit:
        ev = lit[t]; evname = 'EGS?' + t[4:]
    catalog[t] = {
        'event_id': ev, 'event_name': evname, 'direction': direction,
        'putinto_va': hex(put[0]) if put else None,
        'getfrom_va': hex(get[0]) if get else None,
        'wire_fields': wire, 'wire_fields_get': wire_get,
        'declared_fields': STRUCTS.get(t, []),
    }

json.dump(catalog, open(f'{OUT}/protocol_catalog.json', 'w'), indent=1)
json.dump({k: hex(v) for k, v in lit.items()}, open(f'{OUT}/sendpacket_ids.json', 'w'), indent=0)
print('catalog entries:', len(catalog))
print('direction:', {k: v for k, v in stats.items() if not isinstance(v, list)})
print('no putinto:', len(stats['no_putinto']), stats['no_putinto'][:20])
print('no getfrom:', len(stats['no_getfrom']), stats['no_getfrom'][:20])
noid = [t for t in kegs if catalog[t]['event_id'] is None]
print('no event id:', len(noid), noid[:30])
