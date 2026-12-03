#!/usr/bin/env python3
"""
audit_wire_order.py — reproducible wire-order audit for every KEGS_* packet.

For each packet in analysis/protocol_catalog.json whose serializer body exists
in data/x2.exe.c, this scans the decompiled PutInto/GetFrom function body and
compares the first-occurrence order of member references against the declared
member order from x2.exe.h (analysis/structs.pkl).

Decompilation patterns handled (all verified against real bodies):
  * Function bodies are delimited by `//----- (ADDR)` markers (no 0x prefix);
    catalog VAs are 0x-prefixed lowercase and must be normalized.
  * First-occurrence order is the canonical wire order: repeated references
    (loops, array indices, error paths) never reorder the wire.
  * FIRST-MEMBER CASTS: IDA folds `&obj->m_first` (offset 0) into a
    whole-object pointer cast — `Put(ks, (const struct std::basic_string<...>
    *)obj)` / `Get(ks, (unsigned int *)obj)`.  Such a cast is treated as a
    reference to the first declared member, inserted at its body line position
    and only when the cast type is family-compatible with that member's type
    (INT widths, WSTRING/STRING, struct base names).  16 single-member string
    packets serialize exactly this way.
  * Member references absent from the packet's declared layout are "foreign"
    (serializer internals, inlined nested-struct members, IDA artifacts);
    they are excluded from the order comparison but counted.
  * Captured identifiers include non-m_ declared names (dwIndex, fM, unitUID,
    …) — only names present in the packet's declared layout are kept.

Categories
  MATCH              order == declaration (relative) and every declared member
                     is referenced by the body
  KNOWN-ORDER        packet listed in WIRE_ORDER; audit order equals the
                     recorded serializer-body order (cross-check of the fix)
  KNOWN-EXCLUDE      packet listed in WIRE_EXCLUDE; excluded members absent
                     from the body, the rest matches declaration order
  PARTIAL            order matches but some declared members are never named
                     in the body (loop/inlined serialization — investigate)
  INLINE-FIRST-ONLY  body names only the first member although more are
                     declared (investigate)
  UNINFORMATIVE      body located but yields no member references at all
  REVIEWED           a PARTIAL-class result that was investigated by hand and
                     explained (e.g. IDA type confusion) — see REVIEWED below
  GET-ONLY           no PutInto VA; GetFrom body classified against the
                     declaration (GET-ONLY-MISMATCH on divergence)
  NEW-MISORDER       order differs from declaration and the packet is not a
                     recorded deviation                          -> HARD
  GET-MISMATCH       PutInto body order != GetFrom body order (normalized)
                                                           -> HARD
  BODY-NOT-FOUND     catalog VA has no function marker in x2.exe.c -> HARD
  NO_BODY            no PutInto/GetFrom VA in the catalog

Exit code: 0 iff there are no hard findings.  Stdlib only.
Usage:  python3 -B analysis/audit_wire_order.py
"""
import collections
import json
import os
import pickle
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from protocol_ref import WIRE_ORDER as _WO, WIRE_EXCLUDE as _WX  # single source of truth

CAT = json.load(open(f'{HERE}/protocol_catalog.json'))
STRUCTS = pickle.load(open(f'{HERE}/structs.pkl', 'rb'))

MARKER_RE = re.compile(r'^\s*//----- \(([0-9A-Fa-f]+)\)')
# capture any identifier reached through -> or . ; the declared-layout filter
# decides what counts (covers m_* plus the few non-m_ names like unitUID/fM)
MEMBER_RE = re.compile(r'(?:->|\.)\s*([A-Za-z_]\w*)')
# `(TYPE *)obj` / `(TYPE*)obj`  — whole-object cast at offset 0 (first member),
# excluding `obj->x`, `obj.x`, `obj[i]`
CAST_RE = re.compile(r'\(\s*([^()]*?)\s*\*+\s*\)\s*obj\b(?!\s*(?:->|\[|\.))')
# `&obj` — address-of taken for the first member (Get bodies)
ADDR_RE = re.compile(r'&\s*obj\b(?!\s*(?:->|\[|\.))')


def _as_list(v):
    """WIRE_ORDER/WIRE_EXCLUDE are bare lists in protocol_ref and
    (list, reason) tuples in render_spec — accept both."""
    return v[0] if isinstance(v, tuple) else v


WIRE_ORDER = {k: _as_list(v) for k, v in _WO.items()}
WIRE_EXCLUDE = {k: _as_list(v) for k, v in _WX.items()}

# Packets whose non-MATCH audit category was investigated by hand and
# explained.  The name-based comparison cannot see offset-anchored accesses
# (IDA type confusion), so these stay soft — but the reason is recorded here
# so the audit output is self-documenting.
REVIEWED = {
    # PutInto @0x32A3DB40 / GetFrom @0x32A3DDC0 — both bodies verified
    # member-by-member: all 18 declared members ARE serialized, in declaration
    # order.  IDA's struct info for this function is stale, so 8 members are
    # written/read through confused casts anchored at the wrong neighbour:
    #   map<int,int>                = m_mapInventorySlotSize  (anchored to &m_iNumResurrectionStone)
    #   map<int64,KInventoryItemInfo> = m_mapItem             (anchored to &m_wstrAutoPayResStoneLastDate)
    #   PutRange<KUserSkillPageData>  = m_vecUserSkillPageData (40-byte elems; anchored to m_vecSkillUnsealed)
    #   BYTE2(...)                    = m_cSkillNoteMaxPageNum (anchored to m_iNewUnitTradeBlockUnitClass)
    #   map<char,int>                 = m_mapSkillNote        (anchored at +3)
    #   BYTE6(...)                    = m_bIsNewUnitTradeBlock (anchored to m_kRelationshipInfo.m_iOtherUnitUID)
    #   three offset-anchored int reads = m_iRealDataED / m_iNumAutoPaymentResStone
    #                                     / m_iNewUnitTradeBlockDay
    # The trailing `v2[1].m_kUnitInfo.*` reads are out-of-bounds anchors for
    # the inlined KRelationshipInfo tail (source of the "foreign" names).
    'KEGS_SELECT_UNIT_1_NOT':
        'IDA type confusion — all 18 declared members verified in declaration '
        'order; 8 are written via confused offset-anchored casts (types match '
        'exactly; see source comment above the entry)',
}


def norm_va(va):
    va = va.strip().lower()
    if va.startswith('0x'):
        va = va[2:]
    return va.upper()


def declared_fields(name):
    """[(member, declared type)] skipping vftable/gap/vtbl pseudo-members."""
    out = []
    for fname, ftype in STRUCTS.get(name, []):
        if fname == '__vftable' or fname.startswith('gap'):
            continue
        ft = ' '.join(ftype.split())
        if ft.endswith('_vtbl *') or ft.endswith('_vtbl*'):
            continue
        out.append((fname, ft))
    return out


def declared_members(name):
    return [f for f, _ in declared_fields(name)]


# ---- type families for first-member-cast validation -------------------------
def type_family(t):
    """(family, width, struct_base) for a declared C type or a cast text.
    family: I (integer), F (float), WSTR, STR, C (container), S (struct),
            E (enum/other), ? (unknown cast)"""
    if t is None:
        return ('?', None, None)
    tl = ' '.join(t.split()).lower()
    if 'byteorder' in tl:
        # IDA artifact type on KSerializer::Put/Get overload params — carries
        # no member-type information; treat as an unverified (wildcard) cast.
        # (Checked first: 'byteorder' contains 'byte'.)
        return ('?', None, None)
    if 'basic_string' in tl and 'wchar_t' in tl:
        return ('WSTR', None, None)
    if re.search(r'\bwstring\b', tl):
        return ('WSTR', None, None)
    if 'basic_string' in tl or re.search(r'\bstring\b', tl):
        return ('STR', None, None)
    if re.search(r'\bvector\s*<|\bmap\s*<|\bset\s*<', tl):
        return ('C', None, None)
    if 'float' in tl:
        return ('F', 4, None)
    if 'double' in tl:
        return ('F', 8, None)
    if 'bool' in tl:
        return ('I', 1, None)
    if '__int64' in tl or 'long long' in tl:
        return ('I', 8, None)
    if '__int16' in tl or 'short' in tl or re.search(r'\bword\b', tl):
        return ('I', 2, None)
    if '__int8' in tl or re.search(r'\bchar\b', tl) or 'byte' in tl:
        return ('I', 1, None)
    if ('__int32' in tl or re.search(r'\bint\b', tl) or 'dword' in tl
            or 'long' in tl or 'byteorder' in tl or 'handle' in tl):
        return ('I', 4, None)
    if tl.startswith('enum '):
        return ('E', 4, None)
    m = re.search(r'([A-Za-z_]\w*)', tl.replace('struct ', ' ').replace('class ', ' '))
    return ('S', None, m.group(1) if m else None)


STRUCT_BY_LOWER = {k.lower(): k for k in STRUCTS}


def first_member_chain(name, max_depth=5):
    """(first_member_name, innermost_type_family).

    IDA folds the offset-0 address `&obj->m_a.m_b...` into a whole-object
    cast whose type is the INNERMOST field's type, because nested structs are
    serialized inline.  So to validate a `(T *)obj` cast we must follow the
    first-declared-member chain: m_kConnectReq (KEGS_CONNECT_REQ) ->
    m_wstrVersion (std::wstring) -> cast must be basic_string<wchar_t>*.
    """
    flds = declared_fields(name)
    if not flds:
        return None, None
    m0, t0 = flds[0]
    fam = type_family(t0)
    depth = 0
    while fam[0] == 'S' and depth < max_depth:
        sname = STRUCT_BY_LOWER.get(fam[2] or '')
        if not sname:
            break
        sub = declared_fields(sname)
        if not sub:
            break
        t0 = sub[0][1]
        fam = type_family(t0)
        depth += 1
    return m0, fam


def cast_compatible(cast_fam, decl_fam):
    cf, cw, cs = cast_fam
    df, dw, ds = decl_fam
    if cf == '?':            # &obj / ByteOrder / untyped — accept unverified
        return True
    if df == '?':
        return True
    if cf == 'E':            # enum cast — accept if decl is enum-ish or int
        return df in ('E', 'I') and (cw in (None, dw))
    if cf != df:
        return False
    if df in ('I', 'F'):
        return cw == dw
    if df == 'S':
        return cs is None or ds is None or cs == ds
    return True              # WSTR / STR / C: family equality suffices


def scan_bodies(targets):
    """One pass over x2.exe.c.

    targets: {va: (packet, kind)}
    Returns (events, markers, n_markers) where events[va] is a line-ordered
    list of ('ref', name) / ('cast', family) tuples.
    """
    events = collections.defaultdict(list)
    markers = set()
    n_markers = 0
    cur = None
    with open(f'{ROOT}/data/x2.exe.c', encoding='utf-8', errors='replace') as f:
        for lineno, line in enumerate(f, 1):
            m = MARKER_RE.match(line)
            if m:
                n_markers += 1
                a = m.group(1).upper()
                cur = a if a in targets else None
                if cur:
                    markers.add(cur)
                continue
            if cur is None:
                continue
            ev = events[cur]
            cm = CAST_RE.search(line)
            if cm:
                ev.append(('cast', type_family(cm.group(1))))
            if ADDR_RE.search(line):
                ev.append(('cast', ('?', None, None)))
            for mm in MEMBER_RE.finditer(line):
                ev.append(('ref', mm.group(1)))
    return events, markers, n_markers


def normalize_refs(events, first_entry):
    """Turn a body's event stream into first-occurrence member names,
    inserting the first declared member at a cast's line position when the
    cast type is compatible (IDA folded &obj->m_first into (T*)obj).
    first_entry: (member_name, type_family) or None."""
    refs = []
    seen = set()
    fname, fam = first_entry if first_entry else (None, None)
    for kind, val in events:
        if kind == 'ref':
            if val not in seen:
                seen.add(val)
                refs.append(val)
        else:  # cast
            if (fname is not None and fname not in seen
                    and cast_compatible(val, fam)):
                seen.add(fname)
                refs.append(fname)
    return refs


def classify(name, refs, kind):
    """Compare one body's referenced members against the declared layout."""
    decl = declared_fields(name)
    decl_names = [f for f, _ in decl]
    decl_set = set(decl_names)
    real = [m for m in refs if m in decl_set]
    foreign = [m for m in refs if m not in decl_set]
    ref_set = set(refs)
    missing = [m for m in decl_names if m not in ref_set]

    if kind == 'put' and name in WIRE_EXCLUDE:
        excl = set(WIRE_EXCLUDE[name])
        still_referenced = [m for m in excl if m in ref_set]   # excluded member ON the wire?
        other_missing = [m for m in missing if m not in excl]  # non-excluded member absent
        rel = [m for m in decl_names if m in ref_set]
        if still_referenced or other_missing or real != rel:
            return 'NEW-MISORDER', dict(real=real, missing=missing,
                                        still_referenced=still_referenced,
                                        other_missing=other_missing,
                                        foreign=foreign)
        return 'KNOWN-EXCLUDE', dict(real=real, missing=missing, foreign=foreign)

    if kind == 'put' and name in WIRE_ORDER:
        want = WIRE_ORDER[name]
        rel = [m for m in want if m in ref_set]
        if real != rel:
            return 'NEW-MISORDER', dict(real=real, want=want, rel=rel,
                                        missing=missing, foreign=foreign)
        return 'KNOWN-ORDER', dict(real=real, missing=missing, foreign=foreign)

    rel = [m for m in decl_names if m in ref_set]
    if real != rel:
        at = next((i for i, (a, b) in enumerate(zip(real, rel)) if a != b),
                  min(len(real), len(rel)))
        return 'NEW-MISORDER', dict(
            real=real, decl_order=rel, at=at,
            a=real[at] if at < len(real) else None,
            b=rel[at] if at < len(rel) else None,
            missing=missing, foreign=foreign)
    if not real:
        return 'UNINFORMATIVE', dict(refs=refs, foreign=foreign)
    if missing:
        if real == [decl_names[0]]:
            return 'INLINE-FIRST-ONLY', dict(real=real, missing=missing,
                                             foreign=foreign)
        return 'PARTIAL', dict(real=real, missing=missing, foreign=foreign)
    return 'MATCH', dict(real=real, missing=missing, foreign=foreign)


def run_audit():
    """Pure computation — returns a result dict (no printing).  Shared by
    main() and protocol_ref.self_test T12."""
    va_map = {}          # va -> (packet, kind)
    first_entry = {}     # va -> (first member name, innermost type family)
    vftable_pkts = []
    for name, v in sorted(CAT.items()):
        flds = declared_fields(name)
        if any(f == '__vftable' for f, _ in STRUCTS.get(name, [])):
            vftable_pkts.append(name)
        m0, cfam = first_member_chain(name) if flds else (None, None)
        entry = (m0, cfam) if m0 else None
        pv, gv = v.get('putinto_va'), v.get('getfrom_va')
        if pv:
            va = norm_va(pv)
            va_map[va] = (name, 'put')
            first_entry[va] = entry
        if gv:
            va = norm_va(gv)
            va_map.setdefault(va, (name, 'get'))
            first_entry.setdefault(va, entry)

    events, markers, n_markers = scan_bodies(va_map)

    put_refs, get_refs = {}, {}
    for va, (name, kind) in va_map.items():
        if va not in markers:
            continue
        refs = normalize_refs(events.get(va, []), first_entry.get(va))
        (put_refs if kind == 'put' else get_refs)[name] = refs

    cats = collections.Counter()
    findings = []

    def note_soft(name, cat, info):
        """Demote investigated soft categories to REVIEWED."""
        if cat in ('PARTIAL', 'INLINE-FIRST-ONLY', 'UNINFORMATIVE') \
                and name in REVIEWED:
            cats['REVIEWED'] += 1
            findings.append((name, 'REVIEWED', REVIEWED[name]))
            return
        cats[cat] += 1
        if cat != 'MATCH':
            findings.append((name, cat, info))

    for name in sorted(CAT):
        v = CAT[name]
        has_put, has_get = bool(v.get('putinto_va')), bool(v.get('getfrom_va'))
        pr, gr = put_refs.get(name), get_refs.get(name)

        if not has_put and not has_get:
            cats['NO_BODY'] += 1
            findings.append((name, 'NO_BODY', 'no PutInto/GetFrom VA in catalog'))
            continue

        if has_put:
            if pr is None:
                cats['BODY-NOT-FOUND'] += 1
                findings.append((name, 'BODY-NOT-FOUND',
                                 f'PutInto VA {v["putinto_va"]} has no marker '
                                 'in x2.exe.c'))
                continue
            cat, info = classify(name, pr, 'put')
            note_soft(name, cat, info)
        else:
            # getfrom-only packet
            if gr is None:
                cats['BODY-NOT-FOUND'] += 1
                findings.append((name, 'BODY-NOT-FOUND',
                                 f'GetFrom VA {v["getfrom_va"]} has no marker'))
                continue
            cat, info = classify(name, gr, 'get')
            if cat == 'MATCH':
                cats['GET-ONLY'] += 1
            elif cat == 'NEW-MISORDER':
                cats['GET-ONLY-MISMATCH'] += 1
                findings.append((name, 'GET-ONLY-MISMATCH', info))
            else:
                note_soft(name, f'GET-ONLY-{cat}', info)

        if pr is not None and gr is not None:
            decl_set = set(declared_members(name))
            p_real = [m for m in pr if m in decl_set]
            g_real = [m for m in gr if m in decl_set]
            if p_real != g_real:
                cats['GET-MISMATCH'] += 1
                findings.append((name, 'GET-MISMATCH',
                                 dict(put=p_real, get=g_real)))

    hard = ('NEW-MISORDER', 'GET-MISMATCH', 'GET-ONLY-MISMATCH', 'BODY-NOT-FOUND')
    n_hard = sum(cats.get(k, 0) for k in hard)
    return dict(cats=cats, findings=findings, n_hard=n_hard,
                hard_names=[n for n, c, _ in findings if c in hard],
                n_markers=n_markers, n_bodies=len(markers),
                n_va=len(va_map), n_packets=len(CAT),
                vftable_pkts=vftable_pkts)


def main():
    res = run_audit()
    cats = res['cats']
    if res['vftable_pkts']:
        print(f'WARNING: {len(res["vftable_pkts"])} packet structs have a vftable '
              f'(offset-0 cast logic would not apply): {res["vftable_pkts"][:5]}')
    print(f'function markers seen : {res["n_markers"]}')
    print(f'bodies located        : {res["n_bodies"]} of {res["n_va"]} target VAs')
    print(f'packets in catalog    : {res["n_packets"]}')
    print()
    order = ('MATCH', 'KNOWN-ORDER', 'KNOWN-EXCLUDE', 'GET-ONLY', 'REVIEWED',
             'PARTIAL', 'INLINE-FIRST-ONLY', 'UNINFORMATIVE', 'NO_BODY',
             'NEW-MISORDER', 'GET-MISMATCH', 'GET-ONLY-MISMATCH',
             'BODY-NOT-FOUND')
    for k in order:
        if cats.get(k):
            print(f'  {k:<20} {cats[k]}')
    print()
    if res['findings']:
        print('non-MATCH entries:')
        for name, cat, info in res['findings']:
            print(f'  {name}  [{cat}]')
            s = info if isinstance(info, str) else json.dumps(info, ensure_ascii=False)
            print(f'      {s[:400]}')
        print()
    print('AUDIT', 'FAILED' if res['n_hard'] else 'CLEAN',
          f'({res["n_hard"]} hard findings, '
          f'{cats.get("PARTIAL", 0) + cats.get("INLINE-FIRST-ONLY", 0)} partial, '
          f'{cats.get("REVIEWED", 0)} reviewed, '
          f'{cats.get("NO_BODY", 0)} no-body)')
    return 1 if res['n_hard'] else 0


if __name__ == '__main__':
    sys.exit(main())