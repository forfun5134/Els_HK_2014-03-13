#!/usr/bin/env python3
"""Map SERVER_EVENT_ID to the client's dispatch behaviour.

`analysis/protocol_catalog.json` is keyed by `KEGS_*` struct, so it can only
describe events that own a dedicated payload struct.  The binary declares 1305
event ids, and the client's `UIServerEventProc` switch statements dispatch far
more of them than the catalog covers.  This script recovers, for every event
id, whether the client dispatches it and *what is read off the wire* when it
does, so that events whose payload is a shared struct (`KPacketOK`), a bare
primitive, or another packet's struct stop being invisible.

Method, and why:

* A `case <const>:` label is only an event dispatch when the handler it calls
  agrees on the same event id (`case 0x68u: ... Handler_EGS_LEAVE_ROOM_ACK`
  with `EGS_LEAVE_ROOM_ACK == 0x68`).  Case values that merely collide with an
  event id -- UI event codes, the Lua VM, EXIF and combo-tree parsers -- never
  agree, so the two populations separate without a hand-maintained function
  list.  `UICustomEventProc` in particular scores 0 agreements and is excluded.
* The event id is the authoritative key.  Handler *names* are not: see
  PROTOCOL_SPEC.md caveat 11, where five handlers named after one packet read
  a different struct.
* Payload types come from the serializer call site (explicit IDA cast, the
  declared type of the local passed to `GetFrom`, or a `KSerializer::Get<T>`),
  never from a name.  A case block that only forwards the raw window message
  to a 5-argument handler is followed into that handler's body.

Writes `analysis/event_dispatch.json`.
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, 'data', 'x2.exe.c')
MARK = re.compile(r'^\s*//----- \(([0-9A-Fa-f]+)\)')
CASE = re.compile(r'^\s*case\s+(0x[0-9A-Fa-f]+|\d+)\s*(?:u|U|ui|ll|f)?\s*:')
DEFAULT = re.compile(r'^\s*default\s*:')
HANDLER = re.compile(r'(\w+)::(Handler_E(?:GS|CH|NX|LG|SG|TR)_\w+)')
HANDLER_BARE = re.compile(r'\b(Handler_E(?:GS|CH|NX|LG|SG|TR)_\w+)\s*\(')
# Payload-type patterns are built inside reads_in(): they have to tolerate a
# cast on the serializer's *first* argument, which a module-level pattern that
# assumes `&name` cannot.
DECL = re.compile(r'^\s*(?:const\s+)?([A-Za-z_]\w*(?:::\w+)*)\s*\**\s*(\w+)\s*(?:\[[^\]]*\])?\s*;')
ENUMC = re.compile(r'\b((?:EVENT|EGS|ECH|ENX|ELG|ESG|ETR)_[A-Z0-9_]+)\b')
PRIMITIVES = {
    'float', 'double', 'int', 'unsigned', 'char', 'wchar_t', 'bool', '_BOOL4',
    '__int8', '__int16', '__int32', '__int64', '__int128', 'long', 'short',
    'long long', 'unsigned int', 'unsigned char', 'unsigned short', 'unsigned long',
    'unsigned __int8', 'unsigned __int16', 'unsigned __int32', 'unsigned __int64',
    'long double', 'size_t', 'DWORD',
}


def read_lines():
    with open(SRC, encoding='utf-8', errors='replace') as fh:
        return fh.readlines()


def functions(lines):
    """(va, signature, first_body_line, end_line) for every IDA function marker."""
    out, cur = [], None
    for i, line in enumerate(lines):
        m = MARK.match(line)
        if not m:
            continue
        if cur:
            out.append((cur[0], cur[1], cur[2], i))
        sig, j = [], i + 1
        while j < len(lines) and j < i + 40:
            t = lines[j].strip()
            if t.startswith(('//', '#')):
                j += 1
                continue
            sig.append(t)
            if '{' in t or t.endswith(';'):
                break
            j += 1
        cur = (m.group(1).upper(), ' '.join(sig), j + 1)
    if cur:
        out.append((cur[0], cur[1], cur[2], len(lines)))
    return out


def case_blocks(lines, a, b):
    """Yield (event-id-text, start, end) for each case label in lines[a:b].

    A block stops at the next `case`, at `default:`, or at the end of the
    function.  Without the `default:` cut the tail of the function -- usually a
    second, non-switch dispatch path -- leaks into the last block and
    contributes payload types that belong to no event at all.
    """
    idx = [(CASE.match(l).group(1), a + k) for k, l in enumerate(lines[a:b]) if CASE.match(l)]
    dfl = [a + k for k, l in enumerate(lines[a:b]) if DEFAULT.match(l)]
    for n, (val, ln) in enumerate(idx):
        end = idx[n + 1][1] if n + 1 < len(idx) else b
        end = min([end] + [d for d in dfl if ln < d < end])
        yield val, ln, end


def decl_types(lines, a, b, sig=''):
    """Local-variable and parameter types, by name.

    A handler that takes the packet as an argument (`Handler_EGS_X(CX2Game*,
    KEGS_X *kPacket)`) declares its payload type in the signature, not in the
    body, and IDA reuses names such as `kEvent`/`obj` across functions.
    """
    out = {}
    for p in re.split(r',(?![^<]*>)', sig[sig.find('(') + 1:]):
        p = re.sub(r'@\s*<[^>]*>', '', p).strip().rstrip(',').strip()
        if not p or p.endswith('*this'):
            continue
        m = re.match(r'^(?:const\s+)?([A-Za-z_]\w*(?:::\w+)*)\s*\*?\s*(\w+)$', p)
        if m and m.group(2) not in ('this', 'hWnd', 'uMsg', 'wParam', 'lParam'):
            out.setdefault(m.group(2), m.group(1))
    for line in lines[a:b]:
        m = DECL.match(line)
        if m:
            out.setdefault(m.group(2), m.group(1))
    return out


def reads_in(txt, dt):
    """Payload types read in a chunk of pseudo-C, plus how they were found.

    Statements are scanned one at a time: IDA frequently casts the serializer
    argument (`GetFrom((KSerializer *)&v92[0].m_handle.m_uiMagic, (KPacketOK
    *)&ks.m_tagsEnabled)`), and a pattern that assumes `&name` for the first
    argument silently drops those reads.
    """
    types, kinds = [], set()
    for stmt in txt.split(';'):
        if 'GetFrom' in stmt:
            m = re.search(r'GetFrom\s*\(.*?,\s*\(\s*(?:const\s+)?([A-Za-z_]\w*(?:::\w+)*)\s*\*?\s*\)', stmt)
            if m:
                types.append(m.group(1))
                kinds.add('cast')
                continue
            m = re.search(r'GetFrom\s*\(.*?,\s*&\s*(\w+)\s*\)', stmt)
            if m and m.group(1) in dt:
                types.append(dt[m.group(1)])
                kinds.add('declared-local')
        if 'KSerializer::Get' in stmt:
            m = re.search(r'KSerializer::Get\s*<\s*([^>]+)\s*>', stmt)
            if m:
                types.append(m.group(1).strip())
                kinds.add('get-template')
                continue
            m = re.search(r'KSerializer::Get\s*\(.*?,\s*\(\s*(?:const\s+)?'
                          r'([A-Za-z_]\w*(?:::\w+)*)\s*\*?\s*\)', stmt)
            if m:
                types.append(m.group(1))
                kinds.add('get-cast')
    return sorted(set(types)), sorted(kinds)


def classify(types, catalog_packet, event_name):
    """What the wire payload of this event actually is.

    `own-struct`    the event's own `KEGS_<name>` struct, as catalogued
    `aliased-struct` a *different* event's `KEGS_*` struct is read instead
    `shared-struct` a generic payload type with no event of its own
                    (`KPacketOK` = one int, `KQuestAck`, `KPacketReason`, …)
    `primitive`     a bare scalar (`float`, `int`, …) read straight off the wire
    `none`          dispatched, but nothing is read: an empty packet
    """
    if not types:
        return 'none', None
    own_name = {'K' + event_name, catalog_packet} - {None}
    keg = [t for t in types if t.startswith(('KEGS_', 'KECH_', 'KENX_', 'KELG_', 'KESG_'))]
    own = [t for t in keg if t in own_name]
    if own:
        return 'own-struct', own[0]
    if keg:
        return 'aliased-struct', keg[0]
    shared = [t for t in types
              if t.startswith('K') and not t.startswith('std::') and t not in PRIMITIVES]
    if shared:
        return 'shared-struct', shared[0]
    prims = [t for t in types if t in PRIMITIVES]
    if prims:
        return 'primitive', prims[0]
    return 'other', types[0]


def load_event_ids():
    """(id -> name, name -> id) for `enum SERVER_EVENT_ID`."""
    ids, name2id = {}, {}
    path = os.path.join(HERE, 'event_id_table.txt')
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            p = line.rstrip('\n').split('\t')
            if len(p) >= 3:
                eid, name = int(p[1], 16), p[2].strip()
                ids[eid] = name
                name2id[name] = eid
    return ids, name2id


def main():
    lines = read_lines()
    ids, name2id = load_event_ids()
    catalog = json.load(open(os.path.join(HERE, 'protocol_catalog.json'), encoding='utf-8'))
    packet_of_id = {v['event_id']: k for k, v in catalog.items() if v.get('event_id') is not None}
    funcs = functions(lines)

    # ---- locate every handler definition so delegated blocks can be followed
    handler_at = defaultdict(list)
    for va, sig, a, b in funcs:
        for m in HANDLER.finditer(sig):
            handler_at[m.group(2)].append((va, sig, a, b))

    # ---- validate dispatchers: case label and called handler must agree on id
    dispatchers = []
    for va, sig, a, b in funcs:
        body = lines[a:b]
        if sum(1 for l in body if CASE.match(l)) < 2:
            continue
        agree = disagree = 0
        for val, ln, end in case_blocks(lines, a, b):
            eid = int(val, 16) if val[:2] == '0x' else int(val)
            txt = ' '.join(x.strip() for x in lines[ln:end])
            for h in {m.group(2) for m in HANDLER.finditer(txt)}:
                hid = name2id.get(h.split('Handler_')[1])
                if hid is None:
                    continue
                if hid == eid:
                    agree += 1
                else:
                    disagree += 1
        ncase = sum(1 for l in body if CASE.match(l))
        # A block may legitimately call a *second* event's handler -- buying an
        # item and then refreshing the trade board, say -- so a disagreement is
        # not disqualifying on its own.  What matters is that at least one case
        # label is confirmed by the handler it calls.
        named_server = '::UIServerEventProc' in sig
        if not (agree >= 2 or (named_server and agree >= 1 and ncase >= 3)):
            continue
        m = re.search(r'(\w+)::(\w+?)(?:@\s*<[^>]*>)?\s*\(', sig)
        dispatchers.append(dict(va='0x' + va, cls=m.group(1) if m else '?',
                                fn=m.group(2) if m else re.sub(r'\s+', ' ', sig)[:60],
                                line=a + 1, cases=ncase,
                                agree=agree, disagree=disagree))
    dispatchers.sort(key=lambda d: -d['cases'])

    # ---- extract one record per case block of every validated dispatcher
    disp_va = {d['va']: d for d in dispatchers}
    events = {hex(e): dict(name=n, dispatch_sites=[], payload_types=[], payload_kinds=[],
                           handlers=[], guards=0, queue=[], enums=[])
              for e, n in ids.items()}
    followed = 0
    for va, sig, a, b in funcs:
        d = disp_va.get('0x' + va)
        if d is None:
            continue
        dt = decl_types(lines, a, b)
        for val, ln, end in case_blocks(lines, a, b):
            eid = int(val, 16) if val[:2] == '0x' else int(val)
            if eid not in ids:
                continue
            chunk = lines[ln:end]
            txt = ' '.join(x.strip() for x in chunk)
            rec = events[hex(eid)]
            types, kinds = reads_in(txt, dt)
            handlers = sorted({m.group(0) for m in HANDLER.finditer(txt)}
                              | {m.group(1) for m in HANDLER_BARE.finditer(txt)})
            queue = sorted({w for w in ('AddServerPacket', 'DeleteServerPacket', 'IsValidPacket')
                            if w in txt})
            enums = sorted(set(ENUMC.findall(txt)))
            if not types and handlers:
                # forwarded raw: follow into the handler body for the real read
                for hname in handlers:
                    for hva, hsig, ha, hb in handler_at.get(hname.split('::')[-1], []):
                        hdt = decl_types(lines, ha, hb, hsig)
                        ht, hk = reads_in(' '.join(x.strip() for x in lines[ha:hb]), hdt)
                        if ht:
                            types += ht
                            kinds += hk + ['handler-body']
                            followed += 1
                            break
            rec['dispatch_sites'].append(dict(disp=d['cls'] + '::' + d['fn'],
                                              disp_va=d['va'], line=ln + 1,
                                              payload_kinds=kinds))
            rec['payload_types'] = sorted(set(rec['payload_types']) | set(types))
            rec['payload_kinds'] = sorted(set(rec['payload_kinds']) | set(kinds))
            rec['handlers'] = sorted(set(rec['handlers']) | set(handlers))
            rec['guards'] += txt.count('ReadAndCheckTag')
            rec['queue'] = sorted(set(rec['queue']) | set(queue))
            rec['enums'] = sorted(set(rec['enums']) | set(enums))

    # ---- classify and cross-check against the struct catalog
    stats = Counter()
    cross = Counter()
    mismatches = []
    for eid, rec in events.items():
        name = rec['name']
        packet = packet_of_id.get(int(eid, 16))
        rec['catalog_packet'] = packet
        rec['dispatched'] = bool(rec['dispatch_sites'])
        if not rec['dispatched']:
            cls, payload = 'not-dispatched', None
        elif rec['payload_types']:
            cls, payload = classify(rec['payload_types'], packet, name)
        elif packet:
            # the struct exists but no read was found at the dispatch site or in
            # any handler reachable from it: IDA renamed the handler, or the
            # call goes through a vtable slot.  Not evidence of an empty packet.
            cls, payload = 'unread-at-dispatch', None
        else:
            # no struct, no read, and the block does something with the fact of
            # the event alone (set a flag, clear equipment, drop the queued
            # packet): the wire carries the envelope and nothing else.
            cls, payload = 'empty-packet', None
        rec['payload_class'] = cls
        rec['payload_type'] = payload
        stats[cls] += 1
        if rec['dispatched'] and packet:
            if not rec['payload_types']:
                cross['delegated-or-unread'] += 1
            elif packet in rec['payload_types']:
                cross['agree'] += 1
            elif any(t in PRIMITIVES for t in rec['payload_types']):
                cross['prefix-read'] += 1
                mismatches.append(dict(event=eid, name=name, packet=packet,
                                       types=rec['payload_types']))
            else:
                cross['aliased'] += 1
                mismatches.append(dict(event=eid, name=name, packet=packet,
                                       types=rec['payload_types']))

    out = dict(
        source='data/x2.exe.c',
        event_ids=len(ids),
        catalog_packets=len(catalog),
        catalog_packets_with_event_id=len(packet_of_id),
        dispatchers=dispatchers,
        stats=dict(stats),
        crosscheck=dict(cross),
        crosscheck_mismatch=mismatches,
        handler_follows=followed,
        events=events,
    )
    path = os.path.join(HERE, 'event_dispatch.json')
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump(out, fh, indent=1, sort_keys=False)
        fh.write('\n')

    disp = sum(1 for r in events.values() if r['dispatched'])
    print('event ids                :', len(ids))
    print('validated dispatchers    :', len(dispatchers),
          '({} case blocks)'.format(sum(d['cases'] for d in dispatchers)))
    print('events dispatched        :', disp)
    print('events not dispatched    :', len(ids) - disp)
    print('handler bodies followed  :', followed)
    print('payload classes          :', dict(stats))
    print('catalog cross-check      :', dict(cross))
    print('wrote', os.path.relpath(path, ROOT))
    return 0


if __name__ == '__main__':
    sys.exit(main())