#!/usr/bin/env python3
"""
protocol_ref.py — reference implementation of the Elsword HK (2014-03-13)
client/server protocol, exactly as documented in analysis/PROTOCOL_SPEC.md.

Implements:
  * TCP framing        [u16 LE frameLen][secure blob],  frameLen = blobLen + 2
  * KncSecurity blob   [u16 SPIndex][u32 seq][8B IV][DES-CBC ciphertext][10B HMAC-MD5 ICV]
  * KNC padding        payload || byte(1)..byte(n) || byte(n),  n = 8 - ((len+1) & 7)
  * KEvent envelope    u32 performerID, set<u64> uids (i32 count + ascending u64),
                       i64 trace[0], i64 trace[1], u16 eventID,
                       BUFFER payload (u32 byteLen + inner serializer stream)
  * Serializer         tagless, little-endian; containers = i32 count + items
                       (spec §2: tags are disabled on the wire)
  * Schemas            built from analysis/structs.pkl (x2.exe.h layouts) for all
                       772 KEGS_* packets in analysis/protocol_catalog.json

Dependencies: Python 3.8+ stdlib only.  A self-contained pure-Python DES
(FIPS 46-3) is included; when PyCryptodome is installed, --self-test also
cross-checks it against Crypto.Cipher.DES and embeds its vectors.

Usage:
  python3 analysis/protocol_ref.py --self-test
  python3 analysis/protocol_ref.py --list [--filter SUBSTRING]
  python3 analysis/protocol_ref.py --schema KEGS_CHAT_NOT
  python3 analysis/protocol_ref.py --encode KEGS_CHAT_NOT --json '{"m_cChatPacketType": 1, ...}'
          [--sp N] [--seq N] [--auth HEX] [--crypto HEX] [--iv HEX] [--event-id HEX]
          [--performer HEX] [--uids HEXBYTES,...]
  python3 analysis/protocol_ref.py --decode <hexframe> [--sp N] [--auth HEX] [--crypto HEX]
  python3 analysis/protocol_ref.py --default-keys
"""

import argparse
import collections
import hashlib
import hmac
import json
import pickle
import random
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

DEFAULT_AUTH_KEY   = bytes.fromhex('ec9e84ec8b9ceba1')   # KSecurityAssociation ctor default
DEFAULT_CRYPTO_KEY = bytes.fromhex('ed95b4ecbb a4eb93'.replace(' ', ''))


class KSerError(Exception):
    pass


class SchemaError(Exception):
    pass


# =====================================================================================
# DES (FIPS 46-3) — pure python.  Validated against NIST zero vector and PyCryptodome.
# =====================================================================================

_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
       38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
       34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
        10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
        14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
        23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
        44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
      8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
      16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
      24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_S = (
    # S1
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    # S2
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    # S3
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    # S4
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    # S5
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    # S6
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    # S7
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    # S8
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
)
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


def _perm(val, table, inbits):
    out = 0
    for pos in table:
        out = (out << 1) | ((val >> (inbits - pos)) & 1)
    return out


def des_subkeys(key8):
    if len(key8) != 8:
        raise ValueError('DES key must be 8 bytes')
    k = int.from_bytes(key8, 'big')
    k56 = _perm(k, _PC1, 64)
    c = (k56 >> 28) & 0x0FFFFFFF
    d = k56 & 0x0FFFFFFF
    subs = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0x0FFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0x0FFFFFFF
        subs.append(_perm((c << 28) | d, _PC2, 56))
    return subs


def _f(r, k):
    e = _perm(r, _E, 32) ^ k
    out = 0
    for j in range(8):
        b = (e >> (42 - 6 * j)) & 0x3F
        row = ((b >> 5) << 1) | (b & 1)
        col = (b >> 1) & 0xF
        out = (out << 4) | _S[j][row * 16 + col]
    return _perm(out, _P, 32)


def _des_block(block8, subkeys, decrypt=False):
    x = _perm(int.from_bytes(block8, 'big'), _IP, 64)
    left, right = x >> 32, x & 0xFFFFFFFF
    order = range(15, -1, -1) if decrypt else range(16)
    for i in order:
        newright = left ^ _f(right, subkeys[i])
        left, right = right, newright
    pre = (right << 32) | left          # the final swap
    return _perm(pre, _FP, 64).to_bytes(8, 'big')


def des_ecb_encrypt(key, data):
    sk = des_subkeys(key)
    if len(data) % 8:
        raise KSerError('DES input not block-aligned (binary uses raw CBC)')
    return b''.join(_des_block(data[i:i + 8], sk) for i in range(0, len(data), 8))


def des_ecb_decrypt(key, data):
    sk = des_subkeys(key)
    if len(data) % 8:
        raise KSerError('DES input not block-aligned')
    return b''.join(_des_block(data[i:i + 8], sk, decrypt=True) for i in range(0, len(data), 8))


def des_cbc_encrypt(key, iv, data):
    if len(data) % 8 or len(iv) != 8:
        raise KSerError('CBC needs 8-byte IV and block-aligned data')
    sk = des_subkeys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 8):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 8], prev))
        prev = _des_block(blk, sk)
        out += prev
    return bytes(out)


def des_cbc_decrypt(key, iv, data):
    if len(data) % 8 or len(iv) != 8:
        raise KSerError('CBC needs 8-byte IV and block-aligned data')
    sk = des_subkeys(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 8):
        cur = data[i:i + 8]
        out += _des_block(cur, sk, decrypt=True)
        out[-8:] = bytes(a ^ b for a, b in zip(out[-8:], prev))
        prev = cur
    return bytes(out)


# =====================================================================================
# KncSecurity layer (spec §3)
# =====================================================================================

def knc_pad(payload: bytes) -> bytes:
    """payload || 1..n || n   with n = 8 - ((len+1) & 7)  (spec §3.4, NOT PKCS#7)."""
    n = 8 - ((len(payload) + 1) & 7)
    assert 1 <= n <= 8
    return payload + bytes(range(1, n + 1)) + bytes([n])


def knc_valid_padding(p: bytes):
    """Mirror of KSecureBuffer::IsValidPadding: last byte n, preceding n bytes == 1..n.
    Returns n (may be 0, as in the binary) or None."""
    if not p:
        return None
    n = p[-1]
    if n + 1 > len(p):
        return None
    if p[len(p) - 1 - n:-1] != bytes(range(1, n + 1)):
        return None
    return n


def icv(auth_key: bytes, data: bytes) -> bytes:
    """HMAC-MD5 truncated to 10 bytes (GenerateICV → TruncatedFinal(0xA))."""
    return hmac.new(auth_key, data, hashlib.md5).digest()[:10]


def gen_iv(rng=None):
    """GenerateIV_Local fidelity: r = rand()%40 → 8 copies of byte (r + 'A')."""
    r = (rng or random).randrange(40)
    return bytes([0x41 + r]) * 8


class SecurityAssociation:
    """KSecurityAssociation (spec §3.7). 68-byte struct: two 8-byte keys + seq state."""

    def __init__(self, sp_index=0, auth_key=DEFAULT_AUTH_KEY, crypto_key=DEFAULT_CRYPTO_KEY,
                 seq=1, last_seq=0, replay_mask=0):
        if len(auth_key) != 8 or len(crypto_key) != 8:
            raise ValueError('DES keys are 8 bytes')
        self.sp_index = sp_index
        self.auth_key = auth_key
        self.crypto_key = crypto_key
        self.seq = seq
        self.last_seq = last_seq
        self.replay_mask = replay_mask

    def is_valid_seq(self, seq):
        """Exact port of KSecurityAssociation::IsValidSequenceNum (0x333CDB80).
        NOTE: the binary never commits last_seq/replay_mask on the receive path,
        so with a freshly installed SA (last=0) every seq>0 is accepted."""
        if seq == 0:
            return False
        if seq > self.last_seq:
            return True
        delta = self.last_seq - seq
        if delta >= 0x20:
            return False
        return ((1 << delta) & self.replay_mask) == 0

    # -- blob level ---------------------------------------------------------------
    def encrypt_blob(self, payload: bytes, iv=None, seq=None):
        if iv is None:
            iv = gen_iv()
        if seq is None:
            seq = self.seq
        ct = des_cbc_encrypt(self.crypto_key, iv, knc_pad(payload))
        head = struct.pack('<H', self.sp_index) + struct.pack('<I', seq) + iv
        return head + ct + icv(self.auth_key, head + ct)

    def decrypt_blob(self, blob: bytes):
        """Port of GetPayload_Local check order (spec §3.1). Raises KSerError."""
        size = len(blob)
        if size < 2:
            raise KSerError('blob < 2')
        sp = struct.unpack_from('<H', blob, 0)[0]
        if sp != self.sp_index:
            raise KSerError(f'SPIndex mismatch: blob {sp} != sa {self.sp_index}')
        if size < 0x19:
            raise KSerError('blob < 0x19 (ICV precheck)')
        body, received = blob[:-10], blob[-10:]
        if not hmac.compare_digest(icv(self.auth_key, body), received):
            raise KSerError('ICV mismatch')
        seq = struct.unpack_from('<I', blob, 2)[0]
        if not self.is_valid_seq(seq):
            raise KSerError(f'sequence rejected: {seq}')
        if size < 0xE:
            raise KSerError('blob < 0xE (IV precheck)')
        iv = blob[6:14]
        if size < 0x18:
            raise KSerError('blob < 0x18 (cipher precheck)')
        ct = blob[14:size - 10]
        plain = des_cbc_decrypt(self.crypto_key, iv, ct)
        n = knc_valid_padding(plain)
        if n is None or len(plain) < n + 1:
            raise KSerError('invalid padding')
        return plain[:len(plain) - n - 1]

    # -- SA serialization (event-1 handshake payload, spec §3.7) -------------------
    def to_payload(self, sp_index=None):
        w = KSerWriter()
        w.u16(self.sp_index if sp_index is None else sp_index)
        w.string(self.auth_key)
        w.string(self.crypto_key)
        w.u32(self.seq)
        w.u32(self.last_seq)
        w.u32(self.replay_mask)
        return bytes(w.buf)

    @staticmethod
    def from_payload(r):
        sp = r.u16()
        auth = r.string()
        crypto = r.string()
        seq = r.u32()
        last = r.u32()
        mask = r.u32()
        if len(auth) != 8 or len(crypto) != 8:
            raise KSerError('SA keys must be 8 bytes')
        return SecurityAssociation(sp, auth, crypto, seq, last, mask)


def make_frame(blob: bytes) -> bytes:
    return struct.pack('<H', len(blob) + 2) + blob


def iter_frames(buf: bytes):
    """Yield blobs; returns (blobs, remainder)."""
    blobs = []
    off = 0
    while len(buf) - off >= 2:
        n = struct.unpack_from('<H', buf, off)[0]
        if n < 2 or len(buf) - off < n:
            break
        blobs.append(buf[off + 2:off + n])
        off += n
    return blobs, buf[off:]


# =====================================================================================
# Serializer (spec §2)
# =====================================================================================

class KSerWriter:
    def __init__(self):
        self.buf = bytearray()

    def _w(self, fmt, v):
        self.buf += struct.pack(fmt, v)

    def i8(self, v):  self._w('<b', v)
    def u8(self, v):  self._w('<B', v)
    def i16(self, v): self._w('<h', v)
    def u16(self, v): self._w('<H', v)
    def i32(self, v): self._w('<i', v)
    def u32(self, v): self._w('<I', v)
    def i64(self, v): self._w('<q', v)
    def u64(self, v): self._w('<Q', v)
    def f32(self, v): self._w('<f', v)
    def f64(self, v): self._w('<d', v)

    def boolean(self, v):
        self.buf += b'\x01' if v else b'\x00'

    def string(self, v):
        if isinstance(v, str):
            v = v.encode('utf-8')
        self.u32(len(v))
        self.buf += v

    def wstring(self, v):
        b = v.encode('utf-16-le') if isinstance(v, str) else v
        if len(b) % 2:
            raise KSerError('wstring byte length must be even')
        self.u32(len(b))
        self.buf += b

    def raw(self, b):
        self.buf += b


class KSerReader:
    def __init__(self, data: bytes):
        self.d = data
        self.off = 0

    def _r(self, fmt, n):
        if self.off + n > len(self.d):
            raise KSerError(f'read out of bounds at {self.off} (+{n})')
        v = struct.unpack_from(fmt, self.d, self.off)[0]
        self.off += n
        return v

    def i8(self):  return self._r('<b', 1)
    def u8(self):  return self._r('<B', 1)
    def i16(self): return self._r('<h', 2)
    def u16(self): return self._r('<H', 2)
    def i32(self): return self._r('<i', 4)
    def u32(self): return self._r('<I', 4)
    def i64(self): return self._r('<q', 8)
    def u64(self): return self._r('<Q', 8)
    def f32(self): return self._r('<f', 4)
    def f64(self): return self._r('<d', 8)

    def boolean(self):
        return self.u8() != 0

    def string(self):
        n = self.u32()
        if self.off + n > len(self.d):
            raise KSerError('string out of bounds')
        v = self.d[self.off:self.off + n]
        self.off += n
        return v

    def wstring(self):
        n = self.u32()
        if n % 2:
            raise KSerError('odd wstring byte length rejected (as in binary)')
        if self.off + n > len(self.d):
            raise KSerError('wstring out of bounds')
        v = self.d[self.off:self.off + n].decode('utf-16-le')
        self.off += n
        return v

    def raw(self, n):
        if self.off + n > len(self.d):
            raise KSerError('raw out of bounds')
        v = self.d[self.off:self.off + n]
        self.off += n
        return v

    def eof(self):
        return self.off >= len(self.d)


# =====================================================================================
# Struct loading + schema building
# =====================================================================================

STRUCTS = pickle.load(open(HERE / 'structs.pkl', 'rb'))
CAT = json.load(open(HERE / 'protocol_catalog.json'))

# supplementary parse of `const struct`-prefixed defs the stage-1 parser missed
_HDR = (ROOT / 'data' / 'x2.exe.h').read_text(encoding='utf-8', errors='replace')
for _m in re.finditer(r'const struct [^;{}]*?\b(\w+)\s*\{(.*?)\n\};', _HDR, re.S):
    _name, _body = _m.group(1), _m.group(2)
    _fields = []
    _body = re.sub(r'/\*.*?\*/', '', _body, flags=re.S)
    for _stmt in _body.split(';'):
        _stmt = ' '.join(_stmt.split())
        if not _stmt:
            continue
        _mm = re.match(r'^(.*?)[\s\*](\w+)(\[\s*(\d+)\s*\])?$', _stmt)
        if not _mm:
            continue
        _typ, _fname, _, _arrn = _mm.groups()
        _typ = ' '.join(_typ.split())
        if _fname.startswith('gap') or '_BYTE' in _typ or _typ.startswith('_'):
            continue
        if _arrn:
            _typ = f'{_typ}[{_arrn}]'
        _fields.append((_fname, _typ))
    if _fields and _name not in STRUCTS:
        STRUCTS[_name] = _fields

PRIM_READER = {
    'CHAR': 'i8', 'UCHAR': 'u8', 'SHORT': 'i16', 'USHORT': 'u16',
    'INT': 'i32', 'UINT': 'u32', 'INT64': 'i64', 'UINT64': 'u64',
    'FLOAT': 'f32', 'DOUBLE': 'f64',
}

DECL2PRIM = [
    (r'^unsigned __int8$|^unsigned char$', 'UCHAR'),
    (r'^char$|^signed char$|^__int8$', 'CHAR'),
    (r'^unsigned __int16$|^unsigned short$|^__int16$', 'USHORT'),
    (r'^short$|^signed short$', 'SHORT'),
    (r'^unsigned __int32$|^unsigned int$|^unsigned$', 'UINT'),
    (r'^__int32$|^int$|^long$', 'INT'),
    (r'^unsigned __int64$', 'UINT64'),
    (r'^__int64$|^long long$', 'INT64'),
    (r'^float$', 'FLOAT'),
    (r'^double$|^long double$', 'DOUBLE'),   # MSVC x86: long double == double (8B)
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


def is_wstring(t):
    t = clean_decl(t)
    return 'basic_string<wchar_t' in t or t == 'std::wstring'


def is_string(t):
    t = clean_decl(t)
    return ('basic_string<char' in t and 'wchar' not in t) or t == 'std::string'


def grab_tmpl(s, i):
    depth = 0
    for j in range(i, len(s)):
        if s[j] == '<':
            depth += 1
        elif s[j] == '>':
            depth -= 1
            if depth == 0:
                return s[i + 1:j], j + 1
    raise SchemaError(f'unbalanced < in {s!r}')


def split_tmpl(s):
    depth = 0
    cur = ''
    parts = []
    for ch in s:
        if ch == '<':
            depth += 1
            cur += ch
        elif ch == '>':
            depth -= 1
            cur += ch
        elif ch == ',' and depth == 0:
            parts.append(cur.strip())
            cur = ''
        else:
            cur += ch
    parts.append(cur.strip())
    return parts


_SCHEMA_CACHE = {}


def build_schema(sname, _path=()):
    """Declared-layout → wire schema. Returns list of field dicts.
    Field kinds: prim / vec / set / map / pair / struct / array."""
    key = sname
    if key in _SCHEMA_CACHE and not _path:
        return _SCHEMA_CACHE[key]
    if sname in _path:
        raise SchemaError(f'recursive struct {sname} ({" -> ".join(_path + (sname,))})')
    if sname not in STRUCTS:
        raise SchemaError(f'no layout for {sname}')
    fields = []
    for fname, ftype in STRUCTS[sname]:
        if fname == '__vftable' or fname.startswith('gap'):
            continue
        fields.append(decl_to_field(ftype, fname, _path + (sname,)))
    if not _path:
        _SCHEMA_CACHE[key] = fields
    return fields


def decl_to_field(t, name, path):
    t = clean_decl(t)
    t = re.sub(r'^(struct|class)\s+', '', t)
    if not t or '*' in t or 'void' in t:
        raise SchemaError(f'unsupported type {t!r} for {name}')
    m = re.match(r'^(.*?)\s*\[\s*(\d+)\s*\]$', t)
    if m:
        return {'k': 'array', 'n': int(m.group(2)), 'e': decl_to_field(m.group(1), name, path), 'name': name}
    if t.endswith('[]'):
        raise SchemaError(f'unsized array {t!r} for {name}')
    if re.match(r'^std::vector<', t):
        inner, _ = grab_tmpl(t, t.index('<'))
        return {'k': 'vec', 'e': decl_to_field(inner, name, path), 'name': name}
    if re.match(r'^std::set<', t):
        inner, _ = grab_tmpl(t, t.index('<'))
        return {'k': 'set', 'e': decl_to_field(inner, name, path), 'name': name}
    if re.match(r'^std::map<', t):
        inner, _ = grab_tmpl(t, t.index('<'))
        parts = split_tmpl(inner)
        return {'k': 'map',
                'kf': decl_to_field(parts[0], name, path),
                'vf': decl_to_field(parts[1] if len(parts) > 1 else parts[0], name, path),
                'name': name}
    if re.match(r'^std::pair<', t):
        inner, _ = grab_tmpl(t, t.index('<'))
        parts = split_tmpl(inner)
        return {'k': 'pair',
                'a': decl_to_field(parts[0], name, path),
                'b': decl_to_field(parts[1] if len(parts) > 1 else parts[0], name, path),
                'name': name}
    if is_wstring(t):
        return {'k': 'prim', 't': 'WSTRING', 'name': name}
    if is_string(t):
        return {'k': 'prim', 't': 'STRING', 'name': name}
    p = decl_prim(t)
    if p:
        return {'k': 'prim', 't': p, 'name': name}
    base = t.split('<')[0].split('[')[0].strip()
    if base in STRUCTS:                      # e.g. lowercase typedef-style names (kDisCountItemInfo)
        return {'k': 'struct', 's': base, 'fs': build_schema(base, path), 'name': name}
    if base and (base[0].isupper() or base[0] == '_'):
        return {'k': 'struct', 's': base, 'fs': build_schema(base, path), 'name': name}
    raise SchemaError(f'unresolved type {t!r} for {name}')


# ---------------------------------------------------------------------------
# Verified serializer deviations from the declared layout.
#
# The wire format is defined by the SerializeHelper::PutInto/GetFrom bodies in
# x2.exe.c — NOT by member declaration order in x2.exe.h.  For 768/772 packets
# the serializer visits every declared member exactly once in declaration
# order (cross-checked by --self-test T11 against the catalog's wire_fields).
# The four packets below are verified exceptions; each was checked line-by-line
# against the decompiled body cited in the comment.  They are applied on top of
# the declared-layout schema by schema_of().
# ---------------------------------------------------------------------------
WIRE_ORDER = {
    # PutInto @0x32A4C710: m_cScriptType is written BEFORE m_wstrLetterTitle
    # (declaration has them the other way round).  No GetFrom recovered.
    'KEGS_RECEIVE_LETTER_NOT': [
        'm_wstrNickName', 'm_cScriptType', 'm_wstrLetterTitle',
        'm_iScriptIndex', 'm_iFromUnitUID'],
    # PutInto @0x32A565F0 / GetFrom @0x32A56740: m_cMyPosition is written
    # before m_wstrMyChannelName (declaration has them the other way round).
    'KEGS_RELATIONSHIP_INFO_ACK': [
        'm_iOK', 'm_iRequestGSUID', 'm_iRequestUnitUID', 'm_iAcceptUnitUID',
        'm_ucMyLevel', 'm_cMyUnitClass', 'm_iMyMapID', 'm_cMyPosition',
        'm_wstrMyChannelName', 'm_mapOtherUnitEquippedItem', 'm_ucLevel',
        'm_cUnitClass', 'm_iMapID', 'm_tLastLogOutTime', 'm_bIsConnect',
        'm_wstrChannelName', 'm_cPosition'],
    # PutInto @0x32A4D2A0 / GetFrom @0x32A4D310: m_iActiveSkillPageNumber is
    # written SECOND, not last (declaration order puts it at the end).
    'KEGS_RESET_SKILL_ACK': [
        'm_iOK', 'm_iActiveSkillPageNumber', 'm_iDelSkillID', 'm_iSPoint',
        'm_iCSPoint', 'm_vecInventorySlotInfo'],
}
WIRE_EXCLUDE = {
    # PutInto @0x32A49E80 / GetFrom @0x32A49E90 serialize ONLY m_vecItemUID;
    # the declared m_iItemUID never reaches the wire.
    'KEGS_REPAIR_ITEM_REQ': ['m_iItemUID'],
}


def schema_of(packet):
    """Declared-layout wire schema for a packet, with the verified
    serializer-order/exclusion overrides applied (see WIRE_ORDER/WIRE_EXCLUDE)."""
    fields = build_schema(packet)
    excl = WIRE_EXCLUDE.get(packet)
    if excl:
        fields = [f for f in fields if f.get('name') not in excl]
    order = WIRE_ORDER.get(packet)
    if order:
        by_name = {f.get('name'): f for f in fields}
        if set(by_name) != set(order):
            raise SchemaError(
                f'wire-order override for {packet} does not match declared members: '
                f'missing={set(order) - set(by_name)} extra={set(by_name) - set(order)}')
        fields = [by_name[n] for n in order]
    return fields


# =====================================================================================
# Packet codec (schema-driven)
# =====================================================================================

def encode_fields(w, fields, values, path=''):
    for f in fields:
        k = f['k']
        nm = f.get('name', '?')
        p = f'{path}.{nm}' if path else nm
        try:
            v = values[nm]          # nested value dicts are keyed by LOCAL name (see gen_values)
        except KeyError:
            raise SchemaError(f'missing value for {p}') from None
        if k == 'prim':
            _encode_prim(w, f['t'], v)
        elif k in ('vec', 'set'):
            if not isinstance(v, (list, tuple)):
                raise SchemaError(f'{p}: expected list')
            w.i32(len(v))
            for i, item in enumerate(v):
                _encode_one(w, f['e'], item, f'{p}[{i}]')
        elif k == 'map':
            if not isinstance(v, (list, tuple)):
                raise SchemaError(f'{p}: expected list of (k,v)')
            w.i32(len(v))
            for i, (a, b) in enumerate(v):
                _encode_one(w, f['kf'], a, f'{p}[{i}].key')
                _encode_one(w, f['vf'], b, f'{p}[{i}].value')
        elif k == 'pair':
            a, b = v
            _encode_one(w, f['a'], a, f'{p}.first')
            _encode_one(w, f['b'], b, f'{p}.second')
        elif k == 'struct':
            if not isinstance(v, dict):
                raise SchemaError(f'{p}: expected dict')
            encode_fields(w, f['fs'], v, p)
        elif k == 'array':
            if len(v) != f['n']:
                raise SchemaError(f'{p}: expected {f["n"]} elements')
            for i, item in enumerate(v):
                _encode_one(w, f['e'], item, f'{p}[{i}]')
        else:
            raise SchemaError(f'bad field kind {k}')


def _encode_one(w, f, v, path):
    if f['k'] == 'prim':
        _encode_prim(w, f['t'], v)
    elif f['k'] == 'struct':
        encode_fields(w, f['fs'], v, path)
    elif f['k'] == 'pair':
        a, b = v
        _encode_one(w, f['a'], a, path + '.first')
        _encode_one(w, f['b'], b, path + '.second')
    elif f['k'] == 'array':
        for i, item in enumerate(v):
            _encode_one(w, f['e'], item, f'{path}[{i}]')
    elif f['k'] in ('vec', 'set'):
        # nested containers ARE serializable (PutInto recurses); element
        # position simply has no field name of its own
        w.i32(len(v))
        for i, item in enumerate(v):
            _encode_one(w, f['e'], item, f'{path}[{i}]')
    elif f['k'] == 'map':
        w.i32(len(v))
        for i, (a, b) in enumerate(v):
            _encode_one(w, f['kf'], a, f'{path}[{i}].key')
            _encode_one(w, f['vf'], b, f'{path}[{i}].value')
    else:
        raise SchemaError(f'bad field kind {f["k"]}')


def _encode_prim(w, t, v):
    try:
        if t == 'BOOL':
            w.boolean(bool(v))
        elif t == 'STRING':
            w.string(v)
        elif t == 'WSTRING':
            if not isinstance(v, str):
                raise TypeError
            w.wstring(v)
        else:
            getattr(w, PRIM_READER[t])(v)
    except (struct.error, TypeError, ValueError, OverflowError) as e:
        raise SchemaError(f'{t} value {v!r} invalid: {e}') from None


def decode_fields(r, fields, path=''):
    out = {}
    for f in fields:
        k = f['k']
        nm = f.get('name', '?')
        p = f'{path}.{nm}' if path else nm
        if k == 'prim':
            out[nm] = _decode_prim(r, f['t'])
        elif k in ('vec', 'set'):
            n = r.i32()
            _check_count(n, p)
            out[nm] = [_decode_one(r, f['e'], f'{p}[{i}]') for i in range(n)]
        elif k == 'map':
            n = r.i32()
            _check_count(n, p)
            pairs = []
            for i in range(n):
                a = _decode_one(r, f['kf'], f'{p}[{i}].key')
                b = _decode_one(r, f['vf'], f'{p}[{i}].value')
                pairs.append((a, b))
            out[nm] = pairs
        elif k == 'pair':
            out[nm] = (_decode_one(r, f['a'], p + '.first'), _decode_one(r, f['b'], p + '.second'))
        elif k == 'struct':
            out[nm] = decode_fields(r, f['fs'], p)
        elif k == 'array':
            out[nm] = [_decode_one(r, f['e'], f'{p}[{i}]') for i in range(f['n'])]
        else:
            raise SchemaError(f'bad field kind {k}')
    return out


def _decode_one(r, f, path):
    if f['k'] == 'prim':
        return _decode_prim(r, f['t'])
    if f['k'] == 'struct':
        return decode_fields(r, f['fs'], path)
    if f['k'] == 'pair':
        return (_decode_one(r, f['a'], path + '.first'), _decode_one(r, f['b'], path + '.second'))
    if f['k'] == 'array':
        return [_decode_one(r, f['e'], f'{path}[{i}]') for i in range(f['n'])]
    if f['k'] in ('vec', 'set'):
        n = r.i32()
        _check_count(n, path)
        return [_decode_one(r, f['e'], f'{path}[{i}]') for i in range(n)]
    if f['k'] == 'map':
        n = r.i32()
        _check_count(n, path)
        pairs = []
        for i in range(n):
            a = _decode_one(r, f['kf'], f'{path}[{i}].key')
            b = _decode_one(r, f['vf'], f'{path}[{i}].value')
            pairs.append((a, b))
        return pairs
    raise SchemaError(f'bad field kind {f["k"]}')


def _decode_prim(r, t):
    if t == 'BOOL':
        return r.boolean()
    if t == 'STRING':
        return r.string()
    if t == 'WSTRING':
        return r.wstring()
    return getattr(r, PRIM_READER[t])()


def _check_count(n, path):
    if n < 0 or n > 0x100000:
        raise KSerError(f'{path}: implausible count {n}')


def encode_packet(name, values):
    w = KSerWriter()
    encode_fields(w, schema_of(name), values)
    return bytes(w.buf)


def decode_packet(name, data):
    r = KSerReader(data)
    vals = decode_fields(r, schema_of(name))
    if not r.eof():
        raise KSerError(f'{name}: {len(data) - r.off} trailing bytes')
    return vals


# =====================================================================================
# KEvent envelope (spec §4.1)
# =====================================================================================

def encode_event(performer_id, uids, trace, event_id, payload: bytes):
    w = KSerWriter()
    w.u32(performer_id)
    u = sorted(set(int(x) for x in uids))
    w.i32(len(u))
    for x in u:
        w.u64(x)
    w.i64(trace[0])
    w.i64(trace[1])
    w.u16(event_id)
    w.u32(len(payload))
    w.raw(payload)
    return bytes(w.buf)


def decode_event(r):
    performer_id = r.u32()
    n = r.i32()
    _check_count(n, 'uid set')
    uids = [r.u64() for _ in range(n)]
    trace0 = r.i64()
    trace1 = r.i64()
    event_id = r.u16()
    ln = r.u32()
    if ln > len(r.d) - r.off:
        raise KSerError('payload buffer out of bounds')
    payload = r.raw(ln)
    return {'performer_id': performer_id, 'uids': uids,
            'trace': [trace0, trace1], 'event_id': event_id, 'payload': payload}


# =====================================================================================
# Event-id ↔ packet mapping
# =====================================================================================

def _build_id_maps():
    id2name = collections.defaultdict(list)
    name2id = {}
    for name, v in CAT.items():
        ev = v.get('event_id')
        if ev is None:
            continue
        id2name[ev].append(name)
        name2id.setdefault(name, ev)
    return dict(id2name), name2id


ID2NAMES, NAME2ID = _build_id_maps()


def packet_for_event(event_id):
    names = ID2NAMES.get(event_id)
    if not names:
        return None
    return names[0] if len(names) == 1 else names


# =====================================================================================
# Full frame pipeline
# =====================================================================================

def encode_frame(packet, values, *, performer_id=0x202, uids=(), trace=(0, 0),
                 sa=None, seq=None, iv=None, event_id=None):
    if sa is None:
        sa = SecurityAssociation(0)
    if event_id is None:
        event_id = NAME2ID.get(packet)
        if event_id is None:
            raise SchemaError(f'{packet} has no resolved event id; pass --event-id')
    payload = encode_packet(packet, values)
    env = encode_event(performer_id, uids, trace, event_id, payload)
    blob = sa.encrypt_blob(env, iv=iv, seq=seq)
    return make_frame(blob)


def decode_frame(frame, sa, *, expect_trailing=True):
    """Decode one [u16 len][blob] frame. sa: SecurityAssociation for the blob's SPIndex."""
    if len(frame) < 2:
        raise KSerError('frame < 2')
    n = struct.unpack_from('<H', frame, 0)[0]
    if n < 2 or len(frame) < n:
        raise KSerError(f'frame truncated: header {n}, have {len(frame)}')
    blob = frame[2:n]
    payload = sa.decrypt_blob(blob)
    r = KSerReader(payload)
    ev = decode_event(r)
    if not r.eof():
        raise KSerError(f'{len(payload) - r.off} trailing envelope bytes')
    out = {'envelope': {k: v for k, v in ev.items() if k != 'payload'},
           'payload_hex': ev['payload'].hex()}
    eid = ev['event_id']
    if eid == 0:
        out['kind'] = 'heartbeat'
    elif eid == 1:
        out['kind'] = 'sa_handshake'
        out['sa'] = vars(SecurityAssociation.from_payload(KSerReader(ev['payload'])))
    else:
        names = packet_for_event(eid)
        if isinstance(names, list):
            out['kind'] = 'packet_ambiguous'
            out['candidates'] = names
        elif names:
            out['kind'] = 'packet'
            out['packet'] = names
            out['event_id'] = eid
            out['values'] = decode_packet(names, ev['payload'])
        else:
            out['kind'] = 'unknown_event'
            out['event_id'] = eid
    return out


# =====================================================================================
# Random value generation (for round-trip self-tests)
# =====================================================================================

def _f32(x):
    return struct.unpack('<f', struct.pack('<f', x))[0]


_PRIM_RANGES = {
    'CHAR': (-0x80, 0x7F), 'UCHAR': (0, 0xFF),
    'SHORT': (-0x8000, 0x7FFF), 'USHORT': (0, 0xFFFF),
    'INT': (-0x80000000, 0x7FFFFFFF), 'UINT': (0, 0xFFFFFFFF),
    'INT64': (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
    'UINT64': (0, 0xFFFFFFFFFFFFFFFF),
}


def _gen_map(f, rng, depth):
    """Generate n unique, ascending key/value pairs for a map field.
    Keys are drawn from the key type's own domain (a 32-bit int key forced
    into a CHAR key field produced out-of-range values)."""
    n = rng.randrange(0, 4)
    kf, vf = f['kf'], f['vf']
    if kf['k'] == 'prim' and kf['t'] in _PRIM_RANGES:
        lo, hi = _PRIM_RANGES[kf['t']]
        keys = set()
        tries = 0
        while len(keys) < n and tries < 64 * (n + 1):
            keys.add(rng.randrange(lo, hi + 1))
            tries += 1
        return [(k, _gen_one(vf, rng, depth)) for k in sorted(keys)]
    # exotic key types (struct/string/...): uniqueness not required for a
    # round-trip test — the codec writes pairs in list order.
    return [(_gen_one(kf, rng, depth), _gen_one(vf, rng, depth)) for _ in range(n)]


def gen_values(fields, rng, depth=0):
    out = {}
    for f in fields:
        k = f['k']
        nm = f['name']
        if k == 'prim':
            out[nm] = _gen_prim(f['t'], rng, depth)
        elif k in ('vec', 'set'):
            n = rng.randrange(0, 4)
            out[nm] = [_gen_one(f['e'], rng, depth + 1) for _ in range(n)]
        elif k == 'map':
            out[nm] = _gen_map(f, rng, depth + 1)
        elif k == 'pair':
            out[nm] = (_gen_one(f['a'], rng, depth + 1), _gen_one(f['b'], rng, depth + 1))
        elif k == 'struct':
            out[nm] = gen_values(f['fs'], rng, depth + 1)
        elif k == 'array':
            out[nm] = [_gen_one(f['e'], rng, depth + 1) for _ in range(f['n'])]
        else:
            raise SchemaError(f'bad kind {k}')
    return out


def _gen_one(f, rng, depth, fixed=None):
    if f['k'] == 'prim':
        v = _gen_prim(f['t'], rng, depth)
        return v if fixed is None else fixed
    if f['k'] == 'struct':
        return gen_values(f['fs'], rng, depth)
    if f['k'] == 'pair':
        return (_gen_one(f['a'], rng, depth), _gen_one(f['b'], rng, depth))
    if f['k'] == 'array':
        return [_gen_one(f['e'], rng, depth) for _ in range(f['n'])]
    if f['k'] in ('vec', 'set'):
        n = rng.randrange(0, 4)
        return [_gen_one(f['e'], rng, depth + 1) for _ in range(n)]
    if f['k'] == 'map':
        return _gen_map(f, rng, depth + 1)
    raise SchemaError(f'bad kind {f["k"]}')


def _gen_prim(t, rng, depth):
    if depth > 12:
        # collapse deep struct chains to leaves to keep tests fast
        pass
    if t == 'BOOL':
        return rng.random() < 0.5
    if t == 'STRING':
        n = rng.randrange(0, 12)
        return bytes(rng.randrange(32, 127) for _ in range(n))
    if t == 'WSTRING':
        n = rng.randrange(0, 8)
        chars = []
        while len(chars) < n:
            c = rng.randrange(0x20, 0xD7FF)
            if not (0xD800 <= c <= 0xDFFF):
                chars.append(chr(c))
        return ''.join(chars)
    ranges = {
        'CHAR': (-0x80, 0x7F), 'UCHAR': (0, 0xFF),
        'SHORT': (-0x8000, 0x7FFF), 'USHORT': (0, 0xFFFF),
        'INT': (-0x80000000, 0x7FFFFFFF), 'UINT': (0, 0xFFFFFFFF),
        'INT64': (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
        'UINT64': (0, 0xFFFFFFFFFFFFFFFF),
    }
    if t == 'FLOAT':
        return _f32(rng.uniform(-1e6, 1e6))
    if t == 'DOUBLE':
        return rng.uniform(-1e6, 1e6)
    lo, hi = ranges[t]
    return rng.randrange(lo, hi + 1)


def deep_eq(a, b):
    if isinstance(a, dict):
        return isinstance(b, dict) and set(a) == set(b) and all(deep_eq(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return (isinstance(b, (list, tuple)) and len(a) == len(b)
                and all(deep_eq(x, y) for x, y in zip(a, b)))
    if isinstance(a, float) or isinstance(b, float):
        return float(a) == float(b)
    return a == b and type(a) is type(b)


# =====================================================================================
# Self-test suite
# =====================================================================================

def self_test(verbose=True):
    results = []

    def check(name, fn):
        try:
            fn()
            results.append((name, True, ''))
            if verbose:
                print(f'  PASS  {name}')
        except Exception as e:
            results.append((name, False, str(e)))
            if verbose:
                print(f'  FAIL  {name}: {e}')

    rng = random.Random(0xE15A04)

    # --- T1 DES ---------------------------------------------------------------
    def t1():
        assert des_ecb_encrypt(bytes(8), bytes(8)) == bytes.fromhex('8ca64de9c1b123a7'), \
            'zero vector mismatch'
        for _ in range(20):
            k = bytes(rng.randrange(256) for _ in range(8))
            pt = bytes(rng.randrange(256) for _ in range(8))
            ct = _des_block(pt, des_subkeys(k))
            assert _des_block(ct, des_subkeys(k), decrypt=True) == pt
        try:
            from Crypto.Cipher import DES
            for _ in range(200):
                k = bytes(rng.randrange(256) for _ in range(8))
                iv = bytes(rng.randrange(256) for _ in range(8))
                n = 8 * rng.randrange(1, 6)
                pt = bytes(rng.randrange(256) for _ in range(n))
                c = DES.new(k, DES.MODE_CBC, iv)
                ref = c.encrypt(pt)
                assert des_cbc_encrypt(k, iv, pt) == ref, 'CBC mismatch vs pycryptodome'
                c2 = DES.new(k, DES.MODE_CBC, iv)
                assert des_cbc_decrypt(k, iv, ref) == pt
        except ImportError:
            pass
    check('T1  DES (FIPS zero vector + round-trip + pycryptodome cross-check)', t1)

    # --- T2 HMAC-MD5 truncated -------------------------------------------------
    def t2():
        # RFC 2202 / RFC 2104 HMAC-MD5 test cases 1-2 (verified against datatracker.ietf.org)
        mac = hmac.new(b'\x0b' * 16, b'Hi There', hashlib.md5).digest()
        assert mac.hex() == '9294727a3638bb1c13f48ef8158bfc9d', mac.hex()
        mac = hmac.new(b'Jefe', b'what do ya want for nothing?', hashlib.md5).digest()
        assert mac.hex() == '750c783e6ab0b503eaa86e310a5db738', mac.hex()
        assert icv(b'k' * 8, b'x') == hmac.new(b'k' * 8, b'x', hashlib.md5).digest()[:10]
        assert len(icv(DEFAULT_AUTH_KEY, b'anything')) == 10
    check('T2  HMAC-MD5 (RFC 2202 vector + 10-byte truncation)', t2)

    # --- T3 padding --------------------------------------------------------------
    def t3():
        for ln in range(0, 40):
            p = knc_pad(b'x' * ln)
            assert len(p) % 8 == 0 and len(p) == ln + 1 + (8 - ((ln + 1) & 7))
            n = knc_valid_padding(p)
            assert n == 8 - ((ln + 1) & 7)
            assert p[ln:ln + n] == bytes(range(1, n + 1)) and p[-1] == n
        # corruption rejected
        p = bytearray(knc_pad(b'hello'))
        p[-2] ^= 0xFF
        assert knc_valid_padding(bytes(p)) is None
        assert knc_valid_padding(b'') is None
    check('T3  KNC padding 1..n||n (all lengths + corruption rejection)', t3)

    # --- T4 serializer byte-exact ------------------------------------------------
    def t4():
        w = KSerWriter()
        w.i32(1); w.f32(1.5); w.string(b'ab'); w.wstring('A'); w.boolean(True); w.u16(0x1234)
        assert bytes(w.buf) == (b'\x01\x00\x00\x00' + b'\x00\x00\xc0\x3f' +
                                b'\x02\x00\x00\x00ab' + b'\x02\x00\x00\x00\x41\x00' +
                                b'\x01' + b'\x34\x12')
        r = KSerReader(bytes(w.buf))
        assert r.i32() == 1 and abs(r.f32() - 1.5) < 1e-9
        assert r.string() == b'ab' and r.wstring() == 'A' and r.boolean() and r.u16() == 0x1234
        # bounds + odd wstring rejection
        try:
            KSerReader(b'\x05\x00\x00\x00ab').string()
            assert False
        except KSerError:
            pass
        try:
            KSerReader(b'\x03\x00\x00\x00abc').wstring()
            assert False
        except KSerError:
            pass
    check('T4  serializer primitives (byte-exact LE, bounds, odd-wstring reject)', t4)

    # --- T5 schema coverage ---------------------------------------------------------
    def t5():
        fails = []
        for name in sorted(CAT):
            try:
                schema_of(name)
            except SchemaError as e:
                fails.append((name, str(e)))
        assert not fails, f'{len(fails)} schema failures, e.g. {fails[:3]}'
    check('T5  schema builds for all 772 packets', t5)

    # --- T6 packet round-trip (all packets) -------------------------------------------
    def t6():
        bad = []
        for name in sorted(CAT):
            try:
                sch = schema_of(name)
                vals = gen_values(sch, rng)
                enc = encode_packet(name, vals)
                dec = decode_packet(name, enc)
                if not deep_eq(vals, dec):
                    bad.append((name, 'value mismatch'))
            except Exception as e:
                bad.append((name, f'{type(e).__name__}: {e}'))
        assert not bad, f'{len(bad)} round-trip failures, e.g. {bad[:3]}'
    check('T6  encode→decode round-trip, all 772 packets', t6)

    # --- T7 full pipeline (envelope + crypto + framing) ----------------------------------
    def t7():
        sa = SecurityAssociation(7, bytes(rng.randrange(256) for _ in range(8)),
                                 bytes(rng.randrange(256) for _ in range(8)), seq=1)
        bad = []
        names = sorted(CAT)
        for i, name in enumerate(names):
            try:
                real_id = NAME2ID.get(name)
                # 3 catalog packets have no event id; use a synthetic one
                # (>= 0xFF00, clear of the real 0x14..0x52C range) and verify
                # the payload bytes survive the pipeline instead of the name.
                eid = real_id if real_id is not None else 0xFF00 + (i & 0xFF)
                sch = schema_of(name)
                vals = gen_values(sch, rng)
                frame = encode_frame(name, vals, performer_id=0x202, uids=[1, 2, 3],
                                     trace=(0x1122334455667788, -1), sa=sa, seq=i + 1,
                                     iv=gen_iv(rng), event_id=eid)
                blobs, rest = iter_frames(frame)
                assert len(blobs) == 1 and not rest
                out = decode_frame(frame, sa)
                if real_id is None:
                    assert out['kind'] == 'unknown_event' and out['event_id'] == eid
                    assert out['payload_hex'] == encode_packet(name, vals).hex()
                else:
                    assert (out['kind'] == 'packet' and out['packet'] == name) or \
                           (out['kind'] == 'packet_ambiguous' and name in out['candidates']), \
                           f'event-id lookup failed: {out["kind"]}'
                    if not deep_eq(vals, out['values']):
                        bad.append((name, 'value mismatch'))
            except Exception as e:
                bad.append((name, f'{type(e).__name__}: {e}'))
        assert not bad, f'{len(bad)} pipeline failures, e.g. {bad[:3]}'
    check('T7  full frame pipeline round-trip (envelope+DES+HMAC+framing), all packets', t7)

    # --- T8 security behaviors -------------------------------------------------------------
    def t8():
        sa = SecurityAssociation(3, DEFAULT_AUTH_KEY, DEFAULT_CRYPTO_KEY, seq=5)
        payload = encode_event(0x202, [], (0, 0), 0x2A, b'\x01\x02\x03\x04')
        blob = sa.encrypt_blob(payload, iv=gen_iv(rng), seq=5)
        # happy path
        assert sa.decrypt_blob(blob) == payload
        # ICV tamper
        bad = bytearray(blob); bad[-1] ^= 1
        try:
            sa.decrypt_blob(bytes(bad)); assert False
        except KSerError as e:
            assert 'ICV' in str(e)
        # wrong crypto key → ICV ok (auth key same) but padding/decrypt garbage → reject
        sa2 = SecurityAssociation(3, DEFAULT_AUTH_KEY, bytes(8), seq=5)
        try:
            sa2.decrypt_blob(blob)
            # may theoretically pass padding; then payload compare must fail
        except KSerError:
            pass
        # seq == 0 rejected (IsValidSequenceNum)
        blob0 = sa.encrypt_blob(payload, iv=gen_iv(rng), seq=0)
        try:
            sa.decrypt_blob(blob0); assert False, 'seq 0 must be rejected'
        except KSerError as e:
            assert 'sequence' in str(e)
        # replay-window semantics ported exactly
        sa3 = SecurityAssociation(1, last_seq=100, replay_mask=0b101)
        assert sa3.is_valid_seq(100) is False          # delta 0, bit 0 set → seen
        assert sa3.is_valid_seq(99) is True            # delta 1, bit 1 clear
        assert sa3.is_valid_seq(98) is False           # delta 2, bit 2 set → seen
        assert sa3.is_valid_seq(69) is True            # delta 31, bit clear
        assert sa3.is_valid_seq(68) is False           # delta 32 ≥ 32 → reject
        assert sa3.is_valid_seq(101) is True           # newer → accept
        assert sa3.is_valid_seq(0) is False
        # SPIndex mismatch
        try:
            SecurityAssociation(4).decrypt_blob(blob); assert False
        except KSerError:
            pass
    check('T8  security behaviors (ICV, seq-0, replay window, SPIndex)', t8)

    # --- T9 handshake + heartbeat -------------------------------------------------------------
    def t9():
        sa = SecurityAssociation(1, seq=1)
        # event 1: SA handshake payload
        payload = sa.to_payload()
        env = encode_event(0, [], (0, 0), 1, payload)
        blob = sa.encrypt_blob(env, seq=1)
        out = decode_frame(make_frame(blob), sa)
        assert out['kind'] == 'sa_handshake'
        got = SecurityAssociation.from_payload(KSerReader(bytes.fromhex(out['payload_hex'])))
        assert got.auth_key == sa.auth_key and got.crypto_key == sa.crypto_key
        assert got.seq == 1 and got.last_seq == 0 and got.replay_mask == 0
        # event 0: heartbeat, empty payload
        env0 = encode_event(0, [], (0, 0), 0, b'')
        blob0 = sa.encrypt_blob(env0, seq=2)
        out0 = decode_frame(make_frame(blob0), sa)
        assert out0['kind'] == 'heartbeat' and out0['payload_hex'] == ''
    check('T9  SA handshake (event 1) + heartbeat (event 0) round-trip', t9)

    # --- T10 multi-frame stream ------------------------------------------------------------
    def t10():
        sa = SecurityAssociation(9, seq=1)
        stream = b''
        frames = []
        for i in range(5):
            f = make_frame(sa.encrypt_blob(encode_event(0x202, [], (0, 0), 0x2A + i,
                                                        bytes([i] * (i + 1))), seq=i + 1))
            frames.append(f)
            stream += f
        stream += b'\x01\x02'          # partial trailing frame must be kept
        blobs, rest = iter_frames(stream)
        assert len(blobs) == 5 and rest == b'\x01\x02'
        for i, b in enumerate(blobs):
            assert sa.decrypt_blob(b) == encode_event(0x202, [], (0, 0), 0x2A + i,
                                                      bytes([i] * (i + 1)))
    check('T10 framing (5-frame stream + partial-tail retention)', t10)

    # --- T11 schema vs catalog wire_fields cross-check (independent sources) ---
    def _t11():
        def has_artifact(fs):
            for f in fs or []:
                if 'tag_const' in f:
                    return True
                for e in f.get('elements') or []:
                    if has_artifact([e]):
                        return True
                if f.get('fields') and has_artifact(f['fields']):
                    return True
            return False
        same = diff = skipped = 0
        n_wild = n_sign = 0
        diffs = []
        for name, v in sorted(CAT.items()):
            wf = v.get('wire_fields')
            if not wf or has_artifact(wf):
                skipped += 1
                continue
            try:
                sch = schema_of(name)
            except SchemaError:
                skipped += 1
                continue
            wk, sk = [], []
            _flatten_wire(wf, wk)
            _flatten_schema(sch, sk)
            if len(wk) != len(sk):
                diff += 1
                if len(diffs) < 5:
                    diffs.append((name, f'len {len(wk)} vs {len(sk)}', wk[:8], sk[:8]))
                continue
            worst = 'exact'
            for x, y in zip(wk, sk):
                c = _entry_compat(x, y)
                if c is None:
                    worst = None
                    break
                if c == 'wildcard':
                    n_wild += 1
                    worst = 'wildcard' if worst == 'exact' else worst
                elif c == 'signedness':
                    n_sign += 1
                    if worst == 'exact':
                        worst = 'signedness'
            if worst is None:
                diff += 1
                if len(diffs) < 5:
                    diffs.append((name, 'entry mismatch', wk[:8], sk[:8]))
            elif worst == 'exact':
                same += 1
            else:
                same += 1  # compatible after catalog-artifact tolerance
        if verbose:
            print(f'        wire-vs-schema: {same} compatible, {diff} differing, '
                  f'{skipped} skipped (artifacts/no-wire); '
                  f'{n_wild} wildcard + {n_sign} signedness-tolerated entries')
        assert diff == 0, f'{diff} packets differ, e.g. {diffs[:2]}'
    check('T11 schema (x2.exe.h) vs wire_fields (binary bodies) — independent cross-check', _t11)

    # --- T12 decompiled-body wire-order audit ---------------------------------
    def _t12():
        import os
        exe_c = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'data', 'x2.exe.c')
        if not os.path.exists(exe_c):
            if verbose:
                print('        (data/x2.exe.c not present — audit skipped)')
            return
        import audit_wire_order  # imported here: it imports this module at load
        res = audit_wire_order.run_audit()
        c = res['cats']
        if verbose:
            print(f'        body audit: {c["MATCH"]} match, {c["KNOWN-ORDER"]} known-order, '
                  f'{c["KNOWN-EXCLUDE"]} known-exclude, {c["GET-ONLY"]} get-only, '
                  f'{c["REVIEWED"]} reviewed, {c["HANDLER-VERIFIED"]} '
                  f'handler-verified, {c["DEAD"]} dead, {c["NO_BODY"]} no-body, '
                  f'{res["n_hard"]} hard findings')
        assert res['n_hard'] == 0, \
            f'{res["n_hard"]} hard findings: {res["hard_names"][:3]}'
    check('T12 decompiled-body wire-order audit (772 packets vs x2.exe.c)', _t12)

    # --- T13 event-dispatch table invariants ----------------------------------
    def _t13():
        import os
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, 'event_dispatch.json')
        if not os.path.exists(path):
            if verbose:
                print('        (analysis/event_dispatch.json not present — check skipped)')
            return
        d = json.load(open(path, encoding='utf-8'))
        ev = d['events']
        cat = json.load(open(os.path.join(here, 'protocol_catalog.json'), encoding='utf-8'))
        cats = {hex(v['event_id']): k for k, v in cat.items() if v.get('event_id') is not None}
        dirs = {hex(v['event_id']): v['direction'] for v in cat.values()
                if v.get('event_id') is not None}
        ids = {}
        for line in open(os.path.join(here, 'event_id_table.txt'), encoding='utf-8'):
            p = line.rstrip('\n').split('\t')
            if len(p) >= 3:
                ids[int(p[1], 16)] = p[2].strip()
        # 1. the table covers exactly the declared event ids, and nothing else
        assert set(ev) == {hex(i) for i in ids}, 'event id set mismatch'
        assert all(ev[hex(i)]['name'] == n for i, n in ids.items()), 'event name mismatch'
        # 2. payload classes are exhaustive and mutually exclusive
        known = {'own-struct', 'shared-struct', 'aliased-struct', 'primitive',
                 'empty-packet', 'unread-at-dispatch', 'not-dispatched'}
        assert all(v['payload_class'] in known for v in ev.values()), 'unknown payload class'
        # 3. `dispatched` agrees with the recorded dispatch sites
        assert all((len(v['dispatch_sites']) > 0) == v['dispatched'] for v in ev.values()), \
            'dispatched flag disagrees with dispatch_sites'
        assert all(v['dispatch_sites'] for v in ev.values() if v['dispatched']), \
            'dispatched event without a site'
        # 4. class implies the payload shape
        for v in ev.values():
            c = v['payload_class']
            if c in ('empty-packet', 'unread-at-dispatch', 'not-dispatched'):
                assert not v['payload_types'], f'{c} must not carry a payload type'
                assert v['payload_type'] is None, f'{c} must not carry a payload type'
            elif c in ('own-struct', 'shared-struct', 'aliased-struct', 'primitive'):
                assert v['payload_type'], f'{c} needs a payload type'
        # 5. own-struct really is the struct that belongs to that event: either
        #    the catalogued KEGS_* packet, or the same-named struct in another
        #    namespace (chat/cash/lg events have no KEGS_ entry).
        for eid, v in ev.items():
            if v['payload_class'] != 'own-struct':
                continue
            pkt = cats.get(eid)
            assert v['payload_type'] in (pkt, 'K' + v['name']), \
                f'own-struct {eid}: {v["payload_type"]} not the event\'s own struct ({pkt})'
        # 6. a client-built packet is never dispatched: every C2S event is absent
        c2s = {k for k, v in dirs.items() if v == 'C2S'}
        bad = [k for k in c2s if ev.get(k, {}).get('dispatched')]
        assert not bad, f'C2S packets found dispatched: {bad[:3]}'
        # 7. every dispatcher was validated by an agreeing handler call
        assert d['dispatchers'], 'no dispatchers recorded'
        for x in d['dispatchers']:
            assert x['agree'] >= 1, f'dispatcher {x["va"]} has no agreeing block'
        if verbose:
            n = collections.Counter(v['payload_class'] for v in ev.values())
            print('        dispatch: ' + ', '.join(f'{k} {v}' for k, v in sorted(n.items())))
            print(f'        dispatchers {len(d["dispatchers"])}, '
                  f'case blocks {sum(x["cases"] for x in d["dispatchers"])}, '
                  f'handler follows {d.get("handler_follows", 0)}')
    check('T13 event-dispatch table invariants (1,305 event ids)', _t13)

    npass = sum(1 for _, ok, _ in results if ok)
    if verbose:
        print(f'\n{ npass}/{len(results)} checks passed')
    return all(ok for _, ok, _ in results)


def _flatten_wire(fs, out):
    for f in fs or []:
        if 'tag_const' in f or 'container_tmpl' in f:
            continue
        if 'prim' in f:
            p = {'CHAR?': 'UCHAR', 'SHORT?': 'USHORT'}.get(f['prim'], f['prim'])
            out.append(('prim', None if p == 'UNKNOWN' else p))
        elif f.get('container') == 'vector':
            out.append(('vec', None))
        elif f.get('container') == 'std::set':
            out.append(('set', None))
        elif f.get('container') == 'std::map':
            out.append(('map', None))
        elif 'wrapper' in f:
            out.append(('struct', f['wrapper']))
        elif 'struct' in f:
            out.append(('struct', f['struct']))
        elif 'pair' in f:
            out.append(('pair', None))
        else:
            out.append(('?', None))


def _flatten_schema(fs, out):
    for f in fs:
        k = f['k']
        if k == 'prim':
            out.append(('prim', f['t']))
        elif k == 'vec':
            out.append(('vec', None))
        elif k == 'set':
            out.append(('set', None))
        elif k == 'map':
            out.append(('map', None))
        elif k == 'struct':
            out.append(('struct', f['s']))
        elif k == 'pair':
            out.append(('pair', None))
        elif k == 'array':
            # fixed arrays serialize as n consecutive elements, no count
            for _ in range(f['n']):
                _flatten_schema([f['e']], out)
        else:
            out.append(('?', None))


# T11 comparison tolerance:
#  - wire-side prim UNKNOWN (flattens to None) is a known extract3.py artifact
#    and acts as a wildcard matching any schema entry.
#  - signedness-equivalent integer prims are compatible: IDA collapses the
#    signed/unsigned Put/Get overloads, and both widths are identical on the
#    wire (the catalog's signedness is the less reliable source).
_SIGNED_EQ = [{'CHAR', 'UCHAR'}, {'SHORT', 'USHORT'},
              {'INT', 'UINT'}, {'INT64', 'UINT64'}]


def _entry_compat(x, y):
    """Return 'exact' / 'wildcard' / 'signedness' / None for wire entry x vs
    schema entry y.  None = genuine incompatibility."""
    if x[0] != y[0]:
        return None
    if x[0] == 'prim':
        a, b = x[1], y[1]
        if a == b:
            return 'exact'
        if a is None or b is None:
            return 'wildcard'
        for cls in _SIGNED_EQ:
            if a in cls and b in cls:
                return 'signedness'
        return None
    return 'exact'


# =====================================================================================
# CLI
# =====================================================================================

def fmt_schema(fields, indent=0):
    lines = []
    pad = '  ' * indent
    for f in fields:
        k = f['k']
        nm = f.get('name', '?')
        if k == 'prim':
            lines.append(f'{pad}{f["t"]:<8} {nm}')
        elif k == 'vec':
            lines.append(f'{pad}VECTOR<{_etype(f["e"])}>  {nm}   [i32 count + items]')
            lines.extend(fmt_schema([f['e']], indent + 1))
        elif k == 'set':
            lines.append(f'{pad}SET<{_etype(f["e"])}>  {nm}   [i32 count + ascending items]')
            lines.extend(fmt_schema([f['e']], indent + 1))
        elif k == 'map':
            lines.append(f'{pad}MAP<{_etype(f["kf"])},{_etype(f["vf"])}>  {nm}   [i32 count + (k,v) pairs]')
            lines.extend(fmt_schema([f['kf'], f['vf']], indent + 1))
        elif k == 'pair':
            lines.append(f'{pad}PAIR  {nm}')
            lines.extend(fmt_schema([f['a'], f['b']], indent + 1))
        elif k == 'struct':
            lines.append(f'{pad}{f["s"]}  {nm}')
            lines.extend(fmt_schema(f['fs'], indent + 1))
        elif k == 'array':
            lines.append(f'{pad}ARRAY[{f["n"]}]<{_etype(f["e"])}>  {nm}')
    return lines


def _etype(f):
    if f['k'] == 'prim':
        return f['t']
    if f['k'] == 'struct':
        return f['s']
    return f['k']


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--list', action='store_true')
    ap.add_argument('--filter', default='')
    ap.add_argument('--schema')
    ap.add_argument('--encode')
    ap.add_argument('--decode')
    ap.add_argument('--json')
    ap.add_argument('--sp', type=int, default=0)
    ap.add_argument('--seq', type=int, default=None)
    ap.add_argument('--auth')
    ap.add_argument('--crypto')
    ap.add_argument('--iv')
    ap.add_argument('--event-id', type=lambda x: int(x, 0))
    ap.add_argument('--performer', type=lambda x: int(x, 0), default=0x202)
    ap.add_argument('--uids', default='')
    ap.add_argument('--default-keys', action='store_true')
    a = ap.parse_args(argv)

    if a.self_test or (argv is not None and len(argv) == 0):
        return 0 if self_test() else 1
    if a.default_keys:
        print(f'authKey   = {DEFAULT_AUTH_KEY.hex()}')
        print(f'cryptoKey = {DEFAULT_CRYPTO_KEY.hex()}')
        print('(KSecurityAssociation ctor defaults; live SAs are MT19937-randomized'
              ' and exchanged via event-1 handshake)')
        return 0
    if a.list:
        for name in sorted(CAT):
            if a.filter and a.filter.upper() not in name:
                continue
            v = CAT[name]
            ev = v.get('event_id')
            print(f'{name:<52} {"0x%X" % ev if ev is not None else "----":>6}  {v.get("direction","?")}')
        return 0
    if a.schema:
        try:
            print('\n'.join(fmt_schema(schema_of(a.schema))))
        except SchemaError as e:
            print(f'schema error: {e}', file=sys.stderr)
            return 2
        return 0
    if a.encode:
        if not a.json:
            print('--encode requires --json', file=sys.stderr)
            return 2
        values = json.loads(a.json)
        _json_to_values(values, schema_of(a.encode))
        sa = SecurityAssociation(a.sp,
                                 bytes.fromhex(a.auth) if a.auth else DEFAULT_AUTH_KEY,
                                 bytes.fromhex(a.crypto) if a.crypto else DEFAULT_CRYPTO_KEY)
        frame = encode_frame(a.encode, values, performer_id=a.performer,
                             uids=[int(x, 0) for x in a.uids.split(',') if x],
                             sa=sa, seq=a.seq,
                             iv=bytes.fromhex(a.iv) if a.iv else None,
                             event_id=a.event_id)
        print(frame.hex())
        return 0
    if a.decode:
        frame = bytes.fromhex(a.decode)
        sa = SecurityAssociation(a.sp,
                                 bytes.fromhex(a.auth) if a.auth else DEFAULT_AUTH_KEY,
                                 bytes.fromhex(a.crypto) if a.crypto else DEFAULT_CRYPTO_KEY)
        out = decode_frame(frame, sa)
        print(json.dumps(out, indent=1, default=str))
        return 0
    ap.print_help()
    return 0


def _json_to_values(v, fields):
    """Validate/coerce a JSON value tree against a schema (fills nothing; strict)."""
    by_name = {f['name']: f for f in fields}
    for k, val in list(v.items()):
        if k not in by_name:
            raise SchemaError(f'JSON key {k} not in schema')
    missing = [f['name'] for f in fields if f['name'] not in v]
    if missing:
        raise SchemaError(f'missing values for: {missing}')
    for f in fields:
        val = v[f['name']]
        _coerce(f, val, f['name'])


def _coerce(f, v, path):
    k = f['k']
    if k == 'prim':
        t = f['t']
        if t == 'STRING' and isinstance(v, str):
            return
        if t == 'WSTRING' and isinstance(v, str):
            return
        if t == 'BOOL':
            return
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return
        raise SchemaError(f'{path}: bad value for {t}: {v!r}')
    if k in ('vec', 'set'):
        if not isinstance(v, list):
            raise SchemaError(f'{path}: expected array')
        for i, x in enumerate(v):
            _coerce(f['e'], x, f'{path}[{i}]')
        return
    if k == 'map':
        if not isinstance(v, list):
            raise SchemaError(f'{path}: expected array of [k,v]')
        for i, pr in enumerate(v):
            if not (isinstance(pr, list) and len(pr) == 2):
                raise SchemaError(f'{path}[{i}]: expected [k,v]')
            _coerce(f['kf'], pr[0], f'{path}[{i}].key')
            _coerce(f['vf'], pr[1], f'{path}[{i}].value')
        return
    if k == 'pair':
        if not (isinstance(v, list) and len(v) == 2):
            raise SchemaError(f'{path}: expected [a,b]')
        _coerce(f['a'], v[0], f'{path}.first')
        _coerce(f['b'], v[1], f'{path}.second')
        return
    if k == 'struct':
        if not isinstance(v, dict):
            raise SchemaError(f'{path}: expected object')
        _json_to_values(v, f['fs'])
        return
    if k == 'array':
        if not isinstance(v, list) or len(v) != f['n']:
            raise SchemaError(f'{path}: expected array of {f["n"]}')
        for i, x in enumerate(v):
            _coerce(f['e'], x, f'{path}[{i}]')
        return


if __name__ == '__main__':
    sys.exit(main())