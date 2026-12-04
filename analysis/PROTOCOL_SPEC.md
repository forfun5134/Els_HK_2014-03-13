# Elsword HK (build 2014-03-13) — Client/Server Network Protocol Specification

*Reverse-engineered from static analysis of `data/x2.exe` (PE i386, 14,793,728 bytes, ImageBase `0x32830000`) and its Hex-Rays decompilation (`data/x2.exe.c` / `data/x2.exe.h`). Generated 2026-12-03 by `analysis/render_spec.py`.*

| input | sha256/16 |
|---|---|
| `analysis/protocol_catalog.json` | `45e2b8a33575393b` |
| `analysis/structs.pkl` | `0d69397f44298fa4` |
| `analysis/event_id_table.txt` | `3bf5f65bdaebe6e5` |

**How to read this document.** Every packet on the wire is a TCP frame (§1) carrying one encrypted blob (§3) which decrypts to one serialized `KEvent` envelope (§4) whose nested buffer holds one `KEGS_*` payload packet (§6, catalog of all 772). All multi-byte numbers are **little-endian**. Type tags exist in the serializer but are **disabled on the wire** (§2.1); the tag table is included for reference only.

## Contents

1. [Transport framing](#1-transport-framing)
2. [Serialization layer (KSerializer / KSerBuffer)](#2-serialization-layer-kserializer--kserbuffer)
3. [Security layer (KncSecurity)](#3-security-layer-kncsecurity)
4. [KEvent envelope and send/receive flow](#4-kevent-envelope-and-sendreceive-flow)
5. [Type system and field notation](#5-type-system-and-field-notation)
6. [Packet catalog (772 packets)](#6-packet-catalog)
7. [Caveats and known gaps](#7-caveats-and-known-gaps)
8. [Appendix A — full SERVER_EVENT_ID table](#appendix-a--full-server_event_id-table)
9. [Appendix B — key function address map](#appendix-b--key-function-address-map)
10. [Appendix C — tooling and reproduction](#appendix-c--tooling-and-reproduction)
11. [Appendix D — event dispatch and payload-less events](#appendix-d--event-dispatch-and-payload-less-events)

---

## 1. Transport framing

The protocol runs over **TCP**. Each application message is one frame:

```
+------------------+-------------------------------------------+
| u16 LE frameLen  | secure blob (frameLen − 2 bytes)          |
+------------------+-------------------------------------------+
```

* `frameLen` = total frame size **including the 2-byte header** (= secure blob length + 2). Send side: `KSession::SendPacket` writes `*(u16*)buf = GetSize(&kSecBuff) + 2` then appends the blob (decompiled at `x2.exe.c:2545533` ff.).
* Receive side: `KSkSession::OnRecvCompleted` (`x2.exe.c:2544556`) accumulates bytes in `m_ovlRecv`; while `m_dwLeft >= 2` it reads `usLen = *(u16*)buf`, waits until `m_dwLeft >= usLen`, then hands `KSecureBuffer(&kSecBuff, session->m_nSPIndex, &buf[2], usLen − 2)` the blob and consumes `usLen` bytes (`memmove` of the remainder).
* The secure blob layout is defined in §3.1.
* Session-level control messages use event ids **0** (heartbeat) and **1** (security association handshake) — §3.7.
* The largest packet ever sent is tracked in `KSession::ms_kMaxPacketInfo` (session name, event-id string via `KEvent::GetIDStr`, timestamp, payload size, frame size) under a `CRITICAL_SECTION` — useful as an upper-bound sanity check.

## 2. Serialization layer (KSerializer / KSerBuffer)

`KSerializer` (`x2.exe.h:282287`) is `{ vtbl; KSerBuffer* m_buffer; bool m_tagsEnabled; }`. `KSerBuffer` is `{ bool m_bCompress; std::vector<char> m_buf; unsigned m_readOffset; }`. All `Put`/`Get` overloads funnel into `KSerBuffer::Write` / `KSerBuffer::Read` (`0x333C52C0`; Read asserts `dataOut != 0 && len > 0` and bounds-checks — `__wassert` at `SerBuffer.cpp:0x27/0x28`).

### 2.1 Type tags are disabled on the wire

Every `SerializeHelper`/`KEvent`/SA serializer begins with `WriteTag(eTAG_USERCLASS)` etc., but `WriteTag` is `if (!m_tagsEnabled) return 1;` and `ReadAndCheckTag` is `!m_tagsEnabled || (Read(&v,1) && v == tag)`. A scan of all 1,099 `BeginWriting`/`BeginReading` call sites in the binary shows **every one passes `false`**. Therefore:

* **No tag bytes appear on the wire.** The payload is a flat, tagless sequence of primitives and containers in schema order.
* The `SerializeTag` enum (`x2.exe.h:31033`) and the per-type tag constants below are **reference only** — they document the serializer's internal type ids, not wire bytes.

### 2.2 Primitive wire encodings

All multi-byte values are **little-endian** (each Put/Get calls `ByteOrder::Swap*`, `0x333C53D0`–`0x333C54C0`).

| type | wire bytes | tag const (ref) | Put VA | Get VA |
|---|---|---|---|---|
| `CHAR` (char) | 1 byte | 0 | `0x333C4880` | `0x333C3D40` |
| `UCHAR` (unsigned char) | 1 byte | 2 | `0x333C48D0` | `0x333C3DB0` |
| `SHORT` (int16) | 2 LE | 3 | `0x333C4920` | `0x333C3E20` |
| `USHORT` (uint16) | 2 LE | 4 | `0x333C4980` | `0x333C3EA0` |
| `INT` (int32) | 4 LE | 5 | `0x333C49E0` | `0x333C3F20` |
| `UINT` (uint32) | 4 LE | 6 | `0x333C4A40` | `0x333C3F90` |
| `INT64` (int64) | 8 LE | 7 | `0x333C4B80` | `x2.exe.c:2555489` |
| `UINT64` | 8 LE | 8 | — | — |
| `FLOAT` (float32) | 4 LE | 9 | `0x333C4AA0` | `0x333C4000` |
| `DOUBLE` (float64) | 8 LE | 10 | `0x333C4B10` | `0x333C4080` |
| `BOOL` | 1 byte (0/1) | 11 | `0x333C4BF0` | `x2.exe.c:2555513` |
| `STRING` | u32 byteLen + bytes | 12 | `0x333C4760` | `x2.exe.c:2555238` |
| `WSTRING` | u32 byteLen + UTF-16LE | 13 | `0x333C47E0` | `x2.exe.c:2555367` |
| `RAWBYTES` | raw | 15 | `0x333C4C40` (PutRaw) | `0x333C4690` (GetRaw) |

* **STRING** = `Put(u32 len)` where `len = s.length()` (bytes), then the raw bytes.
* **WSTRING** = `Put(u32 len)` where `len = 2 × s.length()` (bytes), then UTF-16LE; odd lengths are rejected on read.
* `Put(u32)` itself is at `0x333C4A40`; container counts use the same `INT` encoding.

### 2.3 Containers

All three container kinds encode as **`i32 count` followed by `count` items** (count comes from the MSVC `_Tree_val::_Mysize` / `_Vector_val` size):

| container | tag const (ref) | wire layout |
|---|---|---|
| `std::vector<T>` | 17 (VECTOR) | `i32 count`, then `count × T` in memory order |
| `std::set<T>` | 20 (SET) | `i32 count`, then `count × T` in **ascending** order (in-order tree walk) |
| `std::map<K,V>` | 22 (MAP) | `i32 count`, then `count × (K, V)` pairs in **ascending key** order |

Verified from the template bodies: `Put<std::set<int>>` (`x2.exe.c:629587`) writes the tree size then each `_Myval` via in-order iteration; `Get<std::set<int>>` (`x2.exe.c:607918`) clears the tree, reads the count, then reads elements and `_Find_hint`-inserts them. `Put<std::map<int,int>>` (`x2.exe.c:628749`) and `Put<std::vector<KRoomSlotInfo>>` (`x2.exe.c:630524`, stride 425) follow the same count+items pattern. Because tags are off, SET and VECTOR are **byte-identical in shape**; only semantics (ordering/uniqueness) differ.

### 2.4 Nested serializers (BUFFER path)

A struct embedded by value (e.g. the `KEvent` payload buffer, or a `KByteStream`) is serialized through the helper pair `SerializeHelper::PutInto(KSerializer*, KSerializer*)` `0x333C50C0` / `GetFrom` `0x333C5040`: **`u32 byteLen` + `byteLen` raw bytes** of a complete inner serializer stream. The reader bounds-checks, resizes and `GetRaw`s the blob.

### 2.5 Compression (optional, off by default)

`KSerBuffer::Compress` (`0x333C4EB0`) = zlib `compressBound` + `compress2(level=1)`, producing `[u32 uncompressed_len][deflate stream]` and setting `m_bCompress = true`. `UnCompress` (`0x333C5190`) requires ≥ 4 bytes, reads the leading `u32` and rejects a mismatch. `KSession::SendPacket` uses `m_bCompress = false`; the templated `SendPacket<KEGS_X>` wrapper has an optional compress step. A received frame whose payload begins with a valid uncompressed-len header may be deflated — in practice the shipped client sends uncompressed packets.

### 2.6 SerializeTag enum (reference only — never on the wire)

```
 0 CHAR    1 WCHAR   2 UCHAR   3 SHORT   4 USHORT  5 INT     6 DWORD
 7 INT64   8 UINT64  9 FLOAT  10 DOUBLE 11 BOOL   12 STRING 13 WSTRING
14 ARRAY  15 RAWBYTES 16 PAIR 17 VECTOR 18 LIST   19 DEQUE  20 SET
21 MULTISET 22 MAP   23 MULTIMAP 24 BUFFER 25 KEYEDSERIALIZER 26 USERCLASS 27 LAST
```

## 3. Security layer (KncSecurity)

The KNC SDK security layer (**Crypto++ 5.6.x statically linked** — RTTI strings for `DES::Base`, `CipherModeFinalTemplate_CipherHolder<…DES…>`, `CBC_Encryption`/`CBC_Decryption`, `HMAC_Base`, `HMAC<MD5<…>>`, `MD5` present at file offsets `0xE05660`, `0xE05B90`, `0xE05F3E`, `0xE061F8` ff., `0xC9DC80`, `0xD50AFC` ff.) wraps every frame blob.

### 3.1 Secure blob layout

```
offset  size  field
0       2     u16 LE  SPIndex        security-association index (peer/session id)
2       4     u32 LE  sequence       packet sequence number (starts at 1, +1 per packet)
6       8     bytes   IV             DES-CBC initial value (see §3.5 — weak)
14      N     bytes   ciphertext     DES-CBC(payload ‖ padding), N ≡ 0 mod 8, N ≥ 8
14+N    10    bytes   ICV            HMAC-MD5(authKey, bytes[0 .. 14+N)) truncated to 10
```

* Assembly (send side): `KSecureBuffer::Create_Local` (`x2.exe.c:2564715`) appends, in order: SPIndex (2 B), `GetSequenceNum(SA)` (4 B), `GenerateIV_Local` output (8 B), `GenerateCrypt_Local` output (ciphertext), then `GenerateICV(SA, &icv, &m_bsBuf)` over **everything appended so far** (10 B), then `IncrSequenceNum(SA)`.
* Minimum valid blob: 2 + 4 + 8 + 8 + 10 = **32 bytes** (one DES block of payload+padding).
* Verification (receive side): `IsAuthentic_Local` (`0x333CFFC0`) checks `size ≥ 2`, `KSADatabase::Find(SPIndex)`, `size ≥ 0x19`, `IsValidICV_Local` (`0x333D0040`: recompute HMAC-MD5 over `bytes[0..size−10)` and compare with the trailing 10 bytes), then `IsValidSequenceNum` on the u32 at offset +2 — **without decrypting**. `GetPayload_Local` (`x2.exe.c:2565282`) repeats the checks, decrypts and unpads.

### 3.2 Cipher — raw DES-CBC

* `KSecurityAssociation::Encryption` (`x2.exe.c:2563253`) / `Decryption` (`x2.exe.c:2563128`) instantiate CryptoPP `CipherModeFinalTemplate_CipherHolder<DES::Encryption, ConcretePolicyHolder<Empty, CBC_Encryption>>` (and the decryption counterparts) with `CipherModeBase::SetKey` (`0x333CDB60`, `NullNameValuePairs`).
* **DES, 8-byte key** (`DES::GetValidKeyLength` = 8, `0x333CDB50`), key = `m_bsCryptoKey`. CBC mode with the per-packet IV from the blob. CryptoPP's `CBC_Encryption` here performs **no automatic padding** (`RequireAlignedInput`, block-multiple input only) — padding is added manually by the KNC layer (§3.4).

### 3.3 Integrity — HMAC-MD5 truncated to 10 bytes

* `KSecurityAssociation::GenerateICV` (`x2.exe.c:2563367`): `HMAC_Base::Update` over the authenticated data, then `HMAC_Base::TruncatedFinal(out, 0xA)` — **10-byte ICV** (result stream `_Mysize = 10`). Key = `m_bsAuthKey` (distinct from the crypto key).
* The ICV covers SPIndex ‖ sequence ‖ IV ‖ ciphertext (i.e. every byte before the ICV).

### 3.4 Padding — KNC "1..n ‖ n" scheme (not PKCS#7)

* `GeneratePadding_Local` (`x2.exe.c:2564962`) / `GetMaxPadSize_Local` (`x2.exe.c:2565151`): `n = 8 − ((payloadLen + 1) & 7)`, so `n ∈ [1..8]` and `(payloadLen + 1 + n) ≡ 0 (mod 8)`; pads `≥ 0xFF` are rejected.
* `GenerateCrypt_Local` (`x2.exe.c:2564865`): `padded = payload ‖ byte(1) ‖ byte(2) ‖ … ‖ byte(n) ‖ byte(n)` — the padding bytes count **up** from 1 to n, followed by one final byte equal to n. (Contrast PKCS#7, which repeats n.) Padding bytes are generated with SSE vector ops.
* `IsValidPadding` (`x2.exe.c:2565821`): last byte = n; requires `n + 1 ≤ size`; the n bytes before it must equal `1, 2, …, n` exactly. Unpad = `payload.resize(size − n − 1)`.

### 3.5 IV generation — 40 possible values

* `GenerateIV_Local` (`x2.exe.c:2564920`): `r = rand() % 40` (CRT `rand`, **not** the MT engine); the IV is **8 copies of the byte `r + 0x41`** — i.e. one of only 40 distinct IVs (`0x4141414141414141` … `0x6868686868686868`). The IV is transmitted in clear (§3.1). This is cryptographically weak; it is reproduced here for fidelity, not as a recommendation.

### 3.6 Sequence numbers and replay window

* Sender: `GetSequenceNum` (`0x333CDB40`) reads `m_nSequenceNum` (starts at **1**); `IncrSequenceNum` (`0x333CDB70`) increments it after a successful `Create_Local`.
* Receiver: `IsValidSequenceNum` (`0x333CDB80`):

```c
if (seq == 0) return false;
if (seq > m_nLastSequenceNum) return true;
delta = m_nLastSequenceNum - seq;
if (delta >= 0x20) return false;
return ((1u << delta) & m_nReplayWindowMask) == 0;   // bit set = already seen
```

* **Static-analysis finding:** no code path in the binary ever *writes* `m_nLastSequenceNum` or `m_nReplayWindowMask` outside the constructors and SA deserialization (§3.7). The receiver's replay state therefore never advances past the values installed with the SA; in practice every packet with `seq > lastSeq` is accepted and the 32-bit window is inert. Replay protection is present in code but not activated on the receive path.

### 3.7 Security associations (SA) and the handshake

* `KSecurityAssociation` (`x2.exe.h`): `{ KByteStream m_bsAuthKey; KByteStream m_bsCryptoKey; u32 m_nSequenceNum; u32 m_nLastSequenceNum; u32 m_nReplayWindowMask; }` — 68 bytes; `KByteStream : std::basic_string<unsigned char>` with a vftable = 28 bytes (vftable 4 + `_String_val` 24).
* Default-constructed SA (both ctors, `x2.exe.c:2562501`/`2562514`): `m_bsAuthKey = EC 9E 84 EC 8B 9C EB A1`, `m_bsCryptoKey = ED 95 B4 EC BB A4 EB 93`, `seq = 1`, `lastSeq = 0`, `mask = 0`.
* `KSADatabase::CreateNewSA` (`x2.exe.c:2563980`): default-construct → **`ResetRandomizeKey`** (`x2.exe.c:2563553`) → `Insert(db, &newSPIndex, &sa)`. `ResetRandomizeKey` refills both 8-byte keys from a global Boost.Random **MT19937** engine (`mersenne_twister<u32,32,624,397,31,2567483615,11,7,2636928640,15,4022730752,18,3346425566>`, singleton at `off_3362D3A0`), one `uniform_int` draw per key byte. So live SAs use randomized keys, **not** the constructor defaults.
* `KSADatabase` (`x2.exe.c:2563860`): 36-byte object = `{ CRITICAL_SECTION; std::map<u16, KSecurityAssociation>; }`, created lazily per session via `operator new(0x24)` + `_InterlockedCompareExchange` publish (both `SendPacket` and `OnRecvCompleted`).
* **Handshake (event id 1):** the accepting side (`OnAcceptConnection`, `0x333B43F0`) calls `CreateNewSA(db, &nSpiNew)`, builds a `KEvent` with `m_usEventID = 1`, serializes `Put(u16 nSpiNew)` + the new SA, `SendPacket`s it, then sets its own `m_nSPIndex = nSpiNew`. The peer deserializes the SA and installs it under the transmitted SPIndex. SA wire format (PutInto `0x333CDBD0` / GetFrom `0x333CDAC0`, tags off):

```text
u16    spIndex            (payload prefix, written by the handshake packet itself)
STRING authKey            (u32 len + 8 bytes)
STRING cryptoKey          (u32 len + 8 bytes)
UINT   sequenceNum
UINT   lastSequenceNum
UINT   replayWindowMask
```

* **Heartbeat (event id 0):** `KSession::Tick` (`x2.exe.c:2545700`) — for proxy sessions with a live socket, once `GetTickCount() − m_dwHBTick > 15000` and after the auth key has been received — sends `m_usEventID = 0` with an **empty payload**.

### 3.8 Failure policy

* Receive: **10 consecutive** authentic failures (`IsAuthentic_Local`/`GetPayload_Local` returning false) → `OnAuthenticFailed` → session disconnect (`x2.exe.c:2544832` ff.: `else if (++iCount >= 10) { … OnAuthenticFailed … }`).
* Send: `Create_Local` failure (no SA / encryption error) drops the packet silently.
* Socket error / zero-byte recv → `OnSocketError`.

## 4. KEvent envelope and send/receive flow

`KEvent : BlockAllocator<KEvent, 2000, 4>` = `{ vtbl; KPerformerInfo m_kDestPerformer; i64 m_anTrace[2]; u16 m_usEventID; KSerBuffer m_kbuff; }`; `KPerformerInfo = { vtbl; u32 m_dwPerformerID; std::set<i64> m_setUID; }`.

### 4.1 Envelope wire layout

`SerializeHelper::PutInto(KSerializer*, const KEvent*)` @ `0x333B1F80` / `GetFrom` @ `0x333B1D90` (tags off — `WriteTag`/`ReadAndCheckTag` calls are no-ops):

```text
UINT     m_kDestPerformer.m_dwPerformerID     destination performer id (server-bound
                                              packets typically use 0x202)
SET<i64> m_kDestPerformer.m_setUID            i32 count + count × u64 target UIDs, ascending
INT64    m_anTrace[0]                         trace / routing id
INT64    m_anTrace[1]                         trace / routing id
USHORT   m_usEventID                          the SERVER_EVENT_ID (§5, Appendix A)
BUFFER   m_kbuff                              u32 byteLen + the KEGS_* payload (§2.4)
```

### 4.2 Send flow

1. Template `KSession::SendPacket<KEGS_X>(…)` (e.g. body @ `0x32E50F00`; 301 distinct template instantiations, including non-KEGS payloads such as `std::wstring` @ `x2.exe.c:520073`): build `KEvent`, `SetData`, stack `KSerializer`+`KSerBuffer` (`m_bCompress = false`), `BeginWriting(false)`, `WriteTag(USERCLASS)` (no-op), `PutInto(KEvent)`, `AddUID(&m_kDestPerformer, nTo)`, optional `Compress`.
2. `KSession::SendPacket(KEvent*)` (`x2.exe.c:2545339`): asserts not-a-proxy and `m_sock != −1` (`Trunk\X2ServerProtocol\Socket\Session.cpp`); copies the serialized bytes into a `KncSecurity::KByteStream`; constructs `KSecureBuffer(&kSecBuff, m_nSPIndex)`; lazily creates the `KSADatabase`; `Create_Local` encrypts+signs (§3.1); on success clears the plaintext buffer, writes the `u16 frameLen` header and appends the blob; updates `ms_kMaxPacketInfo`; calls `KSocketObject::SendData` (`x2.exe.c:2545653`).

### 4.3 Receive flow

1. `KSkSession::OnRecvCompleted` (§1) frames the stream, authenticates and decrypts each blob into a plaintext payload (§3).
2. The payload is parsed as a `KEvent`: `BeginReading(&ks, buf, false)` → `ReadAndCheckTag(USERCLASS)` (no-op) → `GetFrom(KEvent)` (§4.1).
3. Dispatch on `m_usEventID`: client-side `CX2Main::MsgProc` (`x2.exe.c:530498`) and `CX2ChatBox::UICustomEventProc` (`x2.exe.c:470380`); server-side handlers are named `CX2*::Handler_EGS_<NAME>`. The binary statically contains both client and server sides of the protocol stack, which is why direction inference (§6) is call-site based.

## 5. Type system and field notation

Packet entries in §6 use the following notation. Each line is one wire item, in order; indentation shows nesting.

| token | meaning |
|---|---|
| `CHAR` / `UCHAR` | 1 byte (signed / unsigned) |
| `SHORT` / `USHORT` | 2 bytes LE (signed / unsigned) |
| `INT` / `UINT` | 4 bytes LE (signed / unsigned) |
| `INT64` / `UINT64` | 8 bytes LE (signed / unsigned) |
| `FLOAT` / `DOUBLE` | 4/8 bytes LE IEEE-754 |
| `BOOL` | 1 byte, 0/1 |
| `STRING` | `u32 byteLen` + raw bytes |
| `WSTRING` | `u32 byteLen` (= 2×chars) + UTF-16LE |
| `VECTOR<T>` | `i32 count` + `count × T`, in order |
| `SET<T>` | `i32 count` + `count × T`, ascending |
| `MAP<K,V>` | `i32 count` + `count × (K,V)`, ascending key |
| `Name` (bare) | nested struct: its fields follow, indented |
| `?` / `(resolved)` / `(recursive)` | extractor uncertainty — see §7 |

Field names are the C++ member names from `x2.exe.h` where available; they are *not* on the wire (tags disabled) but identify each value for cross-reference. Types marked `(resolved)` were `UNKNOWN` in the raw extractor output and were re-typed from the decompiler expression or the declared field type (e.g. `LODWORD(...)` float casts, `basic_string<wchar_t>` arguments). Remaining `?` items are genuinely ambiguous in the static data — see §7.

## 6. Packet catalog

**772 packets** extracted from `KEGS_*` struct serializers (stage-3 extractor `analysis/extract3.py`, catalog `analysis/protocol_catalog.json`). Direction distribution:

| direction | count | meaning |
|---|---|---|
| C2S | 276 | `SendPacket<KEGS_X>(...)` call site, or `SerializeHelper::PutInto` on a declared packet local |
| S2C | 428 | handler/dispatch function reads a declared packet local through `SerializeHelper::GetFrom` |
| BOTH | 14 | send and receive call sites both found |
| ? | 54 | no call-site evidence — payload still documented from `x2.exe.h` |

Payloads below are the **decrypted, decompressed `KEvent.m_kbuff` contents** — i.e. what follows the envelope of §4.1 on the wire. `PutInto`/`GetFrom` VAs point at the `SerializeHelper` bodies in `x2.exe`.

### 6.1 Direction `C2S` (276 packets)

C2S — client→server (a `SendPacket<KEGS_X>(...)` call site, or a `SerializeHelper::PutInto` on a declared packet local, found in the binary)

#### `KEGS_2013_EVENT_MISSION_COMPLETE_REQ`
event **`0x50A`** (`EGS_2013_EVENT_MISSION_COMPLETE_REQ`) · direction **C2S** · PutInto `0x32A5A6B0` · GetFrom `0x32A5A6D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bLevelUpEvent
```

#### `KEGS_ACCEPT_JOIN_GUILD_REQ`
event **`0x2CF`** (`EGS_ACCEPT_JOIN_GUILD_REQ`) · direction **C2S** · PutInto `0x32A51220` · GetFrom `0x32A51240`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_ADMIN_AUTO_GET_ALL_SKILL_REQ`
event **`0x444`** (`EGS_ADMIN_AUTO_GET_ALL_SKILL_REQ`) · direction **C2S** · PutInto `0x32A58370` · GetFrom `0x32A58380`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iActiveSkillPageNumber
```

#### `KEGS_ADMIN_BATTLE_FIELD_INCREASE_DANGER_REQ`
event **`0x3D3`** (`EGS_ADMIN_BATTLE_FIELD_INCREASE_DANGER_REQ`) · direction **C2S** · PutInto `0x32A55D90` · GetFrom `0x32A55DA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDanger
```

#### `KEGS_ADMIN_BOSS_FIELD_GATE_OPEN_REQ`
event **`0x465`** (`EGS_ADMIN_BOSS_FIELD_GATE_OPEN_REQ`) · direction **C2S** · PutInto `0x32A40090` · GetFrom `0x32A400A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iBattleFieldID
```

#### `KEGS_ADMIN_CASH_SKILL_POINT_DATE_CHANGE_REQ`
event **`0x39A`** (`EGS_ADMIN_CASH_SKILL_POINT_DATE_CHANGE_REQ`) · direction **C2S** · PutInto `0x32A55380` · GetFrom `0x32A553E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iYear
INT      m_iMonth
INT      m_iDay
INT      m_iHour
INT      m_iMinute
```

#### `KEGS_ADMIN_CHANGE_AUTH_LEVEL_REQ`
event **`0x111`** (`EGS_ADMIN_CHANGE_AUTH_LEVEL_REQ`) · direction **C2S** · PutInto `0x32A47760`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
CHAR     m_cAuthLevel
```

#### `KEGS_ADMIN_CHANGE_COUPLE_DATE_REQ`
event **`0x424`** (`EGS_ADMIN_CHANGE_COUPLE_DATE_REQ`) · direction **C2S** · PutInto `0x32A57B30` · GetFrom `0x32A57B40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iAddHour
```

#### `KEGS_ADMIN_CHANGE_ED_REQ`
event **`0x11C`** (`EGS_ADMIN_CHANGE_ED_REQ`) · direction **C2S** · PutInto `0x32A47B90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_nED
```

#### `KEGS_ADMIN_CHANGE_PET_INFO_NOT`
event **`0x2FD`** (`EGS_ADMIN_CHANGE_PET_INFO_NOT`) · direction **C2S** · PutInto `0x32A52590` · GetFrom `0x32A525C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iCheatType
INT      m_iValue
```

#### `KEGS_ADMIN_CHANGE_SKILL_POINT_REQ`
event **`0x12B`** (`EGS_ADMIN_CHANGE_SKILL_POINT_REQ`) · direction **C2S** · PutInto `0x32A48540` · GetFrom `0x32A48570`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSPoint
INT      m_iActiveSkillPageNumber
```

#### `KEGS_ADMIN_CHANGE_SPIRIT_REQ`
event **`0x1B1`** (`EGS_ADMIN_CHANGE_SPIRIT_REQ`) · direction **C2S** · PutInto `0x32A4AEF0` · GetFrom `0x32A4AF00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSpirit
```

#### `KEGS_ADMIN_CHANGE_UNIT_CLASS_REQ`
event **`0x1C9`** (`EGS_ADMIN_CHANGE_UNIT_CLASS_REQ`) · direction **C2S** · PutInto `0x32A4B7A0` · GetFrom `0x32A4B7C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cUnitClass
```

#### `KEGS_ADMIN_CHANGE_VSPOINT_REQ`
event **`0x1B5`** (`EGS_ADMIN_CHANGE_VSPOINT_REQ`) · direction **C2S** · PutInto `0x32A4B070` · GetFrom `0x32A4B0B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iRating
INT      m_iRPoint
INT      m_iAPoint
```

#### `KEGS_ADMIN_CHANNELING_CODE_CHEAT_NOT`
event **`0x359`** (`EGS_ADMIN_CHANNELING_CODE_CHEAT_NOT`) · direction **C2S** · PutInto `0x32A53A20` · GetFrom `0x32A53A30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iChannelingCode
```

#### `KEGS_ADMIN_CHEAT_GET_ALL_SKILL_REQ`
event **`0x3A5`** (`EGS_ADMIN_CHEAT_GET_ALL_SKILL_REQ`) · direction **C2S** · PutInto `0x32A3F7B0` · GetFrom `0x32A3F7C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iActiveSkillPageNumber
```

#### `KEGS_ADMIN_DELETE_GUILD_ADD_NOT`
event **`0x4AB`** (`EGS_ADMIN_DELETE_GUILD_ADD_NOT`) · direction **C2S** · PutInto `0x32A59A50` · GetFrom `0x32A59A60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildUID
```

#### `KEGS_ADMIN_DELETE_HENIR_RANKING_NICKNAME_NOT`
event **`0x4AD`** (`EGS_ADMIN_DELETE_HENIR_RANKING_NICKNAME_NOT`) · direction **C2S** · PutInto `0x32A59AD0` · GetFrom `0x32A59B00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iRankingType
WSTRING  m_wstrNickName
```

#### `KEGS_ADMIN_DELETE_HENIR_RANKING_RANK_NOT`
event **`0x4AC`** (`EGS_ADMIN_DELETE_HENIR_RANKING_RANK_NOT`) · direction **C2S** · PutInto `0x32A59A70` · GetFrom `0x32A59AA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iRankingType
INT      m_iRank
```

#### `KEGS_ADMIN_DELETE_HENIR_RANKING_UNITUID_NOT`
event **`0x4AE`** (`EGS_ADMIN_DELETE_HENIR_RANKING_UNITUID_NOT`) · direction **C2S** · PutInto `0x32A59B30` · GetFrom `0x32A59B60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iRankingType
INT64    m_iUnitUID
```

#### `KEGS_ADMIN_ED_MONITORING_CHEAT_NOT`
event **`0x364`** (`EGS_ADMIN_ED_MONITORING_CHEAT_NOT`) · direction **C2S** · PutInto `0x32A53AA0` · GetFrom `0x32A53AD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bEDMonitoringMode
INT      m_iMinED
```

#### `KEGS_ADMIN_GET_AUTH_LEVEL_LIST_REQ`
event **`0x113`** (`EGS_ADMIN_GET_AUTH_LEVEL_LIST_REQ`) · direction **C2S** · PutInto `0x32A477C0` · GetFrom `0x32A477E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cAuthLevel
```

#### `KEGS_ADMIN_GET_GUILD_SKILL_POINT_REQ`
event **`0x2B0`** (`EGS_ADMIN_GET_GUILD_SKILL_POINT_REQ`) · direction **C2S** · PutInto `0x32A50930` · GetFrom `0x32A50940`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildSPoint
```

#### `KEGS_ADMIN_GET_SKILL_REQ`
event **`0x446`** (`EGS_ADMIN_GET_SKILL_REQ`) · direction **C2S** · PutInto `0x32A58470` · GetFrom `0x32A584B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSkillID
INT      m_iSkillLevel
INT      m_iActiveSkillPageNumber
```

#### `KEGS_ADMIN_GET_TITLE_CHEAT_REQ`
event **`0x227`** (`EGS_ADMIN_GET_TITLE_CHEAT_REQ`) · direction **C2S** · PutInto `0x32A4DF30` · GetFrom `0x32A4DF60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iTitleID
INT      m_iPeriod
```

#### `KEGS_ADMIN_GET_TOTAL_DANGEROUS_VALUE_REQ`
event **`0x468`** (`EGS_ADMIN_GET_TOTAL_DANGEROUS_VALUE_REQ`) · direction **C2S** · PutInto `0x32A400B0` · GetFrom `0x32A400C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iBattleFieldID
```

#### `KEGS_ADMIN_HENIR_REWARD_CHEAT_NOT`
event **`0x35B`** (`EGS_ADMIN_HENIR_REWARD_CHEAT_NOT`) · direction **C2S** · PutInto `0x32A53A40` · GetFrom `0x32A53A50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iHenirRewardNormalCnt
```

#### `KEGS_ADMIN_INIT_SKILL_TREE_REQ`
event **`0x12D`** (`EGS_ADMIN_INIT_SKILL_TREE_REQ`) · direction **C2S** · PutInto `0x32A48620` · GetFrom `0x32A48630`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iActiveSkillPageNumber
```

#### `KEGS_ADMIN_KICK_USER_REQ`
event **`0x138`** (`EGS_ADMIN_KICK_USER_REQ`) · direction **C2S** · PutInto `0x32A486E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
BOOL     m_bIsUserID
```

#### `KEGS_ADMIN_MODIFY_UNIT_LEVEL_REQ`
event **`0xEB`** (`EGS_ADMIN_MODIFY_UNIT_LEVEL_REQ`) · direction **C2S** · PutInto `0x32A46AD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iLevel
INT      m_iEXP
```

#### `KEGS_ADMIN_NPC_UNIT_CREATE_REQ`
event **`0x353`** (`EGS_ADMIN_NPC_UNIT_CREATE_REQ`) · direction **C2S** · PutInto `0x32A53D50` · GetFrom `0x32A53DC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kNPCUnitReq: KNPCUnitReq
    INT      m_UID
    INT      m_NPCID
    CHAR     m_Level
    m_vPos: VECTOR3
        FLOAT    x
        FLOAT    y
        FLOAT    z
    INT      m_nStartPos
    m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    INT      m_iGroupID
    BOOL     m_bAggressive
    BOOL     m_bActive
    FLOAT    m_fDelayTime
    CHAR     m_KeyCode
    BOOL     m_bFocusCamera
    BOOL     m_bShowGage
    m_AddPos: VECTOR3
        FLOAT    x
        FLOAT    y
        FLOAT    z
    BOOL     m_bHasBossGage
    BOOL     m_bShowBossName
    BOOL     m_bShowSubBossName
    BOOL     m_bSiegeMode
    BOOL     m_bIsRight
    BOOL     m_bNoDrop
    FLOAT    m_fUnitScale
    CHAR     m_cTeamNum
    CHAR     m_cAIType
    INT64    m_iAllyUID
    CHAR     m_cAllyTeam
    CHAR     m_cMonsterGrade
    USHORT   m_usBossGaugeHPLines
    BOOL     m_bAllyNpc
    BOOL     m_bAttributeNpc
    CHAR     m_cCreateMonsterType
    FLOAT    m_fShowBossNameDelayTime
    BOOL     m_bStopAtStartState
    INT      m_iBossGroupID
CHAR     m_cAttrib1
CHAR     m_cAttrib2
CHAR     m_cSA1
CHAR     m_cSA2
```

#### `KEGS_ADMIN_OBSERVER_MODE_REQ`
event **`0x3BF`** (`EGS_ADMIN_OBSERVER_MODE_REQ`) · direction **C2S** · PutInto `0x32A55610` · GetFrom `0x32A55630`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bObserverMode
```

#### `KEGS_ADMIN_PSHOP_AGENCY_CHEAT_REQ`
event **`0x325`** (`EGS_ADMIN_PSHOP_AGENCY_CHEAT_REQ`) · direction **C2S** · PutInto `0x32A52C90` · GetFrom `0x32A52CB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_sPeriod
```

#### `KEGS_ADMIN_SET_PC_BANG_REQ`
event **`0x1B3`** (`EGS_ADMIN_SET_PC_BANG_REQ`) · direction **C2S** · PutInto `0x32A4AF70` · GetFrom `0x32A4AFA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bOn
INT      m_iPcBangType
```

#### `KEGS_ADMIN_SET_TOTAL_DANGEROUS_VALUE_REQ`
event **`0x46A`** (`EGS_ADMIN_SET_TOTAL_DANGEROUS_VALUE_REQ`) · direction **C2S** · PutInto `0x32A40150` · GetFrom `0x32A40190`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iBattleFieldID
INT      m_iTotalDangerousValue
BOOL     m_bSet
```

#### `KEGS_ADMIN_SHOW_ED_CHEAT_REQ`
event **`0x301`** (`EGS_ADMIN_SHOW_ED_CHEAT_REQ`) · direction **C2S** · PutInto `0x32A52710`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_ALL_COMPLETED_QUEST_COMPLETE_REQ`
event **`0xFD`** (`EGS_ALL_COMPLETED_QUEST_COMPLETE_REQ`) · direction **C2S** · PutInto `0x32A471C0` · GetFrom `0x32A47280`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecQuestCompleteReq  VECTOR<KEGS_QUEST_COMPLETE_REQ>  ; i32 count, then count × element, in order
    KEGS_QUEST_COMPLETE_REQ
        INT      m_iQuestID
        INT      m_iTalkNPCID
        m_mapSelectItemID  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                INT
        BOOL     m_bAutoComplete
```

#### `KEGS_APPLY_COUPON_REQ`
event **`0x1A7`** (`EGS_APPLY_COUPON_REQ`) · direction **C2S** · PutInto `0x32A4A510`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iCouponType
```

#### `KEGS_APPLY_JOIN_GUILD_REQ`
event **`0x2CB`** (`EGS_APPLY_JOIN_GUILD_REQ`) · direction **C2S** · PutInto `0x32A50F90` · GetFrom `0x32A50FD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildUID
WSTRING  m_wstrMessage
BOOL     m_bOldApplyDelete
```

#### `KEGS_ATTRIB_ATTACH_ITEM_REQ`
event **`0x306`** (`EGS_ATTRIB_ATTACH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A52850` · GetFrom `0x32A52890`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iDestItemUID
INT64    m_iAttachItemUID
```

#### `KEGS_ATTRIB_ENCHANT_ITEM_REQ`
event **`0x210`** (`EGS_ATTRIB_ENCHANT_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4D8F0` · GetFrom `0x32A4D940`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
CHAR     m_cAttribEnchantSlotNo
CHAR     m_cAttribEnchantID
```

#### `KEGS_AUTH_SECOND_SECURITY_REQ`
event **`0x327`** (`EGS_AUTH_SECOND_SECURITY_REQ`) · direction **C2S** · PutInto `0x32A53070` · GetFrom `0x32A530A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
WSTRING  m_wstrSecondPW
```

#### `KEGS_AUTO_PARTY_MAKING_SUCCESS_REPLY_NOT`
event **`0x386`** (`EGS_AUTO_PARTY_MAKING_SUCCESS_REPLY_NOT`) · direction **C2S** · PutInto `0x32A547D0` · GetFrom `0x32A547F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bGameStartAgree
```

#### `KEGS_BAD_ATTITUDE_USER_CHECK_INFO_NOT`
event **`0x3C6`** (`EGS_BAD_ATTITUDE_USER_CHECK_INFO_NOT`) · direction **C2S** · PutInto `0x32A559B0` · GetFrom `0x32A55A00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iStageID
INT      m_iSubStageID
INT      m_iComboScore
INT      m_iTechScore
```

#### `KEGS_BAN_USER_REQ`
event **`0x70`** (`EGS_BAN_USER_REQ`) · direction **C2S** · PutInto `0x32A43400` · GetFrom `0x32A43420`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_BATTLE_FIELD_JOIN_USER_LOAD_COMPLETE_NOT`
event **`0x375`** (`EGS_BATTLE_FIELD_JOIN_USER_LOAD_COMPLETE_NOT`) · direction **C2S** · PutInto `0x32A54330` · GetFrom `0x32A54350`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iLoadedUnitUID
```

#### `KEGS_BILL_GET_PURCHASED_CASH_ITEM_REQ`
event **`0x4A1`** (`EGS_BILL_GET_PURCHASED_CASH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A59970` · GetFrom `0x32A599D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iTransNo
INT      m_iProductNo
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
UCHAR    m_byteProductKind
```

#### `KEGS_BILL_INVENTORY_INQUIRY_REQ`
event **`0x49F`** (`EGS_BILL_INVENTORY_INQUIRY_REQ`) · direction **C2S** · PutInto `0x32A595E0` · GetFrom `0x32A59610`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_nItemPerPage
INT      m_iCurrentPage
```

#### `KEGS_BILL_PRODUCT_INFO_REQ`
event **`0x49D`** (`EGS_BILL_PRODUCT_INFO_REQ`) · direction **C2S** · PutInto `0x32A593B0` · GetFrom `0x32A593C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iPage
```

#### `KEGS_BOSS_FIELD_LOG_NOT`
event **`0x46F`** (`EGS_BOSS_FIELD_LOG_NOT`) · direction **C2S**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapGivenDamage  MAP<INT64,INT64>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        INT64
m_mapAttackDamage  MAP<INT64,INT64>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        INT64
```

> **Note:** Verified end-to-end: the sender `SendPacket<KEGS_BOSS_FIELD_LOG_NOT>` @`0x32E50F00` calls `SerializeHelper::PutInto` @`0x32A40440`, which is `KSerializer::Put<std::map<__int64,__int64>>` applied twice — `m_mapGivenDamage` then `m_mapAttackDamage`, in declaration order (each map: i32 count + count x (i64,i64)). IDA types the argument as `std::_Tree_node<std::pair<__int64,__int64>> *`, so no `const KEGS_*` overload exists for the catalog to index (`analysis/audit_wire_order.py` HANDLER_EVIDENCE).

#### `KEGS_BREAK_PERSONAL_SHOP_REQ`
event **`0x1C1`** (`EGS_BREAK_PERSONAL_SHOP_REQ`) · direction **C2S** · PutInto `0x32A4B5A0` · GetFrom `0x32A4B5B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
```

#### `KEGS_BUY_CASH_ITEM_REQ`
event **`0x1E9`** (`EGS_BUY_CASH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4CB70` · GetFrom `0x32A4CBB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<KNXBTPurchaseReqInfo>  ; i32 count, then count × element, in order
    KNXBTPurchaseReqInfo
        UINT     m_ulProductNo
        USHORT   m_usOrderQuantity
BOOL     m_bIsWishList
INT      m_iUseCashType
```

#### `KEGS_BUY_ED_ITEM_REQ`
event **`0xEF`** (`EGS_BUY_ED_ITEM_REQ`) · direction **C2S** · PutInto `0x32A46C00` · GetFrom `0x32A46C50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bDebug
SHORT    m_sPeriod
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_BUY_PERSONAL_SHOP_ITEM_REQ`
event **`0x1BD`** (`EGS_BUY_PERSONAL_SHOP_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4B4C0` · GetFrom `0x32A4B500`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iItemID
INT      m_iQuantity
```

#### `KEGS_CALL_MY_LOVER_AGREE_ROOM_NOT`
event **`0x40C`** (`EGS_CALL_MY_LOVER_AGREE_ROOM_NOT`) · direction **C2S** · PutInto `0x32A57140` · GetFrom `0x32A571E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bAgree
INT      m_iBattleFieldID
INT64    m_RoomUID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
INT64    m_iCalledUserUID
INT64    m_iCalledGSUID
CHAR     m_cCallType
```

#### `KEGS_CALL_MY_LOVER_AGREE_VILLAGE_NOT`
event **`0x40A`** (`EGS_CALL_MY_LOVER_AGREE_VILLAGE_NOT`) · direction **C2S** · PutInto `0x32A56E40` · GetFrom `0x32A56ED0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bAgree
INT      m_iMapID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
INT64    m_iCalledUserUID
INT64    m_iCalledGSUID
CHAR     m_cCallType
```

#### `KEGS_CALL_MY_LOVER_REQ`
event **`0x406`** (`EGS_CALL_MY_LOVER_REQ`) · direction **C2S** · PutInto `0x32A56BF0` · GetFrom `0x32A56C70`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iMapID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
```

#### `KEGS_CATCH_HACKUSER_INFO_NOT`
event **`0x4CC`** (`EGS_CATCH_HACKUSER_INFO_NOT`) · direction **C2S** · PutInto `0x32A41110` · GetFrom `0x32A41160`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
INT64    m_iUnitUID
INT      m_iCrashType
```

#### `KEGS_CHANGE_GUILD_MEMBER_GRADE_REQ`
event **`0x28F`** (`EGS_CHANGE_GUILD_MEMBER_GRADE_REQ`) · direction **C2S** · PutInto `0x32A500A0` · GetFrom `0x32A500E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
UCHAR    m_ucMemberShipGrade
```

#### `KEGS_CHANGE_GUILD_MEMBER_MESSAGE_REQ`
event **`0x295`** (`EGS_CHANGE_GUILD_MEMBER_MESSAGE_REQ`) · direction **C2S** · PutInto `0x32A50240` · GetFrom `0x32A50270`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
WSTRING  m_wstrMessage
```

#### `KEGS_CHANGE_GUILD_MESSAGE_REQ`
event **`0x291`** (`EGS_CHANGE_GUILD_MESSAGE_REQ`) · direction **C2S** · PutInto `0x32A50190`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CHANGE_GUILD_NAME_CHECK_REQ`
event **`0x299`** (`EGS_CHANGE_GUILD_NAME_CHECK_REQ`) · direction **C2S** · PutInto `0x32A50300`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CHANGE_GUILD_NAME_REQ`
event **`0x29B`** (`EGS_CHANGE_GUILD_NAME_REQ`) · direction **C2S** · PutInto `0x32A50320` · GetFrom `0x32A50370`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
UINT     m_ulOrderNo
UINT     m_ulProductNo
INT      m_iQuantity
```

#### `KEGS_CHANGE_INVENTORY_SLOT_ITEM_REQ`
event **`0x109`** (`EGS_CHANGE_INVENTORY_SLOT_ITEM_REQ`) · direction **C2S** · PutInto `0x32A473E0` · GetFrom `0x32A47440`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cFromSlotType
INT      m_iFromSlotID
CHAR     m_cToSlotType
INT      m_iToSlotID
INT64    m_iShareUnitUID
```

#### `KEGS_CHANGE_LOVE_WORD_REQ`
event **`0x421`** (`EGS_CHANGE_LOVE_WORD_REQ`) · direction **C2S** · PutInto `0x32A57A40` · GetFrom `0x32A57A70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
WSTRING  m_wstrNewLoveWord
```

#### `KEGS_CHANGE_MAP_REQ`
event **`0x7C`** (`EGS_CHANGE_MAP_REQ`) · direction **C2S** · PutInto `0x32A43670` · GetFrom `0x32A43690`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_WorldID
```

#### `KEGS_CHANGE_MOTION_REQ`
event **`0x8B`** (`EGS_CHANGE_MOTION_REQ`) · direction **C2S** · PutInto `0x32A43A80` · GetFrom `0x32A43AA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cMotionID
```

#### `KEGS_CHANGE_NICK_NAME_REQ`
event **`0x1AF`** (`EGS_CHANGE_NICK_NAME_REQ`) · direction **C2S** · PutInto `0x32A4ADB0` · GetFrom `0x32A4AE00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
WSTRING  m_wstrNickName
BOOL     m_bCheckOnly
```

#### `KEGS_CHANGE_OPTION_PLAY_GUIDE_REQ`
event **`0xED`** (`EGS_CHANGE_OPTION_PLAY_GUIDE_REQ`) · direction **C2S** · PutInto `0x32A46BD0` · GetFrom `0x32A46BF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bOn
```

#### `KEGS_CHANGE_PITIN_REQ`
event **`0x79`** (`EGS_CHANGE_PITIN_REQ`) · direction **C2S** · PutInto `0x32A435D0` · GetFrom `0x32A435F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bPitIn
```

#### `KEGS_CHANGE_PLAY_TIME_LIMIT_REQ`
event **`0x82`** (`EGS_CHANGE_PLAY_TIME_LIMIT_REQ`) · direction **C2S** · PutInto `0x32A43800` · GetFrom `0x32A43820`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
FLOAT    m_fPlayTime  (resolved)
```

#### `KEGS_CHANGE_PVP_ROOM_NAME_REQ`
event **`0x4A8`** (`EGS_CHANGE_PVP_ROOM_NAME_REQ`) · direction **C2S** · PutInto `0x32A40DF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CHANGE_PVP_ROOM_PUBLIC_REQ`
event **`0x4A5`** (`EGS_CHANGE_PVP_ROOM_PUBLIC_REQ`) · direction **C2S** · PutInto `0x32A40D00` · GetFrom `0x32A40D30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bPublic
WSTRING  m_wstrPassword
```

#### `KEGS_CHANGE_READY_REQ`
event **`0x76`** (`EGS_CHANGE_READY_REQ`) · direction **C2S** · PutInto `0x32A43510` · GetFrom `0x32A43530`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bReady
```

#### `KEGS_CHANGE_SECOND_SECURITY_PW_REQ`
event **`0x32F`** (`EGS_CHANGE_SECOND_SECURITY_PW_REQ`) · direction **C2S** · PutInto `0x32A531B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
WSTRING  m_wstrNewSecondPW
```

#### `KEGS_CHANGE_SKILL_SLOT_REQ`
event **`0x128`** (`EGS_CHANGE_SKILL_SLOT_REQ`) · direction **C2S** · PutInto `0x32A48360` · GetFrom `0x32A48390`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSlotID
INT      m_iSkillID
```

#### `KEGS_CHANGE_SLOT_OPEN_REQ`
event **`0x7F`** (`EGS_CHANGE_SLOT_OPEN_REQ`) · direction **C2S** · PutInto `0x32A436F0` · GetFrom `0x32A43720`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_SlotIndex
CHAR     m_SlotState
```

#### `KEGS_CHANGE_TEAM_REQ`
event **`0x73`** (`EGS_CHANGE_TEAM_REQ`) · direction **C2S** · PutInto `0x32A43430` · GetFrom `0x32A43450`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_TeamNum
```

#### `KEGS_CHANGE_WINNING_NUM_KILL_REQ`
event **`0x85`** (`EGS_CHANGE_WINNING_NUM_KILL_REQ`) · direction **C2S** · PutInto `0x32A43860` · GetFrom `0x32A43870`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iWinKillNum
```

#### `KEGS_CHAT_OPTION_INFO_WRITE_REQ`
event **`0x397`** (`EGS_CHAT_OPTION_INFO_WRITE_REQ`) · direction **C2S** · PutInto `0x32A550F0` · GetFrom `0x32A55120`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UCHAR    m_cIndex
BOOL     m_bValue
```

#### `KEGS_CHAT_REQ`
event **`0x88`** (`EGS_CHAT_REQ`) · direction **C2S** · PutInto `0x32A438A0` · GetFrom `0x32A43910`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cChatPacketType
CHAR     m_cRoomChatType
INT64    m_ToUnitUID
WSTRING  m_wstrRecieverUnitNickName
WSTRING  m_wstrMsg
```

#### `KEGS_CHECK_CHANNEL_CHANGE_REQ`
event **`0x38`** (`EGS_CHECK_CHANNEL_CHANGE_REQ`) · direction **C2S** · PutInto `0x32A41E80` · GetFrom `0x32A41E90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iChannelID
```

#### `KEGS_CHECK_EXIST_MONSTER_UID_REQ`
event **`0x3D0`** (`EGS_CHECK_EXIST_MONSTER_UID_REQ`) · direction **C2S** · PutInto `0x32A55BE0` · GetFrom `0x32A55BF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
```

#### `KEGS_CHECK_MACHINE_ID_REQ`
event **`0x356`** (`EGS_CHECK_MACHINE_ID_REQ`) · direction **C2S** · PutInto `0x32A539A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
STRING   m_strMachineID
```

> **Note:** PutInto body writes the string member inline (u32 byte length + raw bytes), which the helper scan did not capture; layout below is from the struct definition — std::string m_strMachineID via the string path.

#### `KEGS_CHECK_NICK_NAME_REQ`
event **`0x402`** (`EGS_CHECK_NICK_NAME_REQ`) · direction **C2S** · PutInto `0x32A56A50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CHECK_PRESENT_CASH_INVENTORY_NOT`
event **`0x20A`** (`EGS_CHECK_PRESENT_CASH_INVENTORY_NOT`) · direction **C2S** · PutInto `0x32A4D650` · GetFrom `0x32A4D680`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_ulOrderNo
UINT     m_ulProductNo
```

#### `KEGS_CHECK_SUM_REQ`
event **`0x170`** (`EGS_CHECK_SUM_REQ`) · direction **C2S** · PutInto `0x32A49630`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_mapCheckSum  MAP<WSTRING,WSTRING>  ; i32 count, then count × (key, value), ascending key order
    key:
        WSTRING
    value:
        WSTRING
UINT     m_ProtectTableCSVal
```

#### `KEGS_CLIENT_QUIT_REQ`
event **`0xE9`** (`EGS_CLIENT_QUIT_REQ`) · direction **C2S** · PutInto `0x32A469B0` · GetFrom `0x32A46A60`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iReason
m_ErrorMsgInfoList  VECTOR<KErrorMsgInfo>  ; i32 count, then count × element, in order
    KErrorMsgInfo
        INT      m_iErrorMsgID
        WSTRING  m_wstrErrorMsg
```

#### `KEGS_COMMANDS_FOR_PETS_REQ`
event **`0x2EE`** (`EGS_COMMANDS_FOR_PETS_REQ`) · direction **C2S** · PutInto `0x32A52060` · GetFrom `0x32A52080`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cActionType
```

#### `KEGS_COMMUNITY_USER_LIST_MONITORING_MODE_REQ`
event **`0x367`** (`EGS_COMMUNITY_USER_LIST_MONITORING_MODE_REQ`) · direction **C2S** · PutInto `0x32A53B90` · GetFrom `0x32A53BC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_uiViewPage
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_COMMUNITY_USER_LIST_REQ`
event **`0x23B`** (`EGS_COMMUNITY_USER_LIST_REQ`) · direction **C2S** · PutInto `0x32A4E650` · GetFrom `0x32A4E680`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_uiViewPage
BOOL     m_bMode
```

#### `KEGS_CONNECT_CHANNEL_CHANGE_REQ`
event **`0x3A`** (`EGS_CONNECT_CHANNEL_CHANGE_REQ`) · direction **C2S** · PutInto `0x32A41EA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kConnectReq: KEGS_CONNECT_REQ
    WSTRING  m_wstrVersion
m_kVerifyAccountReq: KUserAuthenticateReq
    BOOL     m_bDebugAuth
    WSTRING  m_wstrUserID
    WSTRING  m_wstrPasswd
    WSTRING  m_wstrHWID
    STRING   m_strMachineID
    INT      m_iChannelingCode
    BOOL     m_bManualLogin
m_kSelectUnitReq: KEGS_SELECT_UNIT_REQ
    INT64    m_iUnitUID
    m_setCodeEventScriptID  SET<INT>  ; i32 count, then count × element (ascending key order)
        INT
```

#### `KEGS_CONNECT_REQ`
event **`0x1A`** (`EGS_CONNECT_REQ`) · direction **C2S** · PutInto `0x32A3A630`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_COUPLE_PROPOSE_AGREE_NOT`
event **`0x3FA`** (`EGS_COUPLE_PROPOSE_AGREE_NOT`) · direction **C2S** · PutInto `0x32A56340` · GetFrom `0x32A563E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cAnswer
INT64    m_iRequestUnitUID
WSTRING  m_wstrRequestUnitName
INT64    m_iAcceptUserUID
UCHAR    m_ucAcceptUnitLevel
CHAR     m_cAcceptUnitClass
INT64    m_iAcceptUnitUID
WSTRING  m_wstrAcceptUnitName
```

#### `KEGS_COUPLE_PROPOSE_REQ`
event **`0x3F7`** (`EGS_COUPLE_PROPOSE_REQ`) · direction **C2S** · PutInto `0x32A56260`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CREATE_GUILD_REQ`
event **`0x281`** (`EGS_CREATE_GUILD_REQ`) · direction **C2S** · PutInto `0x32A4F990` · GetFrom `0x32A4F9E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
WSTRING  m_wstrGuildName
WSTRING  m_wstrGuildMessage
```

#### `KEGS_CREATE_NEW_UNIT_REQ`
event **`0x487`** (`EGS_CREATE_NEW_UNIT_REQ`) · direction **C2S** · PutInto `0x32A58EE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iClass
INT      m_iServerGroup
```

#### `KEGS_CREATE_PET_REQ`
event **`0x2E7`** (`EGS_CREATE_PET_REQ`) · direction **C2S** · PutInto `0x32A51D40` · GetFrom `0x32A51D70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
WSTRING  m_wstrPetName
```

#### `KEGS_CREATE_PVP_ITEM_REQ`
event **`0x2B3`** (`EGS_CREATE_PVP_ITEM_REQ`) · direction **C2S** · PutInto `0x32A50B00` · GetFrom `0x32A50B10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iPositionIndex
```

#### `KEGS_CREATE_RIDING_PET_REQ`
event **`0x42E`** (`EGS_CREATE_RIDING_PET_REQ`) · direction **C2S** · PutInto `0x32A57E40` · GetFrom `0x32A57E60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
```

#### `KEGS_CREATE_ROOM_REQ`
event **`0x5B`** (`EGS_CREATE_ROOM_REQ`) · direction **C2S** · PutInto `0x32A428A0` · GetFrom `0x32A428F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bObserver
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
```

#### `KEGS_CREATE_SECOND_SECURITY_REQ`
event **`0x329`** (`EGS_CREATE_SECOND_SECURITY_REQ`) · direction **C2S** · PutInto `0x32A53130`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CREATE_TC_ROOM_REQ`
event **`0x195`** (`EGS_CREATE_TC_ROOM_REQ`) · direction **C2S** · PutInto `0x32A42BA0` · GetFrom `0x32A42BB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iTCID
```

#### `KEGS_CREATE_TUTORIAL_ROOM_REQ`
event **`0x5D`** (`EGS_CREATE_TUTORIAL_ROOM_REQ`) · direction **C2S** · PutInto `0x32A42A50` · GetFrom `0x32A42A80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
```

#### `KEGS_DECIDE_TO_USE_THIS_SKILL_PAGE_REQ`
event **`0x481`** (`EGS_DECIDE_TO_USE_THIS_SKILL_PAGE_REQ`) · direction **C2S** · PutInto `0x32A58C90` · GetFrom `0x32A58CA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSkillPagesNumberDecidedToUse
```

#### `KEGS_DEFENCE_DUNGEON_WAVE_ID_NOT`
event **`0x3CB`** (`EGS_DEFENCE_DUNGEON_WAVE_ID_NOT`) · direction **C2S** · PutInto `0x32A55BC0` · GetFrom `0x32A55BD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iWaveID
```

#### `KEGS_DELETE_APPLY_JOIN_GUILD_REQ`
event **`0x2D1`** (`EGS_DELETE_APPLY_JOIN_GUILD_REQ`) · direction **C2S** · PutInto `0x32A512B0` · GetFrom `0x32A512D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_DELETE_FRIEND_GROUP_REQ`
event **`0x26C`** (`EGS_DELETE_FRIEND_GROUP_REQ`) · direction **C2S** · PutInto `0x32A3B230` · GetFrom `0x32A3B250`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cGroupID
```

#### `KEGS_DELETE_ITEM_REQ`
event **`0x10F`** (`EGS_DELETE_ITEM_REQ`) · direction **C2S** · PutInto `0x32A476A0` · GetFrom `0x32A476D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iQuantity
```

#### `KEGS_DELETE_LETTER_REQ`
event **`0x1E2`** (`EGS_DELETE_LETTER_REQ`) · direction **C2S** · PutInto `0x32A4C970` · GetFrom `0x32A4C980`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_DELETE_SECOND_SECURITY_VERIFY_REQ`
event **`0x32D`** (`EGS_DELETE_SECOND_SECURITY_VERIFY_REQ`) · direction **C2S** · PutInto `0x32A53150`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
BOOL     m_bDelete
```

#### `KEGS_DEL_BLACKLIST_USER_REQ`
event **`0x16B`** (`EGS_DEL_BLACKLIST_USER_REQ`) · direction **C2S** · PutInto `0x32A49580` · GetFrom `0x32A495A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_DEL_TUTORIAL_REQ`
event **`0x1F0`** (`EGS_DEL_TUTORIAL_REQ`) · direction **C2S** · PutInto `0x32A4CED0` · GetFrom `0x32A4CEF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_DUNGEON_PLAY_INFO_TO_SERVER_NOT`
event **`0xA4`** (`EGS_DUNGEON_PLAY_INFO_TO_SERVER_NOT`) · direction **C2S** · PutInto `0x32A44150` · GetFrom `0x32A441C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_ComboScore
INT      m_TechScore
INT      m_nDamageCount
INT      m_iTotalAttackedDamage
INT      m_iTotalRecoveryHP
INT      m_iUsingKindOfSkill
```

#### `KEGS_DUNGEON_SECRET_STAGE_ENTER_SELECT_NOT`
event **`0x272`** (`EGS_DUNGEON_SECRET_STAGE_ENTER_SELECT_NOT`) · direction **C2S** · PutInto `0x32A4F4E0` · GetFrom `0x32A4F500`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bWantToEnterSecretStage
```

#### `KEGS_DUNGEON_STAGE_LOAD_COMPLETE_REQ`
event **`0xBA`** (`EGS_DUNGEON_STAGE_LOAD_COMPLETE_REQ`) · direction **C2S** · PutInto `0x32A45CF0` · GetFrom `0x32A45D10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsSecretStage
```

#### `KEGS_DUNGEON_STAGE_LOAD_REQ`
event **`0xB7`** (`EGS_DUNGEON_STAGE_LOAD_REQ`) · direction **C2S** · PutInto `0x32A45AC0` · GetFrom `0x32A45AF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iStageID
SHORT    m_sPartyFever
```

#### `KEGS_DUNGEON_SUB_STAGE_CLEAR_REQ`
event **`0x470`** (`EGS_DUNGEON_SUB_STAGE_CLEAR_REQ`) · direction **C2S** · PutInto `0x32A58900` · GetFrom `0x32A58910`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iClearConditionIndex
```

#### `KEGS_DUNGEON_SUB_STAGE_GO_NEXT_REQ`
event **`0xC1`** (`EGS_DUNGEON_SUB_STAGE_GO_NEXT_REQ`) · direction **C2S** · PutInto `0x32A45E00` · GetFrom `0x32A45E30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_iBeforeStageID
CHAR     m_iNextStageID
```

#### `KEGS_DUNGEON_SUB_STAGE_LOAD_COMPLETE_REQ`
event **`0xC4`** (`EGS_DUNGEON_SUB_STAGE_LOAD_COMPLETE_REQ`) · direction **C2S** · PutInto `0x32A45EC0` · GetFrom `0x32A45EE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_iSubStageID
```

#### `KEGS_DUNGEON_SUB_STAGE_OPEN_REQ`
event **`0xBE`** (`EGS_DUNGEON_SUB_STAGE_OPEN_REQ`) · direction **C2S** · PutInto `0x32A45DA0` · GetFrom `0x32A45DC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_iSubStageID
```

#### `KEGS_ED_MONITORING_BLOCK_REQ`
event **`0x365`** (`EGS_ED_MONITORING_BLOCK_REQ`) · direction **C2S** · PutInto `0x32A53B00` · GetFrom `0x32A53B40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
UCHAR    m_ucType
```

#### `KEGS_ENCHANT_ATTACH_ITEM_REQ`
event **`0x22D`** (`EGS_ENCHANT_ATTACH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4E040` · GetFrom `0x32A4E080`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iDestItemUID
INT64    m_iAttachItemUID
```

#### `KEGS_ENCHANT_ITEM_REQ`
event **`0x1CE`** (`EGS_ENCHANT_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4BA50` · GetFrom `0x32A4BAE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
BOOL     m_bIsRareEnchantStone
BOOL     m_bIsNewEnchant
BOOL     m_bIsSupportMaterial
BOOL     m_bIsEnchantPlus
BOOL     m_bIsDestroyGuard
BOOL     m_bDebug
```

#### `KEGS_END_GAME_REQ`
event **`0xC7`** (`EGS_END_GAME_REQ`) · direction **C2S** · PutInto `0x32A45F20` · GetFrom `0x32A45F30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iWinTeam
```

#### `KEGS_END_TC_GAME_REQ`
event **`0x197`** (`EGS_END_TC_GAME_REQ`) · direction **C2S** · PutInto `0x32A49F40` · GetFrom `0x32A49F60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsSuccess
```

#### `KEGS_ENTER_DEFENCE_DUNGEON_POPUP_REPLY_NOT`
event **`0x43B`** (`EGS_ENTER_DEFENCE_DUNGEON_POPUP_REPLY_NOT`) · direction **C2S** · PutInto `0x32A582C0` · GetFrom `0x32A582E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bAgree
```

#### `KEGS_ENTRY_POINT_CHANGE_NICK_NAME_REQ`
event **`0x490`** (`EGS_ENTRY_POINT_CHANGE_NICK_NAME_REQ`) · direction **C2S** · PutInto `0x32A590C0` · GetFrom `0x32A59120`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iServerGroup
INT64    m_iUnitUID
WSTRING  m_wstrNickName
BOOL     m_bCheckOnly
```

#### `KEGS_ENTRY_POINT_CHECK_NICK_NAME_REQ`
event **`0x489`** (`EGS_ENTRY_POINT_CHECK_NICK_NAME_REQ`) · direction **C2S** · PutInto `0x32A58FF0` · GetFrom `0x32A59020`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iServerGroup
WSTRING  m_wstrNickName
```

#### `KEGS_ENTRY_POINT_DELETE_UNIT_REQ`
event **`0x488`** (`EGS_ENTRY_POINT_DELETE_UNIT_REQ`) · direction **C2S** · PutInto `0x32A58F60` · GetFrom `0x32A58FB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iUserUID
INT      m_iServerGroup
```

#### `KEGS_EQUIP_TITLE_REQ`
event **`0x21F`** (`EGS_EQUIP_TITLE_REQ`) · direction **C2S** · PutInto `0x32A4DC10` · GetFrom `0x32A4DC20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iTitleID
```

#### `KEGS_FEED_PETS_REQ`
event **`0x2F4`** (`EGS_FEED_PETS_REQ`) · direction **C2S** · PutInto `0x32A522D0` · GetFrom `0x32A522F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
```

#### `KEGS_FIELD_LOADING_COMPLETE_REQ`
event **`0x233`** (`EGS_FIELD_LOADING_COMPLETE_REQ`) · direction **C2S** · PutInto `0x32A4E1F0` · GetFrom `0x32A4E280`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_ucLastTouchLineIndex
USHORT   m_usLastPosValue
```

#### `KEGS_FIELD_UNIT_SYNC_DATA_NOT`
event **`0x237`** (`EGS_FIELD_UNIT_SYNC_DATA_NOT`) · direction **C2S** · PutInto `0x32A4E3F0` · GetFrom `0x32A4E4A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
m_vecFieldFrame  VECTOR<KFieldFrameInfo>  ; i32 count, then count × element, in order
    KFieldFrameInfo
        UCHAR    m_StateID
        UCHAR    m_FrameCount
BOOL     m_bIsRight
UCHAR    m_ucLastTouchLineIndex
USHORT   m_usLastPosValue
```

#### `KEGS_FORCED_EXIT_VOTE_REQ`
event **`0x3C8`** (`EGS_FORCED_EXIT_VOTE_REQ`) · direction **C2S** · PutInto `0x32A55A80` · GetFrom `0x32A55AC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
BOOL     m_bWantForceExit
```

#### `KEGS_FRAME_AVERAGE_REQ`
event **`0x1AD`** (`EGS_FRAME_AVERAGE_REQ`) · direction **C2S** · PutInto `0x32A4AC40` · GetFrom `0x32A4AC80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cGameType
INT      m_iTotalFrame
INT      m_iFrameAverage
```

#### `KEGS_GAME_LOADING_REQ`
event **`0x94`** (`EGS_GAME_LOADING_REQ`) · direction **C2S** · PutInto `0x32A43CE0` · GetFrom `0x32A43D10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iLoadingProgress
INT      m_iUnitLevel
```

#### `KEGS_GATHER_GIVE_UP_QUEST_REQ`
event **`0x100`** (`EGS_GATHER_GIVE_UP_QUEST_REQ`) · direction **C2S** · PutInto `0x32A47370` · GetFrom `0x32A47380`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
```

#### `KEGS_GET_APPLY_JOIN_GUILD_LIST_REQ`
event **`0x2CD`** (`EGS_GET_APPLY_JOIN_GUILD_LIST_REQ`) · direction **C2S** · PutInto `0x32A51010` · GetFrom `0x32A51020`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_uiViewPage
```

#### `KEGS_GET_GUILD_AD_LIST_REQ`
event **`0x2C3`** (`EGS_GET_GUILD_AD_LIST_REQ`) · direction **C2S** · PutInto `0x32A50C90` · GetFrom `0x32A50CC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cSortType
UINT     m_uiViewPage
```

#### `KEGS_GET_GUILD_SKILL_IN_BOARD_REQ`
event **`0x2C5`** (`EGS_GET_GUILD_SKILL_IN_BOARD_REQ`) · direction **C2S** · PutInto `0x32A50E10` · GetFrom `0x32A50E20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildUID
```

#### `KEGS_GET_GUILD_SKILL_REQ`
event **`0x2A5`** (`EGS_GET_GUILD_SKILL_REQ`) · direction **C2S** · PutInto `0x32A50510` · GetFrom `0x32A50520`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildSkillID
```

#### `KEGS_GET_GUILD_USER_LIST_REQ`
event **`0x284`** (`EGS_GET_GUILD_USER_LIST_REQ`) · direction **C2S** · PutInto `0x32A4FAA0` · GetFrom `0x32A4FAD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_uiViewPage
CHAR     m_cGuildUserListType
```

#### `KEGS_GET_ITEM_REQ`
event **`0xD9`** (`EGS_GET_ITEM_REQ`) · direction **C2S** · PutInto `0x32A46410` · GetFrom `0x32A46440`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iDropItemUID
m_kItemInfo: KItemInfo
    INT      m_iItemID
    CHAR     m_cUsageType
    INT      m_iQuantity
    SHORT    m_sEndurance
    UCHAR    m_ucSealData
    CHAR     m_cEnchantLevel
    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
        CHAR     m_cAttribEnchant0
        CHAR     m_cAttribEnchant1
        CHAR     m_cAttribEnchant2
    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    CHAR     m_cItemState
    SHORT    m_sPeriod
    WSTRING  m_wstrExpirationDate
    UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_GET_PET_LIST_REQ`
event **`0x2E9`** (`EGS_GET_PET_LIST_REQ`) · direction **C2S** · PutInto `0x32A51E40` · GetFrom `0x32A51E50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_nViewPage
```

#### `KEGS_GET_POST_LETTER_LIST_REQ`
event **`0x1D8`** (`EGS_GET_POST_LETTER_LIST_REQ`) · direction **C2S** · PutInto `0x32A4C210` · GetFrom `0x32A4C240`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cLetterListType
INT      m_iPostPageNo
```

#### `KEGS_GET_PURCHASED_CASH_ITEM_REQ`
event **`0x1AB`** (`EGS_GET_PURCHASED_CASH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4A740` · GetFrom `0x32A4A7E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_ulOrderNo
UINT     m_ulProductNo
WSTRING  m_wstrProductID
USHORT   m_usProductExpire
USHORT   m_usProductPieces
UCHAR    m_byteProductKind
INT      m_iQuantity
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_GET_PURCHASED_PACKAGE_CASH_ITEM_REQ`
event **`0x205`** (`EGS_GET_PURCHASED_PACKAGE_CASH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4A950` · GetFrom `0x32A4AAA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
UINT     m_ulOrderNo
UINT     m_ulPackageProductNo
WSTRING  m_wstrPackageProductID
UCHAR    m_byteProductKind
m_vecPickUpPackageInfo  VECTOR<KNXBTPickUpPackageInfo>  ; i32 count, then count × element, in order
    KNXBTPickUpPackageInfo
        UINT     m_ulProductNo
        WSTRING  m_wstrProductID
        SHORT    m_sProductExpire
        USHORT   m_usProductPieces
        INT      m_iSubProductNo
m_mapSocketForCash  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_mapSocketGroupIDForCash  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
INT      m_iProductID
```

#### `KEGS_GET_RANKING_INFO_REQ`
event **`0x20E`** (`EGS_GET_RANKING_INFO_REQ`) · direction **C2S** · PutInto `0x32A4D750` · GetFrom `0x32A4D780`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iRankingType
UINT     m_uiViewPage
```

#### `KEGS_GET_RIDING_PET_LIST_REQ`
event **`0x426`** (`EGS_GET_RIDING_PET_LIST_REQ`) · direction **C2S** · PutInto `0x32A57B50` · GetFrom `0x32A57B70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UCHAR    m_byteViewPage
```

#### `KEGS_GET_SHARE_BANK_REQ`
event **`0x4CD`** (`EGS_GET_SHARE_BANK_REQ`) · direction **C2S** · PutInto `0x32A59F70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iNewUnitTradeBlockDay
INT      m_iNewUnitTradeBlockUnitClass
```

#### `KEGS_GET_SKILL_REQ`
event **`0x126`** (`EGS_GET_SKILL_REQ`) · direction **C2S** · PutInto `0x32A48200` · GetFrom `0x32A48240`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
INT      m_iActiveSkillPageNumber
MAP<INT,KGetSkillInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KGetSkillInfo
            INT      m_iSkillID
            INT      m_iBeforeSkillLevel
            INT      m_iSkillLevel
            INT      m_iSpendSkillCSPoint
```

#### `KEGS_GET_TEMP_ITEM_REQ`
event **`0xDE`** (`EGS_GET_TEMP_ITEM_REQ`) · direction **C2S** · PutInto `0x32A46570` · GetFrom `0x32A46580`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iTempItemUID
```

#### `KEGS_GIVE_UP_QUEST_REQ`
event **`0xFF`** (`EGS_GIVE_UP_QUEST_REQ`) · direction **C2S** · PutInto `0x32A47350` · GetFrom `0x32A47360`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iQuestID
```

#### `KEGS_IDENTIFY_ITEM_REQ`
event **`0x212`** (`EGS_IDENTIFY_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4DA80` · GetFrom `0x32A4DAB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iQuantity
```

#### `KEGS_INIT_GUILD_SKILL_REQ`
event **`0x2AB`** (`EGS_INIT_GUILD_SKILL_REQ`) · direction **C2S** · PutInto `0x32A506F0` · GetFrom `0x32A50710`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
```

#### `KEGS_INIT_SKILL_TREE_REQ`
event **`0x12F`** (`EGS_INIT_SKILL_TREE_REQ`) · direction **C2S** · PutInto `0x32A4BE20` · GetFrom `0x32A4BE50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iActiveSkillPageNumber
```

#### `KEGS_INTRUDE_START_REQ`
event **`0x9B`** (`EGS_INTRUDE_START_REQ`) · direction **C2S** · PutInto `0x32A43EC0` · GetFrom `0x32A43ED0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_StartPosIndex
```

#### `KEGS_INVITE_GUILD_REPLY_REQ`
event **`0x28B`** (`EGS_INVITE_GUILD_REPLY_REQ`) · direction **C2S** · PutInto `0x32A4FFC0` · GetFrom `0x32A50000`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildUID
WSTRING  m_wstrSenderNickName
INT      m_iReason
```

#### `KEGS_INVITE_GUILD_REQ`
event **`0x288`** (`EGS_INVITE_GUILD_REQ`) · direction **C2S** · PutInto `0x32A4FE80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT64    m_iUnitUID
```

#### `KEGS_INVITE_PARTY_REPLY_NOT`
event **`0x13F`** (`EGS_INVITE_PARTY_REPLY_NOT`) · direction **C2S** · PutInto `0x32A48A70` · GetFrom `0x32A48AC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPartyUID
INT64    m_iHostUnitUID
CHAR     m_cReplyReason
```

#### `KEGS_INVITE_PARTY_REQ`
event **`0x13C`** (`EGS_INVITE_PARTY_REQ`) · direction **C2S** · PutInto `0x32A48740` · GetFrom `0x32A48810`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iReceiverUID
WSTRING  m_wstrNickName
INT      m_iServerGroupID
m_kCreatePartyInfo: KCreatePartyInfo
    CHAR     m_cPartyType
    INT      m_iDungeonID
    CHAR     m_DifficultyLevel
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    BOOL     m_bCheckLowLevel
    CHAR     m_cPVPGameType
```

#### `KEGS_INVITE_PVP_ROOM_REQ`
event **`0x4D`** (`EGS_INVITE_PVP_ROOM_REQ`) · direction **C2S** · PutInto `0x32A45160` · GetFrom `0x32A45180`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_ITEM_CONVERT_REQ`
event **`0x438`** (`EGS_ITEM_CONVERT_REQ`) · direction **C2S** · PutInto `0x32A581E0` · GetFrom `0x32A58210`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iQuantity
```

#### `KEGS_ITEM_EVALUATE_REQ`
event **`0x434`** (`EGS_ITEM_EVALUATE_REQ`) · direction **C2S** · PutInto `0x32A58060` · GetFrom `0x32A58080`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
```

#### `KEGS_ITEM_EXCHANGE_REQ`
event **`0x22F`** (`EGS_ITEM_EXCHANGE_REQ`) · direction **C2S** · PutInto `0x32A3FAC0` · GetFrom `0x32A3FB20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iHouseID
INT64    m_iSourceItemUID  (resolved)
INT      m_iSourceItemID
INT      m_iSourceQuantity
INT      m_iDestItemID
```

#### `KEGS_ITEM_EXTRACT_REQ`
event **`0x45B`** (`EGS_ITEM_EXTRACT_REQ`) · direction **C2S** · PutInto `0x32A585D0` · GetFrom `0x32A58600`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iQuantity
```

#### `KEGS_ITEM_MANUFACTURE_REQ`
event **`0x19F`** (`EGS_ITEM_MANUFACTURE_REQ`) · direction **C2S** · PutInto `0x32A4A1C0` · GetFrom `0x32A4A1F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iManufactureID
INT      m_iQuantity
```

#### `KEGS_JOIN_BATTLE_FIELD_REQ`
event **`0x371`** (`EGS_JOIN_BATTLE_FIELD_REQ`) · direction **C2S** · PutInto `0x32A54010` · GetFrom `0x32A54020`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kBattleFieldJoinInfo: KBattleFieldJoinInfo
    INT      m_iBattleFieldID
    INT      m_iStartPosIndex
    m_vecPartyMemberList  VECTOR<INT64>  ; i32 count, then count × element, in order
        INT64
    BOOL     m_bMoveForMyParty
    BOOL     m_bNowBattleFieldPositionInfoStartPosition
    USHORT   m_usBattleFieldPositionValue
```

#### `KEGS_JOIN_FIELD_CHANNEL_CHANGE_REQ`
event **`0x3C`** (`EGS_JOIN_FIELD_CHANNEL_CHANGE_REQ`) · direction **C2S** · PutInto `0x32A422F0` · GetFrom `0x32A42360`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iMapID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
```

#### `KEGS_JOIN_MY_PSHOP_AGENCY_REQ`
event **`0x31C`** (`EGS_JOIN_MY_PSHOP_AGENCY_REQ`) · direction **C2S** · PutInto `0x32A529E0` · GetFrom `0x32A52A00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cJoinType
```

#### `KEGS_JOIN_PERSONAL_SHOP_REQ`
event **`0x1C4`** (`EGS_JOIN_PERSONAL_SHOP_REQ`) · direction **C2S** · PutInto `0x32A4B5E0` · GetFrom `0x32A4B620`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
CHAR     m_cStageKey
```

#### `KEGS_JOIN_ROOM_REQ`
event **`0x5F`** (`EGS_JOIN_ROOM_REQ`) · direction **C2S** · PutInto `0x32A42E70` · GetFrom `0x32A42ED0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRoomUID
WSTRING  m_wstrPassword
BOOL     m_bIsObserver
BOOL     m_bInvitation
```

#### `KEGS_JOIN_SQUARE_REQ`
event **`0x62`** (`EGS_JOIN_SQUARE_REQ`) · direction **C2S** · PutInto `0x32A480A0` · GetFrom `0x32A480C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iSquareUID
```

#### `KEGS_JOIN_WEDDING_HALL_REQ`
event **`0x410`** (`EGS_JOIN_WEDDING_HALL_REQ`) · direction **C2S** · PutInto `0x32A574D0` · GetFrom `0x32A57500`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iWeddingUID
```

#### `KEGS_KICK_GUILD_MEMBER_REQ`
event **`0x293`** (`EGS_KICK_GUILD_MEMBER_REQ`) · direction **C2S** · PutInto `0x32A501B0` · GetFrom `0x32A501D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_LEAVE_PARTY_REQ`
event **`0x145`** (`EGS_LEAVE_PARTY_REQ`) · direction **C2S** · PutInto `0x32A48E70` · GetFrom `0x32A48E80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
```

#### `KEGS_LEAVE_ROOM_REQ`
event **`0x67`** (`EGS_LEAVE_ROOM_REQ`) · direction **C2S** · PutInto `0x32A430A0` · GetFrom `0x32A430F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iReason
m_kResultInfo: KDungeonPlayResultInfo
    FLOAT    m_fHP
    INT      m_nDamageCount
    INT      m_TotalScore
    INT      m_ComboScore
    INT      m_TechScore
    INT      m_iTotalGivenDamamge
    INT      m_iTotalAttackedDamage
    INT      m_iTotalSumNpcHP
    INT      m_iTotalRecoveryHP
    INT      m_iUsingKindOfSkill
    INT      m_iCommandTechScore
    INT      m_iSkillTechScore
    INT      m_iDashCount
    INT      m_iFrame
    BOOL     m_bSkillSlotType
INT      m_iBattleFieldID
m_kGamePlayNetworkInfo: KGamePlayNetworkInfoPackage
    m_vecGamePlayNetworkInfo  VECTOR<KGamePlayNetworkInfo>  ; i32 count, then count × element, in order
        KGamePlayNetworkInfo
            INT64    m_iOpponentUnitUID
            INT      m_iHolePunchingTryCount
            FLOAT    m_fP2PPlayTime
            FLOAT    m_fRelayPlayTime
```

#### `KEGS_MAKE_FRIEND_GROUP_REQ`
event **`0x268`** (`EGS_MAKE_FRIEND_GROUP_REQ`) · direction **C2S** · PutInto `0x32A3B0B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_MATCH_MAKING_SUCCESS_REPLY_NOT`
event **`0x349`** (`EGS_MATCH_MAKING_SUCCESS_REPLY_NOT`) · direction **C2S** · PutInto `0x32A53430` · GetFrom `0x32A534E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bGameStartAgree
BOOL     m_bPvpPowerMode
BOOL     m_bPvpItemMode
m_setSelectedPvpMap  SET<SHORT>  ; i32 count, then count × element (ascending key order)
    SHORT
```

#### `KEGS_MODIFY_WISH_LIST_REQ`
event **`0x1FF`** (`EGS_MODIFY_WISH_LIST_REQ`) · direction **C2S** · PutInto `0x32A4D420` · GetFrom `0x32A4D450`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
BOOL     m_bIsDelete
```

#### `KEGS_MODULE_INFO_UPDATE_NOT`
event **`0x303`** (`EGS_MODULE_INFO_UPDATE_NOT`) · direction **C2S** · PutInto `0x32A527B0` · GetFrom `0x32A527C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<WSTRING>         ; i32 count, then count × element, in order
    WSTRING
```

#### `KEGS_MOVE_FRIEND_REQ`
event **`0x266`** (`EGS_MOVE_FRIEND_REQ`) · direction **C2S** · PutInto `0x32A3AFB0` · GetFrom `0x32A3AFF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
CHAR     m_cTargetGroupID
```

#### `KEGS_MY_USER_UNIT_INFO_TO_SERVER_REQ`
event **`0xA2`** (`EGS_MY_USER_UNIT_INFO_TO_SERVER_REQ`) · direction **C2S** · PutInto `0x32A44130` · GetFrom `0x32A44140`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kMyPlayResult: KDungeonPlayResultInfo
    FLOAT    m_fHP
    INT      m_nDamageCount
    INT      m_TotalScore
    INT      m_ComboScore
    INT      m_TechScore
    INT      m_iTotalGivenDamamge
    INT      m_iTotalAttackedDamage
    INT      m_iTotalSumNpcHP
    INT      m_iTotalRecoveryHP
    INT      m_iUsingKindOfSkill
    INT      m_iCommandTechScore
    INT      m_iSkillTechScore
    INT      m_iDashCount
    INT      m_iFrame
    BOOL     m_bSkillSlotType
```

#### `KEGS_NEW_BLACKLIST_USER_REQ`
event **`0x169`** (`EGS_NEW_BLACKLIST_USER_REQ`) · direction **C2S** · PutInto `0x32A494C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_NEW_POST_BLACK_LIST_REQ`
event **`0x21B`** (`EGS_NEW_POST_BLACK_LIST_REQ`) · direction **C2S** · PutInto `0x32A4DB90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_NEW_QUEST_REQ`
event **`0xF3`** (`EGS_NEW_QUEST_REQ`) · direction **C2S** · PutInto `0x32A46E20` · GetFrom `0x32A46E50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iQuestID
INT      m_iTalkNPCID
```

#### `KEGS_NEW_USER_JOIN_REQ`
event **`0x1C`** (`EGS_NEW_USER_JOIN_REQ`) · direction **C2S** · PutInto `0x32A41650`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
WSTRING  m_wstrPassword
WSTRING  m_wstrName
UCHAR    m_byteGuestUser
```

#### `KEGS_NPC_UNIT_CREATE_REQ`
event **`0xB1`** (`EGS_NPC_UNIT_CREATE_REQ`) · direction **C2S** · PutInto `0x32A454B0` · GetFrom `0x32A454C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecNPCUnitReq  VECTOR<KNPCUnitReq>  ; i32 count, then count × element, in order
    KNPCUnitReq
        INT      m_UID
        INT      m_NPCID
        CHAR     m_Level
        m_vPos: VECTOR3
            FLOAT    x
            FLOAT    y
            FLOAT    z
        INT      m_nStartPos
        m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        INT      m_iGroupID
        BOOL     m_bAggressive
        BOOL     m_bActive
        FLOAT    m_fDelayTime
        CHAR     m_KeyCode
        BOOL     m_bFocusCamera
        BOOL     m_bShowGage
        m_AddPos: VECTOR3
            FLOAT    x
            FLOAT    y
            FLOAT    z
        BOOL     m_bHasBossGage
        BOOL     m_bShowBossName
        BOOL     m_bShowSubBossName
        BOOL     m_bSiegeMode
        BOOL     m_bIsRight
        BOOL     m_bNoDrop
        FLOAT    m_fUnitScale
        CHAR     m_cTeamNum
        CHAR     m_cAIType
        INT64    m_iAllyUID
        CHAR     m_cAllyTeam
        CHAR     m_cMonsterGrade
        USHORT   m_usBossGaugeHPLines
        BOOL     m_bAllyNpc
        BOOL     m_bAttributeNpc
        CHAR     m_cCreateMonsterType
        FLOAT    m_fShowBossNameDelayTime
        BOOL     m_bStopAtStartState
        INT      m_iBossGroupID
```

#### `KEGS_NPC_UNIT_DIE_REQ`
event **`0xB4`** (`EGS_NPC_UNIT_DIE_REQ`) · direction **C2S** · PutInto `0x32A45770` · GetFrom `0x32A45820`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_nDieNPCUID
CHAR     m_cAttUnitType
INT64    m_uiAttUnit
INT64    m_uiMDAttUnit
m_DiePos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
CHAR     m_cNpcDieState
INT      m_iNpcMaxHP
m_mapDamageByUser  MAP<INT64,FLOAT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        FLOAT
INT64    m_iFinisherUID
```

#### `KEGS_OPEN_RANDOM_ITEM_REQ`
event **`0x19D`** (`EGS_OPEN_RANDOM_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4A040` · GetFrom `0x32A4A090`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
BOOL     m_bDelayedOK
BOOL     m_bNotifyGetItem
```

#### `KEGS_OPTION_UPDATE_REQ`
event **`0x23D`** (`EGS_OPTION_UPDATE_REQ`) · direction **C2S** · PutInto `0x32A4E880` · GetFrom `0x32A4E8B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kFieldOption: KFieldOption
    SHORT    m_sLimitOption
```

#### `KEGS_PARTY_GAME_START_OPINION_CHECK_REPLY_NOT`
event **`0x152`** (`EGS_PARTY_GAME_START_OPINION_CHECK_REPLY_NOT`) · direction **C2S** · PutInto `0x32A49220` · GetFrom `0x32A49250`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bAccept
INT      m_iReason
```

#### `KEGS_PARTY_GAME_START_REQ`
event **`0x14E`** (`EGS_PARTY_GAME_START_REQ`) · direction **C2S** · PutInto `0x32A490B0` · GetFrom `0x32A490D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_sWorldID
```

#### `KEGS_PET_EVOLUTION_REQ`
event **`0x2FA`** (`EGS_PET_EVOLUTION_REQ`) · direction **C2S** · PutInto `0x32A524A0` · GetFrom `0x32A524C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPetUID
```

#### `KEGS_PICK_UP_FROM_PSHOP_AGENCY_REQ`
event **`0x323`** (`EGS_PICK_UP_FROM_PSHOP_AGENCY_REQ`) · direction **C2S** · PutInto `0x32A52BB0` · GetFrom `0x32A52BC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_PRESENT_CASH_ITEM_REQ`
event **`0x1EB`** (`EGS_PRESENT_CASH_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4CC70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
WSTRING  m_wstrReceiverNickName
WSTRING  m_wstrMessage
VECTOR<KNXBTPurchaseReqInfo>  ; i32 count, then count × element, in order
    KNXBTPurchaseReqInfo
        UINT     m_ulProductNo
        USHORT   m_usOrderQuantity
BOOL     m_bIsWishList
INT      m_iUseCashType
```

#### `KEGS_PURCHASED_CASH_ITEM_LIST_REQ`
event **`0x1A9`** (`EGS_PURCHASED_CASH_ITEM_LIST_REQ`) · direction **C2S** · PutInto `0x32A4A570` · GetFrom `0x32A4A5A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_nItemPerPage
INT      m_iCurrentPage
```

#### `KEGS_PVP_NPC_UNIT_INFO_TO_SERVER_REQ`
event **`0x34D`** (`EGS_PVP_NPC_UNIT_INFO_TO_SERVER_REQ`) · direction **C2S** · GetFrom `0x32A53970`

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapPvpNpcInfo  MAP<INT64,FLOAT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        FLOAT
```

> **Note:** Both directions verified: the sender @`0x32F15CF0` calls `SerializeHelper::PutInto` @`0x32A53960` = `KSerializer::Put<std::map<__int64,float>>`, and the GetFrom @`0x32A53970` recorded in the catalog (an adjacent sibling overload IDA did type as the packet) reads `eTAG_MAP` + `GetFrom<__int64,float,std::less<__int64>>` into the same `m_mapPvpNpcInfo`. The wire payload is one map either way (i32 count + count x (i64,float)); the catalog only records the GET side, which is why the audit reports it GET-ONLY.

#### `KEGS_PVP_NPC_UNIT_RE_BIRTH_POS_REQ`
event **`0x34B`** (`EGS_PVP_NPC_UNIT_RE_BIRTH_POS_REQ`) · direction **C2S** · PutInto `0x32A53900` · GetFrom `0x32A53930`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPvpNpcUnitUID
INT      m_iStartPosIndex
```

#### `KEGS_PVP_REMATCH_REQ`
event **`0x4B5`** (`EGS_PVP_REMATCH_REQ`) · direction **C2S** · PutInto `0x32A59CB0` · GetFrom `0x32A59CD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bAcceptRematch
```

#### `KEGS_QUEST_COMPLETE_REQ`
event **`0xF9`** (`EGS_QUEST_COMPLETE_REQ`) · direction **C2S** · PutInto `0x32A46F60` · GetFrom `0x32A46FB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iQuestID
INT      m_iTalkNPCID
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
BOOL     m_bAutoComplete
```

#### `KEGS_QUICK_JOIN_REQ`
event **`0x65`** (`EGS_QUICK_JOIN_REQ`) · direction **C2S** · PutInto `0x32A42D50` · GetFrom `0x32A42D80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOption
BOOL     m_bIsItemMode
```

#### `KEGS_QUICK_START_DUNGEON_GAME_REQ`
event **`0x37C`** (`EGS_QUICK_START_DUNGEON_GAME_REQ`) · direction **C2S** · PutInto `0x32A544B0` · GetFrom `0x32A54510`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDungeonID
CHAR     m_DifficultyLevel
CHAR     m_cGetItemType
CHAR     m_cDungeonMode
```

#### `KEGS_READ_LETTER_REQ`
event **`0x1DE`** (`EGS_READ_LETTER_REQ`) · direction **C2S** · PutInto `0x32A4C7D0` · GetFrom `0x32A4C7F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPostNo
```

#### `KEGS_RECOMMEND_USER_REQ`
event **`0x1D3`** (`EGS_RECOMMEND_USER_REQ`) · direction **C2S** · PutInto `0x32A4BF40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
BOOL     m_bCancel
```

#### `KEGS_REGISTRATION_GUILD_AD_REQ`
event **`0x2C7`** (`EGS_REGISTRATION_GUILD_AD_REQ`) · direction **C2S** · PutInto `0x32A50E90` · GetFrom `0x32A50EC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_sPeriod
WSTRING  m_wstrAdMessage
```

#### `KEGS_REG_PERSONAL_SHOP_ITEM_REQ`
event **`0x1BB`** (`EGS_REG_PERSONAL_SHOP_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4B250`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
WSTRING  m_wstrPersonalShopName
m_vecRegItem  VECTOR<KRegPersonalShopItemInfo>  ; i32 count, then count × element, in order
    KRegPersonalShopItemInfo
        INT64    m_iItemUID
        INT      m_iQuantity
        INT      m_iPricePerOne
```

#### `KEGS_REG_SKILL_NOTE_MEMO_REQ`
event **`0x2DF`** (`EGS_REG_SKILL_NOTE_MEMO_REQ`) · direction **C2S** · PutInto `0x32A51AB0` · GetFrom `0x32A51AF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cSkillNotePageNum
INT64    m_iItemUID
```

#### `KEGS_RELATIONSHIP_INFO_REQ`
event **`0x3FD`** (`EGS_RELATIONSHIP_INFO_REQ`) · direction **C2S** · PutInto `0x32A565C0` · GetFrom `0x32A565E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iAcceptUnitUID
```

#### `KEGS_RELEASE_RIDING_PET_REQ`
event **`0x430`** (`EGS_RELEASE_RIDING_PET_REQ`) · direction **C2S** · PutInto `0x32A57EF0` · GetFrom `0x32A57F10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRidingPetUID
```

#### `KEGS_RENAME_FRIEND_GROUP_REQ`
event **`0x26A`** (`EGS_RENAME_FRIEND_GROUP_REQ`) · direction **C2S** · PutInto `0x32A3B150` · GetFrom `0x32A3B180`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cGroupID
WSTRING  m_wstrGroupName
```

#### `KEGS_REPAIR_ITEM_REQ`
event **`0x192`** (`EGS_REPAIR_ITEM_REQ`) · direction **C2S** · PutInto `0x32A49E80` · GetFrom `0x32A49E90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

> **Note:** Verified serializer deviation: PutInto @0x32A49E80 / GetFrom @0x32A49E90 serialize only `m_vecItemUID`; the declared `__int64 m_iItemUID` never reaches the wire.

#### `KEGS_REQUEST_FRIEND_REQ`
event **`0x254`** (`EGS_REQUEST_FRIEND_REQ`) · direction **C2S** · PutInto `0x32A3AB30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
WSTRING  m_wstrMessage
```

#### `KEGS_REQUEST_GET_AUTO_PARTY_BONUS_INFO_NOT`
event **`0x389`** (`EGS_REQUEST_GET_AUTO_PARTY_BONUS_INFO_NOT`) · direction **C2S** · PutInto `0x32A54950` · GetFrom `0x32A549F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iVillageMapID
m_vecDungeonList  VECTOR<KDungeonGameSimpleInfo>  ; i32 count, then count × element, in order
    KDungeonGameSimpleInfo
        INT      m_iDungeonID
        CHAR     m_cDungeonMode
```

#### `KEGS_REQUEST_MATCH_MAKING_REQ`
event **`0x341`** (`EGS_REQUEST_MATCH_MAKING_REQ`) · direction **C2S** · PutInto `0x32A53380` · GetFrom `0x32A533B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cPvpPlayerCount
CHAR     m_cPvpGameType
```

#### `KEGS_REQUEST_TRADE_REPLY_NOT`
event **`0x17D`** (`EGS_REQUEST_TRADE_REPLY_NOT`) · direction **C2S** · PutInto `0x32A49960` · GetFrom `0x32A499A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iReceiverUID
BOOL     m_bAccept
```

#### `KEGS_REQUEST_TRADE_REQ`
event **`0x17A`** (`EGS_REQUEST_TRADE_REQ`) · direction **C2S** · PutInto `0x32A49840` · GetFrom `0x32A49860`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_REQUEST_TUTORIAL_REQ`
event **`0x1F4`** (`EGS_REQUEST_TUTORIAL_REQ`) · direction **C2S** · PutInto `0x32A4CFF0` · GetFrom `0x32A4D010`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_RESET_GUILD_SKILL_REQ`
event **`0x2A8`** (`EGS_RESET_GUILD_SKILL_REQ`) · direction **C2S** · PutInto `0x32A505F0` · GetFrom `0x32A50600`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildSkillID
```

#### `KEGS_RESET_SKILL_REQ`
event **`0x131`** (`EGS_RESET_SKILL_REQ`) · direction **C2S** · PutInto `0x32A4D240` · GetFrom `0x32A4D270`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSkillID
INT      m_iActiveSkillPageNumber
```

#### `KEGS_RESTORE_ITEM_EVALUATE_REQ`
event **`0x436`** (`EGS_RESTORE_ITEM_EVALUATE_REQ`) · direction **C2S** · PutInto `0x32A58110` · GetFrom `0x32A58150`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iSupportItemUID
INT64    m_iTargetItemUID
```

#### `KEGS_RESTORE_ITEM_REQ`
event **`0x22B`** (`EGS_RESTORE_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4DFB0` · GetFrom `0x32A4DFD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
```

#### `KEGS_RESULT_SUCCESS_REQ`
event **`0x116`** (`EGS_RESULT_SUCCESS_REQ`) · direction **C2S** · PutInto `0x32A478B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kGamePlayNetworkInfo: KGamePlayNetworkInfoPackage
    m_vecGamePlayNetworkInfo  VECTOR<KGamePlayNetworkInfo>  ; i32 count, then count × element, in order
        KGamePlayNetworkInfo
            INT64    m_iOpponentUnitUID
            INT      m_iHolePunchingTryCount
            FLOAT    m_fP2PPlayTime
            FLOAT    m_fRelayPlayTime
```

#### `KEGS_RESURRECT_TO_CONTINUE_DUNGEON_REQ`
event **`0x166`** (`EGS_RESURRECT_TO_CONTINUE_DUNGEON_REQ`) · direction **C2S** · PutInto `0x32A4AD20` · GetFrom `0x32A4AD70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bUseCash
INT64    m_iUsedByUnitUID
INT64    m_iUnitUID
```

#### `KEGS_ROOM_LIST_REQ`
event **`0x50`** (`EGS_ROOM_LIST_REQ`) · direction **C2S** · PutInto `0x32A42700` · GetFrom `0x32A42730`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_nViewPage
CHAR     m_cPVPGameType
```

#### `KEGS_SEAL_ITEM_REQ`
event **`0x27B`** (`EGS_SEAL_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4F6B0` · GetFrom `0x32A4F6F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iDestItemUID
INT64    m_iSealItemUID
```

#### `KEGS_SEARCH_TRADE_BOARD_REQ`
event **`0x2DC`** (`EGS_SEARCH_TRADE_BOARD_REQ`) · direction **C2S** · PutInto `0x32A51730`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
WSTRING  m_wstrFinder
CHAR     m_cSlotCategory
CHAR     m_cEqipPosition
CHAR     m_cUnitType
CHAR     m_cUnitClass
CHAR     m_cMinLevel
CHAR     m_cMaxLevel
m_vecItemGrade  VECTOR<CHAR>  ; i32 count, then count × element, in order
    CHAR
BOOL     m_bStrictSearchOption
```

#### `KEGS_SECRET_STAGE_LOAD_REQ`
event **`0x472`** (`EGS_SECRET_STAGE_LOAD_REQ`) · direction **C2S** · PutInto `0x32A589C0` · GetFrom `0x32A589D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iPadID
```

#### `KEGS_SELECT_REWARD_BOX_REQ`
event **`0xD2`** (`EGS_SELECT_REWARD_BOX_REQ`) · direction **C2S** · PutInto `0x32A46080` · GetFrom `0x32A460A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_BoxNum
```

#### `KEGS_SELECT_SERVER_SET_REQ`
event **`0x36`** (`EGS_SELECT_SERVER_SET_REQ`) · direction **C2S** · PutInto `0x32A41DC0` · GetFrom `0x32A41DD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_ServerSetID
```

#### `KEGS_SELECT_UNIT_REQ`
event **`0x28`** (`EGS_SELECT_UNIT_REQ`) · direction **C2S** · PutInto `0x32A3DAE0` · GetFrom `0x32A3DB10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
SET<INT>                ; i32 count, then count × element (ascending key order)
    INT
```

#### `KEGS_SELL_ED_ITEM_REQ`
event **`0xF1`** (`EGS_SELL_ED_ITEM_REQ`) · direction **C2S** · PutInto `0x32A46D40` · GetFrom `0x32A46D70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iQuantity
```

#### `KEGS_SEND_LETTER_REQ`
event **`0x1DB`** (`EGS_SEND_LETTER_REQ`) · direction **C2S** · PutInto `0x32A4C590` · GetFrom `0x32A4C610`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsGmMessage
WSTRING  m_wstrToNickName
WSTRING  m_wstrTitle
WSTRING  m_wstrMessage
INT      m_iED
INT64    m_iItemUID
INT      m_iQuantity
```

#### `KEGS_SERVER_CHECK_HACK_USER_ACK`
event **`0x392`** (`EGS_SERVER_CHECK_HACK_USER_ACK`) · direction **C2S** · PutInto `0x32A51D10` · GetFrom `0x32A51D30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cHackingCheckType
```

#### `KEGS_SET_AUTO_FEED_PETS_REQ`
event **`0x2F7`** (`EGS_SET_AUTO_FEED_PETS_REQ`) · direction **C2S** · PutInto `0x32A523B0` · GetFrom `0x32A523D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bAutoFeed
```

#### `KEGS_SET_MULTIPLYER`
event **`0x512`** (`EGS_SET_MULTIPLYER`) · direction **C2S** · PutInto `0x32A5A9B0` · GetFrom `0x32A5A9D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
FLOAT    fM  (resolved)
```

#### `KEGS_SET_TC_REMAINING_TIME_REQ`
event **`0x199`** (`EGS_SET_TC_REMAINING_TIME_REQ`) · direction **C2S** · PutInto `0x32A4A010` · GetFrom `0x32A4A030`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bEnable
```

#### `KEGS_SKILL_USE_REQ`
event **`0x4E1`** (`EGS_SKILL_USE_REQ`) · direction **C2S** · PutInto `0x32A5A460` · GetFrom `0x32A5A470`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSkillID
```

#### `KEGS_SOCKET_EXPAND_ITEM_REQ`
event **`0x46D`** (`EGS_SOCKET_EXPAND_ITEM_REQ`) · direction **C2S** · PutInto `0x32A58830` · GetFrom `0x32A58870`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iMaterialItemUID
INT64    m_iTargetItemUID
```

#### `KEGS_SOCKET_ITEM_REQ`
event **`0x1D0`** (`EGS_SOCKET_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4BC40` · GetFrom `0x32A4BD10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iItemUID
m_mapSocketInfo  MAP<INT,INT64>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT64
BOOL     m_bCheat
```

#### `KEGS_SORT_CATEGORY_ITEM_REQ`
event **`0x36F`** (`EGS_SORT_CATEGORY_ITEM_REQ`) · direction **C2S** · PutInto `0x32A53F70` · GetFrom `0x32A53F80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iCategoryType
```

#### `KEGS_SQUARE_LIST_REQ`
event **`0x52`** (`EGS_SQUARE_LIST_REQ`) · direction **C2S** · PutInto `0x32A47CA0` · GetFrom `0x32A47CD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_nViewPage
CHAR     m_cSquareType
```

#### `KEGS_SQUARE_UNIT_SYNC_DATA_REQ`
event **`0x124`** (`EGS_SQUARE_UNIT_SYNC_DATA_REQ`) · direction **C2S** · PutInto `0x32A47EC0` · GetFrom `0x32A47F30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_StateID
CHAR     m_StateChangeNum
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
BOOL     m_bIsRight
```

#### `KEGS_START_CHECK_POWER_REQ`
event **`0x50F`** (`EGS_START_CHECK_POWER_REQ`) · direction **C2S** · PutInto `0x32A5A8F0` · GetFrom `0x32A5A910`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bStart
```

#### `KEGS_STATE_CHANGE_FIELD_REQ`
event **`0x231`** (`EGS_STATE_CHANGE_FIELD_REQ`) · direction **C2S** · PutInto `0x32A4E110` · GetFrom `0x32A4E140`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iMapID
BOOL     m_bUseWarpItem
```

#### `KEGS_STATE_CHANGE_GAME_START_REQ`
event **`0x8E`** (`EGS_STATE_CHANGE_GAME_START_REQ`) · direction **C2S** · PutInto `0x32A43B40` · GetFrom `0x32A43B70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_sWorldID
INT      m_iDungeonID
```

#### `KEGS_STATE_CHANGE_RESULT_REQ`
event **`0xCC`** (`EGS_STATE_CHANGE_RESULT_REQ`) · direction **C2S** · PutInto `0x32A45FD0` · GetFrom `0x32A45FE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_Dummy
```

#### `KEGS_STOP_DUNGEON_CONTINUE_TIME_REQ`
event **`0x207`** (`EGS_STOP_DUNGEON_CONTINUE_TIME_REQ`) · direction **C2S** · PutInto `0x32A4D5A0` · GetFrom `0x32A4D5C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsStop
```

#### `KEGS_SUMMON_PET_REQ`
event **`0x2EB`** (`EGS_SUMMON_PET_REQ`) · direction **C2S** · PutInto `0x32A51F00` · GetFrom `0x32A51F20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iSummonPetUID
```

#### `KEGS_SUMMON_RIDING_PET_REQ`
event **`0x428`** (`EGS_SUMMON_RIDING_PET_REQ`) · direction **C2S** · PutInto `0x32A57BE0` · GetFrom `0x32A57C20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRidingPetUID
BOOL     m_bNeedAck
```

#### `KEGS_SYNC_BATTLE_FIELD_DAMAGED_MAP_REQ`
event **`0x3D5`** (`EGS_SYNC_BATTLE_FIELD_DAMAGED_MAP_REQ`) · direction **C2S** · PutInto `0x32A55E10` · GetFrom `0x32A55E20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iNPCUID
```

#### `KEGS_TALK_WITH_NPC_REQ`
event **`0x102`** (`EGS_TALK_WITH_NPC_REQ`) · direction **C2S** · PutInto `0x32A473C0` · GetFrom `0x32A473D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iNPCID
```

#### `KEGS_TUTORIAL_STUDENT_LIST_REQ`
event **`0x1F8`** (`EGS_TUTORIAL_STUDENT_LIST_REQ`) · direction **C2S** · PutInto `0x32A4D0B0` · GetFrom `0x32A4D0C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iViewPage
```

#### `KEGS_UDP_PING_SCORE_NOT`
event **`0x3BA`** (`EGS_UDP_PING_SCORE_NOT`) · direction **C2S** · PutInto `0x32A55580` · GetFrom `0x32A55590`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_dwPingScore
```

#### `KEGS_UNLIMITED_SECOND_CHANGE_JOB_NOT`
event **`0x50E`** (`EGS_UNLIMITED_SECOND_CHANGE_JOB_NOT`) · direction **C2S** · PutInto `0x32A5A8D0` · GetFrom `0x32A5A8E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iUnlimitedSecondChangeJob
```

#### `KEGS_UNSEAL_ITEM_REQ`
event **`0x27D`** (`EGS_UNSEAL_ITEM_REQ`) · direction **C2S** · PutInto `0x32A4F780` · GetFrom `0x32A4F7A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iDestItemUID
```

#### `KEGS_UNSUMMON_RIDING_PET_REQ`
event **`0x42B`** (`EGS_UNSUMMON_RIDING_PET_REQ`) · direction **C2S** · PutInto `0x32A57D40` · GetFrom `0x32A57D80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRidingPetUID
FLOAT    m_fStamina  (resolved)
```

#### `KEGS_UPDATE_BATTLE_FIELD_USER_POS_NOT`
event **`0x37B`** (`EGS_UPDATE_BATTLE_FIELD_USER_POS_NOT`) · direction **C2S** · PutInto `0x32A54440` · GetFrom `0x32A54450`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kLastPos: KLastPositionInfo
    INT      m_iMapID
    UCHAR    m_ucLastTouchLineIndex
    USHORT   m_usLastPosValue
    BOOL     m_bIgnoreLastTouch
```

#### `KEGS_UPDATE_COMMUNITY_OPTION_REQ`
event **`0x16D`** (`EGS_UPDATE_COMMUNITY_OPTION_REQ`) · direction **C2S** · PutInto `0x32A495B0` · GetFrom `0x32A495C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kDenyOptions: KDenyOptions
    CHAR     m_cDenyFriendShip
    CHAR     m_cDenyInviteGuild
    CHAR     m_cDenyParty
    CHAR     m_cDenyPersonalTrade
    CHAR     m_cDenyRequestCouple
    CHAR     m_cDenyInvitePracticePVP
```

#### `KEGS_UPDATE_NPC_UNIT_BUFF_INFO_NOT`
event **`0x3A3`** (`EGS_UPDATE_NPC_UNIT_BUFF_INFO_NOT`) · direction **C2S** · PutInto `0x32A55300` · GetFrom `0x32A55330`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
VECTOR<KNpcUnitBuffInfo>  ; i32 count, then count × element, in order
    KNpcUnitBuffInfo
        INT      m_iNpcUID
        VECTOR<KBuffFactor>     ; i32 count, then count × element, in order
            KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
```

#### `KEGS_UPDATE_PLAY_STATUS_NOT`
event **`0x38B`** (`EGS_UPDATE_PLAY_STATUS_NOT`) · direction **C2S** · PutInto `0x32A54C10` · GetFrom `0x32A54C40`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kGamePlayStatus: KGamePlayStatus
    INT      m_iMaxHP
    INT      m_iCurHP
    INT      m_iMaxMP
    INT      m_iCurMP
    INT      m_iCurHyperGage
    CHAR     m_cCurHyperCount
    CHAR     m_cCharAbilType
    INT      m_iCharAbilCount
    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            INT
    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            INT
    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
        INT
    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            INT
INT      m_iFrame
```

#### `KEGS_UPDATE_QUEST_REQ`
event **`0xF6`** (`EGS_UPDATE_QUEST_REQ`) · direction **C2S** · PutInto `0x32A46EE0` · GetFrom `0x32A46EF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_QuestInst: KQuestInstance
    INT      m_iID
    INT64    m_OwnorUnitUID
    m_vecSubQuestInstance  VECTOR<KSubQuestInstance>  ; i32 count, then count × element, in order
        KSubQuestInstance
            INT      m_iID
            UCHAR    m_ucClearData
            BOOL     m_bIsSuccess
```

#### `KEGS_UPDATE_TRADE_ED_REQ`
event **`0x188`** (`EGS_UPDATE_TRADE_ED_REQ`) · direction **C2S** · PutInto `0x32A49D60` · GetFrom `0x32A49D70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iED
```

#### `KEGS_UPDATE_TRADE_ITEM_REQ`
event **`0x185`** (`EGS_UPDATE_TRADE_ITEM_REQ`) · direction **C2S** · PutInto `0x32A49C00` · GetFrom `0x32A49C50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iQuantity
BOOL     m_bDelete
```

#### `KEGS_UPDATE_USER_UNIT_BUFF_INFO_NOT`
event **`0x3A1`** (`EGS_UPDATE_USER_UNIT_BUFF_INFO_NOT`) · direction **C2S** · PutInto `0x32A55240` · GetFrom `0x32A55270`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iToUnitUID
VECTOR<KBuffFactor>     ; i32 count, then count × element, in order
    KBuffFactor
        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
            KBuffBehaviorFactor
                UINT     m_uiType
                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                    FLOAT
        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
            KBuffFinalizerFactor
                UINT     m_uiType
                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                    FLOAT
        m_BuffIdentity: KBuffIdentity
            INT      m_eBuffTempletID
            UINT     m_uiUniqueNum
        FLOAT    m_fAccumulationMultiplier
        UCHAR    m_ucAccumulationCountNow
        BOOL     m_bIsMesGameUnitNpc
        INT      m_iFactorID
```

#### `KEGS_USER_COMMUNITY_SURVEY_NEW_REQ`
event **`0x4B0`** (`EGS_USER_COMMUNITY_SURVEY_NEW_REQ`) · direction **C2S** · PutInto `0x32A59BB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_cCommunity_Tab_Type
INT      m_iOK
```

#### `KEGS_USER_UNIT_DIE_REQ`
event **`0xAB`** (`EGS_USER_UNIT_DIE_REQ`) · direction **C2S** · PutInto `0x32A45270` · GetFrom `0x32A452D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_KillerNPCUID
INT64    m_KillerUserUnitUID
INT64    m_MaxDamageKillerUserUnitUID
UCHAR    m_ucDieReason
```

#### `KEGS_USER_UNIT_RE_BIRTH_POS_REQ`
event **`0xA5`** (`EGS_USER_UNIT_RE_BIRTH_POS_REQ`) · direction **C2S** · PutInto `0x32A44E20` · GetFrom `0x32A44E30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_StartPosIndex
```

#### `KEGS_USE_FINALITY_SKILL_REQ`
event **`0x45D`** (`EGS_USE_FINALITY_SKILL_REQ`) · direction **C2S** · PutInto `0x32A586C0` · GetFrom `0x32A58700`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
BOOL     m_bNoConsume
```

#### `KEGS_USE_ITEM_IN_INVENTORY_REQ`
event **`0x225`** (`EGS_USE_ITEM_IN_INVENTORY_REQ`) · direction **C2S** · PutInto `0x32A4DDE0` · GetFrom `0x32A4DE20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT64    m_iTempCode
```

#### `KEGS_USE_MEGAPHONE_REQ`
event **`0x24E`** (`EGS_USE_MEGAPHONE_REQ`) · direction **C2S** · PutInto `0x32A4F1B0` · GetFrom `0x32A4F1E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
WSTRING  m_wstrMessage
```

#### `KEGS_USE_QUICK_SLOT_REQ`
event **`0x119`** (`EGS_USE_QUICK_SLOT_REQ`) · direction **C2S** · PutInto `0x32A47A50` · GetFrom `0x32A47A70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_sSlotID
```

#### `KEGS_WARP_BY_BUTTON_REQ`
event **`0x4D5`** (`EGS_WARP_BY_BUTTON_REQ`) · direction **C2S** · PutInto `0x32A5A230` · GetFrom `0x32A5A260`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iCurrentVillageWarpIndex
BOOL     m_bFreeWarp
```

#### `KEGS_WATCH_UNIT_REQ`
event **`0x122`** (`EGS_WATCH_UNIT_REQ`) · direction **C2S** · PutInto `0x32A47C70` · GetFrom `0x32A47C90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_WEDDING_PROPOSE_REQ`
event **`0x400`** (`EGS_WEDDING_PROPOSE_REQ`) · direction **C2S** · PutInto `0x32A56920` · GetFrom `0x32A56990`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cWeddingHallType
CHAR     m_cOfficiantNPC
INT64    m_tWeddingDate
WSTRING  m_wstrWeddingMsg
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

### 6.2 Direction `S2C` (428 packets)

S2C — server→client (a handler/dispatch function reads a declared packet local through `SerializeHelper::GetFrom`)

#### `KEGS_2013_EVENT_MISSION_COMPLETE_ACK`
event **`0x50B`** (`EGS_2013_EVENT_MISSION_COMPLETE_ACK`) · direction **S2C** · PutInto `0x32A5A6E0` · GetFrom `0x32A5A720`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iRewardedLevel
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_ACCEPT_FRIEND_ACK`
event **`0x258`** (`EGS_ACCEPT_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3ACB0` · GetFrom `0x32A3ACE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
```

#### `KEGS_ACCEPT_FRIEND_NOT`
event **`0x259`** (`EGS_ACCEPT_FRIEND_NOT`) · direction **S2C** · PutInto `0x32A3AD10` · GetFrom `0x32A3AD30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_ACCEPT_JOIN_GUILD_ACK`
event **`0x2D0`** (`EGS_ACCEPT_JOIN_GUILD_ACK`) · direction **S2C** · PutInto `0x32A51250` · GetFrom `0x32A51280`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrReceiverNickName
```

#### `KEGS_ADD_ON_STAT_NOT`
event **`0x1A6`** (`EGS_ADD_ON_STAT_NOT`) · direction **S2C** · PutInto `0x32A4A440` · GetFrom `0x32A4A4B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UID
BOOL     m_bIsUnit
CHAR     m_cStatType
FLOAT    m_fStatVal  (resolved)
FLOAT    m_fTime  (resolved)
```

#### `KEGS_ADMIN_AUTO_GET_ALL_SKILL_ACK`
event **`0x445`** (`EGS_ADMIN_AUTO_GET_ALL_SKILL_ACK`) · direction **S2C** · PutInto `0x32A58390` · GetFrom `0x32A58400`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iActiveSkillPageNumber
INT      m_iSPoint
INT      m_iCSPoint
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
VECTOR<SHORT>           ; i32 count, then count × element, in order
    SHORT
```

#### `KEGS_ADMIN_BATTLE_FIELD_INCREASE_DANGER_ACK`
event **`0x3D4`** (`EGS_ADMIN_BATTLE_FIELD_INCREASE_DANGER_ACK`) · direction **S2C** · PutInto `0x32A55DB0` · GetFrom `0x32A55DE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iDanger
```

#### `KEGS_ADMIN_CASH_SKILL_POINT_DATE_CHANGE_ACK`
event **`0x39B`** (`EGS_ADMIN_CASH_SKILL_POINT_DATE_CHANGE_ACK`) · direction **S2C** · PutInto `0x32A55440` · GetFrom `0x32A55470`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrCspEndDate
```

#### `KEGS_ADMIN_CHANGE_SKILL_POINT_ACK`
event **`0x12C`** (`EGS_ADMIN_CHANGE_SKILL_POINT_ACK`) · direction **S2C** · PutInto `0x32A485A0` · GetFrom `0x32A485E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iSPoint
INT      m_iActiveSkillPageNumber
```

#### `KEGS_ADMIN_CHANGE_SPIRIT_ACK`
event **`0x1B2`** (`EGS_ADMIN_CHANGE_SPIRIT_ACK`) · direction **S2C** · PutInto `0x32A4AF10` · GetFrom `0x32A4AF40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iChangedSpirit
```

#### `KEGS_ADMIN_CHANGE_UNIT_CLASS_ACK`
event **`0x1CA`** (`EGS_ADMIN_CHANGE_UNIT_CLASS_ACK`) · direction **S2C** · PutInto `0x32A4B7D0` · GetFrom `0x32A4B880`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
CHAR     m_cUnitClass
INT      m_iSPoint
INT      m_iCSPoint
INT      m_iDefaultSkill1
INT      m_iDefaultSkill2
INT      m_iDefaultSkill3
INT      m_iDefaultSkill4
INT      m_iDefaultSkill5
INT      m_iDefaultSkill6
```

#### `KEGS_ADMIN_CHANGE_VSPOINT_ACK`
event **`0x1B6`** (`EGS_ADMIN_CHANGE_VSPOINT_ACK`) · direction **S2C** · PutInto `0x32A4B0F0` · GetFrom `0x32A4B140`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
CHAR     m_cRank
INT      m_iChangedRPoint
INT      m_iChangedAPoint
```

#### `KEGS_ADMIN_CHEAT_GET_ALL_SKILL_ACK`
event **`0x3A6`** (`EGS_ADMIN_CHEAT_GET_ALL_SKILL_ACK`) · direction **S2C** · PutInto `0x32A3F7D0` · GetFrom `0x32A3F8C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iActiveSkillPageNumber
m_vecUnSealedSkill  VECTOR<SHORT>  ; i32 count, then count × element, in order
    SHORT
m_mapSkillInfo  MAP<INT,KAdminCheatSkill>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KAdminCheatSkill
            INT      m_iSkillLevel
            INT      m_iSkillCSPoint
```

#### `KEGS_ADMIN_GET_AUTH_LEVEL_LIST_ACK`
event **`0x114`** (`EGS_ADMIN_GET_AUTH_LEVEL_LIST_ACK`) · direction **S2C** · PutInto `0x32A477F0` · GetFrom `0x32A47820`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
VECTOR<WSTRING>         ; i32 count, then count × element, in order
    WSTRING
```

#### `KEGS_ADMIN_GET_GUILD_SKILL_POINT_ACK`
event **`0x2B1`** (`EGS_ADMIN_GET_GUILD_SKILL_POINT_ACK`) · direction **S2C** · PutInto `0x32A50950` · GetFrom `0x32A50980`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iCurGuildSPoint
```

#### `KEGS_ADMIN_GET_SKILL_ACK`
event **`0x447`** (`EGS_ADMIN_GET_SKILL_ACK`) · direction **S2C** · PutInto `0x32A584F0` · GetFrom `0x32A58560`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iSkillID
INT      m_iSkillLevel
INT      m_iActiveSkillPageNumber
INT      m_iCSPoint
BOOL     m_bUnsealed
```

#### `KEGS_ADMIN_GET_TOTAL_DANGEROUS_VALUE_ACK`
event **`0x469`** (`EGS_ADMIN_GET_TOTAL_DANGEROUS_VALUE_ACK`) · direction **S2C** · PutInto `0x32A400D0` · GetFrom `0x32A40110`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iBattleFieldID
UCHAR    m_byteTotalDangerousValue
```

#### `KEGS_ADMIN_HERO_PVP_USER_CONNECTION_NOT`
event **`0x3ED`** (`EGS_ADMIN_HERO_PVP_USER_CONNECTION_NOT`) · direction **S2C** · PutInto `0x32A558C0` · GetFrom `0x32A55960`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecUserList  VECTOR<pair<BOOL,KHeroPvpUserInfo>>  ; i32 count, then count × element, in order
    pair
        BOOL
        KHeroPvpUserInfo
            INT64    m_iServerGroupID
            WSTRING  m_wstrNickName
            BOOL     m_bOn
            BOOL     m_bConnect
```

#### `KEGS_ADMIN_HERO_PVP_USER_LIST_ACK`
event **`0x3C2`** (`EGS_ADMIN_HERO_PVP_USER_LIST_ACK`) · direction **S2C** · PutInto `0x32A55640` · GetFrom `0x32A55700`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecUserList  VECTOR<KHeroPvpUserInfo>  ; i32 count, then count × element, in order
    KHeroPvpUserInfo
        INT64    m_iServerGroupID
        WSTRING  m_wstrNickName
        BOOL     m_bOn
        BOOL     m_bConnect
```

#### `KEGS_ADMIN_INIT_SKILL_TREE_ACK`
event **`0x12E`** (`EGS_ADMIN_INIT_SKILL_TREE_ACK`) · direction **S2C** · PutInto `0x32A48640` · GetFrom `0x32A48690`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iActiveSkillPageNumber
INT      m_iSPoint
INT      m_iCSPoint
```

#### `KEGS_ADMIN_MODIFY_UNIT_LEVEL_ACK`
event **`0xEC`** (`EGS_ADMIN_MODIFY_UNIT_LEVEL_ACK`) · direction **S2C** · PutInto `0x32A46B50` · GetFrom `0x32A46B90`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_ADMIN_NPC_UNIT_CREATE_NOT`
event **`0x355`** (`EGS_ADMIN_NPC_UNIT_CREATE_NOT`) · direction **S2C** · PutInto `0x32A53E30` · GetFrom `0x32A53EA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kNPCUnitNot: KNPCUnitReq
    INT      m_UID
    INT      m_NPCID
    CHAR     m_Level
    m_vPos: VECTOR3
        FLOAT    x
        FLOAT    y
        FLOAT    z
    INT      m_nStartPos
    m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    INT      m_iGroupID
    BOOL     m_bAggressive
    BOOL     m_bActive
    FLOAT    m_fDelayTime
    CHAR     m_KeyCode
    BOOL     m_bFocusCamera
    BOOL     m_bShowGage
    m_AddPos: VECTOR3
        FLOAT    x
        FLOAT    y
        FLOAT    z
    BOOL     m_bHasBossGage
    BOOL     m_bShowBossName
    BOOL     m_bShowSubBossName
    BOOL     m_bSiegeMode
    BOOL     m_bIsRight
    BOOL     m_bNoDrop
    FLOAT    m_fUnitScale
    CHAR     m_cTeamNum
    CHAR     m_cAIType
    INT64    m_iAllyUID
    CHAR     m_cAllyTeam
    CHAR     m_cMonsterGrade
    USHORT   m_usBossGaugeHPLines
    BOOL     m_bAllyNpc
    BOOL     m_bAttributeNpc
    CHAR     m_cCreateMonsterType
    FLOAT    m_fShowBossNameDelayTime
    BOOL     m_bStopAtStartState
    INT      m_iBossGroupID
CHAR     m_cAttrib1
CHAR     m_cAttrib2
CHAR     m_cSA1
CHAR     m_cSA2
```

#### `KEGS_ADMIN_SERVER_STATUS_ACK`
event **`0xE8`** (`EGS_ADMIN_SERVER_STATUS_ACK`) · direction **S2C** · PutInto `0x32A468E0` · GetFrom `0x32A46940`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iCCU
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
INT      m_iCurPartyCount
INT      m_iPlayGamePartyCount
```

#### `KEGS_ADMIN_SET_PC_BANG_ACK`
event **`0x1B4`** (`EGS_ADMIN_SET_PC_BANG_ACK`) · direction **S2C** · PutInto `0x32A4AFD0` · GetFrom `0x32A4B020`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
BOOL     m_bOn
INT      m_iPcBangType
m_kPcBangReward: KPcBangReward
    INT      m_iPcBangType
    FLOAT    m_fEXPRate
    FLOAT    m_fEDRate
    FLOAT    m_fVSPointRate
    BOOL     m_bSpiritFree
    FLOAT    m_fPetEXPRate
    INT      m_iAdditionalHenirReward
    BOOL     m_bSecretDungeonFree
    BOOL     m_bAvatar
    BOOL     m_bTitle
```

#### `KEGS_ADMIN_SHOW_ED_CHEAT_ACK`
event **`0x302`** (`EGS_ADMIN_SHOW_ED_CHEAT_ACK`) · direction **S2C** · PutInto `0x32A52730` · GetFrom `0x32A52770`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrNickName
INT      m_iED
```

#### `KEGS_AGREE_HACK_USER_ACK`
event **`0x203`** (`EGS_AGREE_HACK_USER_ACK`) · direction **S2C** · PutInto `0x32A4D540` · GetFrom `0x32A4D570`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
CHAR     m_cHackingUserType
```

#### `KEGS_ALL_COMPLETED_QUEST_COMPLETE_ACK`
event **`0xFE`** (`EGS_ALL_COMPLETED_QUEST_COMPLETE_ACK`) · direction **S2C** · PutInto `0x32A472B0` · GetFrom `0x32A472F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecQuestCompleteAck  VECTOR<KEGS_QUEST_COMPLETE_ACK>  ; i32 count, then count × element, in order
    KEGS_QUEST_COMPLETE_ACK
        INT      m_iOK
        m_kCompleteQuestInfo: KCompleteQuestInfo
            INT      m_iQuestID
            INT      m_iCompleteCount
            INT64    m_tCompleteDate
        m_kUpdateUnitInfo: KEGS_UPDATE_UNIT_INFO_NOT
            m_kUnitInfo: KUnitInfo
                INT64    m_iOwnerUserUID
                CHAR     m_cAuthLevel
                INT64    m_nUnitUID
                UINT     m_uiKNMSerialNum
                CHAR     m_cUnitClass
                WSTRING  m_wstrNickName
                WSTRING  m_wstrIP
                USHORT   m_usPort
                INT      m_iED
                UCHAR    m_ucLevel
                INT      m_iEXP
                INT      m_iOfficialMatchCnt
                INT      m_iRating
                INT      m_iMaxRating
                INT      m_iRPoint
                INT      m_iAPoint
                BOOL     m_bIsWinBeforeMatch
                CHAR     m_cRank
                FLOAT    m_fKFactor
                BOOL     m_bIsRedistributionUser
                INT      m_iPastSeasonWin
                INT      m_iSPoint
                INT      m_iCSPoint
                INT      m_iMaxCSPoint
                WSTRING  m_wstrCSPointEndDate
                INT      m_nNowBaseLevelEXP
                INT      m_nNextBaseLevelEXP
                INT      m_nStraightVictories
                m_kStat: KStat
                    INT      m_iBaseHP
                    INT      m_iAtkPhysic
                    INT      m_iAtkMagic
                    INT      m_iDefPhysic
                    INT      m_iDefMagic
                m_kGameStat: KStat
                    INT      m_iBaseHP
                    INT      m_iAtkPhysic
                    INT      m_iAtkMagic
                    INT      m_iDefPhysic
                    INT      m_iDefMagic
                m_kLastPos: KLastPositionInfo
                    INT      m_iMapID
                    UCHAR    m_ucLastTouchLineIndex
                    USHORT   m_usLastPosValue
                    BOOL     m_bIgnoreLastTouch
                m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                    KBuffInfo
                        m_kFactorInfo: KBuffFactor
                            m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                                KBuffBehaviorFactor
                                    UINT     m_uiType
                                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                        FLOAT
                            m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                                KBuffFinalizerFactor
                                    UINT     m_uiType
                                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                        FLOAT
                            m_BuffIdentity: KBuffIdentity
                                INT      m_eBuffTempletID
                                UINT     m_uiUniqueNum
                            FLOAT    m_fAccumulationMultiplier
                            UCHAR    m_ucAccumulationCountNow
                            BOOL     m_bIsMesGameUnitNpc
                            INT      m_iFactorID
                        INT64    m_iBuffStartTime
                        INT64    m_iBuffEndTime
                INT      m_iWin
                INT      m_iLose
                m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KDungeonClearInfo
                            INT      m_iDungeonID
                            INT      m_iMaxScore
                            CHAR     m_cMaxTotalRank
                            WSTRING  m_wstrClearTime
                            BOOL     m_bNew
                m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KTCClearInfo
                            INT      m_iTCID
                            WSTRING  m_wstrClearTime
                            BOOL     m_bNew
                m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KDungeonPlayInfo
                            INT      m_iDungeonID
                            INT      m_iPlayTimes
                            INT      m_iClearTimes
                            BOOL     m_bNew
                m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KInventoryItemInfo
                            INT64    m_iItemUID
                            CHAR     m_cSlotCategory
                            SHORT    m_sSlotID
                            m_kItemInfo: KItemInfo
                                INT      m_iItemID
                                CHAR     m_cUsageType
                                INT      m_iQuantity
                                SHORT    m_sEndurance
                                UCHAR    m_ucSealData
                                CHAR     m_cEnchantLevel
                                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                    CHAR     m_cAttribEnchant0
                                    CHAR     m_cAttribEnchant1
                                    CHAR     m_cAttribEnchant2
                                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                    INT
                                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                    INT
                                CHAR     m_cItemState
                                SHORT    m_sPeriod
                                WSTRING  m_wstrExpirationDate
                                UCHAR    m_byteExpandedSocketNum
                m_UnitSkillData: KUnitSkillData
                    m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                    m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                    WSTRING  m_wstrSkillSlotBEndDate
                    CHAR     m_cSkillSlotBExpirationState
                    m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                        KSkillData
                            SHORT    m_iSkillID
                            UCHAR    m_cSkillLevel
                    m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                        KSkillData
                            SHORT    m_iSkillID
                            UCHAR    m_cSkillLevel
                    m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    UCHAR    m_nActiveSkillPagesNumber
                    UCHAR    m_nTheNumberOfSkillPagesAvailable
                BOOL     m_bIsParty
                INT      m_iSpiritMax
                INT      m_iSpirit
                BOOL     m_bIsGameBang
                INT      m_iPcBangType
                INT      m_iTitleID
                m_kUserGuildInfo: KUserGuildInfo
                    INT      m_iGuildUID
                    WSTRING  m_wstrGuildName
                    UCHAR    m_ucMemberShipGrade
                    INT      m_iHonorPoint
                WSTRING  m_wstrLastLoginTime
                INT64    m_trWarpVipEndData
                INT      m_iEventQuestClearCount
                INT      m_iExchangeCount
            m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
            m_mapItemObtained  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
            BOOL     m_bGameEnd
```

#### `KEGS_ATTRIB_ATTACH_ITEM_ACK`
event **`0x307`** (`EGS_ATTRIB_ATTACH_ITEM_ACK`) · direction **S2C** · PutInto `0x32A528C0` · GetFrom `0x32A528F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_ATTRIB_ENCHANT_ITEM_ACK`
event **`0x211`** (`EGS_ATTRIB_ENCHANT_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4D980` · GetFrom `0x32A4DA00`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
INT64    m_iEnchantedItemUID
INT      m_iEnchantedItemID
CHAR     m_cAttribEnchantSlotNo
CHAR     m_cAttribEnchantID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_AUTH_SECOND_SECURITY_ACK`
event **`0x328`** (`EGS_AUTH_SECOND_SECURITY_ACK`) · direction **S2C** · PutInto `0x32A530D0` · GetFrom `0x32A53100`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iFailedCount
```

#### `KEGS_AUTO_FEED_NOT`
event **`0x2F9`** (`EGS_AUTO_FEED_NOT`) · direction **S2C** · PutInto `0x32A52440` · GetFrom `0x32A52470`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iFeedItemID
m_vecPetInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_AUTO_PARTY_CLOSE_NOT`
event **`0x387`** (`EGS_AUTO_PARTY_CLOSE_NOT`) · direction **S2C** · PutInto `0x32A54800` · GetFrom `0x32A54830`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
INT64    m_iCancelUnitUID
```

#### `KEGS_AUTO_PARTY_DUNGEON_GAME_ACK`
event **`0x380`** (`EGS_AUTO_PARTY_DUNGEON_GAME_ACK`) · direction **S2C** · PutInto `0x32A545F0` · GetFrom `0x32A54620`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrFailUserNickName
```

#### `KEGS_AUTO_PARTY_MAKING_SUCCESS_NOT`
event **`0x385`** (`EGS_AUTO_PARTY_MAKING_SUCCESS_NOT`) · direction **S2C** · PutInto `0x32A54710` · GetFrom `0x32A54770`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iAutoPartyUID
INT      m_iMemberCount
INT      m_iDungeonID
CHAR     m_cDifficultyLevel
CHAR     m_cDungeonMode
```

#### `KEGS_AUTO_PARTY_WAIT_USER_COUNT_NOT`
event **`0x3BE`** (`EGS_AUTO_PARTY_WAIT_USER_COUNT_NOT`) · direction **S2C** · PutInto `0x32A55560` · GetFrom `0x32A55570`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iAutoPartyWaitUserCount
```

#### `KEGS_BAD_ATTITUDE_USER_MSG_NOT`
event **`0x3CA`** (`EGS_BAD_ATTITUDE_USER_MSG_NOT`) · direction **S2C** · PutInto `0x32A55B50` · GetFrom `0x32A55B90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
CHAR     m_MsgType
```

#### `KEGS_BAD_ATTITUDE_USER_NOT`
event **`0x3C7`** (`EGS_BAD_ATTITUDE_USER_NOT`) · direction **S2C** · PutInto `0x32A55A50` · GetFrom `0x32A55A70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
```

#### `KEGS_BATTLE_FIELD_BOSS_GATE_CLOSE_NOT`
event **`0x460`** (`EGS_BATTLE_FIELD_BOSS_GATE_CLOSE_NOT`) · direction **S2C** · PutInto `0x32A58810` · GetFrom `0x32A58820`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iBattleFieldID
```

#### `KEGS_BATTLE_FIELD_BOSS_GATE_OPEN_NOT`
event **`0x45F`** (`EGS_BATTLE_FIELD_BOSS_GATE_OPEN_NOT`) · direction **S2C** · PutInto `0x32A587B0` · GetFrom `0x32A587E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iBattleFieldID
INT      m_iBossFieldID
```

#### `KEGS_BATTLE_FIELD_DANGEROUS_VALUE_NOT`
event **`0x3B8`** (`EGS_BATTLE_FIELD_DANGEROUS_VALUE_NOT`) · direction **S2C** · PutInto `0x32A55510` · GetFrom `0x32A55520`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDangerousValue
```

#### `KEGS_BATTLE_FIELD_EVENT_MESSAGE_NOT`
event **`0x37A`** (`EGS_BATTLE_FIELD_EVENT_MESSAGE_NOT`) · direction **S2C** · PutInto `0x32A54410` · GetFrom `0x32A54430`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cEventType
```

#### `KEGS_BATTLE_FIELD_NPC_DAMAGED_MAP_REQ`
event **`0x3D8`** (`EGS_BATTLE_FIELD_NPC_DAMAGED_MAP_REQ`) · direction **S2C** · PutInto `0x32A55E30` · GetFrom `0x32A55E60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iNPCUID
```

#### `KEGS_BATTLE_FIELD_NPC_LOAD_NOT`
event **`0x376`** (`EGS_BATTLE_FIELD_NPC_LOAD_NOT`) · direction **S2C** · PutInto `0x32A54360` · GetFrom `0x32A543A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecNPCData  VECTOR<KNPCUnitReq>  ; i32 count, then count × element, in order
    KNPCUnitReq
        INT      m_UID
        INT      m_NPCID
        CHAR     m_Level
        m_vPos: VECTOR3
            FLOAT    x
            FLOAT    y
            FLOAT    z
        INT      m_nStartPos
        m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        INT      m_iGroupID
        BOOL     m_bAggressive
        BOOL     m_bActive
        FLOAT    m_fDelayTime
        CHAR     m_KeyCode
        BOOL     m_bFocusCamera
        BOOL     m_bShowGage
        m_AddPos: VECTOR3
            FLOAT    x
            FLOAT    y
            FLOAT    z
        BOOL     m_bHasBossGage
        BOOL     m_bShowBossName
        BOOL     m_bShowSubBossName
        BOOL     m_bSiegeMode
        BOOL     m_bIsRight
        BOOL     m_bNoDrop
        FLOAT    m_fUnitScale
        CHAR     m_cTeamNum
        CHAR     m_cAIType
        INT64    m_iAllyUID
        CHAR     m_cAllyTeam
        CHAR     m_cMonsterGrade
        USHORT   m_usBossGaugeHPLines
        BOOL     m_bAllyNpc
        BOOL     m_bAttributeNpc
        CHAR     m_cCreateMonsterType
        FLOAT    m_fShowBossNameDelayTime
        BOOL     m_bStopAtStartState
        INT      m_iBossGroupID
m_mapAttribNpcInfo  MAP<INT,KAttribEnchantNpcInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KAttribEnchantNpcInfo
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
            CHAR     m_cExtraSpecialAbility1
            CHAR     m_cExtraSpecialAbility2
INT      m_iBattleFieldID
```

#### `KEGS_BATTLE_FIELD_NPC_P2P_SYNC_NOT`
event **`0x379`** (`EGS_BATTLE_FIELD_NPC_P2P_SYNC_NOT`) · direction **S2C** · PutInto `0x32A543F0` · GetFrom `0x32A54400`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_BILL_INVENTORY_INQUIRY_ACK`
event **`0x4A0`** (`EGS_BILL_INVENTORY_INQUIRY_ACK`) · direction **S2C** · PutInto `0x32A59640` · GetFrom `0x32A598B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecOrderInfo  VECTOR<KBillOrderInfo>  ; i32 count, then count × element, in order
    KBillOrderInfo
        INT64    m_iTransNo
        WSTRING  m_wstrOrderID
        m_kBillProductInfo: KBillProductInfo
            INT      m_iProductNo
            INT      m_iProductID
            BOOL     m_bSale
            BOOL     m_bEvent
            BOOL     m_bShow
            BOOL     m_bIsCashInvenSkip
            WSTRING  m_wstrProductName
            CHAR     m_cCategoryNo
            INT      m_iSalePrice
            INT      m_iRealPrice
            CHAR     m_cPeriod
            CHAR     m_cQuantity
            BOOL     m_bEnableGift
            CHAR     m_cLimitLevel
            WSTRING  m_wstrEndDate
        m_vecSocketOption  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_byteType
        WSTRING  m_wstrSenderNickName
        WSTRING  m_wstrSenderPresentMessage
        INT64    m_iFromUnitUID
        UCHAR    m_byteProductKind
m_vecPackageInfo  VECTOR<KBillPackageInfo>  ; i32 count, then count × element, in order
    KBillPackageInfo
        INT      m_iPackageNo
        m_vecProductNo  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UINT     m_ulProductNo
        INT      m_iProductID
        WSTRING  m_wstrProductID
        SHORT    m_sProductExpire
        USHORT   m_usProductPieces
        m_vecSocketOption  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
m_vecSubPackageTrans  VECTOR<INT>  ; i32 count, then count × element, in order
    INT
m_vecSubPackageInfo  VECTOR<INT>  ; i32 count, then count × element, in order
    INT
```

#### `KEGS_BILL_PRODUCT_INFO_ACK`
event **`0x49E`** (`EGS_BILL_PRODUCT_INFO_ACK`) · direction **S2C** · PutInto `0x32A593D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bFinal
m_vecProductInfo  VECTOR<KBillProductInfo>  ; i32 count, then count × element, in order
    KBillProductInfo
        INT      m_iProductNo
        INT      m_iProductID
        BOOL     m_bSale
        BOOL     m_bEvent
        BOOL     m_bShow
        BOOL     m_bIsCashInvenSkip
        WSTRING  m_wstrProductName
        CHAR     m_cCategoryNo
        INT      m_iSalePrice
        INT      m_iRealPrice
        CHAR     m_cPeriod
        CHAR     m_cQuantity
        BOOL     m_bEnableGift
        CHAR     m_cLimitLevel
        WSTRING  m_wstrEndDate
m_mapKeepShowItem  MAP<INT,vector<INT>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        VECTOR<INT>             ; i32 count, then count × element, in order
            INT
m_DisCountInfoMap  MAP<INT,kDisCountItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        kDisCountItemInfo
            INT      m_DisCountProNo
            INT      m_BasicProNo
            m_DisCountKeepItem  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
```

#### `KEGS_BLOCK_FRIEND_ACK`
event **`0x25E`** (`EGS_BLOCK_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3AE00` · GetFrom `0x32A3AE30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
```

#### `KEGS_BLOCK_FRIEND_NOT`
event **`0x25F`** (`EGS_BLOCK_FRIEND_NOT`) · direction **S2C** · PutInto `0x32A3AE60` · GetFrom `0x32A3AE80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_BREAK_PERSONAL_SHOP_NOT`
event **`0x1C3`** (`EGS_BREAK_PERSONAL_SHOP_NOT`) · direction **S2C** · PutInto `0x32A4B5C0` · GetFrom `0x32A4B5D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
```

#### `KEGS_BREAK_UP_NOT`
event **`0x41A`** (`EGS_BREAK_UP_NOT`) · direction **S2C** · PutInto `0x32A57990` · GetFrom `0x32A579A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iCost
```

#### `KEGS_BUY_CASH_ITEM_ACK`
event **`0x1EA`** (`EGS_BUY_CASH_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4CBF0` · GetFrom `0x32A4CC30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
VECTOR<KNXBTPurchaseReqInfo>  ; i32 count, then count × element, in order
    KNXBTPurchaseReqInfo
        UINT     m_ulProductNo
        USHORT   m_usOrderQuantity
BOOL     m_bIsWishList
```

#### `KEGS_BUY_ED_ITEM_ACK`
event **`0xF0`** (`EGS_BUY_ED_ITEM_ACK`) · direction **S2C** · PutInto `0x32A46CA0` · GetFrom `0x32A46CF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
INT      m_iAPoint
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_BUY_PERSONAL_SHOP_ITEM_COMPLETE_NOT`
event **`0x1BF`** (`EGS_BUY_PERSONAL_SHOP_ITEM_COMPLETE_NOT`) · direction **S2C** · PutInto `0x32A4B540` · GetFrom `0x32A4B570`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iED
```

#### `KEGS_BUY_UNIT_CLASS_CHANGE_NOT`
event **`0x36B`** (`EGS_BUY_UNIT_CLASS_CHANGE_NOT`) · direction **S2C** · PutInto `0x32A53C20` · GetFrom `0x32A53CB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
INT      m_iNewUnitClass
m_vecSkillUnsealed  VECTOR<SHORT>  ; i32 count, then count × element, in order
    SHORT
m_mapChangeMemo  MAP<CHAR,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        CHAR
    value:
        INT
m_vecChangeItem  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_vecChangeCompleteQuest  VECTOR<KCompleteQuestInfo>  ; i32 count, then count × element, in order
    KCompleteQuestInfo
        INT      m_iQuestID
        INT      m_iCompleteCount
        INT64    m_tCompleteDate
m_vecChangeInProgressQuest  VECTOR<KQuestInstance>  ; i32 count, then count × element, in order
    KQuestInstance
        INT      m_iID
        INT64    m_OwnorUnitUID
        m_vecSubQuestInstance  VECTOR<KSubQuestInstance>  ; i32 count, then count × element, in order
            KSubQuestInstance
                INT      m_iID
                UCHAR    m_ucClearData
                BOOL     m_bIsSuccess
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_CALL_MY_LOVER_JOIN_BATTLE_FIELD_NOT`
event **`0x40D`** (`EGS_CALL_MY_LOVER_JOIN_BATTLE_FIELD_NOT`) · direction **S2C** · PutInto `0x32A57270` · GetFrom `0x32A573A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kBattleFieldJoinInfo: KBattleFieldJoinInfo
    INT      m_iBattleFieldID
    INT      m_iStartPosIndex
    m_vecPartyMemberList  VECTOR<INT64>  ; i32 count, then count × element, in order
        INT64
    BOOL     m_bMoveForMyParty
    BOOL     m_bNowBattleFieldPositionInfoStartPosition
    USHORT   m_usBattleFieldPositionValue
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
INT      m_iRequireLevel
INT      m_iRequireDungeonID
WSTRING  m_wstrUDPRelayIP
USHORT   m_usUDPRelayPort
m_vecEnterCashShopUser  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
INT64    m_iCalledUserUID
INT64    m_iCalledGSUID
```

#### `KEGS_CALL_MY_LOVER_ROOM_NOT`
event **`0x409`** (`EGS_CALL_MY_LOVER_ROOM_NOT`) · direction **S2C** · PutInto `0x32A57030` · GetFrom `0x32A570C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iBattleFieldID
INT64    m_RoomUID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
INT64    m_iCalledUserUID
INT64    m_iCalledGSUID
CHAR     m_cCallType
```

#### `KEGS_CALL_MY_LOVER_STATE_CHANGE_FIELD_NOT`
event **`0x40B`** (`EGS_CALL_MY_LOVER_STATE_CHANGE_FIELD_NOT`) · direction **S2C** · PutInto `0x32A56F50` · GetFrom `0x32A56FC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iMapID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
INT      m_iLimitLevel
INT      m_iRequireDungeonID
```

#### `KEGS_CALL_MY_LOVER_VILLAGE_NOT`
event **`0x408`** (`EGS_CALL_MY_LOVER_VILLAGE_NOT`) · direction **S2C** · PutInto `0x32A56CE0` · GetFrom `0x32A56DA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iMapID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
INT64    m_iCalledUserUID
INT64    m_iCalledGSUID
CHAR     m_cCallType
```

#### `KEGS_CHANGED_PET_INTIMACY_NOT`
event **`0x2F2`** (`EGS_CHANGED_PET_INTIMACY_NOT`) · direction **S2C** · PutInto `0x32A52190` · GetFrom `0x32A521E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iPetUID
INT      m_iCurrentIntimacy
```

#### `KEGS_CHANGED_PET_SATIETY_INTIMACY_NOT`
event **`0x2F3`** (`EGS_CHANGED_PET_SATIETY_INTIMACY_NOT`) · direction **S2C** · PutInto `0x32A52220` · GetFrom `0x32A52280`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iPetUID
SHORT    m_sCurrentSatiety
INT      m_iCurrentIntimacy
```

#### `KEGS_CHANGED_PET_SATIETY_NOT`
event **`0x2F1`** (`EGS_CHANGED_PET_SATIETY_NOT`) · direction **S2C** · PutInto `0x32A52100` · GetFrom `0x32A52150`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iPetUID
SHORT    m_sCurrentSatiety
```

#### `KEGS_CHANGE_EQUIPPED_ITEM_IN_FIELD_NOT`
event **`0x10D`** (`EGS_CHANGE_EQUIPPED_ITEM_IN_FIELD_NOT`) · direction **S2C** · PutInto `0x32A47610` · GetFrom `0x32A47660`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iEquippedTitleID
```

#### `KEGS_CHANGE_EQUIPPED_ITEM_IN_ROOM_NOT`
event **`0x10C`** (`EGS_CHANGE_EQUIPPED_ITEM_IN_ROOM_NOT`) · direction **S2C** · PutInto `0x32A47550` · GetFrom `0x32A475B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_cChangeEquippedPacketType
INT64    m_UnitUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_kGameStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
INT      m_iEquippedTitleID
```

#### `KEGS_CHANGE_EQUIPPED_ITEM_IN_SQUARE_NOT`
event **`0x10B`** (`EGS_CHANGE_EQUIPPED_ITEM_IN_SQUARE_NOT`) · direction **S2C** · PutInto `0x32A474C0` · GetFrom `0x32A47510`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_UnitUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iEquippedTitleID
```

#### `KEGS_CHANGE_GAME_STAT_INFO_IN_ROOM_NOT`
event **`0x3F0`** (`EGS_CHANGE_GAME_STAT_INFO_IN_ROOM_NOT`) · direction **S2C** · PutInto `0x32A56130` · GetFrom `0x32A56160`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_kGameStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
```

#### `KEGS_CHANGE_GUILD_MEMBER_GRADE_ACK`
event **`0x290`** (`EGS_CHANGE_GUILD_MEMBER_GRADE_ACK`) · direction **S2C** · PutInto `0x32A50110` · GetFrom `0x32A50150`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrTargetNickName
UCHAR    m_ucMemberShipGrade
```

#### `KEGS_CHANGE_GUILD_MEMBER_MESSAGE_ACK`
event **`0x296`** (`EGS_CHANGE_GUILD_MEMBER_MESSAGE_ACK`) · direction **S2C** · PutInto `0x32A502A0` · GetFrom `0x32A502D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bDelete
```

#### `KEGS_CHANGE_GUILD_NAME_ACK`
event **`0x29C`** (`EGS_CHANGE_GUILD_NAME_ACK`) · direction **S2C** · PutInto `0x32A503C0` · GetFrom `0x32A503F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kGuildInfo: KGuildInfo
    INT      m_iGuildUID
    WSTRING  m_wstrGuildName
    USHORT   m_usMaxNumMember
    UCHAR    m_ucGuildLevel
    INT      m_iGuildEXP
    WSTRING  m_wstrGuildMessage
    WSTRING  m_wstrFoundingDay
```

#### `KEGS_CHANGE_INVENTORY_SLOT_ITEM_ACK`
event **`0x10A`** (`EGS_CHANGE_INVENTORY_SLOT_ITEM_ACK`) · direction **S2C** · PutInto `0x32A474A0` · GetFrom `0x32A474B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CHANGE_JOB_CASH_ITEM_NOT`
event **`0x2A2`** (`EGS_CHANGE_JOB_CASH_ITEM_NOT`) · direction **S2C** · PutInto `0x32A50420` · GetFrom `0x32A50450`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_CHANGE_LOVE_WORD_NOT`
event **`0x423`** (`EGS_CHANGE_LOVE_WORD_NOT`) · direction **S2C** · PutInto `0x32A57AA0` · GetFrom `0x32A57AF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUseItemUnitUID
WSTRING  m_wstrNewLoveWord
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CHANGE_MAP_ACK`
event **`0x7D`** (`EGS_CHANGE_MAP_ACK`) · direction **S2C** · PutInto `0x32A436A0` · GetFrom `0x32A436B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_CHANGE_MAP_NOT`
event **`0x7E`** (`EGS_CHANGE_MAP_NOT`) · direction **S2C** · PutInto `0x32A436C0` · GetFrom `0x32A436E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_WorldID
```

#### `KEGS_CHANGE_MOTION_ACK`
event **`0x8C`** (`EGS_CHANGE_MOTION_ACK`) · direction **S2C** · PutInto `0x32A43AB0` · GetFrom `0x32A43AC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_CHANGE_MOTION_NOT`
event **`0x8D`** (`EGS_CHANGE_MOTION_NOT`) · direction **S2C** · PutInto `0x32A43AD0` · GetFrom `0x32A43B10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
CHAR     m_cMotionID
```

#### `KEGS_CHANGE_MY_UNIT_INFO_NOT`
event **`0x443`** (`EGS_CHANGE_MY_UNIT_INFO_NOT`) · direction **S2C** · PutInto `0x32A582F0` · GetFrom `0x32A58330`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cUnitClass
INT      m_iNewDefaultSkill_1
INT      m_iNewDefaultSkill_2
```

#### `KEGS_CHANGE_NICK_NAME_ACK`
event **`0x1B0`** (`EGS_CHANGE_NICK_NAME_ACK`) · direction **S2C** · PutInto `0x32A4AE40` · GetFrom `0x32A4AEA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
WSTRING  m_wstrNickName
BOOL     m_bCheckOnly
```

#### `KEGS_CHANGE_PARTY_FEVER_STATE_NOT`
event **`0x252`** (`EGS_CHANGE_PARTY_FEVER_STATE_NOT`) · direction **S2C** · PutInto `0x32A4F350` · GetFrom `0x32A4F380`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsStart
INT      m_iPartyFever
```

#### `KEGS_CHANGE_PARTY_TYPE_NOT`
event **`0x33D`** (`EGS_CHANGE_PARTY_TYPE_NOT`) · direction **S2C** · PutInto `0x32A53330` · GetFrom `0x32A53340`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kPartyInfo: KPartyInfo
    INT64    m_iPartyUID
    CHAR     m_cPartyType
    WSTRING  m_wstrPartyName
    CHAR     m_JoinSlot
    CHAR     m_MaxSlot
    BOOL     m_bPublic
    INT      m_iDungeonID
    CHAR     m_DifficultyLevel
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    SHORT    m_sPartyFever
    BOOL     m_bCheckLowLevel
    CHAR     m_cPVPGameType
    BOOL     m_bComeBackBuff
    WSTRING  m_wsrtComeBackBuffEnd
```

#### `KEGS_CHANGE_PET_ID_NOT`
event **`0x4F5`** (`EGS_CHANGE_PET_ID_NOT`) · direction **S2C** · PutInto `0x32A5A480` · GetFrom `0x32A5A4B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iPetUID
```

#### `KEGS_CHANGE_PITIN_NOT`
event **`0x7B`** (`EGS_CHANGE_PITIN_NOT`) · direction **S2C** · PutInto `0x32A43600` · GetFrom `0x32A43640`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
BOOL     m_bPitIn
```

#### `KEGS_CHANGE_PLAY_TIME_LIMIT_NOT`
event **`0x84`** (`EGS_CHANGE_PLAY_TIME_LIMIT_NOT`) · direction **S2C** · PutInto `0x32A43830` · GetFrom `0x32A43850`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
FLOAT    m_fPlayTime  (resolved)
```

#### `KEGS_CHANGE_PSHOP_AGENCY_EXPIRATION_NOT`
event **`0x319`** (`EGS_CHANGE_PSHOP_AGENCY_EXPIRATION_NOT`) · direction **S2C** · PutInto `0x32A52980` · GetFrom `0x32A529B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cShopType
WSTRING  m_wstrAgencyExpirationDate
```

#### `KEGS_CHANGE_PVP_ITEM_NOT`
event **`0x2B6`** (`EGS_CHANGE_PVP_ITEM_NOT`) · direction **S2C** · PutInto `0x32A50B80` · GetFrom `0x32A50BB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDropItemUID
INT      m_iItemID
```

#### `KEGS_CHANGE_PVP_ROOM_NAME_ACK`
event **`0x4A9`** (`EGS_CHANGE_PVP_ROOM_NAME_ACK`) · direction **S2C** · PutInto `0x32A40E10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iOK
```

#### `KEGS_CHANGE_PVP_ROOM_NAME_NOT`
event **`0x4AA`** (`EGS_CHANGE_PVP_ROOM_NAME_NOT`) · direction **S2C** · PutInto `0x32A40E70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_CHANGE_PVP_ROOM_PUBLIC_ACK`
event **`0x4A6`** (`EGS_CHANGE_PVP_ROOM_PUBLIC_ACK`) · direction **S2C** · PutInto `0x32A40D60` · GetFrom `0x32A40D90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bPublic
INT      m_iOK
```

#### `KEGS_CHANGE_PVP_ROOM_PUBLIC_NOT`
event **`0x4A7`** (`EGS_CHANGE_PVP_ROOM_PUBLIC_NOT`) · direction **S2C** · PutInto `0x32A40DC0` · GetFrom `0x32A40DE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bPublic
```

#### `KEGS_CHANGE_RANDOM_QUEST_NOT`
event **`0x361`** (`EGS_CHANGE_RANDOM_QUEST_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapRandomQuestList  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

> **Note:** Verified end-to-end: handler `Handler_EGS_CHANGE_RANDOM_QUEST_NOT` @`0x329C6E40` calls `SerializeHelper::GetFrom` @`0x32A53A70` = `ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,int,std::less<int>>` — `m_mapRandomQuestList` (i32 count + count x (i32,i32)). IDA types the argument as `std::set<int> *`.

#### `KEGS_CHANGE_READY_ACK`
event **`0x77`** (`EGS_CHANGE_READY_ACK`) · direction **S2C** · PutInto `0x32A43540` · GetFrom `0x32A43550`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_CHANGE_READY_NOT`
event **`0x78`** (`EGS_CHANGE_READY_NOT`) · direction **S2C** · PutInto `0x32A43560` · GetFrom `0x32A435A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
BOOL     m_bReady
```

#### `KEGS_CHANGE_SKILL_INFO_IN_ROOM_NOT`
event **`0x2AF`** (`EGS_CHANGE_SKILL_INFO_IN_ROOM_NOT`) · direction **S2C** · PutInto `0x32A50860` · GetFrom `0x32A508D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
UCHAR    m_ucMemberShipGrade
m_kGameStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
m_UnitSkillData: KUnitSkillData
    m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
        SHORT    m_iSkillID
        UCHAR    m_cSkillLevel
    m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
        SHORT    m_iSkillID
        UCHAR    m_cSkillLevel
    WSTRING  m_wstrSkillSlotBEndDate
    CHAR     m_cSkillSlotBExpirationState
    m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
        KSkillData
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
    m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
        KSkillData
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
    m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    UCHAR    m_nActiveSkillPagesNumber
    UCHAR    m_nTheNumberOfSkillPagesAvailable
```

#### `KEGS_CHANGE_SKILL_SLOT_ACK`
event **`0x129`** (`EGS_CHANGE_SKILL_SLOT_ACK`) · direction **S2C** · PutInto `0x32A483C0` · GetFrom `0x32A48420`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iSlotID
INT      m_iSkillID
INT      m_iSlotID2
INT      m_iSkillID2
```

#### `KEGS_CHANGE_SKILL_SLOT_NOT`
event **`0x12A`** (`EGS_CHANGE_SKILL_SLOT_NOT`) · direction **S2C** · PutInto `0x32A48480` · GetFrom `0x32A484E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSlotID
INT      m_iSkillID
INT      m_iSlotID2
INT      m_iSkillID2
INT64    m_iUnitUID
```

#### `KEGS_CHANGE_SLOT_OPEN_ACK`
event **`0x80`** (`EGS_CHANGE_SLOT_OPEN_ACK`) · direction **S2C** · PutInto `0x32A43750` · GetFrom `0x32A43760`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_CHANGE_SLOT_OPEN_NOT`
event **`0x81`** (`EGS_CHANGE_SLOT_OPEN_NOT`) · direction **S2C** · PutInto `0x32A43770` · GetFrom `0x32A437C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_SlotIndex
CHAR     m_TeamBalanceSlotIndex
CHAR     m_SlotState
```

#### `KEGS_CHANGE_TEAM_ACK`
event **`0x74`** (`EGS_CHANGE_TEAM_ACK`) · direction **S2C** · PutInto `0x32A43460` · GetFrom `0x32A43470`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_CHANGE_TEAM_NOT`
event **`0x75`** (`EGS_CHANGE_TEAM_NOT`) · direction **S2C** · PutInto `0x32A43480` · GetFrom `0x32A434D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
CHAR     m_TeamNum
CHAR     m_SwapSlotIndex
```

#### `KEGS_CHANGE_TRADE_NOT`
event **`0x1CB`** (`EGS_CHANGE_TRADE_NOT`) · direction **S2C** · PutInto `0x32A4B930` · GetFrom `0x32A4B970`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
BOOL     m_bTrade
```

#### `KEGS_CHANGE_USER_INFO_NOT`
event **`0x2A3`** (`EGS_CHANGE_USER_INFO_NOT`) · direction **S2C** · PutInto `0x32A50480` · GetFrom `0x32A504D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
CHAR     m_cUnitClass
WSTRING  m_wstrGuildName
```

#### `KEGS_CHANGE_USER_LIST_IN_SECTOR_NOT`
event **`0x236`** (`EGS_CHANGE_USER_LIST_IN_SECTOR_NOT`) · direction **S2C** · PutInto `0x32A4E2F0` · GetFrom `0x32A4E390`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_vecNewUserList  VECTOR<KFieldUserInfo>  ; i32 count, then count × element, in order
    KFieldUserInfo
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        CHAR     m_cRank
        m_vecEquippedItem  VECTOR<KInventoryItemSimpleInfo>  ; i32 count, then count × element, in order
            KInventoryItemSimpleInfo
                INT64    m_iItemUID
                INT      m_iItemID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                CHAR     m_EnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
        INT      m_iTitleID
        m_vPos: VECTOR3
            FLOAT    x
            FLOAT    y
            FLOAT    z
        INT64    m_iPartyUID
        WSTRING  m_wstrGuildName
        m_vecPet  VECTOR<KFieldPetInfo>  ; i32 count, then count × element, in order
            KFieldPetInfo
                INT64    m_iPetUID
                INT      m_iPetID
                WSTRING  m_wstrPetName
                CHAR     m_cEvolutionStep
                INT      m_iIntimacy
        INT      m_iED
        BOOL     m_bInvisible
        INT64    m_iRidingPetUID
        USHORT   m_usRidingPetID
        INT64    m_iLoverUnitUID
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
m_vecDelUserList  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_CHANGE_WINNING_NUM_KILL_NOT`
event **`0x87`** (`EGS_CHANGE_WINNING_NUM_KILL_NOT`) · direction **S2C** · PutInto `0x32A43880` · GetFrom `0x32A43890`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iWinKillNum
```

#### `KEGS_CHARACTER_LIST_ACK`
event **`0x486`** (`EGS_CHARACTER_LIST_ACK`) · direction **S2C** · PutInto `0x32A58D70` · GetFrom `0x32A58E40`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_mapServerGroupUnitSlot  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_mapServerGroupUnitInfo  MAP<INT,vector<KUnitInfo>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        VECTOR<KUnitInfo>       ; i32 count, then count × element, in order
            KUnitInfo
                INT64    m_iOwnerUserUID
                CHAR     m_cAuthLevel
                INT64    m_nUnitUID
                UINT     m_uiKNMSerialNum
                CHAR     m_cUnitClass
                WSTRING  m_wstrNickName
                WSTRING  m_wstrIP
                USHORT   m_usPort
                INT      m_iED
                UCHAR    m_ucLevel
                INT      m_iEXP
                INT      m_iOfficialMatchCnt
                INT      m_iRating
                INT      m_iMaxRating
                INT      m_iRPoint
                INT      m_iAPoint
                BOOL     m_bIsWinBeforeMatch
                CHAR     m_cRank
                FLOAT    m_fKFactor
                BOOL     m_bIsRedistributionUser
                INT      m_iPastSeasonWin
                INT      m_iSPoint
                INT      m_iCSPoint
                INT      m_iMaxCSPoint
                WSTRING  m_wstrCSPointEndDate
                INT      m_nNowBaseLevelEXP
                INT      m_nNextBaseLevelEXP
                INT      m_nStraightVictories
                m_kStat: KStat
                    INT      m_iBaseHP
                    INT      m_iAtkPhysic
                    INT      m_iAtkMagic
                    INT      m_iDefPhysic
                    INT      m_iDefMagic
                m_kGameStat: KStat
                    INT      m_iBaseHP
                    INT      m_iAtkPhysic
                    INT      m_iAtkMagic
                    INT      m_iDefPhysic
                    INT      m_iDefMagic
                m_kLastPos: KLastPositionInfo
                    INT      m_iMapID
                    UCHAR    m_ucLastTouchLineIndex
                    USHORT   m_usLastPosValue
                    BOOL     m_bIgnoreLastTouch
                m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                    KBuffInfo
                        m_kFactorInfo: KBuffFactor
                            m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                                KBuffBehaviorFactor
                                    UINT     m_uiType
                                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                        FLOAT
                            m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                                KBuffFinalizerFactor
                                    UINT     m_uiType
                                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                        FLOAT
                            m_BuffIdentity: KBuffIdentity
                                INT      m_eBuffTempletID
                                UINT     m_uiUniqueNum
                            FLOAT    m_fAccumulationMultiplier
                            UCHAR    m_ucAccumulationCountNow
                            BOOL     m_bIsMesGameUnitNpc
                            INT      m_iFactorID
                        INT64    m_iBuffStartTime
                        INT64    m_iBuffEndTime
                INT      m_iWin
                INT      m_iLose
                m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KDungeonClearInfo
                            INT      m_iDungeonID
                            INT      m_iMaxScore
                            CHAR     m_cMaxTotalRank
                            WSTRING  m_wstrClearTime
                            BOOL     m_bNew
                m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KTCClearInfo
                            INT      m_iTCID
                            WSTRING  m_wstrClearTime
                            BOOL     m_bNew
                m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KDungeonPlayInfo
                            INT      m_iDungeonID
                            INT      m_iPlayTimes
                            INT      m_iClearTimes
                            BOOL     m_bNew
                m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KInventoryItemInfo
                            INT64    m_iItemUID
                            CHAR     m_cSlotCategory
                            SHORT    m_sSlotID
                            m_kItemInfo: KItemInfo
                                INT      m_iItemID
                                CHAR     m_cUsageType
                                INT      m_iQuantity
                                SHORT    m_sEndurance
                                UCHAR    m_ucSealData
                                CHAR     m_cEnchantLevel
                                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                    CHAR     m_cAttribEnchant0
                                    CHAR     m_cAttribEnchant1
                                    CHAR     m_cAttribEnchant2
                                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                    INT
                                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                    INT
                                CHAR     m_cItemState
                                SHORT    m_sPeriod
                                WSTRING  m_wstrExpirationDate
                                UCHAR    m_byteExpandedSocketNum
                m_UnitSkillData: KUnitSkillData
                    m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                    m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                    WSTRING  m_wstrSkillSlotBEndDate
                    CHAR     m_cSkillSlotBExpirationState
                    m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                        KSkillData
                            SHORT    m_iSkillID
                            UCHAR    m_cSkillLevel
                    m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                        KSkillData
                            SHORT    m_iSkillID
                            UCHAR    m_cSkillLevel
                    m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    UCHAR    m_nActiveSkillPagesNumber
                    UCHAR    m_nTheNumberOfSkillPagesAvailable
                BOOL     m_bIsParty
                INT      m_iSpiritMax
                INT      m_iSpirit
                BOOL     m_bIsGameBang
                INT      m_iPcBangType
                INT      m_iTitleID
                m_kUserGuildInfo: KUserGuildInfo
                    INT      m_iGuildUID
                    WSTRING  m_wstrGuildName
                    UCHAR    m_ucMemberShipGrade
                    INT      m_iHonorPoint
                WSTRING  m_wstrLastLoginTime
                INT64    m_trWarpVipEndData
                INT      m_iEventQuestClearCount
                INT      m_iExchangeCount
WSTRING  m_strUserID
```

#### `KEGS_CHAR_LEVEL_UP_NOT`
event **`0x24A`** (`EGS_CHAR_LEVEL_UP_NOT`) · direction **S2C** · PutInto `0x32A4EA40` · GetFrom `0x32A4EAA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
UCHAR    m_ucLevel
m_kBaseStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
m_kGameStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
```

#### `KEGS_CHAT_NOT`
event **`0x8A`** (`EGS_CHAT_NOT`) · direction **S2C** · PutInto `0x32A43970` · GetFrom `0x32A43A00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cChatPacketType
INT64    m_SenderUnitUID
WSTRING  m_wstrSenderUnitNickName
WSTRING  m_wstrRecieverUnitNickName
INT64    m_RecieverUnitUID
CHAR     m_cRoomChatType
WSTRING  m_wstrMsg
```

#### `KEGS_CHAT_OPTION_INFO_NOT`
event **`0x399`** (`EGS_CHAT_OPTION_INFO_NOT`) · direction **S2C** · PutInto `0x32A55150` · GetFrom `0x32A55200`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_mapChatOptionSetInfo  MAP<UCHAR,BOOL>  ; i32 count, then count × (key, value), ascending key order
    key:
        UCHAR
    value:
        BOOL
```

#### `KEGS_CHECK_BALANCE_ACK`
event **`0x1B8`** (`EGS_CHECK_BALANCE_ACK`) · direction **S2C** · PutInto `0x32A4B190` · GetFrom `0x32A4B1F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_ulBalance
BOOL     m_bOnlyType
INT      m_iCashType
m_GlobalCashInfo: KGlobalCashInfo
    UINT     m_ulCash
```

#### `KEGS_CHECK_BREAK_UP_ACK`
event **`0x417`** (`EGS_CHECK_BREAK_UP_ACK`) · direction **S2C** · PutInto `0x32A578F0` · GetFrom `0x32A57940`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iCost
CHAR     m_cRelationshipType
WSTRING  m_wstrLoverNickName
```

#### `KEGS_CHECK_EXIST_MONSTER_UID_ACK`
event **`0x3D1`** (`EGS_CHECK_EXIST_MONSTER_UID_ACK`) · direction **S2C** · PutInto `0x32A55C30` · GetFrom `0x32A55C60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
```

#### `KEGS_CHECK_INVALID_ROOM_NOT`
event **`0x115`** (`EGS_CHECK_INVALID_ROOM_NOT`) · direction **S2C** · PutInto `0x32A47850` · GetFrom `0x32A47880`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iMapID
```

#### `KEGS_CHECK_MACHINE_ID_ACK`
event **`0x357`** (`EGS_CHECK_MACHINE_ID_ACK`) · direction **S2C** · PutInto `0x32A539C0` · GetFrom `0x32A539F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
STRING   m_strMachineID
```

#### `KEGS_CHECK_NICK_NAME_ACK`
event **`0x403`** (`EGS_CHECK_NICK_NAME_ACK`) · direction **S2C** · PutInto `0x32A56A70` · GetFrom `0x32A56AC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
WSTRING  m_wstrNickName
```

#### `KEGS_CHECK_PING_SCORE_CHANGE_HOST_NOT`
event **`0x3BB`** (`EGS_CHECK_PING_SCORE_CHANGE_HOST_NOT`) · direction **S2C** · PutInto `0x32A555A0` · GetFrom `0x32A555E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iOldHostUID
INT64    m_iNewHostUID
```

#### `KEGS_CHECK_SUM_ACK`
event **`0x171`** (`EGS_CHECK_SUM_ACK`) · direction **S2C** · PutInto `0x32A49740` · GetFrom `0x32A49750`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_CHECK_TIME_EVENT_COMPLETE_ACK`
event **`0x2BB`** (`EGS_CHECK_TIME_EVENT_COMPLETE_ACK`) · direction **S2C** · PutInto `0x32A50BE0` · GetFrom `0x32A50C20`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iRewardCount
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CLOSE_PARTY_NOT`
event **`0x142`** (`EGS_CLOSE_PARTY_NOT`) · direction **S2C** · PutInto `0x32A48CD0` · GetFrom `0x32A48D00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPartyUID
INT      m_iReason
```

#### `KEGS_COME_BACK_BUFF_NOT`
event **`0x33A`** (`EGS_COME_BACK_BUFF_NOT`) · direction **S2C** · PutInto `0x32A532C0` · GetFrom `0x32A53300`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsFinish
INT64    m_iComeBackBuffEnd
```

#### `KEGS_COMMUNITY_USER_LIST_ACK`
event **`0x23C`** (`EGS_COMMUNITY_USER_LIST_ACK`) · direction **S2C** · PutInto `0x32A4E6B0` · GetFrom `0x32A4E800`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_uiTotalPage
UINT     m_uiViewPage
m_vecUserList  VECTOR<KCommunityUserInfo>  ; i32 count, then count × element, in order
    KCommunityUserInfo
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        CHAR     m_cState
        INT64    m_iStateCode
        INT64    m_iRoomUID
        INT      m_iED
```

#### `KEGS_CONNECT_ACK`
event **`0x1B`** (`EGS_CONNECT_ACK`) · direction **S2C** · PutInto `0x32A3A650` · GetFrom `0x32A3A690`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_UDPPort
INT      m_iChannelID
```

#### `KEGS_CONNECT_CHANNEL_CHANGE_ACK`
event **`0x3B`** (`EGS_CONNECT_CHANNEL_CHANGE_ACK`) · direction **S2C** · PutInto `0x32A42080` · GetFrom `0x32A421A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kConnectAck: KEGS_CONNECT_ACK
    INT      m_iOK
    INT      m_UDPPort
    INT      m_iChannelID
m_kVerifyAccountAck: KEGS_VERIFY_ACCOUNT_ACK
    INT      m_iOK
    m_kAccountInfo: KAccountInfo
        INT64    m_nUserUID
        WSTRING  m_wstrID
        WSTRING  m_wstrName
        INT      m_iAuthLevel
        BOOL     m_bInternalUser
        m_kAccountOption: KAccountOption
            BOOL     m_bPlayGuide
        m_kAccountBlockInfo: KAccountBlockInfo
            WSTRING  m_wstrEndTime
            WSTRING  m_wstrBlockReason
        BOOL     m_bIsRecommend
        BOOL     m_bIsGuestUser
        WSTRING  m_wstrOTP
        WSTRING  m_wstrRegDate
        WSTRING  m_wstrLastLogin
    CHAR     m_cHackingUserType
    WSTRING  m_wstrAdURL
    BOOL     m_bSex
    UINT     m_uiAge
    UINT     m_uiNexonSN
    WSTRING  m_wstrClientIP
    UCHAR    m_uChannelCode
    WSTRING  m_wstrChannelUserID
m_kChangeUserInfo: KChannelChangeInfo
    m_mapEventDurationTime  MAP<INT,KUserConnectTimeEventInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KUserConnectTimeEventInfo
                INT      m_iEventID
                FLOAT    m_fEventTime
                INT64    m_kCTime
                WSTRING  m_wstrEventName
                BOOL     m_bInit
                BOOL     m_bGiveOnce
                BOOL     m_bAccountEvent
                DOUBLE   m_fBackUpTime
                BOOL     m_bRepeatEvent
                BOOL     m_bRepeatRewardEvent
                INT      m_iBeforeEventID
                INT      m_iEventItemID
    INT      m_iEquippedTitleID
    BOOL     m_bIsPcBang
    INT      m_iPcBangType
    m_vecPcBangItemInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
    INT      m_nUnitSlot
    INT64    m_iSummonedRidingPetUID
```

#### `KEGS_COUPLE_PROPOSE_ACK`
event **`0x3F8`** (`EGS_COUPLE_PROPOSE_ACK`) · direction **S2C** · PutInto `0x32A56280` · GetFrom `0x32A562B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrNickName
```

#### `KEGS_COUPLE_PROPOSE_NOT`
event **`0x3F9`** (`EGS_COUPLE_PROPOSE_NOT`) · direction **S2C** · PutInto `0x32A562E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT64    m_iRequestUnitUID
```

#### `KEGS_COUPLE_PROPOSE_RESULT_NOT`
event **`0x3FB`** (`EGS_COUPLE_PROPOSE_RESULT_NOT`) · direction **S2C** · PutInto `0x32A56470` · GetFrom `0x32A564F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
CHAR     m_cResult
INT64    m_iUnitUID
WSTRING  m_wstrUnitName
INT64    m_tDate
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CREATE_ATTRIB_NPC_NOT`
event **`0x311`** (`EGS_CREATE_ATTRIB_NPC_NOT`) · direction **S2C** · PutInto `0x32A52D80` · GetFrom `0x32A52E30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecAttribNPCUnit  VECTOR<KAttribNpcUnitInfo>  ; i32 count, then count × element, in order
    KAttribNpcUnitInfo
        m_sNPCUnitReq: KNPCUnitReq
            INT      m_UID
            INT      m_NPCID
            CHAR     m_Level
            m_vPos: VECTOR3
                FLOAT    x
                FLOAT    y
                FLOAT    z
            INT      m_nStartPos
            m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            INT      m_iGroupID
            BOOL     m_bAggressive
            BOOL     m_bActive
            FLOAT    m_fDelayTime
            CHAR     m_KeyCode
            BOOL     m_bFocusCamera
            BOOL     m_bShowGage
            m_AddPos: VECTOR3
                FLOAT    x
                FLOAT    y
                FLOAT    z
            BOOL     m_bHasBossGage
            BOOL     m_bShowBossName
            BOOL     m_bShowSubBossName
            BOOL     m_bSiegeMode
            BOOL     m_bIsRight
            BOOL     m_bNoDrop
            FLOAT    m_fUnitScale
            CHAR     m_cTeamNum
            CHAR     m_cAIType
            INT64    m_iAllyUID
            CHAR     m_cAllyTeam
            CHAR     m_cMonsterGrade
            USHORT   m_usBossGaugeHPLines
            BOOL     m_bAllyNpc
            BOOL     m_bAttributeNpc
            CHAR     m_cCreateMonsterType
            FLOAT    m_fShowBossNameDelayTime
            BOOL     m_bStopAtStartState
            INT      m_iBossGroupID
        m_sAttribEnchantNpcInfo: KAttribEnchantNpcInfo
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
            CHAR     m_cExtraSpecialAbility1
            CHAR     m_cExtraSpecialAbility2
```

#### `KEGS_CREATE_GUILD_ACK`
event **`0x282`** (`EGS_CREATE_GUILD_ACK`) · direction **S2C** · PutInto `0x32A4FA20` · GetFrom `0x32A4FA60`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kGuildInfo: KGuildInfo
    INT      m_iGuildUID
    WSTRING  m_wstrGuildName
    USHORT   m_usMaxNumMember
    UCHAR    m_ucGuildLevel
    INT      m_iGuildEXP
    WSTRING  m_wstrGuildMessage
    WSTRING  m_wstrFoundingDay
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CREATE_PERSONAL_SHOP_ACK`
event **`0x1BA`** (`EGS_CREATE_PERSONAL_SHOP_ACK`) · direction **S2C** · PutInto `0x32A49A60` · GetFrom `0x32A49A90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iPersonalShopUID
```

#### `KEGS_CREATE_PET_ACK`
event **`0x2E8`** (`EGS_CREATE_PET_ACK`) · direction **S2C** · PutInto `0x32A51DA0` · GetFrom `0x32A51DF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kCreatedPetInfo: KPetInfo
    INT64    m_iPetUID
    INT      m_iPetID
    WSTRING  m_wstrPetName
    CHAR     m_cEvolutionStep
    SHORT    m_sSatiety
    INT      m_iIntimacy
    SHORT    m_sExtroversion
    SHORT    m_sEmotion
    BOOL     m_bAutoFeed
    WSTRING  m_wstrLastFeedDate
    WSTRING  m_wstrLastSummonDate
    WSTRING  m_wstrRegDate
    BOOL     m_bAutoLooting
    BOOL     m_bFreeAutoLooting
    WSTRING  m_wstrDestroyDate
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CREATE_PVP_ITEM_NOT`
event **`0x2B5`** (`EGS_CREATE_PVP_ITEM_NOT`) · direction **S2C** · PutInto `0x32A50B20` · GetFrom `0x32A50B50`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iPositionIndex
m_kDropItemData: KDropItemData
    INT      m_iItemID
    INT      m_iDropItemUID
    BOOL     m_bLeft
    FLOAT    m_fSpeed
    m_setGetPossibleUnitUID  SET<INT64>  ; i32 count, then count × element (ascending key order)
        INT64
    CHAR     m_cEnchantLevel
```

#### `KEGS_CREATE_RIDING_PET_ACK`
event **`0x42F`** (`EGS_CREATE_RIDING_PET_ACK`) · direction **S2C** · PutInto `0x32A57E70` · GetFrom `0x32A57EB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kCreatedPetInfo: KRidingPetInfo
    INT64    m_iRidingPetUID
    USHORT   m_usRindingPetID
    FLOAT    m_fStamina
    WSTRING  m_wstrDestroyDate
    INT64    m_iLastUnSummonDate
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CREATE_ROOM_ACK`
event **`0x5C`** (`EGS_CREATE_ROOM_ACK`) · direction **S2C** · PutInto `0x32A42930` · GetFrom `0x32A429B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_vecObserverSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
```

#### `KEGS_CREATE_TC_ROOM_ACK`
event **`0x196`** (`EGS_CREATE_TC_ROOM_ACK`) · direction **S2C** · PutInto `0x32A42BC0` · GetFrom `0x32A42C90`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kTCInfo: KTCInfo
    INT      m_iTCID
    INT      m_iDungeonID
    INT64    m_RoomUID
    CHAR     m_cRoomType
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    FLOAT    m_fPlayTime
m_kRoomUserInfo: KRoomUserInfo
    INT64    m_iGSUID
    INT64    m_iOwnerUserUID
    SHORT    m_sServerGroupID
    CHAR     m_cAuthLevel
    BOOL     m_bMale
    UCHAR    m_ucAge
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    INT      m_iNumResurrectionStone
    WSTRING  m_wstrIP
    USHORT   m_usPort
    WSTRING  m_wstrInternalIP
    USHORT   m_usInternalPort
    INT64    m_iPartyUID
    m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
        KGamePlayStatus
            INT      m_iMaxHP
            INT      m_iCurHP
            INT      m_iMaxMP
            INT      m_iCurMP
            INT      m_iCurHyperGage
            CHAR     m_cCurHyperCount
            CHAR     m_cCharAbilType
            INT      m_iCharAbilCount
            m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
            m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
            m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                INT
            m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    UCHAR    m_ucLevel
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsPvpNpc
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    CHAR     m_cRankForServer
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    BOOL     m_bIsObserver
    m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
        key:
            CHAR
        value:
            FLOAT
    BOOL     m_bIsRingofpvprebirth
    BOOL     m_bIsGuestUser
    m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KSubQuestInfo
                m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        KSubQuestData
                            INT      m_iInInventoryItemCount
                            BOOL     m_bSussece
    INT      m_iTitleID
    INT      m_iGuildUID
    WSTRING  m_wstrGuildName
    UCHAR    m_ucMemberShipGrade
    m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
        KPetInfo
            INT64    m_iPetUID
            INT      m_iPetID
            WSTRING  m_wstrPetName
            CHAR     m_cEvolutionStep
            SHORT    m_sSatiety
            INT      m_iIntimacy
            SHORT    m_sExtroversion
            SHORT    m_sEmotion
            BOOL     m_bAutoFeed
            WSTRING  m_wstrLastFeedDate
            WSTRING  m_wstrLastSummonDate
            WSTRING  m_wstrRegDate
            BOOL     m_bAutoLooting
            BOOL     m_bFreeAutoLooting
            WSTRING  m_wstrDestroyDate
    m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
        INT
    BOOL     m_bUseItem
    BOOL     m_bComeBackUser
    BOOL     m_bHenirReward
    m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
        INT
    BOOL     m_bEnterCashShop
    INT64    m_iRidingPetUID
    USHORT   m_usRidingPetID
    CHAR     m_cWeddingStatus
    INT64    m_iLoverUnitUID
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_CREATE_TRADE_NOT`
event **`0x17F`** (`EGS_CREATE_TRADE_NOT`) · direction **S2C** · PutInto `0x32A49A30` · GetFrom `0x32A49A50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iTradeUID
```

#### `KEGS_CREATE_TUTORIAL_ROOM_ACK`
event **`0x5E`** (`EGS_CREATE_TUTORIAL_ROOM_ACK`) · direction **S2C** · PutInto `0x32A42AB0` · GetFrom `0x32A42B20`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
```

#### `KEGS_CREATE_UNIT_ACK`
event **`0x25`** (`EGS_CREATE_UNIT_ACK`) · direction **S2C** · PutInto `0x32A41860` · GetFrom `0x32A418D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
m_vecSkillSlot  VECTOR<INT>  ; i32 count, then count × element, in order
    INT
WSTRING  m_wstrEnableDate
```

#### `KEGS_CUBE_IN_ITEM_MAPPING_NOT`
event **`0x4FB`** (`EGS_CUBE_IN_ITEM_MAPPING_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapCubeInItemMapping  MAP<INT,map<INT,kRandomItemMappingToInfoClient>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        MAP<INT,kRandomItemMappingToInfoClient>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                kRandomItemMappingToInfoClient
                    INT      m_iBeforeGroupID
                    INT      m_iAfterGroupID
                    BOOL     m_bCheckMapping
                    WSTRING  m_tStartTime
                    WSTRING  m_tEndTime
```

> **Note:** Verified end-to-end: handler @`0x32BFD610` calls `SerializeHelper::GetFrom` @`0x32A5A660` = `eTAG_MAP` + tree reset + `GetRange<pair<int,map<int,kRandomItemMappingToInfoClient>>>` — `m_mapCubeInItemMapping`, nested map path. IDA types the argument as `std::allocator<_Tree_node<...>> *`.

#### `KEGS_CURRENT_KILL_SCORE_NOT`
event **`0x9E`** (`EGS_CURRENT_KILL_SCORE_NOT`) · direction **S2C** · PutInto `0x32A43FB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_mapKillScore  MAP<INT64,pair<INT,INT>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        pair
            INT
            INT
m_mapMDKillScore  MAP<INT64,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        INT
```

#### `KEGS_CURRENT_TEAM_KILL_SCORE_NOT`
event **`0x9F`** (`EGS_CURRENT_TEAM_KILL_SCORE_NOT`) · direction **S2C** · PutInto `0x32A440D0` · GetFrom `0x32A44100`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_RedTeamKill
CHAR     m_BlueTeamKill
```

#### `KEGS_CURRENT_TIME_ACK`
event **`0x1FC`** (`EGS_CURRENT_TIME_ACK`) · direction **S2C** · PutInto `0x32A4D380`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT64    m_tCurrentTime
```

#### `KEGS_DECIDE_TO_USE_THIS_SKILL_PAGE_ACK`
event **`0x482`** (`EGS_DECIDE_TO_USE_THIS_SKILL_PAGE_ACK`) · direction **S2C** · PutInto `0x32A58CB0` · GetFrom `0x32A58D10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iSkillPagesNumberDecidedToUse
INT      m_iSPointAvailable
INT      m_iCSPointAvailable
m_kUserSkillPageData: KUserSkillPageData
    m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
        SHORT    m_iSkillID
        UCHAR    m_cSkillLevel
    m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
        SHORT    m_iSkillID
        UCHAR    m_cSkillLevel
    USHORT   m_usSkillPoint
    USHORT   m_usCashSkillPoint
    m_vecUserSkillData  VECTOR<KUserSkillData>  ; i32 count, then count × element, in order
        KUserSkillData
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
            UCHAR    m_cSkillCSPoint
```

#### `KEGS_DECISION_ENTER_DEFENCE_DUNGEON_NOT`
event **`0x3EE`** (`EGS_DECISION_ENTER_DEFENCE_DUNGEON_NOT`) · direction **S2C** · PutInto `0x32A55F30` · GetFrom `0x32A55FA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_DieBossPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
```

#### `KEGS_DECREASE_ENDURANCE_NOT`
event **`0x24B`** (`EGS_DECREASE_ENDURANCE_NOT`) · direction **S2C** · PutInto `0x32A4EAF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecEnduranceUpdate  VECTOR<KDecreaseEnduranceInfo>  ; i32 count, then count × element, in order
    KDecreaseEnduranceInfo
        INT64    m_iItemUID
        INT      m_iEndurance
```

#### `KEGS_DECREASE_SPIRIT_NOT`
event **`0x24D`** (`EGS_DECREASE_SPIRIT_NOT`) · direction **S2C** · PutInto `0x32A4ED00` · GetFrom `0x32A4ED30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSpirit
INT      m_iHonorPoint
```

#### `KEGS_DELETE_FRIEND_ACK`
event **`0x264`** (`EGS_DELETE_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3AF20` · GetFrom `0x32A3AF50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
```

#### `KEGS_DELETE_FRIEND_GROUP_ACK`
event **`0x26D`** (`EGS_DELETE_FRIEND_GROUP_ACK`) · direction **S2C** · PutInto `0x32A3B260` · GetFrom `0x32A3B290`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
CHAR     m_cGroupID
```

#### `KEGS_DELETE_FRIEND_NOT`
event **`0x265`** (`EGS_DELETE_FRIEND_NOT`) · direction **S2C** · PutInto `0x32A3AF80` · GetFrom `0x32A3AFA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_DELETE_ITEM_ACK`
event **`0x110`** (`EGS_DELETE_ITEM_ACK`) · direction **S2C** · PutInto `0x32A47700` · GetFrom `0x32A47730`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kInventoryItemInfo: KInventoryItemInfo
    INT64    m_iItemUID
    CHAR     m_cSlotCategory
    SHORT    m_sSlotID
    m_kItemInfo: KItemInfo
        INT      m_iItemID
        CHAR     m_cUsageType
        INT      m_iQuantity
        SHORT    m_sEndurance
        UCHAR    m_ucSealData
        CHAR     m_cEnchantLevel
        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
            CHAR     m_cAttribEnchant0
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        CHAR     m_cItemState
        SHORT    m_sPeriod
        WSTRING  m_wstrExpirationDate
        UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_DELETE_LETTER_ACK`
event **`0x1E3`** (`EGS_DELETE_LETTER_ACK`) · direction **S2C** · PutInto `0x32A4C990` · GetFrom `0x32A4C9C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_DELETE_TEMP_ITEM_ACK`
event **`0xE1`** (`EGS_DELETE_TEMP_ITEM_ACK`) · direction **S2C** · PutInto `0x32A46630` · GetFrom `0x32A46660`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iTempItemUID
```

#### `KEGS_DELETE_UNIT_ACK`
event **`0x27`** (`EGS_DELETE_UNIT_ACK`) · direction **S2C** · PutInto `0x32A419C0` · GetFrom `0x32A41A40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
UINT     m_uiKNMSerialNum
INT      m_iGuildUID
WSTRING  m_wstrNickName
UCHAR    m_ucLevel
CHAR     m_cUnitClass
```

#### `KEGS_DEL_TUTORIAL_NOT`
event **`0x1F2`** (`EGS_DEL_TUTORIAL_NOT`) · direction **S2C** · PutInto `0x32A4CF00` · GetFrom `0x32A4CF30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
WSTRING  m_wstrReason
```

#### `KEGS_DENY_FRIEND_ACK`
event **`0x25B`** (`EGS_DENY_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3AD40` · GetFrom `0x32A3AD70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
```

#### `KEGS_DENY_FRIEND_NOT`
event **`0x25C`** (`EGS_DENY_FRIEND_NOT`) · direction **S2C** · PutInto `0x32A3ADA0` · GetFrom `0x32A3ADD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
WSTRING  m_wstrNickName
```

#### `KEGS_DROP_ITEM_NOT`
event **`0xD8`** (`EGS_DROP_ITEM_NOT`) · direction **S2C** · PutInto `0x32A46230` · GetFrom `0x32A46380`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_DropItemDataList  VECTOR<KDropItemData>  ; i32 count, then count × element, in order
    KDropItemData
        INT      m_iItemID
        INT      m_iDropItemUID
        BOOL     m_bLeft
        FLOAT    m_fSpeed
        m_setGetPossibleUnitUID  SET<INT64>  ; i32 count, then count × element (ascending key order)
            INT64
        CHAR     m_cEnchantLevel
m_CreatePos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
```

#### `KEGS_DUNGEON_EFFECT_REMAINING_TIME_NOT`
event **`0x2E1`** (`EGS_DUNGEON_EFFECT_REMAINING_TIME_NOT`) · direction **S2C** · PutInto `0x32A51BE0` · GetFrom `0x32A51C00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
FLOAT    m_fRemainingTime  (resolved)
```

#### `KEGS_DUNGEON_EFFECT_TIME_OUT_NOT`
event **`0x2E2`** (`EGS_DUNGEON_EFFECT_TIME_OUT_NOT`) · direction **S2C** · PutInto `0x32A51C10` · GetFrom `0x32A51C30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cType
```

#### `KEGS_DUNGEON_KILLALLNPC_CHECK_ACK`
event **`0x2C1`** (`EGS_DUNGEON_KILLALLNPC_CHECK_ACK`) · direction **S2C** · PutInto `0x32A50C60` · GetFrom `0x32A50C80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bResult
```

#### `KEGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_ACK`
event **`0x270`** (`EGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_ACK`) · direction **S2C** · PutInto `0x32A4F480` · GetFrom `0x32A4F4B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bCanEnterSecretStage
```

#### `KEGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_NOT`
event **`0x271`** (`EGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_NOT`) · direction **S2C** · PutInto `0x32A589E0` · GetFrom `0x32A589F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iStartSecretStageEnteringEvent
```

#### `KEGS_DUNGEON_SECRET_STAGE_ENTER_RESULT_NOT`
event **`0x273`** (`EGS_DUNGEON_SECRET_STAGE_ENTER_RESULT_NOT`) · direction **S2C** · PutInto `0x32A4F510` · GetFrom `0x32A4F530`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bProceedToEnterSecretStage
```

#### `KEGS_DUNGEON_STAGE_LOAD_COMPLETE_NOT`
event **`0xBC`** (`EGS_DUNGEON_STAGE_LOAD_COMPLETE_NOT`) · direction **S2C** · PutInto `0x32A45D20` · GetFrom `0x32A45D50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSlotID
INT64    m_iUnitUID
```

#### `KEGS_DUNGEON_STAGE_LOAD_NOT`
event **`0xB9`** (`EGS_DUNGEON_STAGE_LOAD_NOT`) · direction **S2C** · PutInto `0x32A45B20` · GetFrom `0x32A45C30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iStageID
INT      m_iNumMember
m_mapNPCData  MAP<INT,KNPCList>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KNPCList
            m_NPCList  VECTOR<KNPCUnitReq>  ; i32 count, then count × element, in order
                KNPCUnitReq
                    INT      m_UID
                    INT      m_NPCID
                    CHAR     m_Level
                    m_vPos: VECTOR3
                        FLOAT    x
                        FLOAT    y
                        FLOAT    z
                    INT      m_nStartPos
                    m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    INT      m_iGroupID
                    BOOL     m_bAggressive
                    BOOL     m_bActive
                    FLOAT    m_fDelayTime
                    CHAR     m_KeyCode
                    BOOL     m_bFocusCamera
                    BOOL     m_bShowGage
                    m_AddPos: VECTOR3
                        FLOAT    x
                        FLOAT    y
                        FLOAT    z
                    BOOL     m_bHasBossGage
                    BOOL     m_bShowBossName
                    BOOL     m_bShowSubBossName
                    BOOL     m_bSiegeMode
                    BOOL     m_bIsRight
                    BOOL     m_bNoDrop
                    FLOAT    m_fUnitScale
                    CHAR     m_cTeamNum
                    CHAR     m_cAIType
                    INT64    m_iAllyUID
                    CHAR     m_cAllyTeam
                    CHAR     m_cMonsterGrade
                    USHORT   m_usBossGaugeHPLines
                    BOOL     m_bAllyNpc
                    BOOL     m_bAttributeNpc
                    CHAR     m_cCreateMonsterType
                    FLOAT    m_fShowBossNameDelayTime
                    BOOL     m_bStopAtStartState
                    INT      m_iBossGroupID
m_mapAttribNpcInfo  MAP<INT,KAttribEnchantNpcInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KAttribEnchantNpcInfo
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
            CHAR     m_cExtraSpecialAbility1
            CHAR     m_cExtraSpecialAbility2
FLOAT    m_fItemDropEventProbRate
BOOL     m_bWithPlayPcBangEvent
```

#### `KEGS_DUNGEON_STAGE_START_NOT`
event **`0xBD`** (`EGS_DUNGEON_STAGE_START_NOT`) · direction **S2C** · PutInto `0x32A45D80` · GetFrom `0x32A45D90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iStageID
```

#### `KEGS_DUNGEON_SUB_STAGE_CLEAR_ACK`
event **`0x471`** (`EGS_DUNGEON_SUB_STAGE_CLEAR_ACK`) · direction **S2C** · PutInto `0x32A58920` · GetFrom `0x32A58970`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iClearType
INT      m_iStageIndex
INT      m_iSubStageIndex
```

#### `KEGS_DUNGEON_SUB_STAGE_GO_NEXT_ALL_NOT`
event **`0xC3`** (`EGS_DUNGEON_SUB_STAGE_GO_NEXT_ALL_NOT`) · direction **S2C** · PutInto `0x32A45E60` · GetFrom `0x32A45E90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_iBeforeStageID
CHAR     m_iNextStageID
```

#### `KEGS_DUNGEON_SUB_STAGE_OPEN_NOT`
event **`0xC0`** (`EGS_DUNGEON_SUB_STAGE_OPEN_NOT`) · direction **S2C** · PutInto `0x32A45DD0` · GetFrom `0x32A45DF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_iSubStageID
```

#### `KEGS_DUNGEON_SUB_STAGE_START_NOT`
event **`0xC6`** (`EGS_DUNGEON_SUB_STAGE_START_NOT`) · direction **S2C** · PutInto `0x32A45EF0` · GetFrom `0x32A45F10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_iSubStageID
```

#### `KEGS_EAT_SPECIAL_FEED_NOT`
event **`0x338`** (`EGS_EAT_SPECIAL_FEED_NOT`) · direction **S2C** · PutInto `0x32A53210` · GetFrom `0x32A53270`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iPetUID
SHORT    m_sPercent
INT      m_iCurrentIntimacy
```

#### `KEGS_ED_MONITORING_BLOCK_ACK`
event **`0x366`** (`EGS_ED_MONITORING_BLOCK_ACK`) · direction **S2C** · PutInto `0x32A53B70` · GetFrom `0x32A53B80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_ENCHANT_ATTACH_ITEM_ACK`
event **`0x22E`** (`EGS_ENCHANT_ATTACH_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4E0B0` · GetFrom `0x32A4E0E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_ENCHANT_ITEM_ACK`
event **`0x1CF`** (`EGS_ENCHANT_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4BB60` · GetFrom `0x32A4BBD0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
INT      m_iEnchantResult
INT64    m_iEnchantedItemUID
INT      m_iEnchantedItemID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_END_GAME_DUNGEON_RESULT_DATA_NOT`
event **`0xCA`** (`EGS_END_GAME_DUNGEON_RESULT_DATA_NOT`) · direction **S2C** · PutInto `0x32A445D0` · GetFrom `0x32A44830`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_nSec
BOOL     m_bIsWin
INT      m_iDungeonID
CHAR     m_cDifficulty
CHAR     m_cDungeonMode
m_vecDungeonUnitInfo  VECTOR<KDungeonUnitResultInfo>  ; i32 count, then count × element, in order
    KDungeonUnitResultInfo
        INT64    m_UnitUID
        BOOL     m_bIsDie
        INT      m_nTotalScore
        INT      m_nComboScore
        INT      m_nTechnicalScore
        INT      m_nDamaged
        INT      m_nOldED
        INT      m_nOldEXP
        INT      m_nED
        INT      m_nEXP
        INT      m_nClearBonusEXP
        INT      m_nRankBonusEXP
        INT      m_nPartyBonusEXP
        INT      m_nMvpBonusEXP
        INT      m_nGameBangBonusEXP
        INT      m_nPremiumBonusEXP
        INT      m_nEventEXP
        INT      m_nChannelBonusEXP
        INT      m_nKillNPCNum
        CHAR     m_cComboRank
        CHAR     m_cTechnicalRank
        CHAR     m_cDamagedRank
        CHAR     m_cTimeRank
        CHAR     m_cTotalRank
        BOOL     m_bIsMVP
m_mapOngoingQuest  MAP<INT64,map<INT,KSubQuestInfo>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KSubQuestInfo
                    m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            KSubQuestData
                                INT      m_iInInventoryItemCount
                                BOOL     m_bSussece
BOOL     m_bIsHenirDungeon
INT      m_iDungeonEventPoint
INT      m_iHenirEventPoint
m_mapHaveExpInDungeon  MAP<INT64,BOOL>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        BOOL
BOOL     m_bIsClearDefenceDungeon
INT      m_iProtectedSmallCrystal
BOOL     m_bComeBackUserInParty
m_mapSuitableLevelInfo  MAP<INT64,BOOL>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        BOOL
BOOL     m_bSpecChar1
BOOL     m_bSpecChar2
```

#### `KEGS_END_GAME_NOT`
event **`0xC9`** (`EGS_END_GAME_NOT`) · direction **S2C** · PutInto `0x32A45F40` · GetFrom `0x32A45F80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cRoomState
INT      m_iWinTeam
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_END_GAME_PVP_RESULT_DATA_NOT`
event **`0xCB`** (`EGS_END_GAME_PVP_RESULT_DATA_NOT`) · direction **S2C** · PutInto `0x32A44C50` · GetFrom `0x32A44D30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_cWinTeam
BOOL     m_bIsDrawn
BOOL     m_bIsAbnormalEndPlay
INT      m_iPlayTime
INT      m_iGameType
INT      m_iSpirit
UINT     m_uiChannelID
m_vecPVPUnitInfo  VECTOR<KPVPUnitResultInfo>  ; i32 count, then count × element, in order
    KPVPUnitResultInfo
        INT64    m_UnitUID
        INT      m_nRanking
        INT      m_nKillNum
        INT      m_nMDKillNum
        INT      m_nDeathNum
        INT      m_iRating
        INT      m_iRPoint
        INT      m_iAPoint
        FLOAT    m_fKFactorIncrement
        INT      m_nEXP
        BOOL     m_bIsMVP
        BOOL     m_bWin
BOOL     m_bOfficialMatch
BOOL     m_bIsHeroNPC
INT      m_iRematchCount
```

#### `KEGS_END_TC_GAME_ACK`
event **`0x198`** (`EGS_END_TC_GAME_ACK`) · direction **S2C** · PutInto `0x32A49F70` · GetFrom `0x32A49FC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
BOOL     m_bIsSuccess
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_ENTRY_POINT_GET_CHANNEL_LIST_ACK`
event **`0x48F`** (`EGS_ENTRY_POINT_GET_CHANNEL_LIST_ACK`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapSolesChannelList  MAP<INT,KChannelInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KChannelInfo
            INT      m_iServerUID
            INT      m_iChannelID
            WSTRING  m_wstrChannelName
            INT      m_iServerGroupID
            WSTRING  m_wstrIP
            USHORT   m_usMasterPort
            USHORT   m_usNCUDPPort
            INT      m_iMaxUser
            INT      m_iCurrentUser
            INT      m_iCurPartyCount
            INT      m_iPlayGamePartyCount
m_mapGaiaChannelList  MAP<INT,KChannelInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KChannelInfo
            INT      m_iServerUID
            INT      m_iChannelID
            WSTRING  m_wstrChannelName
            INT      m_iServerGroupID
            WSTRING  m_wstrIP
            USHORT   m_usMasterPort
            USHORT   m_usNCUDPPort
            INT      m_iMaxUser
            INT      m_iCurrentUser
            INT      m_iCurPartyCount
            INT      m_iPlayGamePartyCount
m_mapSolesChannelBonusList  MAP<INT,KChannelBonusInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KChannelBonusInfo
            BOOL     m_bEnable
            INT      m_iBeginLv
            INT      m_iEndLv
            INT      m_iPerExp
            INT      m_iPerED
m_mapGaiaChannelBonusList  MAP<INT,KChannelBonusInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KChannelBonusInfo
            BOOL     m_bEnable
            INT      m_iBeginLv
            INT      m_iEndLv
            INT      m_iPerExp
            INT      m_iPerED
```

> **Note:** Verified end-to-end: handler @`0x32DB1AA0` calls `SerializeHelper::GetFrom` @`0x32A425C0`, which reads all four declared maps in declaration order at obj+0/+8/+16/+24 — `GetRange<pair<int,KChannelInfo>>` twice (Soles, Gaia) then `KSerializer::Get<map<int,KChannelBonusInfo>>` twice.

#### `KEGS_EQUIP_TITLE_ACK`
event **`0x220`** (`EGS_EQUIP_TITLE_ACK`) · direction **S2C** · PutInto `0x32A4DC30` · GetFrom `0x32A4DC60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iTitleID
```

#### `KEGS_ERROR_POPUP_NOT`
event **`0x2E3`** (`EGS_ERROR_POPUP_NOT`) · direction **S2C** · PutInto `0x32A51C40` · GetFrom `0x32A51C90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iErrorData1
INT      m_iErrorData2
BOOL     m_bPartyMember
```

#### `KEGS_EVENT_QUEST_CHECK_FOR_ADMIN_NOT`
event **`0x4E0`** (`EGS_EVENT_QUEST_CHECK_FOR_ADMIN_NOT`) · direction **S2C** · PutInto `0x32A5A410` · GetFrom `0x32A5A420`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
```

#### `KEGS_EVENT_QUEST_INFO_NOT`
event **`0x2D7`** (`EGS_EVENT_QUEST_INFO_NOT`) · direction **S2C** · PutInto `0x32A51580` · GetFrom `0x32A515B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cType
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
```

#### `KEGS_EXPAND_BANK_SLOT_NOT`
event **`0x278`** (`EGS_EXPAND_BANK_SLOT_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapExpandedCategorySlot  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
INT      m_iOK
INT      m_iED
```

> **Note:** Verified end-to-end: handler @`0x32BDC250` calls `SerializeHelper::GetFrom` @`0x32A4F5E0` = `eTAG_MAP` + `map<int,int>` at obj+0, then `KSerializer::Get<int>` at obj+8 (`m_iOK`) and obj+12 (`m_iED`) — all three declared members in declaration order. The +8/+12 anchors show the map object is 8 bytes in this build (head pointer + inline size), which is what the handler `._Mypair._Myval2._Myval2._Myhead/_Mysize` accesses imply.

#### `KEGS_EXPAND_CHAR_SLOT_NOT`
event **`0x22A`** (`EGS_EXPAND_CHAR_SLOT_NOT`) · direction **S2C** · PutInto `0x32A4DF90` · GetFrom `0x32A4DFA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iCharSlotSize
```

#### `KEGS_EXPAND_SKILL_NOTE_PAGE_NUM_NOT`
event **`0x2DE`** (`EGS_EXPAND_SKILL_NOTE_PAGE_NUM_NOT`) · direction **S2C** · PutInto `0x32A51A80` · GetFrom `0x32A51AA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cExpandedPageNum
```

#### `KEGS_EXPAND_SKILL_PAGE_ACK`
event **`0x480`** (`EGS_EXPAND_SKILL_PAGE_ACK`) · direction **S2C** · PutInto `0x32A58B70` · GetFrom `0x32A58C00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iED
INT      m_iTheNumberOfSkillPagesAvailable
INT      m_iSPointAvailable
INT      m_iCSPointAvailable
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
VECTOR<SHORT>           ; i32 count, then count × element, in order
    SHORT
BOOL     m_bPayWithED
```

#### `KEGS_EXPAND_SKILL_SLOT_NOT`
event **`0x135`** (`EGS_EXPAND_SKILL_SLOT_NOT`) · direction **S2C** · PutInto `0x32A4F100` · GetFrom `0x32A4F150`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
CHAR     m_cSkillSlotBExpirationState
WSTRING  m_wstrSkillSlotBEndDate
```

#### `KEGS_EXPIRE_CASH_SKILL_POINT_NOT`
event **`0x134`** (`EGS_EXPIRE_CASH_SKILL_POINT_NOT`) · direction **S2C** · PutInto `0x32A4EE40` · GetFrom `0x32A4EF70`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 50% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_vecRetrievedSPoint  VECTOR<INT>  ; i32 count, then count × element, in order
    INT
m_vecMapHaveSKill  VECTOR<map<INT,INT>>  ; i32 count, then count × element, in order
    MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            INT
```

#### `KEGS_EXPIRE_GUILD_CASH_SKILL_POINT_NOT`
event **`0x2AE`** (`EGS_EXPIRE_GUILD_CASH_SKILL_POINT_NOT`) · direction **S2C** · PutInto `0x32A507E0` · GetFrom `0x32A50820`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildSPoint
INT      m_iGuildCSPoint
VECTOR<KGuildSkillData>  ; i32 count, then count × element, in order
    KGuildSkillData
        SHORT    m_iSkillID
        UCHAR    m_cSkillLevel
        UCHAR    m_cSkillCSPoint
```

#### `KEGS_FEED_PETS_ACK`
event **`0x2F5`** (`EGS_FEED_PETS_ACK`) · direction **S2C** · PutInto `0x32A52300` · GetFrom `0x32A52340`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
SHORT    m_sSatiety
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_FIELD_UNIT_SYNC_DATA_BROAD_NOT`
event **`0x23A`** (`EGS_FIELD_UNIT_SYNC_DATA_BROAD_NOT`) · direction **S2C** · PutInto `0x32A4E530` · GetFrom `0x32A4E5D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_UnitUID
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
m_vecFieldFrame  VECTOR<KFieldFrameInfo>  ; i32 count, then count × element, in order
    KFieldFrameInfo
        UCHAR    m_StateID
        UCHAR    m_FrameCount
BOOL     m_bIsRight
```

#### `KEGS_FIRST_FEED_PETS_NOT`
event **`0x2F6`** (`EGS_FIRST_FEED_PETS_NOT`) · direction **S2C** · PutInto `0x32A52380` · GetFrom `0x32A523A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bAutoFeed
```

#### `KEGS_FORCED_EXIT_VOTE_ACK`
event **`0x3C9`** (`EGS_FORCED_EXIT_VOTE_ACK`) · direction **S2C** · PutInto `0x32A55AF0` · GetFrom `0x32A55B20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
INT      m_iOK
```

#### `KEGS_FRIEND_POSITION_UPDATE_NOT`
event **`0x26E`** (`EGS_FRIEND_POSITION_UPDATE_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapFriendPosition  MAP<INT64,CHAR>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        CHAR
```

> **Note:** Verified end-to-end: handler @`0x32BB9E80` calls `SerializeHelper::GetFrom` @`0x32A4F450` = `eTAG_MAP` + `GetFrom<__int64,char,std::less<__int64>>` — `m_mapFriendPosition` (i32 count + count x (i64,char)). IDA types the same object as `_Tree_val<pair<int,D3DXVECTOR3>>`, which is stale.

#### `KEGS_GAME_LOADING_NOT`
event **`0x96`** (`EGS_GAME_LOADING_NOT`) · direction **S2C** · PutInto `0x32A43D40` · GetFrom `0x32A43D70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iLoadingProgress
```

#### `KEGS_GAME_START_PVP_MATCH_NOT`
event **`0x34A`** (`EGS_GAME_START_PVP_MATCH_NOT`) · direction **S2C** · PutInto `0x32A53760` · GetFrom `0x32A53860`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_vecObserverSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_mapPvpNpcInfo  MAP<INT64,KPvpNpcInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KPvpNpcInfo
            INT      m_iNpcID
```

#### `KEGS_GAME_START_TIME_COUNT_NOT`
event **`0x38D`** (`EGS_GAME_START_TIME_COUNT_NOT`) · direction **S2C** · PutInto `0x32A54D50` · GetFrom `0x32A54DA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRoomUID
CHAR     m_cSecondCount
BOOL     m_bIsDungeonRoom
```

#### `KEGS_GET_ADVERTISEMENT_EVENT_ACK`
event **`0x4D4`** (`EGS_GET_ADVERTISEMENT_EVENT_ACK`) · direction **S2C** · PutInto `0x32A5A210` · GetFrom `0x32A5A220`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<WSTRING>         ; i32 count, then count × element, in order
    WSTRING
```

#### `KEGS_GET_APPLY_JOIN_GUILD_LIST_ACK`
event **`0x2CE`** (`EGS_GET_APPLY_JOIN_GUILD_LIST_ACK`) · direction **S2C** · PutInto `0x32A51030` · GetFrom `0x32A51190`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
WSTRING  m_wstrGuildName
UINT     m_uiTotalPage
UINT     m_uiViewPage
m_vecApplyJoinGuildList  VECTOR<KApplyJoinGuildInfo>  ; i32 count, then count × element, in order
    KApplyJoinGuildInfo
        INT      m_iApplyJoinGuildUID
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        WSTRING  m_wstrMessage
        WSTRING  m_wstrRegDate
        INT64    m_tRegDate
```

#### `KEGS_GET_CHANNEL_LIST_ACK`
event **`0x42`** (`EGS_GET_CHANNEL_LIST_ACK`) · direction **S2C** · PutInto `0x32A424A0` · GetFrom `0x32A424F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iServerGroupID
m_vecChannelInfo  VECTOR<KChannelInfo>  ; i32 count, then count × element, in order
    KChannelInfo
        INT      m_iServerUID
        INT      m_iChannelID
        WSTRING  m_wstrChannelName
        INT      m_iServerGroupID
        WSTRING  m_wstrIP
        USHORT   m_usMasterPort
        USHORT   m_usNCUDPPort
        INT      m_iMaxUser
        INT      m_iCurrentUser
        INT      m_iCurPartyCount
        INT      m_iPlayGamePartyCount
m_mapChannelBonusInfo  MAP<INT,KChannelBonusInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KChannelBonusInfo
            BOOL     m_bEnable
            INT      m_iBeginLv
            INT      m_iEndLv
            INT      m_iPerExp
            INT      m_iPerED
```

#### `KEGS_GET_CREATE_UNIT_TODAY_COUNT_ACK`
event **`0x48D`** (`EGS_GET_CREATE_UNIT_TODAY_COUNT_ACK`) · direction **S2C** · PutInto `0x32A59050` · GetFrom `0x32A59080`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUserUID
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_GET_GUILD_AD_LIST_ACK`
event **`0x2C4`** (`EGS_GET_GUILD_AD_LIST_ACK`) · direction **S2C** · PutInto `0x32A50CF0` · GetFrom `0x32A50D70`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_cSortType
UINT     m_uiTotalPage
UINT     m_uiViewPage
m_vecGuildAdList  VECTOR<KGuildAdInfo>  ; i32 count, then count × element, in order
    KGuildAdInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucGuildLevel
        INT      m_iGuildEXP
        WSTRING  m_wstrMasterNickName
        USHORT   m_usCurNumMember
        WSTRING  m_wstrAdMessage
        WSTRING  m_wstrFoundingDay
        WSTRING  m_wstrAdRegDate
        WSTRING  m_wstrAdEndDate
BOOL     m_bCanShowApplyList
BOOL     m_bRegMyGuildAd
```

#### `KEGS_GET_GUILD_SKILL_IN_BOARD_ACK`
event **`0x2C6`** (`EGS_GET_GUILD_SKILL_IN_BOARD_ACK`) · direction **S2C** · PutInto `0x32A50E30` · GetFrom `0x32A50E60`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kGuildSkillInfo: KGuildSkillInfo
    m_vecGuildSkill  VECTOR<KGuildSkillData>  ; i32 count, then count × element, in order
        KGuildSkillData
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
            UCHAR    m_cSkillCSPoint
    INT      m_iGuildSPoint
    INT      m_iGuildCSPoint
    INT      m_iMaxGuildCSPoint
    WSTRING  m_wstrGuildCSPointEndDate
```

#### `KEGS_GET_GUILD_SKILL_NOT`
event **`0x2A7`** (`EGS_GET_GUILD_SKILL_NOT`) · direction **S2C** · PutInto `0x32A50530` · GetFrom `0x32A50590`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildSkillID
INT      m_iGuildSkillLv
INT      m_iGuildSkillCSPoint
INT      m_iGuildSPoint
INT      m_iGuildCSPoint
```

#### `KEGS_GET_GUILD_USER_LIST_ACK`
event **`0x285`** (`EGS_GET_GUILD_USER_LIST_ACK`) · direction **S2C** · PutInto `0x32A4FB00` · GetFrom `0x32A4FC60`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_uiTotalPage
UINT     m_uiViewPage
CHAR     m_cGuildUserListType
INT      m_iLoginedMemberCount
m_vecMemberPositionGradeList  VECTOR<KGuildMemberInfo>  ; i32 count, then count × element, in order
    KGuildMemberInfo
        INT64    m_iGSUID
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        UCHAR    m_ucMemberShipGrade
        INT      m_iChannelID
        INT      m_iMapID
        CHAR     m_cPosition
        INT64    m_tLogInTime
        INT64    m_tLogOutTime
        WSTRING  m_wstrMessage
m_vecMemberMessageList  VECTOR<KGuildMemberMessageInfo>  ; i32 count, then count × element, in order
    KGuildMemberMessageInfo
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        UCHAR    m_ucMemberShipGrade
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        WSTRING  m_wstrMessage
```

#### `KEGS_GET_ITEM_FROM_LETTER_ACK`
event **`0x1E1`** (`EGS_GET_ITEM_FROM_LETTER_ACK`) · direction **S2C** · PutInto `0x32A4C880` · GetFrom `0x32A4C8F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT64    m_iPostNo
CHAR     m_cLetterType
m_mapResultItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iED
```

#### `KEGS_GET_ITEM_NOT`
event **`0xDB`** (`EGS_GET_ITEM_NOT`) · direction **S2C** · PutInto `0x32A3A020` · GetFrom `0x32A3A170`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_GetUnitUID
INT      m_iItemID
INT      m_iDropItemUID
CHAR     m_cGetItemType
BOOL     m_bIsItemSuccess
INT      m_iTotalED
m_mapGetED  MAP<INT64,KDungeonRewardED>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KDungeonRewardED
            INT      m_iED
            INT      m_iBonusED
CHAR     m_cEnchantLevel
```

#### `KEGS_GET_ITEM_REALTIME_NOT`
event **`0xDC`** (`EGS_GET_ITEM_REALTIME_NOT`) · direction **S2C** · PutInto `0x32A46470` · GetFrom `0x32A46480`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_GET_ITEM_TEMP_INVENTORY_NOT`
event **`0xDD`** (`EGS_GET_ITEM_TEMP_INVENTORY_NOT`) · direction **S2C** · PutInto `0x32A46490` · GetFrom `0x32A46500`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kTempInvenItem: KTempInventoryItemInfo
    INT      m_iTempItemUID
    INT      m_iItemID
    INT      m_iQuantity
    UCHAR    m_ucSealData
    CHAR     m_cEnchantLevel
```

#### `KEGS_GET_MY_BANK_INFO_ACK`
event **`0x277`** (`EGS_GET_MY_BANK_INFO_ACK`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapItem  MAP<INT64,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
```

> **Note:** Verified end-to-end: handler @`0x3321DD60` calls `SerializeHelper::GetFrom` @`0x32A4F550` = `eTAG_MAP` + tree reset + `GetRange<pair<__int64,KInventoryItemInfo>>` — `m_mapItem` (i32 count + count x (i64,KInventoryItemInfo)).

#### `KEGS_GET_MY_INVENTORY_ACK`
event **`0x30`** (`EGS_GET_MY_INVENTORY_ACK`) · direction **S2C** · PutInto `0x32A41AC0` · GetFrom `0x32A41B10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bIsRecommend
BOOL     m_bSharingBank
```

#### `KEGS_GET_MY_MESSENGER_SN_ACK`
event **`0x249`** (`EGS_GET_MY_MESSENGER_SN_ACK`) · direction **S2C** · PutInto `0x32A4E9E0` · GetFrom `0x32A4EA10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
UINT     m_uiKNMSerialNum
```

#### `KEGS_GET_NEXT_BANK_ED_ACK`
event **`0x476`** (`EGS_GET_NEXT_BANK_ED_ACK`) · direction **S2C** · PutInto `0x32A58A00` · GetFrom `0x32A58A30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iED
```

#### `KEGS_GET_PET_LIST_ACK`
event **`0x2EA`** (`EGS_GET_PET_LIST_ACK`) · direction **S2C** · PutInto `0x32A51E60` · GetFrom `0x32A51EB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
UINT     m_nTotalPage
UINT     m_nViewPage
VECTOR<KPetInfo>        ; i32 count, then count × element, in order
    KPetInfo
        INT64    m_iPetUID
        INT      m_iPetID
        WSTRING  m_wstrPetName
        CHAR     m_cEvolutionStep
        SHORT    m_sSatiety
        INT      m_iIntimacy
        SHORT    m_sExtroversion
        SHORT    m_sEmotion
        BOOL     m_bAutoFeed
        WSTRING  m_wstrLastFeedDate
        WSTRING  m_wstrLastSummonDate
        WSTRING  m_wstrRegDate
        BOOL     m_bAutoLooting
        BOOL     m_bFreeAutoLooting
        WSTRING  m_wstrDestroyDate
```

#### `KEGS_GET_POST_BLACK_LIST_ACK`
event **`0x21A`** (`EGS_GET_POST_BLACK_LIST_ACK`) · direction **S2C** · PutInto `0x32A4DB70` · GetFrom `0x32A4DB80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<WSTRING>         ; i32 count, then count × element, in order
    WSTRING
```

#### `KEGS_GET_POST_LETTER_LIST_ACK`
event **`0x1D9`** (`EGS_GET_POST_LETTER_LIST_ACK`) · direction **S2C** · PutInto `0x32A4C270` · GetFrom `0x32A4C3A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iTotalLetterCount
m_vecPostItemTitle  VECTOR<KPostItemTitleInfo>  ; i32 count, then count × element, in order
    KPostItemTitleInfo
        INT64    m_iPostNo
        CHAR     m_cScriptType
        INT      m_iScriptIndex
        CHAR     m_cEnchantLevel
        WSTRING  m_wstrRegDate
        WSTRING  m_wstrFromNickName
        WSTRING  m_wstrTitle
        BOOL     m_bRead
```

#### `KEGS_GET_PURCHASED_CASH_ITEM_ACK`
event **`0x1AC`** (`EGS_GET_PURCHASED_CASH_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4A880` · GetFrom `0x32A4A8E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iNumResurrectionStone
m_mapExpandedCategorySlot  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iExceptionProcessItemID
```

#### `KEGS_GET_RANKING_INFO_ACK`
event **`0x20F`** (`EGS_GET_RANKING_INFO_ACK`) · direction **S2C** · PutInto `0x32A4D7B0` · GetFrom `0x32A4D850`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iRankingType
UINT     m_uiViewPage
UINT     m_uiTotalPage
VECTOR<KHenirRankingInfo>  ; i32 count, then count × element, in order
    KHenirRankingInfo
        INT      m_iRank
        INT      m_iStageCount
        UINT     m_ulPlayTime
        INT64    m_tRegDate
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
VECTOR<KDungeonRankingInfo>  ; i32 count, then count × element, in order
    KDungeonRankingInfo
        INT      m_iRank
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        INT      m_iEXP
VECTOR<KPvpRankingInfo>  ; i32 count, then count × element, in order
    KPvpRankingInfo
        INT      m_iRank
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        CHAR     m_cRank
        INT      m_iRPoint
        INT      m_iWin
VECTOR<KHenirRankingInfo>  ; i32 count, then count × element, in order
    KHenirRankingInfo
        INT      m_iRank
        INT      m_iStageCount
        UINT     m_ulPlayTime
        INT64    m_tRegDate
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
VECTOR<KDungeonRankingInfo>  ; i32 count, then count × element, in order
    KDungeonRankingInfo
        INT      m_iRank
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        INT      m_iEXP
VECTOR<KPvpRankingInfo>  ; i32 count, then count × element, in order
    KPvpRankingInfo
        INT      m_iRank
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        CHAR     m_cRank
        INT      m_iRPoint
        INT      m_iWin
```

#### `KEGS_GET_RIDING_PET_LIST_ACK`
event **`0x427`** (`EGS_GET_RIDING_PET_LIST_ACK`) · direction **S2C** · PutInto `0x32A57B80` · GetFrom `0x32A57BB0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
VECTOR<KRidingPetInfo>  ; i32 count, then count × element, in order
    KRidingPetInfo
        INT64    m_iRidingPetUID
        USHORT   m_usRindingPetID
        FLOAT    m_fStamina  (resolved)
        WSTRING  m_wstrDestroyDate
        INT64    m_iLastUnSummonDate
```

#### `KEGS_GET_SHARE_BANK_ACK`
event **`0x4CE`** (`EGS_GET_SHARE_BANK_ACK`) · direction **S2C** · PutInto `0x32A59FF0` · GetFrom `0x32A5A050`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT64    m_iUnitUID
WSTRING  m_wstrNickName
INT      m_iBankSize
m_mapItem  MAP<INT64,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_GET_SKILL_ACK`
event **`0x127`** (`EGS_GET_SKILL_ACK`) · direction **S2C** · PutInto `0x32A482A0` · GetFrom `0x32A48300`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iActiveSkillPageNumber
MAP<INT,KGetSkillInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KGetSkillInfo
            INT      m_iSkillID
            INT      m_iBeforeSkillLevel
            INT      m_iSkillLevel
            INT      m_iSpendSkillCSPoint
INT      m_iRemainSP
INT      m_iRemainCSP
```

#### `KEGS_GET_TEMP_ITEM_ACK`
event **`0xDF`** (`EGS_GET_TEMP_ITEM_ACK`) · direction **S2C** · PutInto `0x32A46590` · GetFrom `0x32A465E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iItemID
INT      m_iTempItemUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_GET_WISH_LIST_ACK`
event **`0x1FE`** (`EGS_GET_WISH_LIST_ACK`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapWishList  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

> **Note:** Verified end-to-end: handler @`0x32C97440` calls `SerializeHelper::GetFrom` @`0x32A4D3F0` = `ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,int,std::less<int>>` — `m_mapWishList` (i32 count + count x (i32,i32)). IDA types the argument as `std::set<int> *`.

#### `KEGS_GLOBAL_MISSION_UPDATE_NOT`
event **`0x509`** (`EGS_GLOBAL_MISSION_UPDATE_NOT`) · direction **S2C** · PutInto `0x32A5A760`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_mapGlobalMissionInfo  MAP<WSTRING,KGlobalMissionInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        WSTRING
    value:
        KGlobalMissionInfo
            BOOL     m_bActive
            WSTRING  m_wstrMissionStartTime
            INT      m_iDurationMinute
            INT      m_iRemainSecond
            INT      m_iMissionType
            INT      m_iClearCondition
            INT      m_iClearCount
            INT      m_iNowCount
```

#### `KEGS_GUILD_INFO_NOT`
event **`0x283`** (`EGS_GUILD_INFO_NOT`) · direction **S2C** · PutInto `0x32A3B7D0` · GetFrom `0x32A3B820`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kGuildInfo: KGuildInfo
    INT      m_iGuildUID
    WSTRING  m_wstrGuildName
    USHORT   m_usMaxNumMember
    UCHAR    m_ucGuildLevel
    INT      m_iGuildEXP
    WSTRING  m_wstrGuildMessage
    WSTRING  m_wstrFoundingDay
WSTRING  m_wstrGuildMasterName
m_vecMemberUnitUID  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
m_kGuildSkillInfo: KGuildSkillInfo
    m_vecGuildSkill  VECTOR<KGuildSkillData>  ; i32 count, then count × element, in order
        KGuildSkillData
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
            UCHAR    m_cSkillCSPoint
    INT      m_iGuildSPoint
    INT      m_iGuildCSPoint
    INT      m_iMaxGuildCSPoint
    WSTRING  m_wstrGuildCSPointEndDate
```

#### `KEGS_GUILD_MESSAGE_NOT`
event **`0x287`** (`EGS_GUILD_MESSAGE_NOT`) · direction **S2C** · PutInto `0x32A4FDA0` · GetFrom `0x32A4FE10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cMessageType
INT64    m_iUnitUID
WSTRING  m_wstrNickName
WSTRING  m_wstrMessage
INT      m_iMessageData
INT      m_iMessageData2
```

#### `KEGS_HACKING_TOOL_LIST_NOT`
event **`0x2D8`** (`EGS_HACKING_TOOL_LIST_NOT`) · direction **S2C** · PutInto `0x32A51600` · GetFrom `0x32A516C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iRandomKey
m_vecHackingToolList  VECTOR<KHackingToolInfo>  ; i32 count, then count × element, in order
    KHackingToolInfo
        WSTRING  m_wstrProcessName
        WSTRING  m_wstrWindowClassName
        CHAR     m_cFlag
```

#### `KEGS_HENIR_REWARD_COUNT_NOT`
event **`0x35A`** (`EGS_HENIR_REWARD_COUNT_NOT`) · direction **S2C** · PutInto `0x32A33680` · GetFrom `0x32A336F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bUnLimited
INT      m_iNormal
INT      m_iPremium
INT      m_iEvent
INT      m_iPremiumMAX
INT      m_iEventMAX
```

#### `KEGS_IDENTIFY_ITEM_ACK`
event **`0x213`** (`EGS_IDENTIFY_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4DAE0` · GetFrom `0x32A4DB20`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_mapInsertedItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_INIT_GUILD_SKILL_ACK`
event **`0x2AC`** (`EGS_INIT_GUILD_SKILL_ACK`) · direction **S2C** · PutInto `0x32A50720` · GetFrom `0x32A50750`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_INIT_GUILD_SKILL_NOT`
event **`0x2AD`** (`EGS_INIT_GUILD_SKILL_NOT`) · direction **S2C** · PutInto `0x32A50780` · GetFrom `0x32A507B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iGuildSPoint
INT      m_iGuildCSPoint
```

#### `KEGS_INIT_SKILL_TREE_ACK`
event **`0x130`** (`EGS_INIT_SKILL_TREE_ACK`) · direction **S2C** · PutInto `0x32A4BE80` · GetFrom `0x32A4BEE0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iActiveSkillPageNumber
INT      m_iSPoint
INT      m_iCSPoint
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_INTRUDE_START_ACK`
event **`0x9C`** (`EGS_INTRUDE_START_ACK`) · direction **S2C** · PutInto `0x32A43EE0` · GetFrom `0x32A43EF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_INTRUDE_START_NOT`
event **`0x9D`** (`EGS_INTRUDE_START_NOT`) · direction **S2C** · PutInto `0x32A43F00` · GetFrom `0x32A43F60`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_RoomState
INT      m_StartPosIndex
m_IntruderSlot: KRoomSlotInfo
    CHAR     m_Index
    CHAR     m_SlotState
    BOOL     m_bHost
    BOOL     m_bReady
    BOOL     m_bPitIn
    BOOL     m_bTrade
    INT      m_TeamNum
    m_kRoomUserInfo: KRoomUserInfo
        INT64    m_iGSUID
        INT64    m_iOwnerUserUID
        SHORT    m_sServerGroupID
        CHAR     m_cAuthLevel
        BOOL     m_bMale
        UCHAR    m_ucAge
        INT64    m_nUnitUID
        UINT     m_uiKNMSerialNum
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        INT      m_iNumResurrectionStone
        WSTRING  m_wstrIP
        USHORT   m_usPort
        WSTRING  m_wstrInternalIP
        USHORT   m_usInternalPort
        INT64    m_iPartyUID
        m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
            KGamePlayStatus
                INT      m_iMaxHP
                INT      m_iCurHP
                INT      m_iMaxMP
                INT      m_iCurMP
                INT      m_iCurHyperGage
                CHAR     m_cCurHyperCount
                CHAR     m_cCharAbilType
                INT      m_iCharAbilCount
                m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
                m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
                m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                    INT
                m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
        m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
            KBuffInfo
                m_kFactorInfo: KBuffFactor
                    m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                        KBuffBehaviorFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                        KBuffFinalizerFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_BuffIdentity: KBuffIdentity
                        INT      m_eBuffTempletID
                        UINT     m_uiUniqueNum
                    FLOAT    m_fAccumulationMultiplier
                    UCHAR    m_ucAccumulationCountNow
                    BOOL     m_bIsMesGameUnitNpc
                    INT      m_iFactorID
                INT64    m_iBuffStartTime
                INT64    m_iBuffEndTime
        UCHAR    m_ucLevel
        m_kGameStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
        m_UnitSkillData: KUnitSkillData
            m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            WSTRING  m_wstrSkillSlotBEndDate
            CHAR     m_cSkillSlotBExpirationState
            m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            UCHAR    m_nActiveSkillPagesNumber
            UCHAR    m_nTheNumberOfSkillPagesAvailable
        BOOL     m_bIsPvpNpc
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iMaxRating
        BOOL     m_bIsWinBeforeMatch
        CHAR     m_cRank
        CHAR     m_cRankForServer
        FLOAT    m_fKFactor
        BOOL     m_bIsRedistributionUser
        BOOL     m_bIsGameBang
        INT      m_iPcBangType
        BOOL     m_bIsObserver
        m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
            key:
                CHAR
            value:
                FLOAT
        BOOL     m_bIsRingofpvprebirth
        BOOL     m_bIsGuestUser
        m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KSubQuestInfo
                    m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            KSubQuestData
                                INT      m_iInInventoryItemCount
                                BOOL     m_bSussece
        INT      m_iTitleID
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
            KPetInfo
                INT64    m_iPetUID
                INT      m_iPetID
                WSTRING  m_wstrPetName
                CHAR     m_cEvolutionStep
                SHORT    m_sSatiety
                INT      m_iIntimacy
                SHORT    m_sExtroversion
                SHORT    m_sEmotion
                BOOL     m_bAutoFeed
                WSTRING  m_wstrLastFeedDate
                WSTRING  m_wstrLastSummonDate
                WSTRING  m_wstrRegDate
                BOOL     m_bAutoLooting
                BOOL     m_bFreeAutoLooting
                WSTRING  m_wstrDestroyDate
        m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
            INT
        BOOL     m_bUseItem
        BOOL     m_bComeBackUser
        BOOL     m_bHenirReward
        m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
            INT
        BOOL     m_bEnterCashShop
        INT64    m_iRidingPetUID
        USHORT   m_usRidingPetID
        CHAR     m_cWeddingStatus
        INT64    m_iLoverUnitUID
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
BOOL     m_bObserver
```

#### `KEGS_INVITE_GUILD_ACK`
event **`0x289`** (`EGS_INVITE_GUILD_ACK`) · direction **S2C** · PutInto `0x32A4FEE0` · GetFrom `0x32A4FF10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrReceiverNickName
```

#### `KEGS_INVITE_GUILD_NOT`
event **`0x28A`** (`EGS_INVITE_GUILD_NOT`) · direction **S2C** · PutInto `0x32A4FF40` · GetFrom `0x32A4FF80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kGuildInfo: KGuildInfo
    INT      m_iGuildUID
    WSTRING  m_wstrGuildName
    USHORT   m_usMaxNumMember
    UCHAR    m_ucGuildLevel
    INT      m_iGuildEXP
    WSTRING  m_wstrGuildMessage
    WSTRING  m_wstrFoundingDay
WSTRING  m_wstrSenderNickName
BOOL     m_bAutoJoinGuild
```

#### `KEGS_INVITE_GUILD_REPLY_DENY_NOT`
event **`0x28D`** (`EGS_INVITE_GUILD_REPLY_DENY_NOT`) · direction **S2C** · PutInto `0x32A50040`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iReason
```

#### `KEGS_INVITE_PARTY_ACK`
event **`0x13D`** (`EGS_INVITE_PARTY_ACK`) · direction **S2C** · PutInto `0x32A488D0` · GetFrom `0x32A48930`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iReceiverUID
WSTRING  m_wstrUDPRelayIP
USHORT   m_usUDPRelayPort
```

#### `KEGS_INVITE_PARTY_DENY_NOT`
event **`0x140`** (`EGS_INVITE_PARTY_DENY_NOT`) · direction **S2C** · PutInto `0x32A48B00` · GetFrom `0x32A48B30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDenyReasonNetError
INT64    m_iUnitUID
```

#### `KEGS_INVITE_PARTY_NOT`
event **`0x13E`** (`EGS_INVITE_PARTY_NOT`) · direction **S2C** · PutInto `0x32A48980` · GetFrom `0x32A48A00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPartyUID
INT64    m_iHostUnitUID
WSTRING  m_wstrHostNickName
CHAR     m_cPartyType
WSTRING  m_wstrUDPRelayIP
USHORT   m_usUDPRelayPort
```

#### `KEGS_INVITE_PVP_ROOM_ACK`
event **`0x4E`** (`EGS_INVITE_PVP_ROOM_ACK`) · direction **S2C** · PutInto `0x32A45190` · GetFrom `0x32A451C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrNickName
```

#### `KEGS_INVITE_PVP_ROOM_NOT`
event **`0x4F`** (`EGS_INVITE_PVP_ROOM_NOT`) · direction **S2C** · PutInto `0x32A451F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
WSTRING  m_wstrNickName
m_kRoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
```

#### `KEGS_ITEM_CONVERT_ACK`
event **`0x439`** (`EGS_ITEM_CONVERT_ACK`) · direction **S2C** · PutInto `0x32A58240` · GetFrom `0x32A58280`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_ITEM_EVALUATE_ACK`
event **`0x435`** (`EGS_ITEM_EVALUATE_ACK`) · direction **S2C** · PutInto `0x32A58090` · GetFrom `0x32A580D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_ITEM_EXCHANGE_ACK`
event **`0x230`** (`EGS_ITEM_EXCHANGE_ACK`) · direction **S2C** · PutInto `0x32A3FB80` · GetFrom `0x32A3FBD0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_mapResultItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
INT      m_iExchangeCount
```

#### `KEGS_ITEM_EXPIRATION_NOT`
event **`0x1D2`** (`EGS_ITEM_EXPIRATION_NOT`) · direction **S2C** · PutInto `0x32A4BE00` · GetFrom `0x32A4BE10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_ITEM_EXTRACT_ACK`
event **`0x45C`** (`EGS_ITEM_EXTRACT_ACK`) · direction **S2C** · PutInto `0x32A58630` · GetFrom `0x32A58670`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_mapInsertedItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_ITEM_MANUFACTURE_ACK`
event **`0x1A0`** (`EGS_ITEM_MANUFACTURE_ACK`) · direction **S2C** · PutInto `0x32A4A220` · GetFrom `0x32A4A270`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_mapInsertedItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
INT      m_iED
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_JOIN_BATTLE_FIELD_ACK`
event **`0x372`** (`EGS_JOIN_BATTLE_FIELD_ACK`) · direction **S2C** · PutInto `0x32A54030` · GetFrom `0x32A54130`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kBattleFieldJoinInfo: KBattleFieldJoinInfo
    INT      m_iBattleFieldID
    INT      m_iStartPosIndex
    m_vecPartyMemberList  VECTOR<INT64>  ; i32 count, then count × element, in order
        INT64
    BOOL     m_bMoveForMyParty
    BOOL     m_bNowBattleFieldPositionInfoStartPosition
    USHORT   m_usBattleFieldPositionValue
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
INT      m_iRequireLevel
INT      m_iRequireDungeonID
WSTRING  m_wstrUDPRelayIP
USHORT   m_usUDPRelayPort
m_vecEnterCashShopUser  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
INT64    m_tRemainFieldHoldingTime
```

#### `KEGS_JOIN_MY_PSHOP_AGENCY_ACK`
event **`0x31D`** (`EGS_JOIN_MY_PSHOP_AGENCY_ACK`) · direction **S2C** · PutInto `0x32A52A10` · GetFrom `0x32A52A80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
CHAR     m_cJoinType
WSTRING  m_wstrPersonalShopName
WSTRING  m_wstrNickName
m_vecSellItemInfo  VECTOR<KSellPersonalShopItemInfo>  ; i32 count, then count × element, in order
    KSellPersonalShopItemInfo
        m_kInventoryItemInfo: KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
        INT      m_iPricePerOne
        INT      m_iFeePerOne
        CHAR     m_cPShopItemType
        INT      m_iTotalSellEDIn
        INT      m_iTotalSoldItemQuantity
        INT64    m_iInventoryItemUID
INT      m_iUsedItemID
```

#### `KEGS_JOIN_PARTY_NOT`
event **`0x141`** (`EGS_JOIN_PARTY_NOT`) · direction **S2C** · PutInto `0x32A48B60` · GetFrom `0x32A48C10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecPartyInfo  VECTOR<KPartyInfo>  ; i32 count, then count × element, in order
    KPartyInfo
        INT64    m_iPartyUID
        CHAR     m_cPartyType
        WSTRING  m_wstrPartyName
        CHAR     m_JoinSlot
        CHAR     m_MaxSlot
        BOOL     m_bPublic
        INT      m_iDungeonID
        CHAR     m_DifficultyLevel
        CHAR     m_cGetItemType
        CHAR     m_cDungeonMode
        SHORT    m_sPartyFever
        BOOL     m_bCheckLowLevel
        CHAR     m_cPVPGameType
        BOOL     m_bComeBackBuff
        WSTRING  m_wsrtComeBackBuffEnd
m_vecPartyUserInfo  VECTOR<KPartyUserInfo>  ; i32 count, then count × element, in order
    KPartyUserInfo
        INT64    m_iGSUID
        INT      m_iChannelID
        INT64    m_iFieldUID
        INT64    m_iUnitUID
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        UCHAR    m_ucLevel
        BOOL     m_bIsGuestUser
        UCHAR    m_cState
        INT      m_iStateCode
        BOOL     m_bReady
        BOOL     m_bHost
        BOOL     m_bComeBack
        WSTRING  m_wsrtComeBackEnd
        CHAR     m_cRank
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iRPoint
        m_kGamePlayStatus: KPartyMemberStatus
            FLOAT    m_fHpPercent
            FLOAT    m_fMpPercent
        WSTRING  m_wstrIP
        USHORT   m_usPort
        UINT     m_dwPingScore
        WSTRING  m_wstrInternalIP
        USHORT   m_usInternalPort
m_vecCurPartyUnitUIDList  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
WSTRING  m_wstrUDPRelayIP
USHORT   m_usUDPRelayPort
```

#### `KEGS_JOIN_PERSONAL_SHOP_ACK`
event **`0x1C5`** (`EGS_JOIN_PERSONAL_SHOP_ACK`) · direction **S2C** · PutInto `0x32A4B650` · GetFrom `0x32A4B6A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
WSTRING  m_wstrPersonalShopName
WSTRING  m_wstrNickName
m_vecSellItemInfo  VECTOR<KSellPersonalShopItemInfo>  ; i32 count, then count × element, in order
    KSellPersonalShopItemInfo
        m_kInventoryItemInfo: KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
        INT      m_iPricePerOne
        INT      m_iFeePerOne
        CHAR     m_cPShopItemType
        INT      m_iTotalSellEDIn
        INT      m_iTotalSoldItemQuantity
        INT64    m_iInventoryItemUID
```

#### `KEGS_JOIN_ROOM_ACK`
event **`0x60`** (`EGS_JOIN_ROOM_ACK`) · direction **S2C** · PutInto `0x32A42F20` · GetFrom `0x32A42FA0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_vecObserverSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
```

#### `KEGS_JOIN_ROOM_NOT`
event **`0x61`** (`EGS_JOIN_ROOM_NOT`) · direction **S2C** · PutInto `0x32A43040` · GetFrom `0x32A43070`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_JoinSlot: KRoomSlotInfo
    CHAR     m_Index
    CHAR     m_SlotState
    BOOL     m_bHost
    BOOL     m_bReady
    BOOL     m_bPitIn
    BOOL     m_bTrade
    INT      m_TeamNum
    m_kRoomUserInfo: KRoomUserInfo
        INT64    m_iGSUID
        INT64    m_iOwnerUserUID
        SHORT    m_sServerGroupID
        CHAR     m_cAuthLevel
        BOOL     m_bMale
        UCHAR    m_ucAge
        INT64    m_nUnitUID
        UINT     m_uiKNMSerialNum
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        INT      m_iNumResurrectionStone
        WSTRING  m_wstrIP
        USHORT   m_usPort
        WSTRING  m_wstrInternalIP
        USHORT   m_usInternalPort
        INT64    m_iPartyUID
        m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
            KGamePlayStatus
                INT      m_iMaxHP
                INT      m_iCurHP
                INT      m_iMaxMP
                INT      m_iCurMP
                INT      m_iCurHyperGage
                CHAR     m_cCurHyperCount
                CHAR     m_cCharAbilType
                INT      m_iCharAbilCount
                m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
                m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
                m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                    INT
                m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
        m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
            KBuffInfo
                m_kFactorInfo: KBuffFactor
                    m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                        KBuffBehaviorFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                        KBuffFinalizerFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_BuffIdentity: KBuffIdentity
                        INT      m_eBuffTempletID
                        UINT     m_uiUniqueNum
                    FLOAT    m_fAccumulationMultiplier
                    UCHAR    m_ucAccumulationCountNow
                    BOOL     m_bIsMesGameUnitNpc
                    INT      m_iFactorID
                INT64    m_iBuffStartTime
                INT64    m_iBuffEndTime
        UCHAR    m_ucLevel
        m_kGameStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
        m_UnitSkillData: KUnitSkillData
            m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            WSTRING  m_wstrSkillSlotBEndDate
            CHAR     m_cSkillSlotBExpirationState
            m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            UCHAR    m_nActiveSkillPagesNumber
            UCHAR    m_nTheNumberOfSkillPagesAvailable
        BOOL     m_bIsPvpNpc
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iMaxRating
        BOOL     m_bIsWinBeforeMatch
        CHAR     m_cRank
        CHAR     m_cRankForServer
        FLOAT    m_fKFactor
        BOOL     m_bIsRedistributionUser
        BOOL     m_bIsGameBang
        INT      m_iPcBangType
        BOOL     m_bIsObserver
        m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
            key:
                CHAR
            value:
                FLOAT
        BOOL     m_bIsRingofpvprebirth
        BOOL     m_bIsGuestUser
        m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KSubQuestInfo
                    m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            KSubQuestData
                                INT      m_iInInventoryItemCount
                                BOOL     m_bSussece
        INT      m_iTitleID
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
            KPetInfo
                INT64    m_iPetUID
                INT      m_iPetID
                WSTRING  m_wstrPetName
                CHAR     m_cEvolutionStep
                SHORT    m_sSatiety
                INT      m_iIntimacy
                SHORT    m_sExtroversion
                SHORT    m_sEmotion
                BOOL     m_bAutoFeed
                WSTRING  m_wstrLastFeedDate
                WSTRING  m_wstrLastSummonDate
                WSTRING  m_wstrRegDate
                BOOL     m_bAutoLooting
                BOOL     m_bFreeAutoLooting
                WSTRING  m_wstrDestroyDate
        m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
            INT
        BOOL     m_bUseItem
        BOOL     m_bComeBackUser
        BOOL     m_bHenirReward
        m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
            INT
        BOOL     m_bEnterCashShop
        INT64    m_iRidingPetUID
        USHORT   m_usRidingPetID
        CHAR     m_cWeddingStatus
        INT64    m_iLoverUnitUID
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
INT      m_StartPosIndex
```

#### `KEGS_JOIN_SQUARE_ACK`
event **`0x63`** (`EGS_JOIN_SQUARE_ACK`) · direction **S2C** · PutInto `0x32A480D0` · GetFrom `0x32A48150`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kSquareInfo: KSquareInfo
    CHAR     m_cSquareType
    INT64    m_iSquareUID
    WSTRING  m_wstrRoomName
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_RelayIP
    INT      m_Port
m_vecUserInfo  VECTOR<KSquareUserInfo>  ; i32 count, then count × element, in order
    KSquareUserInfo
        INT64    m_iGSUID
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        WSTRING  m_wstrIP
        USHORT   m_usPort
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
        CHAR     m_cRank
        BOOL     m_bIsParty
        CHAR     m_cPersonalShopState
        CHAR     m_cPersonalShopType
        WSTRING  m_wstrPersonalShopName
        m_vecEquippedItem  VECTOR<KInventoryItemSimpleInfo>  ; i32 count, then count × element, in order
            KInventoryItemSimpleInfo
                INT64    m_iItemUID
                INT      m_iItemID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                CHAR     m_EnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
        INT      m_iTitleID
        WSTRING  m_wstrGuildName
        INT      m_iED
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
```

#### `KEGS_JOIN_SQUARE_NOT`
event **`0x64`** (`EGS_JOIN_SQUARE_NOT`) · direction **S2C** · PutInto `0x32A481C0` · GetFrom `0x32A481D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kUserInfo: KSquareUserInfo
    INT64    m_iGSUID
    INT64    m_iUnitUID
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    CHAR     m_cUnitClass
    UCHAR    m_ucLevel
    CHAR     m_cRank
    BOOL     m_bIsParty
    CHAR     m_cPersonalShopState
    CHAR     m_cPersonalShopType
    WSTRING  m_wstrPersonalShopName
    m_vecEquippedItem  VECTOR<KInventoryItemSimpleInfo>  ; i32 count, then count × element, in order
        KInventoryItemSimpleInfo
            INT64    m_iItemUID
            INT      m_iItemID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            CHAR     m_EnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
    INT      m_iTitleID
    WSTRING  m_wstrGuildName
    INT      m_iED
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_JOIN_TRADE_NOT`
event **`0x184`** (`EGS_JOIN_TRADE_NOT`) · direction **S2C** · PutInto `0x32A49BE0` · GetFrom `0x32A49BF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kTradeUserInfo: KTradeUserInfo
    INT64    m_iGSUID
    INT64    m_iUserUID
    INT64    m_iUnitUID
    WSTRING  m_wstrNickName
    INT      m_iED
```

#### `KEGS_JOIN_WEDDING_HALL_ACK`
event **`0x411`** (`EGS_JOIN_WEDDING_HALL_ACK`) · direction **S2C** · PutInto `0x32A57530` · GetFrom `0x32A576B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kWeddingInfo: KWeddingHallInfo
    INT      m_iWeddingUID
    CHAR     m_cWeddingHallType
    CHAR     m_cOfficiantNPC
    INT64    m_iGroom
    INT64    m_iBride
    WSTRING  m_wstrWeddingDate
    INT64    m_tWeddingDate
    WSTRING  m_wstrWeddingMsg
    INT64    m_iRoomUID
    BOOL     m_bSuccess
    BOOL     m_bDelete
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
WSTRING  m_wstrUDPRelayIP
USHORT   m_usUDPRelayPort
```

#### `KEGS_KEYBOARD_MAPPING_INFO_NOT`
event **`0x396`** (`EGS_KEYBOARD_MAPPING_INFO_NOT`) · direction **S2C** · PutInto `0x32A54FE0` · GetFrom `0x32A550A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kKeyboardMappingInfo: KKeyboardMappingInfo
    m_mapKeyboardMappingInfo  MAP<SHORT,SHORT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            SHORT
```

#### `KEGS_KICK_GUILD_MEMBER_ACK`
event **`0x294`** (`EGS_KICK_GUILD_MEMBER_ACK`) · direction **S2C** · PutInto `0x32A501E0` · GetFrom `0x32A50210`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bKickBySysop
```

#### `KEGS_KNPROTECT_AUTH_CHECK_NOT`
event **`0x1A1`** (`EGS_KNPROTECT_AUTH_CHECK_NOT`) · direction **S2C** · PutInto `0x32A4A2D0` · GetFrom `0x32A4A320`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     dwIndex  (resolved)
UINT     dwValue1  (resolved)
UINT     dwValue2  (resolved)
UINT     dwValue3  (resolved)
```

#### `KEGS_LEAVE_GAME_NOT`
event **`0x6F`** (`EGS_LEAVE_GAME_NOT`) · direction **S2C** · PutInto `0x32A43330` · GetFrom `0x32A43390`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cRoomState
INT64    m_iUnitUID
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_LEAVE_PARTY_NOT`
event **`0x147`** (`EGS_LEAVE_PARTY_NOT`) · direction **S2C** · PutInto `0x32A48E90` · GetFrom `0x32A48F10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iLeaveUnitUID
INT64    m_iNewHostUID
INT64    m_iPartyUID
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
BOOL     m_bExistComeBackUser
INT      m_iReason
```

#### `KEGS_LEAVE_ROOM_ACK`
event **`0x68`** (`EGS_LEAVE_ROOM_ACK`) · direction **S2C** · PutInto `0x32A43140` · GetFrom `0x32A431A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iReason
INT      m_iItemID
BOOL     m_bNotLeaveParty
m_kBattleFieldJoinInfo: KBattleFieldJoinInfo
    INT      m_iBattleFieldID
    INT      m_iStartPosIndex
    m_vecPartyMemberList  VECTOR<INT64>  ; i32 count, then count × element, in order
        INT64
    BOOL     m_bMoveForMyParty
    BOOL     m_bNowBattleFieldPositionInfoStartPosition
    USHORT   m_usBattleFieldPositionValue
```

#### `KEGS_LEAVE_ROOM_NOT`
event **`0x69`** (`EGS_LEAVE_ROOM_NOT`) · direction **S2C** · PutInto `0x32A43200` · GetFrom `0x32A43260`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cRoomState
INT64    m_iUnitUID
INT      m_iReason
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_LEAVE_SQUARE_NOT`
event **`0x6C`** (`EGS_LEAVE_SQUARE_NOT`) · direction **S2C** · PutInto `0x32A432D0` · GetFrom `0x32A43300`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iReason
```

#### `KEGS_LEAVE_WEDDING_HALL_NOT`
event **`0x415`** (`EGS_LEAVE_WEDDING_HALL_NOT`) · direction **S2C** · PutInto `0x32A57830` · GetFrom `0x32A57890`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
CHAR     m_cRoomState
INT64    m_iUnitUID
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_MAKE_FRIEND_GROUP_ACK`
event **`0x269`** (`EGS_MAKE_FRIEND_GROUP_ACK`) · direction **S2C** · PutInto `0x32A3B0D0` · GetFrom `0x32A3B110`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
CHAR     m_cGroupID
WSTRING  m_wstrGroupName
```

#### `KEGS_MATCH_CLOSE_NOT`
event **`0x347`** (`EGS_MATCH_CLOSE_NOT`) · direction **S2C** · PutInto `0x32A53700` · GetFrom `0x32A53730`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
INT64    m_iCancelUnitUID
```

#### `KEGS_MATCH_MAKING_SUCCESS_NOT`
event **`0x348`** (`EGS_MATCH_MAKING_SUCCESS_NOT`) · direction **S2C** · PutInto `0x32A53400` · GetFrom `0x32A53420`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iMatchUID
```

#### `KEGS_MEGAPHONE_MESSAGE_NOT`
event **`0x250`** (`EGS_MEGAPHONE_MESSAGE_NOT`) · direction **S2C** · PutInto `0x32A4F270`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iSenderChannelID
INT      m_iSenderLocation
UCHAR    m_cMessageColor
WSTRING  m_wstrMessage
```

#### `KEGS_MODIFY_WISH_LIST_ACK`
event **`0x200`** (`EGS_MODIFY_WISH_LIST_ACK`) · direction **S2C** · PutInto `0x32A4D4A0` · GetFrom `0x32A4D4E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
VECTOR<INT>             ; i32 count, then count × element, in order
    INT
BOOL     m_bIsDelete
```

#### `KEGS_MOVE_FRIEND_ACK`
event **`0x267`** (`EGS_MOVE_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3B020` · GetFrom `0x32A3B070`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
CHAR     m_cTargetGroupID
```

#### `KEGS_MY_UNIT_AND_INVENTORY_INFO_LIST_ACK`
event **`0x23`** (`EGS_MY_UNIT_AND_INVENTORY_INFO_LIST_ACK`) · direction **S2C** · PutInto `0x32A41750` · GetFrom `0x32A417A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_nUnitSlot
m_vecUnitInfo  VECTOR<KUnitInfo>  ; i32 count, then count × element, in order
    KUnitInfo
        INT64    m_iOwnerUserUID
        CHAR     m_cAuthLevel
        INT64    m_nUnitUID
        UINT     m_uiKNMSerialNum
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        WSTRING  m_wstrIP
        USHORT   m_usPort
        INT      m_iED
        UCHAR    m_ucLevel
        INT      m_iEXP
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iMaxRating
        INT      m_iRPoint
        INT      m_iAPoint
        BOOL     m_bIsWinBeforeMatch
        CHAR     m_cRank
        FLOAT    m_fKFactor
        BOOL     m_bIsRedistributionUser
        INT      m_iPastSeasonWin
        INT      m_iSPoint
        INT      m_iCSPoint
        INT      m_iMaxCSPoint
        WSTRING  m_wstrCSPointEndDate
        INT      m_nNowBaseLevelEXP
        INT      m_nNextBaseLevelEXP
        INT      m_nStraightVictories
        m_kStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_kGameStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_kLastPos: KLastPositionInfo
            INT      m_iMapID
            UCHAR    m_ucLastTouchLineIndex
            USHORT   m_usLastPosValue
            BOOL     m_bIgnoreLastTouch
        m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
            KBuffInfo
                m_kFactorInfo: KBuffFactor
                    m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                        KBuffBehaviorFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                        KBuffFinalizerFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_BuffIdentity: KBuffIdentity
                        INT      m_eBuffTempletID
                        UINT     m_uiUniqueNum
                    FLOAT    m_fAccumulationMultiplier
                    UCHAR    m_ucAccumulationCountNow
                    BOOL     m_bIsMesGameUnitNpc
                    INT      m_iFactorID
                INT64    m_iBuffStartTime
                INT64    m_iBuffEndTime
        INT      m_iWin
        INT      m_iLose
        m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KDungeonClearInfo
                    INT      m_iDungeonID
                    INT      m_iMaxScore
                    CHAR     m_cMaxTotalRank
                    WSTRING  m_wstrClearTime
                    BOOL     m_bNew
        m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KTCClearInfo
                    INT      m_iTCID
                    WSTRING  m_wstrClearTime
                    BOOL     m_bNew
        m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KDungeonPlayInfo
                    INT      m_iDungeonID
                    INT      m_iPlayTimes
                    INT      m_iClearTimes
                    BOOL     m_bNew
        m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
        m_UnitSkillData: KUnitSkillData
            m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            WSTRING  m_wstrSkillSlotBEndDate
            CHAR     m_cSkillSlotBExpirationState
            m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            UCHAR    m_nActiveSkillPagesNumber
            UCHAR    m_nTheNumberOfSkillPagesAvailable
        BOOL     m_bIsParty
        INT      m_iSpiritMax
        INT      m_iSpirit
        BOOL     m_bIsGameBang
        INT      m_iPcBangType
        INT      m_iTitleID
        m_kUserGuildInfo: KUserGuildInfo
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            INT      m_iHonorPoint
        WSTRING  m_wstrLastLoginTime
        INT64    m_trWarpVipEndData
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
BOOL     m_bSharingBank
```

#### `KEGS_NEW_BLACKLIST_USER_ACK`
event **`0x16A`** (`EGS_NEW_BLACKLIST_USER_ACK`) · direction **S2C** · PutInto `0x32A494E0` · GetFrom `0x32A49530`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kChatBlackListUnit: KChatBlackListUnit
    INT64    m_iUnitUID
    WSTRING  m_wstrNickName
```

#### `KEGS_NEW_CHARACTER_TRADE_BLOCK_MSG_NOT`
event **`0x4AF`** (`EGS_NEW_CHARACTER_TRADE_BLOCK_MSG_NOT`) · direction **S2C** · PutInto `0x32A59B90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_NEW_MISSION_NOT`
event **`0x222`** (`EGS_NEW_MISSION_NOT`) · direction **S2C** · PutInto `0x32A4DCB0` · GetFrom `0x32A4DD00`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bFirst
m_vecNewMission  VECTOR<KMissionInstance>  ; i32 count, then count × element, in order
    KMissionInstance
        INT      m_iID
        m_vecSubMissionInstance  VECTOR<KSubMissionInstance>  ; i32 count, then count × element, in order
            KSubMissionInstance
                INT      m_iID
                SHORT    m_sClearData
                BOOL     m_bIsSuccess
```

#### `KEGS_NEW_POST_BLACK_LIST_ACK`
event **`0x21C`** (`EGS_NEW_POST_BLACK_LIST_ACK`) · direction **S2C** · PutInto `0x32A4DBB0` · GetFrom `0x32A4DBE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrNickName
```

#### `KEGS_NEW_POST_LETTER_INFO_NOT`
event **`0x1DA`** (`EGS_NEW_POST_LETTER_INFO_NOT`) · direction **S2C** · PutInto `0x32A4C410` · GetFrom `0x32A4C4F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iNewUserLetterCount
INT      m_iNewSystemLetterCount
INT      m_iNewRelationshipLetterCount
INT      m_iTotalLetterCount
m_vecNewLetterTitle  VECTOR<KPostSmallTitleInfo>  ; i32 count, then count × element, in order
    KPostSmallTitleInfo
        CHAR     m_cScriptType
        WSTRING  m_wstrLetterTitle
```

#### `KEGS_NEW_PRESENT_CASH_INVENTORY_NOT`
event **`0x209`** (`EGS_NEW_PRESENT_CASH_INVENTORY_NOT`) · direction **S2C** · PutInto `0x32A4D630` · GetFrom `0x32A4D640`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iPresentCount
```

#### `KEGS_NEW_QUEST_NOT`
event **`0xF5`** (`EGS_NEW_QUEST_NOT`) · direction **S2C** · PutInto `0x32A46E80` · GetFrom `0x32A46EB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_QuestInst: KQuestInstance
    INT      m_iID
    INT64    m_OwnorUnitUID
    m_vecSubQuestInstance  VECTOR<KSubQuestInstance>  ; i32 count, then count × element, in order
        KSubQuestInstance
            INT      m_iID
            UCHAR    m_ucClearData
            BOOL     m_bIsSuccess
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_NEW_USER_JOIN_ACK`
event **`0x1D`** (`EGS_NEW_USER_JOIN_ACK`) · direction **S2C** · PutInto `0x32A416F0` · GetFrom `0x32A41720`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUserUID
```

#### `KEGS_NPC_UNIT_CREATE_MIDDLE_BOSS_NOT`
event **`0x3D2`** (`EGS_NPC_UNIT_CREATE_MIDDLE_BOSS_NOT`) · direction **S2C** · PutInto `0x32A55CB0` · GetFrom `0x32A55D80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kCreatePacket: KEGS_NPC_UNIT_CREATE_NOT
    m_vecNPCUnitAck  VECTOR<KNPCUnitNot>  ; i32 count, then count × element, in order
        KNPCUnitNot
            m_kNPCUnitReq: KNPCUnitReq
                INT      m_UID
                INT      m_NPCID
                CHAR     m_Level
                m_vPos: VECTOR3
                    FLOAT    x
                    FLOAT    y
                    FLOAT    z
                INT      m_nStartPos
                m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                INT      m_iGroupID
                BOOL     m_bAggressive
                BOOL     m_bActive
                FLOAT    m_fDelayTime
                CHAR     m_KeyCode
                BOOL     m_bFocusCamera
                BOOL     m_bShowGage
                m_AddPos: VECTOR3
                    FLOAT    x
                    FLOAT    y
                    FLOAT    z
                BOOL     m_bHasBossGage
                BOOL     m_bShowBossName
                BOOL     m_bShowSubBossName
                BOOL     m_bSiegeMode
                BOOL     m_bIsRight
                BOOL     m_bNoDrop
                FLOAT    m_fUnitScale
                CHAR     m_cTeamNum
                CHAR     m_cAIType
                INT64    m_iAllyUID
                CHAR     m_cAllyTeam
                CHAR     m_cMonsterGrade
                USHORT   m_usBossGaugeHPLines
                BOOL     m_bAllyNpc
                BOOL     m_bAttributeNpc
                CHAR     m_cCreateMonsterType
                FLOAT    m_fShowBossNameDelayTime
                BOOL     m_bStopAtStartState
                INT      m_iBossGroupID
    m_mapAttribNpcInfo  MAP<INT,KAttribEnchantNpcInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KAttribEnchantNpcInfo
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
                CHAR     m_cExtraSpecialAbility1
                CHAR     m_cExtraSpecialAbility2
    INT      m_iBattleFieldID
```

#### `KEGS_NPC_UNIT_CREATE_NOT`
event **`0xB3`** (`EGS_NPC_UNIT_CREATE_NOT`) · direction **S2C** · PutInto `0x32A45530` · GetFrom `0x32A455F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecNPCUnitAck  VECTOR<KNPCUnitNot>  ; i32 count, then count × element, in order
    KNPCUnitNot
        m_kNPCUnitReq: KNPCUnitReq
            INT      m_UID
            INT      m_NPCID
            CHAR     m_Level
            m_vPos: VECTOR3
                FLOAT    x
                FLOAT    y
                FLOAT    z
            INT      m_nStartPos
            m_vecPetrolLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecPlayLineIndex  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            INT      m_iGroupID
            BOOL     m_bAggressive
            BOOL     m_bActive
            FLOAT    m_fDelayTime
            CHAR     m_KeyCode
            BOOL     m_bFocusCamera
            BOOL     m_bShowGage
            m_AddPos: VECTOR3
                FLOAT    x
                FLOAT    y
                FLOAT    z
            BOOL     m_bHasBossGage
            BOOL     m_bShowBossName
            BOOL     m_bShowSubBossName
            BOOL     m_bSiegeMode
            BOOL     m_bIsRight
            BOOL     m_bNoDrop
            FLOAT    m_fUnitScale
            CHAR     m_cTeamNum
            CHAR     m_cAIType
            INT64    m_iAllyUID
            CHAR     m_cAllyTeam
            CHAR     m_cMonsterGrade
            USHORT   m_usBossGaugeHPLines
            BOOL     m_bAllyNpc
            BOOL     m_bAttributeNpc
            CHAR     m_cCreateMonsterType
            FLOAT    m_fShowBossNameDelayTime
            BOOL     m_bStopAtStartState
            INT      m_iBossGroupID
m_mapAttribNpcInfo  MAP<INT,KAttribEnchantNpcInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KAttribEnchantNpcInfo
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
            CHAR     m_cExtraSpecialAbility1
            CHAR     m_cExtraSpecialAbility2
INT      m_iBattleFieldID
```

#### `KEGS_NPC_UNIT_DIE_NOT`
event **`0xB6`** (`EGS_NPC_UNIT_DIE_NOT`) · direction **S2C** · PutInto `0x32A458E0` · GetFrom `0x32A45A00`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_nDieNPCUID
INT      m_iNPCID
CHAR     m_cAttUnitType
INT64    m_uiAttUnit
m_EXPList  MAP<INT64,KEXPData>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KEXPData
            INT      m_iEXP
            INT      m_iPartyEXP
            INT      m_iSocketOptEXP
            INT      m_iEventBonusEXP
```

#### `KEGS_OPEN_PVP_ROOM_LIST_ACK`
event **`0x4A`** (`EGS_OPEN_PVP_ROOM_LIST_ACK`) · direction **S2C** · PutInto `0x32A44F40` · GetFrom `0x32A45020`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_iConnectChannelID
m_vecChannel  VECTOR<KPVPChannelInfo>  ; i32 count, then count × element, in order
    KPVPChannelInfo
        INT      m_iMinRating
        INT      m_iMaxRating
        UINT     m_iChannelID
        CHAR     m_cPVPChannelClass
```

#### `KEGS_OPEN_RANDOM_ITEM_ACK`
event **`0x19E`** (`EGS_OPEN_RANDOM_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4A0D0` · GetFrom `0x32A4A140`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iRessurectionCount
INT      m_iRestoreSpirit
m_mapInsertedItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iED
```

#### `KEGS_PARTY_CHANGE_HOST_NOT`
event **`0x156`** (`EGS_PARTY_CHANGE_HOST_NOT`) · direction **S2C** · PutInto `0x32A492E0` · GetFrom `0x32A49330`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iBeforeUID
INT64    m_iAfterUID
BOOL     m_bRegroupParty
```

#### `KEGS_PARTY_FEVER_POINT_NOT`
event **`0x251`** (`EGS_PARTY_FEVER_POINT_NOT`) · direction **S2C** · PutInto `0x32A4F330` · GetFrom `0x32A4F340`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iPartyFever
```

#### `KEGS_PARTY_GAME_START_FAILED_NOT`
event **`0x153`** (`EGS_PARTY_GAME_START_FAILED_NOT`) · direction **S2C** · PutInto `0x32A49280` · GetFrom `0x32A492B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
INT64    m_iFailUnitUID
```

#### `KEGS_PARTY_GAME_START_NOT`
event **`0x150`** (`EGS_PARTY_GAME_START_NOT`) · direction **S2C** · PutInto `0x32A490E0` · GetFrom `0x32A49170`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
SHORT    m_sWorldID
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_vecObserverSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_PARTY_GAME_START_OPINION_CHECK_NOT`
event **`0x151`** (`EGS_PARTY_GAME_START_OPINION_CHECK_NOT`) · direction **S2C** · PutInto `0x32A3FA30` · GetFrom `0x32A3FA80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDungeonID
CHAR     m_cDifficultyLevel
CHAR     m_cDungeonMode
```

#### `KEGS_PC_BANG_AUTH_RESULT_NOT`
event **`0x2D6`** (`EGS_PC_BANG_AUTH_RESULT_NOT`) · direction **S2C** · PutInto `0x32A51520` · GetFrom `0x32A51550`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cType
UINT     m_uiData
```

#### `KEGS_PET_ACTION_NOT`
event **`0x2F0`** (`EGS_PET_ACTION_NOT`) · direction **S2C** · PutInto `0x32A52090` · GetFrom `0x32A520D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
CHAR     m_cActionType
```

#### `KEGS_PET_EVOLUTION_ACK`
event **`0x2FB`** (`EGS_PET_EVOLUTION_ACK`) · direction **S2C** · PutInto `0x32A524D0` · GetFrom `0x32A52500`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kEvolutionResultPetInfo: KPetInfo
    INT64    m_iPetUID
    INT      m_iPetID
    WSTRING  m_wstrPetName
    CHAR     m_cEvolutionStep
    SHORT    m_sSatiety
    INT      m_iIntimacy
    SHORT    m_sExtroversion
    SHORT    m_sEmotion
    BOOL     m_bAutoFeed
    WSTRING  m_wstrLastFeedDate
    WSTRING  m_wstrLastSummonDate
    WSTRING  m_wstrRegDate
    BOOL     m_bAutoLooting
    BOOL     m_bFreeAutoLooting
    WSTRING  m_wstrDestroyDate
```

#### `KEGS_PET_EVOLUTION_NOT`
event **`0x2FC`** (`EGS_PET_EVOLUTION_NOT`) · direction **S2C** · PutInto `0x32A52530` · GetFrom `0x32A52560`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_kPetInfo: KPetInfo
    INT64    m_iPetUID
    INT      m_iPetID
    WSTRING  m_wstrPetName
    CHAR     m_cEvolutionStep
    SHORT    m_sSatiety
    INT      m_iIntimacy
    SHORT    m_sExtroversion
    SHORT    m_sEmotion
    BOOL     m_bAutoFeed
    WSTRING  m_wstrLastFeedDate
    WSTRING  m_wstrLastSummonDate
    WSTRING  m_wstrRegDate
    BOOL     m_bAutoLooting
    BOOL     m_bFreeAutoLooting
    WSTRING  m_wstrDestroyDate
```

#### `KEGS_PICK_UP_FROM_PSHOP_AGENCY_ACK`
event **`0x324`** (`EGS_PICK_UP_FROM_PSHOP_AGENCY_ACK`) · direction **S2C** · PutInto `0x32A52BD0` · GetFrom `0x32A52C30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
m_vecSellItemInfo  VECTOR<KSellPersonalShopItemInfo>  ; i32 count, then count × element, in order
    KSellPersonalShopItemInfo
        m_kInventoryItemInfo: KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
        INT      m_iPricePerOne
        INT      m_iFeePerOne
        CHAR     m_cPShopItemType
        INT      m_iTotalSellEDIn
        INT      m_iTotalSoldItemQuantity
        INT64    m_iInventoryItemUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
BOOL     m_bRemainSellItem
```

#### `KEGS_PLAY_START_NOT`
event **`0x9A`** (`EGS_PLAY_START_NOT`) · direction **S2C** · PutInto `0x32A43E30` · GetFrom `0x32A43E70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_RoomState
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
INT      m_iDungeonID
```

#### `KEGS_PRESENT_MESSAGE_TO_RECEIVER_NOT`
event **`0x20B`** (`EGS_PRESENT_MESSAGE_TO_RECEIVER_NOT`) · direction **S2C** · PutInto `0x32A4D6B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
WSTRING  m_wstrSenderNickName
WSTRING  m_wstrReceiverUserID
WSTRING  m_wstrMessage
m_kBillProductInfo: KBillProductInfo
    INT      m_iProductNo
    INT      m_iProductID
    BOOL     m_bSale
    BOOL     m_bEvent
    BOOL     m_bShow
    BOOL     m_bIsCashInvenSkip
    WSTRING  m_wstrProductName
    CHAR     m_cCategoryNo
    INT      m_iSalePrice
    INT      m_iRealPrice
    CHAR     m_cPeriod
    CHAR     m_cQuantity
    BOOL     m_bEnableGift
    CHAR     m_cLimitLevel
    WSTRING  m_wstrEndDate
```

#### `KEGS_PSHOP_AGENCY_MESSAGE_NOT`
event **`0x320`** (`EGS_PSHOP_AGENCY_MESSAGE_NOT`) · direction **S2C** · PutInto `0x32A52AF0` · GetFrom `0x32A52B50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cMessageType
INT64    m_iHostUnitUID
INT      m_iSellItemID
INT      m_iSellQuantity
INT      m_iSellED
```

#### `KEGS_PURCHASED_CASH_ITEM_LIST_ACK`
event **`0x1AA`** (`EGS_PURCHASED_CASH_ITEM_LIST_ACK`) · direction **S2C** · PutInto `0x32A4A5D0` · GetFrom `0x32A4A690`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecOrderInfo  VECTOR<KNXBTOrderInfo>  ; i32 count, then count × element, in order
    KNXBTOrderInfo
        UINT     m_ulOrderNo
        UINT     m_ulProductNo
        UCHAR    m_byteProductKind
        WSTRING  m_wstrProductName
        WSTRING  m_wstrProductID
        SHORT    m_sProductExpire
        USHORT   m_usProductPieces
        USHORT   m_usOrderQuantity
        USHORT   m_usRemainOrderQuantity
        UCHAR    m_byteIsPresent
        UCHAR    m_byteIsRead
        UCHAR    m_byteSenderServerNo
        WSTRING  m_wstrSenderGameID
        WSTRING  m_wstrSenderPresentMessage
        WSTRING  m_wstrProductAttribute0
        WSTRING  m_wstrProductAttribute1
        WSTRING  m_wstrProductAttribute2
        WSTRING  m_wstrProductAttribute3
        WSTRING  m_wstrProductAttribute4
        WSTRING  m_wstrExtendValue
m_vecPackageInfo  VECTOR<KNXBTPackageInfo>  ; i32 count, then count × element, in order
    KNXBTPackageInfo
        UINT     m_ulOrderNo
        UINT     m_ulPackageProductNo
        UINT     m_ulProductNo
        WSTRING  m_wstrProductName
        WSTRING  m_wstrProductID
        SHORT    m_sProductExpire
        USHORT   m_usProductPieces
        WSTRING  m_wstrProductAttribute0
        WSTRING  m_wstrProductAttribute1
        WSTRING  m_wstrProductAttribute2
        WSTRING  m_wstrProductAttribute3
        WSTRING  m_wstrProductAttribute4
```

#### `KEGS_PVP_REMATCH_ACK`
event **`0x4B6`** (`EGS_PVP_REMATCH_ACK`) · direction **S2C** · PutInto `0x32A59CE0` · GetFrom `0x32A59CF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_PVP_REMATCH_NOT`
event **`0x4B7`** (`EGS_PVP_REMATCH_NOT`) · direction **S2C** · PutInto `0x32A59D00` · GetFrom `0x32A59D40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
BOOL     m_bAcceptRematch
```

#### `KEGS_QUEST_COMPLETE_ACK`
event **`0xFA`** (`EGS_QUEST_COMPLETE_ACK`) · direction **S2C** · PutInto `0x32A47010` · GetFrom `0x32A470E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kCompleteQuestInfo: KCompleteQuestInfo
    INT      m_iQuestID
    INT      m_iCompleteCount
    INT64    m_tCompleteDate
m_kUpdateUnitInfo: KEGS_UPDATE_UNIT_INFO_NOT
    m_kUnitInfo: KUnitInfo
        INT64    m_iOwnerUserUID
        CHAR     m_cAuthLevel
        INT64    m_nUnitUID
        UINT     m_uiKNMSerialNum
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        WSTRING  m_wstrIP
        USHORT   m_usPort
        INT      m_iED
        UCHAR    m_ucLevel
        INT      m_iEXP
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iMaxRating
        INT      m_iRPoint
        INT      m_iAPoint
        BOOL     m_bIsWinBeforeMatch
        CHAR     m_cRank
        FLOAT    m_fKFactor
        BOOL     m_bIsRedistributionUser
        INT      m_iPastSeasonWin
        INT      m_iSPoint
        INT      m_iCSPoint
        INT      m_iMaxCSPoint
        WSTRING  m_wstrCSPointEndDate
        INT      m_nNowBaseLevelEXP
        INT      m_nNextBaseLevelEXP
        INT      m_nStraightVictories
        m_kStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_kGameStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_kLastPos: KLastPositionInfo
            INT      m_iMapID
            UCHAR    m_ucLastTouchLineIndex
            USHORT   m_usLastPosValue
            BOOL     m_bIgnoreLastTouch
        m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
            KBuffInfo
                m_kFactorInfo: KBuffFactor
                    m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                        KBuffBehaviorFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                        KBuffFinalizerFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_BuffIdentity: KBuffIdentity
                        INT      m_eBuffTempletID
                        UINT     m_uiUniqueNum
                    FLOAT    m_fAccumulationMultiplier
                    UCHAR    m_ucAccumulationCountNow
                    BOOL     m_bIsMesGameUnitNpc
                    INT      m_iFactorID
                INT64    m_iBuffStartTime
                INT64    m_iBuffEndTime
        INT      m_iWin
        INT      m_iLose
        m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KDungeonClearInfo
                    INT      m_iDungeonID
                    INT      m_iMaxScore
                    CHAR     m_cMaxTotalRank
                    WSTRING  m_wstrClearTime
                    BOOL     m_bNew
        m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KTCClearInfo
                    INT      m_iTCID
                    WSTRING  m_wstrClearTime
                    BOOL     m_bNew
        m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KDungeonPlayInfo
                    INT      m_iDungeonID
                    INT      m_iPlayTimes
                    INT      m_iClearTimes
                    BOOL     m_bNew
        m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
        m_UnitSkillData: KUnitSkillData
            m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            WSTRING  m_wstrSkillSlotBEndDate
            CHAR     m_cSkillSlotBExpirationState
            m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            UCHAR    m_nActiveSkillPagesNumber
            UCHAR    m_nTheNumberOfSkillPagesAvailable
        BOOL     m_bIsParty
        INT      m_iSpiritMax
        INT      m_iSpirit
        BOOL     m_bIsGameBang
        INT      m_iPcBangType
        INT      m_iTitleID
        m_kUserGuildInfo: KUserGuildInfo
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            INT      m_iHonorPoint
        WSTRING  m_wstrLastLoginTime
        INT64    m_trWarpVipEndData
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
    m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
    m_mapItemObtained  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            INT
    BOOL     m_bGameEnd
```

#### `KEGS_QUICK_START_DUNGEON_GAME_ACK`
event **`0x37D`** (`EGS_QUICK_START_DUNGEON_GAME_ACK`) · direction **S2C** · PutInto `0x32A54560` · GetFrom `0x32A545B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iFailUnitUID
WSTRING  m_wstrFailUserNickName
```

#### `KEGS_READ_LETTER_ACK`
event **`0x1DF`** (`EGS_READ_LETTER_ACK`) · direction **S2C** · PutInto `0x32A4C800` · GetFrom `0x32A4C840`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kLetter: KPostItemInfo
    INT64    m_iPostNo
    INT64    m_iFromUnitUID
    INT64    m_iToUnitUID
    CHAR     m_cScriptType
    INT      m_iScriptIndex
    INT      m_iQuantity
    CHAR     m_cEnchantLevel
    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
        CHAR     m_cAttribEnchant0
        CHAR     m_cAttribEnchant1
        CHAR     m_cAttribEnchant2
    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    CHAR     m_cItemState
    UCHAR    m_ucSealData
    WSTRING  m_wstrRegDate
    WSTRING  m_wstrFromNickName
    WSTRING  m_wstrTitle
    WSTRING  m_wstrMessage
    BOOL     m_bRead
    UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RECOMMEND_USER_ACK`
event **`0x1D4`** (`EGS_RECOMMEND_USER_ACK`) · direction **S2C** · PutInto `0x32A4BFA0` · GetFrom `0x32A4BFD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iRewardResurrectionStone
```

#### `KEGS_RECOMMEND_USER_RESULT_NOT`
event **`0x1D5`** (`EGS_RECOMMEND_USER_RESULT_NOT`) · direction **S2C** · PutInto `0x32A4C000` · GetFrom `0x32A4C070`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRecommendedUnitUID
INT64    m_iRecommendUnitUID
WSTRING  m_wstrFromNickName
UCHAR    m_ucLevel
WSTRING  m_wstrRecommendDate
```

#### `KEGS_REGISTRATION_GUILD_AD_ACK`
event **`0x2C8`** (`EGS_REGISTRATION_GUILD_AD_ACK`) · direction **S2C** · PutInto `0x32A50EF0` · GetFrom `0x32A50F40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iED
SHORT    m_sPeriod
WSTRING  m_wstrAdMessage
```

#### `KEGS_REGROUP_PARTY_NOT`
event **`0x388`** (`EGS_REGROUP_PARTY_NOT`) · direction **S2C** · PutInto `0x32A548C0` · GetFrom `0x32A548F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kPartyInfo: KPartyInfo
    INT64    m_iPartyUID
    CHAR     m_cPartyType
    WSTRING  m_wstrPartyName
    CHAR     m_JoinSlot
    CHAR     m_MaxSlot
    BOOL     m_bPublic
    INT      m_iDungeonID
    CHAR     m_DifficultyLevel
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    SHORT    m_sPartyFever
    BOOL     m_bCheckLowLevel
    CHAR     m_cPVPGameType
    BOOL     m_bComeBackBuff
    WSTRING  m_wsrtComeBackBuffEnd
m_vecPartyUserInfo  VECTOR<KPartyUserInfo>  ; i32 count, then count × element, in order
    KPartyUserInfo
        INT64    m_iGSUID
        INT      m_iChannelID
        INT64    m_iFieldUID
        INT64    m_iUnitUID
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        UCHAR    m_ucLevel
        BOOL     m_bIsGuestUser
        UCHAR    m_cState
        INT      m_iStateCode
        BOOL     m_bReady
        BOOL     m_bHost
        BOOL     m_bComeBack
        WSTRING  m_wsrtComeBackEnd
        CHAR     m_cRank
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iRPoint
        m_kGamePlayStatus: KPartyMemberStatus
            FLOAT    m_fHpPercent
            FLOAT    m_fMpPercent
        WSTRING  m_wstrIP
        USHORT   m_usPort
        UINT     m_dwPingScore
        WSTRING  m_wstrInternalIP
        USHORT   m_usInternalPort
```

#### `KEGS_REG_AUTO_PARTY_WAIT_LIST_SUCCESS_NOT`
event **`0x381`** (`EGS_REG_AUTO_PARTY_WAIT_LIST_SUCCESS_NOT`) · direction **S2C** · PutInto `0x32A54650` · GetFrom `0x32A546B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iWaitNumber
INT      m_iEstimatedTime
BOOL     m_bRemakingAutoParty
BOOL     m_bAutoPartyBonus
INT      m_iAutoPartyWaitUserCount
```

#### `KEGS_REG_MATCH_WAIT_LIST_SUCCESS_NOT`
event **`0x343`** (`EGS_REG_MATCH_WAIT_LIST_SUCCESS_NOT`) · direction **S2C** · PutInto `0x32A533E0` · GetFrom `0x32A533F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iEstimatedTime
```

#### `KEGS_REG_PERSONAL_SHOP_ITEM_ACK`
event **`0x1BC`** (`EGS_REG_PERSONAL_SHOP_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4B400` · GetFrom `0x32A4B460`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
WSTRING  m_wstrPersonalShopName
m_vecSellItemInfo  VECTOR<KSellPersonalShopItemInfo>  ; i32 count, then count × element, in order
    KSellPersonalShopItemInfo
        m_kInventoryItemInfo: KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
        INT      m_iPricePerOne
        INT      m_iFeePerOne
        CHAR     m_cPShopItemType
        INT      m_iTotalSellEDIn
        INT      m_iTotalSoldItemQuantity
        INT64    m_iInventoryItemUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_REG_SKILL_NOTE_MEMO_ACK`
event **`0x2E0`** (`EGS_REG_SKILL_NOTE_MEMO_ACK`) · direction **S2C** · PutInto `0x32A51B20` · GetFrom `0x32A51B80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
CHAR     m_cSkillNotePageNum
INT      m_iMemoID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
    INT
```

#### `KEGS_RELATIONSHIP_INFO_ACK`
event **`0x3FE`** (`EGS_RELATIONSHIP_INFO_ACK`) · direction **S2C** · PutInto `0x32A565F0` · GetFrom `0x32A56740`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, member set from the declaration; field order verified against the serializer body (see deviation note). Member cross-check: 100% of serializer member names occur in this layout._ **Verified serializer deviation:** PutInto @0x32A565F0 / GetFrom @0x32A56740 write m_cMyPosition before m_wstrMyChannelName; the layout below follows the serializer-body order, not the `x2.exe.h` declaration order.
```text
INT      m_iOK
INT64    m_iRequestGSUID
INT64    m_iRequestUnitUID
INT64    m_iAcceptUnitUID
UCHAR    m_ucMyLevel
CHAR     m_cMyUnitClass
INT      m_iMyMapID
CHAR     m_cMyPosition
WSTRING  m_wstrMyChannelName
m_mapOtherUnitEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
UCHAR    m_ucLevel
CHAR     m_cUnitClass
INT      m_iMapID
INT64    m_tLastLogOutTime
BOOL     m_bIsConnect
WSTRING  m_wstrChannelName
CHAR     m_cPosition
```

#### `KEGS_RELEASE_PET_NOT`
event **`0x4F9`** (`EGS_RELEASE_PET_NOT`) · direction **S2C** · PutInto `0x32A5A580` · GetFrom `0x32A5A5D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPetUID
INT64    m_iUnitUID
INT      m_iPetID
```

#### `KEGS_RELEASE_RIDING_PET_ACK`
event **`0x431`** (`EGS_RELEASE_RIDING_PET_ACK`) · direction **S2C** · PutInto `0x32A57F20` · GetFrom `0x32A57F50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iRidingPetUID
```

#### `KEGS_RELEASE_RIDING_PET_NOT`
event **`0x432`** (`EGS_RELEASE_RIDING_PET_NOT`) · direction **S2C** · PutInto `0x32A57F80` · GetFrom `0x32A57FC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRidingPetUID
USHORT   m_usRindingPetID
```

#### `KEGS_RENAME_FRIEND_GROUP_ACK`
event **`0x26B`** (`EGS_RENAME_FRIEND_GROUP_ACK`) · direction **S2C** · PutInto `0x32A3B1B0` · GetFrom `0x32A3B1F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
CHAR     m_cGroupID
WSTRING  m_wstrGroupName
```

#### `KEGS_REPAIR_ITEM_ACK`
event **`0x193`** (`EGS_REPAIR_ITEM_ACK`) · direction **S2C** · PutInto `0x32A49EA0` · GetFrom `0x32A49EF0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
INT      m_iAPoint
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_REQUEST_FRIEND_ACK`
event **`0x255`** (`EGS_REQUEST_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3AB90` · GetFrom `0x32A3ABE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
WSTRING  m_wstrNickName
```

#### `KEGS_REQUEST_FRIEND_NOT`
event **`0x256`** (`EGS_REQUEST_FRIEND_NOT`) · direction **S2C** · PutInto `0x32A3AC20` · GetFrom `0x32A3AC70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
WSTRING  m_wstrNickName
WSTRING  m_wstrMessage
```

#### `KEGS_REQUEST_TRADE_ACK`
event **`0x17B`** (`EGS_REQUEST_TRADE_ACK`) · direction **S2C** · PutInto `0x32A49870` · GetFrom `0x32A498C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
WSTRING  m_wstrNickName
```

#### `KEGS_REQUEST_TRADE_DENY_NOT`
event **`0x17E`** (`EGS_REQUEST_TRADE_DENY_NOT`) · direction **S2C** · PutInto `0x32A499D0` · GetFrom `0x32A49A00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
```

#### `KEGS_REQUEST_TRADE_NOT`
event **`0x17C`** (`EGS_REQUEST_TRADE_NOT`) · direction **S2C** · PutInto `0x32A49900` · GetFrom `0x32A49930`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iSenderUID
WSTRING  m_wstrSenderNickName
```

#### `KEGS_RESET_GUILD_SKILL_ACK`
event **`0x2A9`** (`EGS_RESET_GUILD_SKILL_ACK`) · direction **S2C** · PutInto `0x32A50610` · GetFrom `0x32A50640`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RESET_GUILD_SKILL_NOT`
event **`0x2AA`** (`EGS_RESET_GUILD_SKILL_NOT`) · direction **S2C** · PutInto `0x32A50670` · GetFrom `0x32A506B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDelGuildSkillID
INT      m_iRestoreGuildSPoint
INT      m_iRestoreGuildCSPoint
```

#### `KEGS_RESET_PERIOD_ITEM_NOT`
event **`0x300`** (`EGS_RESET_PERIOD_ITEM_NOT`) · direction **S2C** · PutInto `0x32A526F0` · GetFrom `0x32A52700`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RESET_SKILL_ACK`
event **`0x132`** (`EGS_RESET_SKILL_ACK`) · direction **S2C** · PutInto `0x32A4D2A0` · GetFrom `0x32A4D310`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, member set from the declaration; field order verified against the serializer body (see deviation note). Member cross-check: 100% of serializer member names occur in this layout._ **Verified serializer deviation:** PutInto @0x32A4D2A0 / GetFrom @0x32A4D310 write m_iActiveSkillPageNumber second, not last; the layout below follows the serializer-body order, not the `x2.exe.h` declaration order.
```text
INT      m_iOK
INT      m_iActiveSkillPageNumber
INT      m_iDelSkillID
INT      m_iSPoint
INT      m_iCSPoint
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RESOLVE_ITEM_ACK`
event **`0x1CD`** (`EGS_RESOLVE_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4B9A0` · GetFrom `0x32A4B9F0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
BOOL     m_bJackpot
m_mapInsertedItem  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RESTORE_ITEM_ACK`
event **`0x22C`** (`EGS_RESTORE_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4DFE0` · GetFrom `0x32A4E010`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RESTORE_ITEM_EVALUATE_ACK`
event **`0x437`** (`EGS_RESTORE_ITEM_EVALUATE_ACK`) · direction **S2C** · PutInto `0x32A58180` · GetFrom `0x32A581B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_RESTORE_SPIRIT_NOT`
event **`0x1E6`** (`EGS_RESTORE_SPIRIT_NOT`) · direction **S2C** · PutInto `0x32A4C9F0` · GetFrom `0x32A4CA20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iSpirit
```

#### `KEGS_RESULT_ALL_UNIT_SUCCESS_NOT`
event **`0x118`** (`EGS_RESULT_ALL_UNIT_SUCCESS_NOT`) · direction **S2C** · PutInto `0x32A47930` · GetFrom `0x32A479C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_kReturnToFieldInfo: KReturnToFieldInfo
    INT64    m_iReturnToFieldUnitUID
    INT64    m_iRoomUID
    m_setRemainUnitUID  SET<INT64>  ; i32 count, then count × element (ascending key order)
        INT64
```

#### `KEGS_RESULT_SUCCESS_ACK`
event **`0x117`** (`EGS_RESULT_SUCCESS_ACK`) · direction **S2C** · PutInto `0x32A478D0` · GetFrom `0x32A47900`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iDungeonID
```

#### `KEGS_RESURRECT_TO_CONTINUE_DUNGEON_ACK`
event **`0x167`** (`EGS_RESURRECT_TO_CONTINUE_DUNGEON_ACK`) · direction **S2C** · PutInto `0x32A49370` · GetFrom `0x32A493D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iDungeonID
INT      m_iNumResurrectionStone
INT      m_iNumAutoPaymentResStone
BOOL     m_bUseCash
```

#### `KEGS_RESURRECT_TO_CONTINUE_DUNGEON_NOT`
event **`0x168`** (`EGS_RESURRECT_TO_CONTINUE_DUNGEON_NOT`) · direction **S2C** · PutInto `0x32A49430` · GetFrom `0x32A49480`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUsedByUnitUID
INT64    m_iUnitUID
INT      m_iStartPosIndex
```

#### `KEGS_REWARD_TITLE_NOT`
event **`0x224`** (`EGS_REWARD_TITLE_NOT`) · direction **S2C** · PutInto `0x32A4DD70` · GetFrom `0x32A4DD80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kTitle: KTitleInfo
    INT      m_iTitleID
    WSTRING  m_wstrEndDate
    INT64    m_kCTime
    BOOL     m_bInfinity
```

#### `KEGS_ROOM_LIST_ACK`
event **`0x51`** (`EGS_ROOM_LIST_ACK`) · direction **S2C** · PutInto `0x32A42760` · GetFrom `0x32A42820`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_nTotalPage
UINT     m_nViewPage
m_vRoomInfo  VECTOR<KRoomInfo>  ; i32 count, then count × element, in order
    KRoomInfo
        CHAR     m_RoomType
        UINT     m_uiRoomListID
        WSTRING  m_RoomName
        CHAR     m_RoomState
        BOOL     m_bPublic
        BOOL     m_bTeamBalance
        WSTRING  m_wstrPassword
        CHAR     m_MaxSlot
        CHAR     m_JoinSlot
        WSTRING  m_wstrUDPRelayIP
        USHORT   m_usUDPRelayPort
        BOOL     m_bStartedByAutoParty
        CHAR     m_PVPGameType
        BOOL     m_bIsItemMode
        INT      m_iPVPChannelClass
        CHAR     m_WinKillNum
        BOOL     m_bCanIntrude
        FLOAT    m_fPlayTime
        CHAR     m_DifficultyLevel
        INT      m_iDungeonID
        CHAR     m_cGetItemType
        CHAR     m_cDungeonMode
        INT      m_iBattleFieldID
        m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
            key:
                SHORT
            value:
                INT
        BOOL     m_bDefenceDungeonOpen
```

#### `KEGS_SEAL_ITEM_ACK`
event **`0x27C`** (`EGS_SEAL_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4F720` · GetFrom `0x32A4F750`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SEARCH_TRADE_BOARD_ACK`
event **`0x2DD`** (`EGS_SEARCH_TRADE_BOARD_ACK`) · direction **S2C** · PutInto `0x32A51950` · GetFrom `0x32A51A20`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecItemInfo  VECTOR<KTradeBoardItemInfo>  ; i32 count, then count × element, in order
    KTradeBoardItemInfo
        INT64    m_iPersonalShopUID
        INT64    m_iHostUnitUID
        WSTRING  m_wstrSellerNickName
        m_kSellItemInfo: KSellPersonalShopItemInfo
            m_kInventoryItemInfo: KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
            INT      m_iPricePerOne
            INT      m_iFeePerOne
            CHAR     m_cPShopItemType
            INT      m_iTotalSellEDIn
            INT      m_iTotalSoldItemQuantity
            INT64    m_iInventoryItemUID
```

#### `KEGS_SEARCH_UNIT_ACK`
event **`0x11F`** (`EGS_SEARCH_UNIT_ACK`) · direction **S2C** · PutInto `0x32A47BF0` · GetFrom `0x32A47C30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kCUnitInfo: KConnectionUnitInfo
    INT64    m_iUnitUID
    INT      m_nKNMSN
    CHAR     m_cUnitClass
    UCHAR    m_ucLevel
    WSTRING  m_wstrCharName
    CHAR     m_cRank
    INT      m_iRPoint
    UINT     m_uiPVPRanking
    INT      m_iWin
    INT      m_iLose
    UINT     m_uiKillNum
    INT      m_iChannelID
    CHAR     m_cState
    INT      m_iStateCode
    INT64    m_iPartyUID
    INT64    m_iRoomUID
    BOOL     m_bPublic
    BOOL     m_bCanIntrude
    INT      m_iDungeonID
    CHAR     m_iRoomListID
    WSTRING  m_wstrGuildName
```

#### `KEGS_SECOND_SECURITY_INFO_NOT`
event **`0x326`** (`EGS_SECOND_SECURITY_INFO_NOT`) · direction **S2C** · PutInto `0x32A53010` · GetFrom `0x32A53040`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bUseSecondPW
```

#### `KEGS_SELECT_REWARD_BOX_ACK`
event **`0xD3`** (`EGS_SELECT_REWARD_BOX_ACK`) · direction **S2C** · PutInto `0x32A460B0` · GetFrom `0x32A460C0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_SELECT_REWARD_BOX_NOT`
event **`0xD4`** (`EGS_SELECT_REWARD_BOX_NOT`) · direction **S2C** · PutInto `0x32A460D0` · GetFrom `0x32A46110`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_BoxNum
INT64    m_UnitUID
```

#### `KEGS_SELECT_SERVER_SET_ACK`
event **`0x37`** (`EGS_SELECT_SERVER_SET_ACK`) · direction **S2C** · PutInto `0x32A41DE0` · GetFrom `0x32A41E30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
WSTRING  m_wstrIP
USHORT   m_usPort
m_kAccountBlockInfo: KAccountBlockInfo
    WSTRING  m_wstrEndTime
    WSTRING  m_wstrBlockReason
```

#### `KEGS_SELECT_UNIT_1_NOT`
event **`0x2A`** (`EGS_SELECT_UNIT_1_NOT`) · direction **S2C** · PutInto `0x32A3DB40` · GetFrom `0x32A3DDC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
WSTRING  m_wstrUnitCreateDate
INT      m_iRealDataED
WSTRING  m_wstrUnitLastLoginDate
m_mapInventorySlotSize  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_mapItem  MAP<INT64,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
INT      m_iNumResurrectionStone
INT      m_iNumAutoPaymentResStone
WSTRING  m_wstrAutoPayResStoneLastDate
m_vecUserSkillPageData  VECTOR<KUserSkillPageData>  ; i32 count, then count × element, in order
    KUserSkillPageData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        USHORT   m_usSkillPoint
        USHORT   m_usCashSkillPoint
        m_vecUserSkillData  VECTOR<KUserSkillData>  ; i32 count, then count × element, in order
            KUserSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
                UCHAR    m_cSkillCSPoint
m_vecSkillUnsealed  VECTOR<SHORT>  ; i32 count, then count × element, in order
    SHORT
CHAR     m_cSkillNoteMaxPageNum
m_mapSkillNote  MAP<CHAR,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        CHAR
    value:
        INT
BOOL     m_bIsNewUnitTradeBlock
INT      m_iNewUnitTradeBlockDay
INT      m_iNewUnitTradeBlockUnitClass
m_kRelationshipInfo: KRelationshipInfo
    CHAR     m_cRelationshipType
    INT64    m_iOtherUnitUID
    WSTRING  m_wstrOtherNickName
    WSTRING  m_wstrLoveWord
    INT64    m_tDate
    INT64    m_tLastReward
    CHAR     m_cRewardTitleType
```

> **Note:** IDA type confusion in PutInto @0x32A3DB40 / GetFrom @0x32A3DDC0: 8 declared members (`m_iRealDataED`, `m_mapInventorySlotSize`, `m_mapItem`, `m_iNumAutoPaymentResStone`, `m_vecUserSkillPageData`, `m_cSkillNoteMaxPageNum`, `m_bIsNewUnitTradeBlock`, `m_iNewUnitTradeBlockDay`) are serialized through offset-anchored casts tied to the wrong neighbours (element types match exactly — e.g. `PutRange<KUserSkillPageData>` with 40-byte elements = `m_vecUserSkillPageData`, `map<int,int>` = `m_mapInventorySlotSize`, `BYTE2(…)` = `m_cSkillNoteMaxPageNum`). Both bodies were verified member-by-member: all 18 declared members are written in declaration order and the layout below is correct (`analysis/audit_wire_order.py` REVIEWED entry).

#### `KEGS_SELECT_UNIT_2_NOT`
event **`0x2B`** (`EGS_SELECT_UNIT_2_NOT`) · direction **S2C** · PutInto `0x32A3E010` · GetFrom `0x32A3E070`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecQuest  VECTOR<KQuestInstance>  ; i32 count, then count × element, in order
    KQuestInstance
        INT      m_iID
        INT64    m_OwnorUnitUID
        m_vecSubQuestInstance  VECTOR<KSubQuestInstance>  ; i32 count, then count × element, in order
            KSubQuestInstance
                INT      m_iID
                UCHAR    m_ucClearData
                BOOL     m_bIsSuccess
m_vecCompletQuest  VECTOR<KCompleteQuestInfo>  ; i32 count, then count × element, in order
    KCompleteQuestInfo
        INT      m_iQuestID
        INT      m_iCompleteCount
        INT64    m_tCompleteDate
m_mapRandomQuestList  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_SELECT_UNIT_3_NOT`
event **`0x2C`** (`EGS_SELECT_UNIT_3_NOT`) · direction **S2C** · PutInto `0x32A3E0D0` · GetFrom `0x32A3E2B0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecMission  VECTOR<KMissionInstance>  ; i32 count, then count × element, in order
    KMissionInstance
        INT      m_iID
        m_vecSubMissionInstance  VECTOR<KSubMissionInstance>  ; i32 count, then count × element, in order
            KSubMissionInstance
                INT      m_iID
                SHORT    m_sClearData
                BOOL     m_bIsSuccess
m_vecTitle  VECTOR<KTitleInfo>  ; i32 count, then count × element, in order
    KTitleInfo
        INT      m_iTitleID
        WSTRING  m_wstrEndDate
        INT64    m_kCTime
        BOOL     m_bInfinity
INT64    m_iSummonedPetUID
m_vecPetList  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
    KPetInfo
        INT64    m_iPetUID
        INT      m_iPetID
        WSTRING  m_wstrPetName
        CHAR     m_cEvolutionStep
        SHORT    m_sSatiety
        INT      m_iIntimacy
        SHORT    m_sExtroversion
        SHORT    m_sEmotion
        BOOL     m_bAutoFeed
        WSTRING  m_wstrLastFeedDate
        WSTRING  m_wstrLastSummonDate
        WSTRING  m_wstrRegDate
        BOOL     m_bAutoLooting
        BOOL     m_bFreeAutoLooting
        WSTRING  m_wstrDestroyDate
m_vecCanEvolutionPetList  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
m_vecNeverSummonPetList  VECTOR<INT64>  ; i32 count, then count × element, in order
    INT64
m_mapPetItem  MAP<INT64,map<INT64,KInventoryItemInfo>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        MAP<INT64,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT64
            value:
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SELECT_UNIT_4_NOT`
event **`0x2D`** (`EGS_SELECT_UNIT_4_NOT`) · direction **S2C** · PutInto `0x32A3E3C0` · GetFrom `0x32A3E650`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecChatBlackList  VECTOR<KChatBlackListUnit>  ; i32 count, then count × element, in order
    KChatBlackListUnit
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
m_kDenyOptions: KDenyOptions
    CHAR     m_cDenyFriendShip
    CHAR     m_cDenyInviteGuild
    CHAR     m_cDenyParty
    CHAR     m_cDenyPersonalTrade
    CHAR     m_cDenyRequestCouple
    CHAR     m_cDenyInvitePracticePVP
BOOL     m_bIsRecommend
INT64    m_iRecommendUnitUID
m_vecTutorialDBUnitInfo  VECTOR<KTutorialDBUnitInfo>  ; i32 count, then count × element, in order
    KTutorialDBUnitInfo
        m_kTutorialUnitInfo: KTutorialUnitInfo
            INT64    m_iUnitUID
            UCHAR    m_ucLevel
            WSTRING  m_wstrNickName
            BOOL     m_bIsOnline
        WSTRING  m_wstrLastDate
m_vecConnectTimeEvent  VECTOR<KConnectTimeEventInfo>  ; i32 count, then count × element, in order
    KConnectTimeEventInfo
        INT      m_iEventUID
        WSTRING  m_wstrEventTime
        BOOL     m_bAccountEvent
m_vecCumulativeTimeEvent  VECTOR<KCumulativeTimeEventInfo>  ; i32 count, then count × element, in order
    KCumulativeTimeEventInfo
        INT      m_iEventUID
        INT      m_iCumulativeTime
        BOOL     m_bAccountEvent
m_vecHenirRanking  VECTOR<KHenirRankingInfo>  ; i32 count, then count × element, in order
    KHenirRankingInfo
        INT      m_iRank
        INT      m_iStageCount
        UINT     m_ulPlayTime
        INT64    m_tRegDate
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        CHAR     m_cUnitClass
        UCHAR    m_ucLevel
m_kMessengerInfo: KMessengerInfo
    m_mapFriendInfo  MAP<INT64,KFriendInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT64
        value:
            KFriendInfo
                INT64    m_iUnitUID
                WSTRING  m_wstrNickName
                CHAR     m_cGroupID
                CHAR     m_cStatus
                CHAR     m_cPosition
    m_mapGroup  MAP<CHAR,WSTRING>  ; i32 count, then count × (key, value), ascending key order
        key:
            CHAR
        value:
            WSTRING
    m_vecFriendMessageInfo  VECTOR<KFriendMessageInfo>  ; i32 count, then count × element, in order
        KFriendMessageInfo
            INT64    m_iUnitUID
            WSTRING  m_wstrNickName
            CHAR     m_cMessageType
            WSTRING  m_wstrMessage
            WSTRING  m_wstrRegDate
m_kGamePlayStatus: KGamePlayStatusContainer
    m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
        KGamePlayStatus
            INT      m_iMaxHP
            INT      m_iCurHP
            INT      m_iMaxMP
            INT      m_iCurMP
            INT      m_iCurHyperGage
            CHAR     m_cCurHyperCount
            CHAR     m_cCharAbilType
            INT      m_iCharAbilCount
            m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
            m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
            m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                INT
            m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    INT
```

#### `KEGS_SELECT_UNIT_5_NOT`
event **`0x2E`** (`EGS_SELECT_UNIT_5_NOT`) · direction **S2C** · PutInto `0x32A3E8D0` · GetFrom `0x32A3E970`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
BOOL     m_bIsSpiritUpdated
m_mapCharGameCount  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
m_kPShopAgencyInfo: KUserPShopAgencyInfo
    BOOL     m_bIsPShopOpen
    WSTRING  m_wstrAgencyExpirationDate
    CHAR     m_cShopType
    m_vecSellItemInfo  VECTOR<KSellPShopItemBackupData>  ; i32 count, then count × element, in order
        KSellPShopItemBackupData
            m_kSellPShopItemInfo: KSellPersonalShopItemInfo
                m_kInventoryItemInfo: KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
                INT      m_iPricePerOne
                INT      m_iFeePerOne
                CHAR     m_cPShopItemType
                INT      m_iTotalSellEDIn
                INT      m_iTotalSoldItemQuantity
                INT64    m_iInventoryItemUID
            INT      m_iTotalSoldItemQuantity
            INT      m_iTotalSellCommissionED
    INT64    m_iUserUID
    INT64    m_iUnitUID
    WSTRING  m_wstrNickName
    WSTRING  m_wstrAgencyOpenDate
    WSTRING  m_wstrPersonalShopName
    BOOL     m_bOnSale
m_PacketHenirRewardCount: KEGS_HENIR_REWARD_COUNT_NOT
    BOOL     m_bUnLimited
    INT      m_iNormal
    INT      m_iPremium
    INT      m_iEvent
    INT      m_iPremiumMAX
    INT      m_iEventMAX
BOOL     m_bCashShopOpen
BOOL     m_bFirstSelect
```

#### `KEGS_SELECT_UNIT_ACK`
event **`0x29`** (`EGS_SELECT_UNIT_ACK`) · direction **S2C** · PutInto `0x32A3EAD0` · GetFrom `0x32A3EAE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_SELECT_UNIT_INVENTORY_INFO_NOT`
event **`0x31`** (`EGS_SELECT_UNIT_INVENTORY_INFO_NOT`) · direction **S2C** · PutInto `0x32A41B50` · GetFrom `0x32A41B80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iSlotCategory
m_mapItem  MAP<INT64,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KInventoryItemInfo
            INT64    m_iItemUID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            m_kItemInfo: KItemInfo
                INT      m_iItemID
                CHAR     m_cUsageType
                INT      m_iQuantity
                SHORT    m_sEndurance
                UCHAR    m_ucSealData
                CHAR     m_cEnchantLevel
                m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                    CHAR     m_cAttribEnchant0
                    CHAR     m_cAttribEnchant1
                    CHAR     m_cAttribEnchant2
                m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                CHAR     m_cItemState
                SHORT    m_sPeriod
                WSTRING  m_wstrExpirationDate
                UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SELL_ED_ITEM_ACK`
event **`0xF2`** (`EGS_SELL_ED_ITEM_ACK`) · direction **S2C** · PutInto `0x32A46DA0` · GetFrom `0x32A46DE0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
m_kInventorySlotInfo: KInventoryItemInfo
    INT64    m_iItemUID
    CHAR     m_cSlotCategory
    SHORT    m_sSlotID
    m_kItemInfo: KItemInfo
        INT      m_iItemID
        CHAR     m_cUsageType
        INT      m_iQuantity
        SHORT    m_sEndurance
        UCHAR    m_ucSealData
        CHAR     m_cEnchantLevel
        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
            CHAR     m_cAttribEnchant0
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        CHAR     m_cItemState
        SHORT    m_sPeriod
        WSTRING  m_wstrExpirationDate
        UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SEND_LETTER_ACK`
event **`0x1DC`** (`EGS_SEND_LETTER_ACK`) · direction **S2C** · PutInto `0x32A4C690` · GetFrom `0x32A4C6D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SERVER_CHECK_HACK_USER_REQ`
event **`0x391`** (`EGS_SERVER_CHECK_HACK_USER_REQ`) · direction **S2C** · PutInto `0x32A51CE0` · GetFrom `0x32A51D00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cHackingCheckType
```

#### `KEGS_SET_AUTO_FEED_PETS_ACK`
event **`0x2F8`** (`EGS_SET_AUTO_FEED_PETS_ACK`) · direction **S2C** · PutInto `0x32A523E0` · GetFrom `0x32A52410`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bAutoFeed
```

#### `KEGS_SHARING_BACK_OPEN_NOT`
event **`0x4D1`** (`EGS_SHARING_BACK_OPEN_NOT`) · direction **S2C** · PutInto `0x32A5A1B0` · GetFrom `0x32A5A1E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iOpenType
```

#### `KEGS_SKILL_SLOT_CHANGE_ITEM_NOT`
event **`0x308`** (`EGS_SKILL_SLOT_CHANGE_ITEM_NOT`) · direction **S2C** · PutInto `0x32A52920` · GetFrom `0x32A52950`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cSkillSlotBExpirationState
WSTRING  m_wstrSkillSlotBEndDate
```

#### `KEGS_SOCKET_EXPAND_ITEM_ACK`
event **`0x46E`** (`EGS_SOCKET_EXPAND_ITEM_ACK`) · direction **S2C** · PutInto `0x32A588A0` · GetFrom `0x32A588D0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SOCKET_ITEM_ACK`
event **`0x1D1`** (`EGS_SOCKET_ITEM_ACK`) · direction **S2C** · PutInto `0x32A4BD60` · GetFrom `0x32A4BDB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iED
INT64    m_iItemUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SORT_CATEGORY_ITEM_ACK`
event **`0x370`** (`EGS_SORT_CATEGORY_ITEM_ACK`) · direction **S2C** · PutInto `0x32A53F90` · GetFrom `0x32A53FD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iCategoryType
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
INT      m_iOK
```

#### `KEGS_SQUARE_LIST_ACK`
event **`0x53`** (`EGS_SQUARE_LIST_ACK`) · direction **S2C** · PutInto `0x32A47D00` · GetFrom `0x32A47E30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_nTotalPage
UINT     m_nViewPage
m_vecSquareInfo  VECTOR<KSquareInfo>  ; i32 count, then count × element, in order
    KSquareInfo
        CHAR     m_cSquareType
        INT64    m_iSquareUID
        WSTRING  m_wstrRoomName
        CHAR     m_MaxSlot
        CHAR     m_JoinSlot
        WSTRING  m_RelayIP
        INT      m_Port
```

#### `KEGS_SQUARE_UNIT_SYNC_DATA_NOT`
event **`0x125`** (`EGS_SQUARE_UNIT_SYNC_DATA_NOT`) · direction **S2C** · PutInto `0x32A47F90` · GetFrom `0x32A48020`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_UnitUID
CHAR     m_StateID
CHAR     m_StateChangeNum
m_vPos: VECTOR3
    FLOAT    x
    FLOAT    y
    FLOAT    z
UCHAR    m_LastTouchLineIndex
BOOL     m_bIsRight
INT      m_iED
```

#### `KEGS_START_WEDDING_NOT`
event **`0x420`** (`EGS_START_WEDDING_NOT`) · direction **S2C** · PutInto `0x32A579E0` · GetFrom `0x32A57A10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_STATE_CHANGE_FIELD_ACK`
event **`0x232`** (`EGS_STATE_CHANGE_FIELD_ACK`) · direction **S2C** · PutInto `0x32A4E170` · GetFrom `0x32A4E1B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iLimitLevel
INT      m_iRequireDungeonID
```

#### `KEGS_STATE_CHANGE_GAME_INTRUDE_NOT`
event **`0x93`** (`EGS_STATE_CHANGE_GAME_INTRUDE_NOT`) · direction **S2C** · PutInto `0x32A43C80` · GetFrom `0x32A43CB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_RoomState
m_IntruderSlot: KRoomSlotInfo
    CHAR     m_Index
    CHAR     m_SlotState
    BOOL     m_bHost
    BOOL     m_bReady
    BOOL     m_bPitIn
    BOOL     m_bTrade
    INT      m_TeamNum
    m_kRoomUserInfo: KRoomUserInfo
        INT64    m_iGSUID
        INT64    m_iOwnerUserUID
        SHORT    m_sServerGroupID
        CHAR     m_cAuthLevel
        BOOL     m_bMale
        UCHAR    m_ucAge
        INT64    m_nUnitUID
        UINT     m_uiKNMSerialNum
        CHAR     m_cUnitClass
        WSTRING  m_wstrNickName
        INT      m_iNumResurrectionStone
        WSTRING  m_wstrIP
        USHORT   m_usPort
        WSTRING  m_wstrInternalIP
        USHORT   m_usInternalPort
        INT64    m_iPartyUID
        m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
            KGamePlayStatus
                INT      m_iMaxHP
                INT      m_iCurHP
                INT      m_iMaxMP
                INT      m_iCurMP
                INT      m_iCurHyperGage
                CHAR     m_cCurHyperCount
                CHAR     m_cCharAbilType
                INT      m_iCharAbilCount
                m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
                m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
                m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                    INT
                m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                    key:
                        INT
                    value:
                        INT
        m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
            KBuffInfo
                m_kFactorInfo: KBuffFactor
                    m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                        KBuffBehaviorFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                        KBuffFinalizerFactor
                            UINT     m_uiType
                            m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                FLOAT
                    m_BuffIdentity: KBuffIdentity
                        INT      m_eBuffTempletID
                        UINT     m_uiUniqueNum
                    FLOAT    m_fAccumulationMultiplier
                    UCHAR    m_ucAccumulationCountNow
                    BOOL     m_bIsMesGameUnitNpc
                    INT      m_iFactorID
                INT64    m_iBuffStartTime
                INT64    m_iBuffEndTime
        UCHAR    m_ucLevel
        m_kGameStat: KStat
            INT      m_iBaseHP
            INT      m_iAtkPhysic
            INT      m_iAtkMagic
            INT      m_iDefPhysic
            INT      m_iDefMagic
        m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KInventoryItemInfo
                    INT64    m_iItemUID
                    CHAR     m_cSlotCategory
                    SHORT    m_sSlotID
                    m_kItemInfo: KItemInfo
                        INT      m_iItemID
                        CHAR     m_cUsageType
                        INT      m_iQuantity
                        SHORT    m_sEndurance
                        UCHAR    m_ucSealData
                        CHAR     m_cEnchantLevel
                        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                            CHAR     m_cAttribEnchant0
                            CHAR     m_cAttribEnchant1
                            CHAR     m_cAttribEnchant2
                        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                            INT
                        CHAR     m_cItemState
                        SHORT    m_sPeriod
                        WSTRING  m_wstrExpirationDate
                        UCHAR    m_byteExpandedSocketNum
        m_UnitSkillData: KUnitSkillData
            m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
            WSTRING  m_wstrSkillSlotBEndDate
            CHAR     m_cSkillSlotBExpirationState
            m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                KSkillData
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
            m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            UCHAR    m_nActiveSkillPagesNumber
            UCHAR    m_nTheNumberOfSkillPagesAvailable
        BOOL     m_bIsPvpNpc
        INT      m_iOfficialMatchCnt
        INT      m_iRating
        INT      m_iMaxRating
        BOOL     m_bIsWinBeforeMatch
        CHAR     m_cRank
        CHAR     m_cRankForServer
        FLOAT    m_fKFactor
        BOOL     m_bIsRedistributionUser
        BOOL     m_bIsGameBang
        INT      m_iPcBangType
        BOOL     m_bIsObserver
        m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
            key:
                CHAR
            value:
                FLOAT
        BOOL     m_bIsRingofpvprebirth
        BOOL     m_bIsGuestUser
        m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
            key:
                INT
            value:
                KSubQuestInfo
                    m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            KSubQuestData
                                INT      m_iInInventoryItemCount
                                BOOL     m_bSussece
        INT      m_iTitleID
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
            KPetInfo
                INT64    m_iPetUID
                INT      m_iPetID
                WSTRING  m_wstrPetName
                CHAR     m_cEvolutionStep
                SHORT    m_sSatiety
                INT      m_iIntimacy
                SHORT    m_sExtroversion
                SHORT    m_sEmotion
                BOOL     m_bAutoFeed
                WSTRING  m_wstrLastFeedDate
                WSTRING  m_wstrLastSummonDate
                WSTRING  m_wstrRegDate
                BOOL     m_bAutoLooting
                BOOL     m_bFreeAutoLooting
                WSTRING  m_wstrDestroyDate
        m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
            INT
        BOOL     m_bUseItem
        BOOL     m_bComeBackUser
        BOOL     m_bHenirReward
        m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
            INT
        BOOL     m_bEnterCashShop
        INT64    m_iRidingPetUID
        USHORT   m_usRidingPetID
        CHAR     m_cWeddingStatus
        INT64    m_iLoverUnitUID
        INT      m_iEventQuestClearCount
        INT      m_iExchangeCount
```

#### `KEGS_STATE_CHANGE_GAME_START_NOT`
event **`0x90`** (`EGS_STATE_CHANGE_GAME_START_NOT`) · direction **S2C** · PutInto `0x32A43BA0` · GetFrom `0x32A43C10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_cRoomState
INT      m_iGameType
INT      m_iSpirit
SHORT    m_sWorldID
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_STATE_CHANGE_RESULT_ACK`
event **`0xCD`** (`EGS_STATE_CHANGE_RESULT_ACK`) · direction **S2C** · PutInto `0x32A45FF0` · GetFrom `0x32A46000`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_STATE_CHANGE_RESULT_NOT`
event **`0xCE`** (`EGS_STATE_CHANGE_RESULT_NOT`) · direction **S2C** · PutInto `0x32A46010` · GetFrom `0x32A46040`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cRoomState
VECTOR<KRoomSlotInfo>   ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_STATE_CHANGE_SERVER_SELECT_ACK`
event **`0x33`** (`EGS_STATE_CHANGE_SERVER_SELECT_ACK`) · direction **S2C** · PutInto `0x32A41BF0` · GetFrom `0x32A41C00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_STOP_DUNGEON_CONTINUE_TIME_ACK`
event **`0x208`** (`EGS_STOP_DUNGEON_CONTINUE_TIME_ACK`) · direction **S2C** · PutInto `0x32A4D5D0` · GetFrom `0x32A4D600`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
BOOL     m_bIsStop
```

#### `KEGS_SUMMON_PET_ACK`
event **`0x2EC`** (`EGS_SUMMON_PET_ACK`) · direction **S2C** · PutInto `0x32A51F30` · GetFrom `0x32A51F80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kSummonedPetInfo: KPetInfo
    INT64    m_iPetUID
    INT      m_iPetID
    WSTRING  m_wstrPetName
    CHAR     m_cEvolutionStep
    SHORT    m_sSatiety
    INT      m_iIntimacy
    SHORT    m_sExtroversion
    SHORT    m_sEmotion
    BOOL     m_bAutoFeed
    WSTRING  m_wstrLastFeedDate
    WSTRING  m_wstrLastSummonDate
    WSTRING  m_wstrRegDate
    BOOL     m_bAutoLooting
    BOOL     m_bFreeAutoLooting
    WSTRING  m_wstrDestroyDate
m_vecPetInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_SUMMON_PET_NOT`
event **`0x2ED`** (`EGS_SUMMON_PET_NOT`) · direction **S2C** · PutInto `0x32A51FD0` · GetFrom `0x32A52000`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
VECTOR<KPetInfo>        ; i32 count, then count × element, in order
    KPetInfo
        INT64    m_iPetUID
        INT      m_iPetID
        WSTRING  m_wstrPetName
        CHAR     m_cEvolutionStep
        SHORT    m_sSatiety
        INT      m_iIntimacy
        SHORT    m_sExtroversion
        SHORT    m_sEmotion
        BOOL     m_bAutoFeed
        WSTRING  m_wstrLastFeedDate
        WSTRING  m_wstrLastSummonDate
        WSTRING  m_wstrRegDate
        BOOL     m_bAutoLooting
        BOOL     m_bFreeAutoLooting
        WSTRING  m_wstrDestroyDate
```

#### `KEGS_SUMMON_RIDING_PET_ACK`
event **`0x429`** (`EGS_SUMMON_RIDING_PET_ACK`) · direction **S2C** · PutInto `0x32A57C50` · GetFrom `0x32A57C80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kRidingPetInfo: KRidingPetInfo
    INT64    m_iRidingPetUID
    USHORT   m_usRindingPetID
    FLOAT    m_fStamina
    WSTRING  m_wstrDestroyDate
    INT64    m_iLastUnSummonDate
```

#### `KEGS_SUMMON_RIDING_PET_NOT`
event **`0x42A`** (`EGS_SUMMON_RIDING_PET_NOT`) · direction **S2C** · PutInto `0x32A57CB0` · GetFrom `0x32A57D00`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iRidingPetUID
USHORT   m_usRidingPetID
```

#### `KEGS_TIME_EVENT_INFO_NOT`
event **`0x2B2`** (`EGS_TIME_EVENT_INFO_NOT`) · direction **S2C** · PutInto `0x32A509B0` · GetFrom `0x32A50A90`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
CHAR     m_cNotifyType
m_vecTimeEvent  VECTOR<KTimeEventSimpleInfo>  ; i32 count, then count × element, in order
    KTimeEventSimpleInfo
        INT      m_iEventUID
        INT      m_iEventID
        WSTRING  m_wstrEventName
        FLOAT    m_fEventTime
        WSTRING  m_wstrAdvertisementURL
```

#### `KEGS_TITLE_EXPIRATION_NOT`
event **`0x221`** (`EGS_TITLE_EXPIRATION_NOT`) · direction **S2C** · PutInto `0x32A4DC90` · GetFrom `0x32A4DCA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iTitleID
```

#### `KEGS_TOGGLE_INVISIBLE_NOT`
event **`0x4CB`** (`EGS_TOGGLE_INVISIBLE_NOT`) · direction **S2C** · PutInto `0x32A59EE0` · GetFrom `0x32A59F30`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_kFieldUserInfo: KFieldUserInfo
    INT64    m_iUnitUID
    WSTRING  m_wstrNickName
    CHAR     m_cUnitClass
    UCHAR    m_ucLevel
    CHAR     m_cRank
    m_vecEquippedItem  VECTOR<KInventoryItemSimpleInfo>  ; i32 count, then count × element, in order
        KInventoryItemSimpleInfo
            INT64    m_iItemUID
            INT      m_iItemID
            CHAR     m_cSlotCategory
            SHORT    m_sSlotID
            CHAR     m_EnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
    INT      m_iTitleID
    m_vPos: VECTOR3
        FLOAT    x
        FLOAT    y
        FLOAT    z
    INT64    m_iPartyUID
    WSTRING  m_wstrGuildName
    m_vecPet  VECTOR<KFieldPetInfo>  ; i32 count, then count × element, in order
        KFieldPetInfo
            INT64    m_iPetUID
            INT      m_iPetID
            WSTRING  m_wstrPetName
            CHAR     m_cEvolutionStep
            INT      m_iIntimacy
    INT      m_iED
    BOOL     m_bInvisible
    INT64    m_iRidingPetUID
    USHORT   m_usRidingPetID
    INT64    m_iLoverUnitUID
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
```

#### `KEGS_TRADE_COMPLETE_NOT`
event **`0x191`** (`EGS_TRADE_COMPLETE_NOT`) · direction **S2C** · PutInto `0x32A49E20` · GetFrom `0x32A49E50`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iED
```

#### `KEGS_TRADE_USER_INFO_NOT`
event **`0x183`** (`EGS_TRADE_USER_INFO_NOT`) · direction **S2C** · PutInto `0x32A49AC0` · GetFrom `0x32A49B90`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecTradeUserInfo  VECTOR<KTradeUserInfo>  ; i32 count, then count × element, in order
    KTradeUserInfo
        INT64    m_iGSUID
        INT64    m_iUserUID
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        INT      m_iED
```

#### `KEGS_TUTORIAL_STUDENT_LIST_ACK`
event **`0x1F9`** (`EGS_TUTORIAL_STUDENT_LIST_ACK`) · direction **S2C** · PutInto `0x32A4D0D0` · GetFrom `0x32A4D1C0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iTotalPage
INT      m_iViewPage
m_vecTutorialStudentList  VECTOR<KTutorialUnitInfo>  ; i32 count, then count × element, in order
    KTutorialUnitInfo
        INT64    m_iUnitUID
        UCHAR    m_ucLevel
        WSTRING  m_wstrNickName
        BOOL     m_bIsOnline
```

#### `KEGS_TUTORIAL_UPDATE_UNIT_INFO_NOT`
event **`0x1F3`** (`EGS_TUTORIAL_UPDATE_UNIT_INFO_NOT`) · direction **S2C** · PutInto `0x32A4CF60` · GetFrom `0x32A4CFB0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bIsReply
INT64    m_iReceiverUID
m_kTutorialUnitInfo: KTutorialUnitInfo
    INT64    m_iUnitUID
    UCHAR    m_ucLevel
    WSTRING  m_wstrNickName
    BOOL     m_bIsOnline
```

#### `KEGS_UNBLOCK_FRIEND_ACK`
event **`0x261`** (`EGS_UNBLOCK_FRIEND_ACK`) · direction **S2C** · PutInto `0x32A3AE90` · GetFrom `0x32A3AEC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
```

#### `KEGS_UNBLOCK_FRIEND_NOT`
event **`0x262`** (`EGS_UNBLOCK_FRIEND_NOT`) · direction **S2C** · PutInto `0x32A3AEF0` · GetFrom `0x32A3AF10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_UNREG_AUTO_PARTY_WAIT_LIST_NOT`
event **`0x384`** (`EGS_UNREG_AUTO_PARTY_WAIT_LIST_NOT`) · direction **S2C** · PutInto `0x32A54860` · GetFrom `0x32A54890`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
WSTRING  m_wstrCancelUnitNickName
```

#### `KEGS_UNREG_MATCH_WAIT_LIST_NOT`
event **`0x346`** (`EGS_UNREG_MATCH_WAIT_LIST_NOT`) · direction **S2C** · PutInto `0x32A536A0` · GetFrom `0x32A536D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iReason
WSTRING  m_wstrCancelUnitNickName
```

#### `KEGS_UNSEAL_SKILL_NOT`
event **`0x137`** (`EGS_UNSEAL_SKILL_NOT`) · direction **S2C** · PutInto `0x32A4F190` · GetFrom `0x32A4F1A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSkillID
```

#### `KEGS_UNSUMMON_RIDING_PET_ACK`
event **`0x42C`** (`EGS_UNSUMMON_RIDING_PET_ACK`) · direction **S2C** · PutInto `0x32A57DB0` · GetFrom `0x32A57DE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iRidingPetUID
```

#### `KEGS_UPDATE_AUTO_PARTY_BONUS_INFO_NOT`
event **`0x38A`** (`EGS_UPDATE_AUTO_PARTY_BONUS_INFO_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapDungeonBonusList  MAP<INT,KAutoPartyDungeonBonusInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        KAutoPartyDungeonBonusInfo
            INT      m_iDungeonID
            CHAR     m_cDungeonMode
            BOOL     m_bActivatedBonus
```

> **Note:** Verified end-to-end: handler @`0x32BA0490` calls `SerializeHelper::GetFrom` @`0x32A54BA0` = `eTAG_MAP` + tree reset + `GetRange<pair<int,KAutoPartyDungeonBonusInfo>>` — `m_mapDungeonBonusList` (i32 count + count x (i32,KAutoPartyDungeonBonusInfo)).

#### `KEGS_UPDATE_BUFF_INFO_IN_ROOM_NOT`
event **`0x3A0`** (`EGS_UPDATE_BUFF_INFO_IN_ROOM_NOT`) · direction **S2C** · PutInto `0x32A54EF0` · GetFrom `0x32A54F40`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_vecActivateBuffList  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
    KBuffInfo
        m_kFactorInfo: KBuffFactor
            m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                KBuffBehaviorFactor
                    UINT     m_uiType
                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                        FLOAT
            m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                KBuffFinalizerFactor
                    UINT     m_uiType
                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                        FLOAT
            m_BuffIdentity: KBuffIdentity
                INT      m_eBuffTempletID
                UINT     m_uiUniqueNum
            FLOAT    m_fAccumulationMultiplier
            UCHAR    m_ucAccumulationCountNow
            BOOL     m_bIsMesGameUnitNpc
            INT      m_iFactorID
        INT64    m_iBuffStartTime
        INT64    m_iBuffEndTime
m_kGameStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
```

#### `KEGS_UPDATE_BUFF_INFO_NOT`
event **`0x39F`** (`EGS_UPDATE_BUFF_INFO_NOT`) · direction **S2C** · PutInto `0x32A54ED0` · GetFrom `0x32A54EE0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecActivateBuffList  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
    KBuffInfo
        m_kFactorInfo: KBuffFactor
            m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                KBuffBehaviorFactor
                    UINT     m_uiType
                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                        FLOAT
            m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                KBuffFinalizerFactor
                    UINT     m_uiType
                    m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                        FLOAT
            m_BuffIdentity: KBuffIdentity
                INT      m_eBuffTempletID
                UINT     m_uiUniqueNum
            FLOAT    m_fAccumulationMultiplier
            UCHAR    m_ucAccumulationCountNow
            BOOL     m_bIsMesGameUnitNpc
            INT      m_iFactorID
        INT64    m_iBuffStartTime
        INT64    m_iBuffEndTime
```

#### `KEGS_UPDATE_CASH_SKILL_POINT_NOT`
event **`0x133`** (`EGS_UPDATE_CASH_SKILL_POINT_NOT`) · direction **S2C** · PutInto `0x32A4ED60` · GetFrom `0x32A4EDD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_iUnitUID
INT      m_iCSPoint
WSTRING  m_wstrCSPointEndDate
BOOL     m_bUpdateEndDateOnly
INT      m_iSkillPointItemID
```

#### `KEGS_UPDATE_CHECK_POWER_NOT`
event **`0x511`** (`EGS_UPDATE_CHECK_POWER_NOT`) · direction **S2C** · PutInto `0x32A5A920` · GetFrom `0x32A5A970`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UCHAR    m_ucCheckPowerCount
INT64    m_iCheckPowerTime
UCHAR    m_ucCheckPowerScore
```

#### `KEGS_UPDATE_CODE_EVENT_NOT`
event **`0x4D9`** (`EGS_UPDATE_CODE_EVENT_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapEnableCodeEnum  MAP<INT,BOOL>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        BOOL
```

> **Note:** Verified end-to-end: handler @`0x329DC690` calls `SerializeHelper::GetFrom` @`0x32A5A380` = `ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,bool,std::less<int>>` — `m_mapEnableCodeEnum` is a **map<int,bool>** (i32 count + count x (i32,bool)), not a set.

#### `KEGS_UPDATE_COMMUNITY_OPTION_ACK`
event **`0x16E`** (`EGS_UPDATE_COMMUNITY_OPTION_ACK`) · direction **S2C** · PutInto `0x32A495D0` · GetFrom `0x32A49600`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kDenyOptions: KDenyOptions
    CHAR     m_cDenyFriendShip
    CHAR     m_cDenyInviteGuild
    CHAR     m_cDenyParty
    CHAR     m_cDenyPersonalTrade
    CHAR     m_cDenyRequestCouple
    CHAR     m_cDenyInvitePracticePVP
```

#### `KEGS_UPDATE_DUNGEON_STATUS_NOT`
event **`0x4D8`** (`EGS_UPDATE_DUNGEON_STATUS_NOT`) · direction **S2C**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapEnableDungeon  MAP<INT,BOOL>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        BOOL
```

> **Note:** Verified end-to-end: handler @`0x32B9DE80` calls `SerializeHelper::GetFrom` @`0x32A5A340` = `ReadAndCheckTag(eTAG_MAP)` + `GetFrom<int,bool,std::less<int>>` — `m_mapEnableDungeon` is a **map<int,bool>** (i32 count + count x (i32,bool)), not a set as an earlier note guessed.

#### `KEGS_UPDATE_INVENTORY_SLOT_INFO_NOT`
event **`0x3F4`** (`EGS_UPDATE_INVENTORY_SLOT_INFO_NOT`) · direction **S2C** · PutInto `0x32A56240` · GetFrom `0x32A56250`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_UPDATE_ITEM_POSITION_NOT`
event **`0x4CF`** (`EGS_UPDATE_ITEM_POSITION_NOT`) · direction **S2C** · PutInto `0x32A5A0B0` · GetFrom `0x32A5A160`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecShareItemResult  VECTOR<KTradeShareItemResult>  ; i32 count, then count × element, in order
    KTradeShareItemResult
        INT64    m_iBeforeItemUID
        INT64    m_iNewItemUID
        WSTRING  m_wstrRegDate
```

#### `KEGS_UPDATE_MAX_LEVEL_NOT`
event **`0x4D7`** (`EGS_UPDATE_MAX_LEVEL_NOT`) · direction **S2C** · PutInto `0x32A5A310` · GetFrom `0x32A5A320`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iMaxLevel
```

#### `KEGS_UPDATE_MISSION_NOT`
event **`0x223`** (`EGS_UPDATE_MISSION_NOT`) · direction **S2C** · PutInto `0x32A4DD30` · GetFrom `0x32A4DD60`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecMissionInst  VECTOR<KMissionInstance>  ; i32 count, then count × element, in order
    KMissionInstance
        INT      m_iID
        m_vecSubMissionInstance  VECTOR<KSubMissionInstance>  ; i32 count, then count × element, in order
            KSubMissionInstance
                INT      m_iID
                SHORT    m_sClearData
                BOOL     m_bIsSuccess
```

#### `KEGS_UPDATE_NPC_UNIT_BUFF_INFO_BROAD_NOT`
event **`0x3A4`** (`EGS_UPDATE_NPC_UNIT_BUFF_INFO_BROAD_NOT`) · direction **S2C** · PutInto `0x32A55360` · GetFrom `0x32A55370`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<KNpcUnitBuffInfo>  ; i32 count, then count × element, in order
    KNpcUnitBuffInfo
        INT      m_iNpcUID
        VECTOR<KBuffFactor>     ; i32 count, then count × element, in order
            KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
```

#### `KEGS_UPDATE_PARTY_MEMBER_STATUS_NOT`
event **`0x38C`** (`EGS_UPDATE_PARTY_MEMBER_STATUS_NOT`) · direction **S2C** · PutInto `0x32A54CA0` · GetFrom `0x32A54D00`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
m_kStatus: KPartyMemberStatus
    FLOAT    m_fHpPercent
    FLOAT    m_fMpPercent
```

#### `KEGS_UPDATE_PARTY_UID_NOT`
event **`0x144`** (`EGS_UPDATE_PARTY_UID_NOT`) · direction **S2C** · PutInto `0x32A48E00` · GetFrom `0x32A48E40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iPartyUID
```

#### `KEGS_UPDATE_PARTY_USER_INFO_NOT`
event **`0x143`** (`EGS_UPDATE_PARTY_USER_INFO_NOT`) · direction **S2C** · PutInto `0x32A48D30` · GetFrom `0x32A48DA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
UCHAR    m_cState
INT      m_iStateCode
CHAR     m_cUnitClass
UCHAR    m_ucLevel
```

#### `KEGS_UPDATE_QUEST_ACK`
event **`0xF7`** (`EGS_UPDATE_QUEST_ACK`) · direction **S2C** · PutInto `0x32A46F00` · GetFrom `0x32A46F10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_UPDATE_QUEST_NOT`
event **`0xF8`** (`EGS_UPDATE_QUEST_NOT`) · direction **S2C** · PutInto `0x32A46F20` · GetFrom `0x32A46F50`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_vecQuestInst  VECTOR<KQuestInstance>  ; i32 count, then count × element, in order
    KQuestInstance
        INT      m_iID
        INT64    m_OwnorUnitUID
        m_vecSubQuestInstance  VECTOR<KSubQuestInstance>  ; i32 count, then count × element, in order
            KSubQuestInstance
                INT      m_iID
                UCHAR    m_ucClearData
                BOOL     m_bIsSuccess
```

#### `KEGS_UPDATE_SQUARE_PERSONAL_SHOP_INFO_NOT`
event **`0x1C8`** (`EGS_UPDATE_SQUARE_PERSONAL_SHOP_INFO_NOT`) · direction **S2C** · PutInto `0x32A4B6F0` · GetFrom `0x32A4B750`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
CHAR     m_cPersonalShopState
CHAR     m_cPersonalShopType
WSTRING  m_wstrPersonalShopName
```

#### `KEGS_UPDATE_TRADE_ED_NOT`
event **`0x18A`** (`EGS_UPDATE_TRADE_ED_NOT`) · direction **S2C** · PutInto `0x32A49D80` · GetFrom `0x32A49DD0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iED
MAP<INT64,BOOL>         ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        BOOL
```

#### `KEGS_UPDATE_TRADE_ITEM_NOT`
event **`0x187`** (`EGS_UPDATE_TRADE_ITEM_NOT`) · direction **S2C** · PutInto `0x32A49C90` · GetFrom `0x32A49D00`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iUnitUID
INT64    m_iItemUID
BOOL     m_bDelete
m_kItemInfo: KItemInfo
    INT      m_iItemID
    CHAR     m_cUsageType
    INT      m_iQuantity
    SHORT    m_sEndurance
    UCHAR    m_ucSealData
    CHAR     m_cEnchantLevel
    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
        CHAR     m_cAttribEnchant0
        CHAR     m_cAttribEnchant1
        CHAR     m_cAttribEnchant2
    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
        INT
    CHAR     m_cItemState
    SHORT    m_sPeriod
    WSTRING  m_wstrExpirationDate
    UCHAR    m_byteExpandedSocketNum
m_mapOfferState  MAP<INT64,BOOL>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        BOOL
```

#### `KEGS_UPDATE_UNIT_INFO_NOT`
event **`0xE2`** (`EGS_UPDATE_UNIT_INFO_NOT`) · direction **S2C** · PutInto `0x32A46690` · GetFrom `0x32A46700`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kUnitInfo: KUnitInfo
    INT64    m_iOwnerUserUID
    CHAR     m_cAuthLevel
    INT64    m_nUnitUID
    UINT     m_uiKNMSerialNum
    CHAR     m_cUnitClass
    WSTRING  m_wstrNickName
    WSTRING  m_wstrIP
    USHORT   m_usPort
    INT      m_iED
    UCHAR    m_ucLevel
    INT      m_iEXP
    INT      m_iOfficialMatchCnt
    INT      m_iRating
    INT      m_iMaxRating
    INT      m_iRPoint
    INT      m_iAPoint
    BOOL     m_bIsWinBeforeMatch
    CHAR     m_cRank
    FLOAT    m_fKFactor
    BOOL     m_bIsRedistributionUser
    INT      m_iPastSeasonWin
    INT      m_iSPoint
    INT      m_iCSPoint
    INT      m_iMaxCSPoint
    WSTRING  m_wstrCSPointEndDate
    INT      m_nNowBaseLevelEXP
    INT      m_nNextBaseLevelEXP
    INT      m_nStraightVictories
    m_kStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kGameStat: KStat
        INT      m_iBaseHP
        INT      m_iAtkPhysic
        INT      m_iAtkMagic
        INT      m_iDefPhysic
        INT      m_iDefMagic
    m_kLastPos: KLastPositionInfo
        INT      m_iMapID
        UCHAR    m_ucLastTouchLineIndex
        USHORT   m_usLastPosValue
        BOOL     m_bIgnoreLastTouch
    m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
        KBuffInfo
            m_kFactorInfo: KBuffFactor
                m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                    KBuffBehaviorFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                    KBuffFinalizerFactor
                        UINT     m_uiType
                        m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                            FLOAT
                m_BuffIdentity: KBuffIdentity
                    INT      m_eBuffTempletID
                    UINT     m_uiUniqueNum
                FLOAT    m_fAccumulationMultiplier
                UCHAR    m_ucAccumulationCountNow
                BOOL     m_bIsMesGameUnitNpc
                INT      m_iFactorID
            INT64    m_iBuffStartTime
            INT64    m_iBuffEndTime
    INT      m_iWin
    INT      m_iLose
    m_mapDungeonClear  MAP<INT,KDungeonClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonClearInfo
                INT      m_iDungeonID
                INT      m_iMaxScore
                CHAR     m_cMaxTotalRank
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapTCClear  MAP<INT,KTCClearInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KTCClearInfo
                INT      m_iTCID
                WSTRING  m_wstrClearTime
                BOOL     m_bNew
    m_mapDungeonPlay  MAP<INT,KDungeonPlayInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KDungeonPlayInfo
                INT      m_iDungeonID
                INT      m_iPlayTimes
                INT      m_iClearTimes
                BOOL     m_bNew
    m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
        key:
            INT
        value:
            KInventoryItemInfo
                INT64    m_iItemUID
                CHAR     m_cSlotCategory
                SHORT    m_sSlotID
                m_kItemInfo: KItemInfo
                    INT      m_iItemID
                    CHAR     m_cUsageType
                    INT      m_iQuantity
                    SHORT    m_sEndurance
                    UCHAR    m_ucSealData
                    CHAR     m_cEnchantLevel
                    m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                        CHAR     m_cAttribEnchant0
                        CHAR     m_cAttribEnchant1
                        CHAR     m_cAttribEnchant2
                    m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                        INT
                    CHAR     m_cItemState
                    SHORT    m_sPeriod
                    WSTRING  m_wstrExpirationDate
                    UCHAR    m_byteExpandedSocketNum
    m_UnitSkillData: KUnitSkillData
        m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
            SHORT    m_iSkillID
            UCHAR    m_cSkillLevel
        WSTRING  m_wstrSkillSlotBEndDate
        CHAR     m_cSkillSlotBExpirationState
        m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
            KSkillData
                SHORT    m_iSkillID
                UCHAR    m_cSkillLevel
        m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        UCHAR    m_nActiveSkillPagesNumber
        UCHAR    m_nTheNumberOfSkillPagesAvailable
    BOOL     m_bIsParty
    INT      m_iSpiritMax
    INT      m_iSpirit
    BOOL     m_bIsGameBang
    INT      m_iPcBangType
    INT      m_iTitleID
    m_kUserGuildInfo: KUserGuildInfo
        INT      m_iGuildUID
        WSTRING  m_wstrGuildName
        UCHAR    m_ucMemberShipGrade
        INT      m_iHonorPoint
    WSTRING  m_wstrLastLoginTime
    INT64    m_trWarpVipEndData
    INT      m_iEventQuestClearCount
    INT      m_iExchangeCount
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_mapItemObtained  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
BOOL     m_bGameEnd
```

#### `KEGS_UPDATE_USER_UNIT_BUFF_INFO_BROAD_NOT`
event **`0x3A2`** (`EGS_UPDATE_USER_UNIT_BUFF_INFO_BROAD_NOT`) · direction **S2C** · PutInto `0x32A552A0` · GetFrom `0x32A552D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
VECTOR<KBuffFactor>     ; i32 count, then count × element, in order
    KBuffFactor
        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
            KBuffBehaviorFactor
                UINT     m_uiType
                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                    FLOAT
        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
            KBuffFinalizerFactor
                UINT     m_uiType
                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                    FLOAT
        m_BuffIdentity: KBuffIdentity
            INT      m_eBuffTempletID
            UINT     m_uiUniqueNum
        FLOAT    m_fAccumulationMultiplier
        UCHAR    m_ucAccumulationCountNow
        BOOL     m_bIsMesGameUnitNpc
        INT      m_iFactorID
```

#### `KEGS_UPDATE_WARP_VIP_NOT`
event **`0x4DA`** (`EGS_UPDATE_WARP_VIP_NOT`) · direction **S2C** · PutInto `0x32A5A3B0` · GetFrom `0x32A5A3E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT64    m_trWarpVipEndDate
```

#### `KEGS_UPDATE_WORLD_BUFF_NOT`
event **`0x310`** (`EGS_UPDATE_WORLD_BUFF_NOT`) · direction **S2C** · PutInto `0x32A52FB0` · GetFrom `0x32A52FE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
USHORT   m_usSuccessWorldBuff
USHORT   m_usWorldBuffDurationTime
```

#### `KEGS_USER_COMMUNITY_SURVEY_NEW_ACK`
event **`0x4B1`** (`EGS_USER_COMMUNITY_SURVEY_NEW_ACK`) · direction **S2C** · PutInto `0x32A59C30` · GetFrom `0x32A59C70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    unitUID  (resolved)
INT      m_cCommunity_Tab_Type
INT      m_iOK
```

#### `KEGS_USER_UNIT_DIE_ACK`
event **`0xAC`** (`EGS_USER_UNIT_DIE_ACK`) · direction **S2C** · PutInto `0x32A45320` · GetFrom `0x32A45380`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
FLOAT    m_fReBirthTime  (resolved)
INT      m_iOK
SHORT    m_VP
SHORT    m_EXP
```

#### `KEGS_USER_UNIT_DIE_COMPLETE_NOT`
event **`0xB0`** (`EGS_USER_UNIT_DIE_COMPLETE_NOT`) · direction **S2C** · PutInto `0x32A45480` · GetFrom `0x32A454A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
```

#### `KEGS_USER_UNIT_DIE_NOT`
event **`0xAD`** (`EGS_USER_UNIT_DIE_NOT`) · direction **S2C** · PutInto `0x32A453D0` · GetFrom `0x32A45430`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_KillerNPCUID
INT64    m_KillerUserUnitUID
INT64    m_MaxDamageKillerUserUnitUID
INT64    m_KilledUserUnitUID
```

#### `KEGS_USER_UNIT_RE_BIRTH_NOT`
event **`0xA7`** (`EGS_USER_UNIT_RE_BIRTH_NOT`) · direction **S2C** · PutInto `0x32A44E40` · GetFrom `0x32A44E70`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UserUnitUID
INT      m_StartPosIndex
```

#### `KEGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_ACK`
event **`0x3F2`** (`EGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_ACK`) · direction **S2C** · PutInto `0x32A561C0` · GetFrom `0x32A56200`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_InventorySlotInfo: KInventoryItemInfo
    INT64    m_iItemUID
    CHAR     m_cSlotCategory
    SHORT    m_sSlotID
    m_kItemInfo: KItemInfo
        INT      m_iItemID
        CHAR     m_cUsageType
        INT      m_iQuantity
        SHORT    m_sEndurance
        UCHAR    m_ucSealData
        CHAR     m_cEnchantLevel
        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
            CHAR     m_cAttribEnchant0
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        CHAR     m_cItemState
        SHORT    m_sPeriod
        WSTRING  m_wstrExpirationDate
        UCHAR    m_byteExpandedSocketNum
INT      m_ItemID
```

#### `KEGS_USE_FINALITY_SKILL_ACK`
event **`0x45E`** (`EGS_USE_FINALITY_SKILL_ACK`) · direction **S2C** · PutInto `0x32A58730` · GetFrom `0x32A58770`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
BOOL     m_bNoConsume
```

#### `KEGS_USE_ITEM_IN_INVENTORY_ACK`
event **`0x226`** (`EGS_USE_ITEM_IN_INVENTORY_ACK`) · direction **S2C** · PutInto `0x32A4DE50` · GetFrom `0x32A4DEC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
INT      m_iUsedItemID
INT      m_iWarpPointMapID
INT      m_iED
INT64    m_iTempCode
```

#### `KEGS_USE_MEGAPHONE_ACK`
event **`0x24F`** (`EGS_USE_MEGAPHONE_ACK`) · direction **S2C** · PutInto `0x32A4F210` · GetFrom `0x32A4F240`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_USE_QUICK_SLOT_ACK`
event **`0x11A`** (`EGS_USE_QUICK_SLOT_ACK`) · direction **S2C** · PutInto `0x32A47A80` · GetFrom `0x32A47AC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_InventorySlotInfo: KInventoryItemInfo
    INT64    m_iItemUID
    CHAR     m_cSlotCategory
    SHORT    m_sSlotID
    m_kItemInfo: KItemInfo
        INT      m_iItemID
        CHAR     m_cUsageType
        INT      m_iQuantity
        SHORT    m_sEndurance
        UCHAR    m_ucSealData
        CHAR     m_cEnchantLevel
        m_kAttribEnchantInfo: KItemAttributeEnchantInfo
            CHAR     m_cAttribEnchant0
            CHAR     m_cAttribEnchant1
            CHAR     m_cAttribEnchant2
        m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
            INT
        CHAR     m_cItemState
        SHORT    m_sPeriod
        WSTRING  m_wstrExpirationDate
        UCHAR    m_byteExpandedSocketNum
INT      m_ItemID
```

#### `KEGS_USE_QUICK_SLOT_NOT`
event **`0x11B`** (`EGS_USE_QUICK_SLOT_NOT`) · direction **S2C** · PutInto `0x32A47B00` · GetFrom `0x32A47B50`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
INT      m_ItemID
BOOL     m_bUseItemNeedPayment
```

#### `KEGS_VERIFY_ACCOUNT_ACK`
event **`0x1F`** (`EGS_VERIFY_ACCOUNT_ACK`) · direction **S2C** · PutInto `0x32A3A6D0` · GetFrom `0x32A3A8A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kAccountInfo: KAccountInfo
    INT64    m_nUserUID
    WSTRING  m_wstrID
    WSTRING  m_wstrName
    INT      m_iAuthLevel
    BOOL     m_bInternalUser
    m_kAccountOption: KAccountOption
        BOOL     m_bPlayGuide
    m_kAccountBlockInfo: KAccountBlockInfo
        WSTRING  m_wstrEndTime
        WSTRING  m_wstrBlockReason
    BOOL     m_bIsRecommend
    BOOL     m_bIsGuestUser
    WSTRING  m_wstrOTP
    WSTRING  m_wstrRegDate
    WSTRING  m_wstrLastLogin
CHAR     m_cHackingUserType
WSTRING  m_wstrAdURL
BOOL     m_bSex
UINT     m_uiAge
UINT     m_uiNexonSN
WSTRING  m_wstrClientIP
UCHAR    m_uChannelCode
WSTRING  m_wstrChannelUserID
```

#### `KEGS_WARP_BY_BUTTON_ACK`
event **`0x4D6`** (`EGS_WARP_BY_BUTTON_ACK`) · direction **S2C** · PutInto `0x32A5A290` · GetFrom `0x32A5A2D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iED
INT      m_iWarpPointMapID
```

#### `KEGS_WEDDING_ITEM_INFO_ACK`
event **`0x405`** (`EGS_WEDDING_ITEM_INFO_ACK`) · direction **S2C** · PutInto `0x32A56B20` · GetFrom `0x32A56B70`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_mapWeddingItemInfo  MAP<INT64,KWeddingItemInfo>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        KWeddingItemInfo
            INT64    m_iItemUID
            INT      m_iWeddingUID
            CHAR     m_cWeddingHallType
            CHAR     m_cOfficiantNPC
            INT64    m_iGroom
            INT64    m_iBride
            WSTRING  m_wstrGroom
            WSTRING  m_wstrBride
            WSTRING  m_wstrWeddingDate
            WSTRING  m_wstrWeddingMsg
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_WEDDING_PROPOSE_ACK`
event **`0x401`** (`EGS_WEDDING_PROPOSE_ACK`) · direction **S2C** · PutInto `0x32A569F0` · GetFrom `0x32A56A20`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_vecUpdatedInventorySlot  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_WORLD_MISSION_UPDATE_NOT`
event **`0x30F`** (`EGS_WORLD_MISSION_UPDATE_NOT`) · direction **S2C** · PutInto `0x32A52CC0` · GetFrom `0x32A52D20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bActive
INT      m_iRemainTime
INT      m_iWorldCrystalCount
INT      m_iWorldMaxCrystalCount
INT      m_iMissionStartRemainTime
```

#### `KEGS_ZERO_ENDURANCE_ITEM_IN_ROOM_NOT`
event **`0x24C`** (`EGS_ZERO_ENDURANCE_ITEM_IN_ROOM_NOT`) · direction **S2C** · PutInto `0x32A4EC70` · GetFrom `0x32A4ECC0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_UnitUID
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
m_kGameStat: KStat
    INT      m_iBaseHP
    INT      m_iAtkPhysic
    INT      m_iAtkMagic
    INT      m_iDefPhysic
    INT      m_iDefMagic
```

### 6.3 Direction `BOTH` (14 packets)

BOTH — send and receive call sites both found

#### `KEGS_ADMIN_HERO_PVP_USER_ADD_REQ`
event **`0x3E9`** (`EGS_ADMIN_HERO_PVP_USER_ADD_REQ`) · direction **BOTH** · PutInto `0x32A55750` · GetFrom `0x32A557E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order._
```text
m_vecUserList  VECTOR<pair<INT64,WSTRING>>  ; i32 count, then count × element, in order
    pair
        INT64
        WSTRING
```

#### `KEGS_ADMIN_NOTIFY_HERO_PVP_USER_REQ`
event **`0x3C3`** (`EGS_ADMIN_NOTIFY_HERO_PVP_USER_REQ`) · direction **BOTH** · PutInto `0x32A55830` · GetFrom `0x32A55880`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iServerGroupID
WSTRING  m_wstrNickName
WSTRING  m_wstrMessage
```

#### `KEGS_BATTLE_FIELD_NPC_DAMAGED_MAP_ACK`
event **`0x3D9`** (`EGS_BATTLE_FIELD_NPC_DAMAGED_MAP_ACK`) · direction **BOTH** · PutInto `0x32A55E90` · GetFrom `0x32A55EE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iNPCUID
MAP<INT64,FLOAT>        ; i32 count, then count × (key, value), ascending key order
    key:
        INT64
    value:
        FLOAT
```

#### `KEGS_CHANGE_PVP_ITEM_POS_REQ`
event **`0x36C`** (`EGS_CHANGE_PVP_ITEM_POS_REQ`) · direction **BOTH** · PutInto `0x32A53F10` · GetFrom `0x32A53F40`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
INT      m_iPos
```

#### `KEGS_FORCE_RELAY_NOT`
event **`0x3BD`** (`EGS_FORCE_RELAY_NOT`) · direction **BOTH** · PutInto `0x32A55530` · GetFrom `0x32A55550`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iTargetUnitUID
```

#### `KEGS_NOTIFY_MSG_REQ`
event **`0xE5`** (`EGS_NOTIFY_MSG_REQ`) · direction **BOTH** · PutInto `0x32A46840` · GetFrom `0x32A46890`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cNotifyType
CHAR     m_Count
WSTRING  m_wstrMSG
INT      m_iRandomItem
```

#### `KEGS_PARTY_CHANGE_DUNGEON_REQ`
event **`0x14B`** (`EGS_PARTY_CHANGE_DUNGEON_REQ`) · direction **BOTH** · PutInto `0x32A49020` · GetFrom `0x32A49070`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iDungeonID
CHAR     m_DifficultyLevel
CHAR     m_cDungeonMode
```

#### `KEGS_PVP_PARTY_CHANGE_MATCH_INFO_REQ`
event **`0x33E`** (`EGS_PVP_PARTY_CHANGE_MATCH_INFO_REQ`) · direction **BOTH** · PutInto `0x32A53350` · GetFrom `0x32A53370`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
CHAR     m_cPvpGameType
```

#### `KEGS_RECEIVE_LETTER_NOT`
event **`0x1DD`** (`EGS_RECEIVE_LETTER_NOT`) · direction **BOTH** · PutInto `0x32A4C710`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
CHAR     m_cScriptType
WSTRING  m_wstrLetterTitle
INT      m_iScriptIndex
INT64    m_iFromUnitUID
```

> **Note:** The unnamed leading `WSTRING` is `m_wstrNickName`. Verified serializer deviation: PutInto @0x32A4C710 writes `m_cScriptType` **before** `m_wstrLetterTitle`, the reverse of the `x2.exe.h` declaration order — the payload order above follows the serializer body (authoritative).

#### `KEGS_RELATIONSHIP_EFFECT_NOT`
event **`0x3FF`** (`EGS_RELATIONSHIP_EFFECT_NOT`) · direction **BOTH** · PutInto `0x32A56870` · GetFrom `0x32A568D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iManUID
INT64    m_iGirlUID
INT      m_iEffectIndex
WSTRING  m_wstrLoveWord
```

#### `KEGS_REQUEST_TUTORIAL_REPLY_NOT`
event **`0x1F7`** (`EGS_REQUEST_TUTORIAL_REPLY_NOT`) · direction **BOTH** · PutInto `0x32A4D020` · GetFrom `0x32A4D070`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT64    m_iReceiverUnitUID
m_kTutorialUnitInfo: KTutorialUnitInfo
    INT64    m_iUnitUID
    UCHAR    m_ucLevel
    WSTRING  m_wstrNickName
    BOOL     m_bIsOnline
BOOL     m_bAccept
```

#### `KEGS_START_WEDDING_ASK_ACK`
event **`0x41E`** (`EGS_START_WEDDING_ASK_ACK`) · direction **BOTH** · PutInto `0x32A579B0` · GetFrom `0x32A579D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bAgree
```

#### `KEGS_VISIT_CASH_SHOP_NOT`
event **`0x3B7`** (`EGS_VISIT_CASH_SHOP_NOT`) · direction **BOTH** · PutInto `0x32A554A0` · GetFrom `0x32A554E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bEnterCashShop
INT64    m_iUnitUID
```

#### `KEGS_WORLD_TRIGGER_RELOCATION_REQ`
event **`0x309`** (`EGS_WORLD_TRIGGER_RELOCATION_REQ`) · direction **BOTH** · PutInto `0x32A3D0C0` · GetFrom `0x32A3D0D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iWorldTrigger
```

### 6.4 Direction `?` (54 packets)

? — no send/receive call-site evidence in the client binary; payload documented from `x2.exe.h`

#### `KEGS_ADD_ON_STAT_REQ`
event **`0x1A4`** (`EGS_ADD_ON_STAT_REQ`) · direction **?** · PutInto `0x32A4A370` · GetFrom `0x32A4A3E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UID
BOOL     m_bIsUnit
CHAR     m_cStatType
FLOAT    m_fStatVal  (resolved)
FLOAT    m_fTime  (resolved)
```

#### `KEGS_AUTO_PAYMENT_RESURRECTION_STONE_NOT`
event **`0x1EF`** (`EGS_AUTO_PAYMENT_RESURRECTION_STONE_NOT`) · direction **?** · PutInto `0x32A4CEB0` · GetFrom `0x32A4CEC0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iNumAutoPaymentResStone
```

#### `KEGS_BONUS_CASH_EVENT_NOT`
event **`0x49C`** (`EGS_BONUS_CASH_EVENT_NOT`) · direction **?** · PutInto `0x32A59380` · GetFrom `0x32A593A0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bEventStart
```

#### `KEGS_BUFF_SKILL_INFO_CONVEY_NOT`
event **`0x30E`** (`EGS_BUFF_SKILL_INFO_CONVEY_NOT`) · direction **?**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
m_mapCaughtUIDList  MAP<INT,vector<KBuffSkillInfo>>  ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        VECTOR<KBuffSkillInfo>  ; i32 count, then count × element, in order
            KBuffSkillInfo
                INT64    m_iCaughtUnitUID
                INT      m_iBuffEnum
                INT64    m_iCastingUnitUID
                BOOL     m_bIsBuffCasting
                CHAR     m_cBuffLevel
```

> **Note:** Dead entry: the name occurs nowhere in `data/x2.exe.c`; only the sibling `KEGS_BUFF_SKILL_INFO_CONVEY_REQ` (event id 780) is implemented (PutInto @`0x32A3D270` / GetFrom @`0x32A3D2F0`). This `_NOT` variant carries event id 782 and a struct declaration only.

#### `KEGS_BUFF_SKILL_INFO_CONVEY_REQ`
event **`0x30C`** (`EGS_BUFF_SKILL_INFO_CONVEY_REQ`) · direction **?** · PutInto `0x32A3D270` · GetFrom `0x32A3D2F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iBuffEnum
INT64    m_iCastingUnitUID
FLOAT    m_fBuffTime  (resolved)
BOOL     m_bIsBuffCasting
CHAR     m_cBuffLevel
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

#### `KEGS_BUY_CASH_ITEM_AUTOMATIC_PAYMENT_ACK`
event **`0x1EE`** (`EGS_BUY_CASH_ITEM_AUTOMATIC_PAYMENT_ACK`) · direction **?** · PutInto `0x32A4CDB0` · GetFrom `0x32A4CE30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
UINT     m_uiUserSN
UCHAR    m_byDomainType
WSTRING  m_wstrTransactionID
UINT     m_ulProductNo
UINT     m_ulSalePrice
USHORT   m_usOrderQuantity
```

#### `KEGS_BUY_CASH_ITEM_AUTOMATIC_PAYMENT_REQ`
event **`0x1ED`** (`EGS_BUY_CASH_ITEM_AUTOMATIC_PAYMENT_REQ`) · direction **?** · PutInto `0x32A4CD50` · GetFrom `0x32A4CD80`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_ulProductNo
USHORT   m_usOrderQuantity
```

#### `KEGS_CASH_ITEM_REFUND_REQ`
event **`0x304`** (`EGS_CASH_ITEM_REFUND_REQ`) · direction **?** · PutInto `0x32A527D0` · GetFrom `0x32A52810`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_ulOrderNo
UINT     m_ulProductNo
INT      m_iQuantity
```

#### `KEGS_CASH_PRODUCT_INFO_ACK`
event **`0x1E8`** (`EGS_CASH_PRODUCT_INFO_ACK`) · direction **?** · PutInto `0x32A4CA70` · GetFrom `0x32A4CB10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
BOOL     m_bFinal
m_vecProductInfo  VECTOR<KNXBTProductInfo>  ; i32 count, then count × element, in order
    KNXBTProductInfo
        UINT     m_ulProductNo
        UINT     m_ulRelationProductNo
        SHORT    m_sProductExpire
        USHORT   m_usProductPieces
        WSTRING  m_wstrProductID
        WSTRING  m_wstrProductGUID
        UINT     m_ulPaymentType
        WSTRING  m_wstrProductType
        UINT     m_ulSalePrice
        UINT     m_ulCategoryNo
        m_vecBonusProductInfo  VECTOR<KNXBTBonusProductInfo>  ; i32 count, then count × element, in order
            KNXBTBonusProductInfo
                UINT     m_ulProductNo
                WSTRING  m_wstrExtend
```

#### `KEGS_CASH_PRODUCT_INFO_REQ`
event **`0x1E7`** (`EGS_CASH_PRODUCT_INFO_REQ`) · direction **?** · PutInto `0x32A4CA50` · GetFrom `0x32A4CA60`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iPage
```

#### `KEGS_CASH_SHOP_OPEN_NOT`
event **`0x368`** (`EGS_CASH_SHOP_OPEN_NOT`) · direction **?** · PutInto `0x32A53BF0` · GetFrom `0x32A53C10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bCashShopOpen
```

#### `KEGS_CHANGE_PET_NAME_ACK`
event **`0x2FF`** (`EGS_CHANGE_PET_NAME_ACK`) · direction **?** · PutInto `0x32A52650` · GetFrom `0x32A526A0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kChangedPetInfo: KPetInfo
    INT64    m_iPetUID
    INT      m_iPetID
    WSTRING  m_wstrPetName
    CHAR     m_cEvolutionStep
    SHORT    m_sSatiety
    INT      m_iIntimacy
    SHORT    m_sExtroversion
    SHORT    m_sEmotion
    BOOL     m_bAutoFeed
    WSTRING  m_wstrLastFeedDate
    WSTRING  m_wstrLastSummonDate
    WSTRING  m_wstrRegDate
    BOOL     m_bAutoLooting
    BOOL     m_bFreeAutoLooting
    WSTRING  m_wstrDestroyDate
m_vecKInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_CHANGE_PET_NAME_REQ`
event **`0x2FE`** (`EGS_CHANGE_PET_NAME_REQ`) · direction **?** · PutInto `0x32A525F0` · GetFrom `0x32A52620`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iItemUID
WSTRING  m_wstrPetName
```

#### `KEGS_COUPLE_MAKING_SUCCESS_NOT`
event **`0x3FC`** (`EGS_COUPLE_MAKING_SUCCESS_NOT`) · direction **?** · PutInto `0x32A56560`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
WSTRING  m_wstrAcceptUnitName
```

#### `KEGS_CREATE_UNIT_REQ`
event **`0x24`** (`EGS_CREATE_UNIT_REQ`) · direction **?** · PutInto `0x32A41800`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iClass
```

#### `KEGS_DEFENCE_DUNGEON_GAME_START_NOT`
event **`0x3EF`** (`EGS_DEFENCE_DUNGEON_GAME_START_NOT`) · direction **?** · PutInto `0x32A55FF0` · GetFrom `0x32A56080`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
SHORT    m_sWorldID
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
m_vecObserverSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
WSTRING  m_wstrCNIP
m_vecInventorySlotInfo  VECTOR<KInventoryItemInfo>  ; i32 count, then count × element, in order
    KInventoryItemInfo
        INT64    m_iItemUID
        CHAR     m_cSlotCategory
        SHORT    m_sSlotID
        m_kItemInfo: KItemInfo
            INT      m_iItemID
            CHAR     m_cUsageType
            INT      m_iQuantity
            SHORT    m_sEndurance
            UCHAR    m_ucSealData
            CHAR     m_cEnchantLevel
            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                CHAR     m_cAttribEnchant0
                CHAR     m_cAttribEnchant1
                CHAR     m_cAttribEnchant2
            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                INT
            CHAR     m_cItemState
            SHORT    m_sPeriod
            WSTRING  m_wstrExpirationDate
            UCHAR    m_byteExpandedSocketNum
```

#### `KEGS_DELETE_UNIT_REQ`
event **`0x26`** (`EGS_DELETE_UNIT_REQ`) · direction **?** · PutInto `0x32A41950` · GetFrom `0x32A41990`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT64    m_iUserUID
```

#### `KEGS_ENTER_NPC_HOUSE_REQ`
event **`0x47`** (`EGS_ENTER_NPC_HOUSE_REQ`) · direction **?** · PutInto `0x32A423C0` · GetFrom `0x32A423D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iNPCID
```

#### `KEGS_EXCHANGE_CASH_ACK`
event **`0x49B`** (`EGS_EXCHANGE_CASH_ACK`) · direction **?** · PutInto `0x32A59300` · GetFrom `0x32A59340`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
INT      m_iPoint
m_AddBonusCashInfo: KGlobalCashInfo
    UINT     m_ulCash
```

#### `KEGS_EXCHANGE_CASH_REQ`
event **`0x49A`** (`EGS_EXCHANGE_CASH_REQ`) · direction **?** · PutInto `0x32A592E0` · GetFrom `0x32A592F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_uiExchangeValue
```

#### `KEGS_EXPAND_BANK_SLOT_ED_ACK`
event **`0x474`** (`EGS_EXPAND_BANK_SLOT_ED_ACK`) · direction **?** · PutInto `0x32A58A60` · GetFrom `0x32A58AA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
INT      m_iED
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_GAME_P2P_CONNECT_RESULT_ACK`
event **`0x99`** (`EGS_GAME_P2P_CONNECT_RESULT_ACK`) · direction **?** · PutInto `0x32A43E10` · GetFrom `0x32A43E20`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_GAME_P2P_CONNECT_RESULT_REQ`
event **`0x98`** (`EGS_GAME_P2P_CONNECT_RESULT_REQ`) · direction **?** · PutInto `0x32A43DA0` · GetFrom `0x32A43DE0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bConnectSuccess
INT64    m_UnitUID
```

#### `KEGS_GET_RECOMMEND_USER_LIST_ACK`
event **`0x2D4`** (`EGS_GET_RECOMMEND_USER_LIST_ACK`) · direction **?** · PutInto `0x32A51300` · GetFrom `0x32A51400`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
UINT     m_uiTotalPage
UINT     m_uiViewPage
m_vecRecommendUserList  VECTOR<KRecommendUserInfo>  ; i32 count, then count × element, in order
    KRecommendUserInfo
        INT64    m_iUnitUID
        WSTRING  m_wstrNickName
        UCHAR    m_ucLevel
        WSTRING  m_wstrRecommendDate
        BOOL     m_bIsOnline
```

#### `KEGS_GET_RECOMMEND_USER_LIST_REQ`
event **`0x2D3`** (`EGS_GET_RECOMMEND_USER_LIST_REQ`) · direction **?** · PutInto `0x32A512E0` · GetFrom `0x32A512F0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
UINT     m_uiViewPage
```

#### `KEGS_GET_SERVER_SET_DATA_ACK`
event **`0x35`** (`EGS_GET_SERVER_SET_DATA_ACK`) · direction **?** · PutInto `0x32A41C90` · GetFrom `0x32A41D50`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_ServerSetList  VECTOR<KServerSetData>  ; i32 count, then count × element, in order
    KServerSetData
        INT      serverSetID
        WSTRING  serverSetName
        CHAR     userCountLevel
```

#### `KEGS_GUILD_MEMBER_INFO_NOT`
event **`0x286`** (`EGS_GUILD_MEMBER_INFO_NOT`) · direction **?** · PutInto `0x32A4FD80` · GetFrom `0x32A4FD90`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
m_kMemberInfo: KGuildMemberInfo
    INT64    m_iGSUID
    INT64    m_iUnitUID
    WSTRING  m_wstrNickName
    CHAR     m_cUnitClass
    UCHAR    m_ucLevel
    UCHAR    m_ucMemberShipGrade
    INT      m_iChannelID
    INT      m_iMapID
    CHAR     m_cPosition
    INT64    m_tLogInTime
    INT64    m_tLogOutTime
    WSTRING  m_wstrMessage
```

#### `KEGS_JOIN_PARTY_INVITE_DENY_NOT`
event **id not resolved** · direction **?**

_The catalog indexes no `SerializeHelper` VA for this packet; the wire layout below is inferred from the struct definition in `x2.exe.h` (field order = wire order, §5) — see the note below for where the payload is actually read or written, if anywhere:_
```text
INT      m_iOK
INT64    m_iUnitUID
```

> **Note:** Dead entry: the name occurs nowhere in `data/x2.exe.c` and there is no SERVER_EVENT_ID for it — only the `x2.exe.h` struct declaration exists. No serializer, handler or sender was compiled in, so the layout below cannot be confirmed against the binary.

#### `KEGS_KNM_INVITE_NOT`
event **`0x176`** (`EGS_KNM_INVITE_NOT`) · direction **?** · PutInto `0x32A4AB80`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
WSTRING  m_wstrNickName
m_kUnitInfo: KNMUnitInfo
    INT64    m_iUnitUID
    INT      m_iState
    INT      m_iDungeonID
    INT64    m_iRoomUID
```

#### `KEGS_KNM_REQUEST_NEW_FRIEND_INFO_ACK`
event **`0x173`** (`EGS_KNM_REQUEST_NEW_FRIEND_INFO_ACK`) · direction **?** · PutInto `0x32A497C0` · GetFrom `0x32A49800`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
UINT     m_uiKNMSerialNum
WSTRING  m_wstrUnitNickName
```

#### `KEGS_KNM_REQUEST_NEW_FRIEND_INFO_REQ`
event **`0x172`** (`EGS_KNM_REQUEST_NEW_FRIEND_INFO_REQ`) · direction **?** · PutInto `0x32A49760`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT64    m_iUnitUID
```

#### `KEGS_KNM_TOGETHER_ACK`
event **`0x179`** (`EGS_KNM_TOGETHER_ACK`) · direction **?** · PutInto `0x32A4ABE0` · GetFrom `0x32A4AC10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_kUnitInfo: KNMUnitInfo
    INT64    m_iUnitUID
    INT      m_iState
    INT      m_iDungeonID
    INT64    m_iRoomUID
```

#### `KEGS_KOM_FILE_CHECK_LOG_ACK`
event **`0x47C`** (`EGS_KOM_FILE_CHECK_LOG_ACK`) · direction **?** · PutInto `0x32A58B10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
INT      m_iOK
```

#### `KEGS_KOM_FILE_CHECK_LOG_REQ`
event **`0x47B`** (`EGS_KOM_FILE_CHECK_LOG_REQ`) · direction **?** · PutInto `0x32A58AF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
```

#### `KEGS_NPC_UNIT_DIE_ACK`
event **`0xB5`** (`EGS_NPC_UNIT_DIE_ACK`) · direction **?** · PutInto `0x32A458C0` · GetFrom `0x32A458D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
```

#### `KEGS_PARTY_CHANGE_READY_NOT`
event **`0x14A`** (`EGS_PARTY_CHANGE_READY_NOT`) · direction **?** · PutInto `0x32A48FB0` · GetFrom `0x32A48FF0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_UnitUID
BOOL     m_bReady
```

#### `KEGS_PARTY_CHANGE_READY_REQ`
event **`0x148`** (`EGS_PARTY_CHANGE_READY_REQ`) · direction **?** · PutInto `0x32A48F80` · GetFrom `0x32A48FA0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bReady
```

#### `KEGS_PVP_KILL_DIE_INFO_NOT`
event **id not resolved** · direction **?** · PutInto `0x32A4F630` · GetFrom `0x32A4F670`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bShowKillCount
INT      m_iKillCount
INT      m_iDieCount
```

> **Note:** No SERVER_EVENT_ID match found for this struct (send site may use a variable event id).

#### `KEGS_QUICK_JOIN_ACK`
event **`0x66`** (`EGS_QUICK_JOIN_ACK`) · direction **?** · PutInto `0x32A42DB0` · GetFrom `0x32A42E10`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_RECOMMEND_USER_INFO_NOT`
event **`0x2D5`** (`EGS_RECOMMEND_USER_INFO_NOT`) · direction **?** · PutInto `0x32A51490` · GetFrom `0x32A514E0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRecommendUnitUID
CHAR     m_cType
INT      m_iData
```

#### `KEGS_REFRESH_ROOM_ACK`
event **`0xE4`** (`EGS_REFRESH_ROOM_ACK`) · direction **?** · PutInto `0x32A46780` · GetFrom `0x32A467E0`

_The serializer body writes some members through manual loops / inlined nested structs (extraction artifacts); layout below is the struct definition from `x2.exe.h`, field order = wire order. Member cross-check: 100% of serializer member names occur in this layout._
```text
INT      m_iOK
m_RoomInfo: KRoomInfo
    CHAR     m_RoomType
    UINT     m_uiRoomListID
    WSTRING  m_RoomName
    CHAR     m_RoomState
    BOOL     m_bPublic
    BOOL     m_bTeamBalance
    WSTRING  m_wstrPassword
    CHAR     m_MaxSlot
    CHAR     m_JoinSlot
    WSTRING  m_wstrUDPRelayIP
    USHORT   m_usUDPRelayPort
    BOOL     m_bStartedByAutoParty
    CHAR     m_PVPGameType
    BOOL     m_bIsItemMode
    INT      m_iPVPChannelClass
    CHAR     m_WinKillNum
    BOOL     m_bCanIntrude
    FLOAT    m_fPlayTime
    CHAR     m_DifficultyLevel
    INT      m_iDungeonID
    CHAR     m_cGetItemType
    CHAR     m_cDungeonMode
    INT      m_iBattleFieldID
    m_mapAllPlayersSelectedMap  MAP<SHORT,INT>  ; i32 count, then count × (key, value), ascending key order
        key:
            SHORT
        value:
            INT
    BOOL     m_bDefenceDungeonOpen
m_vecSlot  VECTOR<KRoomSlotInfo>  ; i32 count, then count × element, in order
    KRoomSlotInfo
        CHAR     m_Index
        CHAR     m_SlotState
        BOOL     m_bHost
        BOOL     m_bReady
        BOOL     m_bPitIn
        BOOL     m_bTrade
        INT      m_TeamNum
        m_kRoomUserInfo: KRoomUserInfo
            INT64    m_iGSUID
            INT64    m_iOwnerUserUID
            SHORT    m_sServerGroupID
            CHAR     m_cAuthLevel
            BOOL     m_bMale
            UCHAR    m_ucAge
            INT64    m_nUnitUID
            UINT     m_uiKNMSerialNum
            CHAR     m_cUnitClass
            WSTRING  m_wstrNickName
            INT      m_iNumResurrectionStone
            WSTRING  m_wstrIP
            USHORT   m_usPort
            WSTRING  m_wstrInternalIP
            USHORT   m_usInternalPort
            INT64    m_iPartyUID
            m_vecGamePlayStatus  VECTOR<KGamePlayStatus>  ; i32 count, then count × element, in order
                KGamePlayStatus
                    INT      m_iMaxHP
                    INT      m_iCurHP
                    INT      m_iMaxMP
                    INT      m_iCurMP
                    INT      m_iCurHyperGage
                    CHAR     m_cCurHyperCount
                    CHAR     m_cCharAbilType
                    INT      m_iCharAbilCount
                    m_mapSkillCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapQuickSlotCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
                    m_mapPetMP  SET<INT>    ; i32 count, then count × element (ascending key order)
                        INT
                    m_mapRidingPetCoolTime  MAP<INT,INT>  ; i32 count, then count × (key, value), ascending key order
                        key:
                            INT
                        value:
                            INT
            m_vecBuffInfo  VECTOR<KBuffInfo>  ; i32 count, then count × element, in order
                KBuffInfo
                    m_kFactorInfo: KBuffFactor
                        m_vecBuffBehaviorFactors  VECTOR<KBuffBehaviorFactor>  ; i32 count, then count × element, in order
                            KBuffBehaviorFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_vecBuffFinalizerFactors  VECTOR<KBuffFinalizerFactor>  ; i32 count, then count × element, in order
                            KBuffFinalizerFactor
                                UINT     m_uiType
                                m_vecValues  VECTOR<FLOAT>  ; i32 count, then count × element, in order
                                    FLOAT
                        m_BuffIdentity: KBuffIdentity
                            INT      m_eBuffTempletID
                            UINT     m_uiUniqueNum
                        FLOAT    m_fAccumulationMultiplier
                        UCHAR    m_ucAccumulationCountNow
                        BOOL     m_bIsMesGameUnitNpc
                        INT      m_iFactorID
                    INT64    m_iBuffStartTime
                    INT64    m_iBuffEndTime
            UCHAR    m_ucLevel
            m_kGameStat: KStat
                INT      m_iBaseHP
                INT      m_iAtkPhysic
                INT      m_iAtkMagic
                INT      m_iDefPhysic
                INT      m_iDefMagic
            m_mapEquippedItem  MAP<INT,KInventoryItemInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KInventoryItemInfo
                        INT64    m_iItemUID
                        CHAR     m_cSlotCategory
                        SHORT    m_sSlotID
                        m_kItemInfo: KItemInfo
                            INT      m_iItemID
                            CHAR     m_cUsageType
                            INT      m_iQuantity
                            SHORT    m_sEndurance
                            UCHAR    m_ucSealData
                            CHAR     m_cEnchantLevel
                            m_kAttribEnchantInfo: KItemAttributeEnchantInfo
                                CHAR     m_cAttribEnchant0
                                CHAR     m_cAttribEnchant1
                                CHAR     m_cAttribEnchant2
                            m_vecItemSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            m_vecRandomSocket  VECTOR<INT>  ; i32 count, then count × element, in order
                                INT
                            CHAR     m_cItemState
                            SHORT    m_sPeriod
                            WSTRING  m_wstrExpirationDate
                            UCHAR    m_byteExpandedSocketNum
            m_UnitSkillData: KUnitSkillData
                m_aEquippedSkill: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                m_aEquippedSkillSlotB: KSkillData  ; 4 consecutive elements, no count prefix
                    SHORT    m_iSkillID
                    UCHAR    m_cSkillLevel
                WSTRING  m_wstrSkillSlotBEndDate
                CHAR     m_cSkillSlotBExpirationState
                m_vecPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecGuildPassiveSkill  VECTOR<KSkillData>  ; i32 count, then count × element, in order
                    KSkillData
                        SHORT    m_iSkillID
                        UCHAR    m_cSkillLevel
                m_vecSkillNote  VECTOR<INT>  ; i32 count, then count × element, in order
                    INT
                UCHAR    m_nActiveSkillPagesNumber
                UCHAR    m_nTheNumberOfSkillPagesAvailable
            BOOL     m_bIsPvpNpc
            INT      m_iOfficialMatchCnt
            INT      m_iRating
            INT      m_iMaxRating
            BOOL     m_bIsWinBeforeMatch
            CHAR     m_cRank
            CHAR     m_cRankForServer
            FLOAT    m_fKFactor
            BOOL     m_bIsRedistributionUser
            BOOL     m_bIsGameBang
            INT      m_iPcBangType
            BOOL     m_bIsObserver
            m_mapBonusRate  MAP<CHAR,FLOAT>  ; i32 count, then count × (key, value), ascending key order
                key:
                    CHAR
                value:
                    FLOAT
            BOOL     m_bIsRingofpvprebirth
            BOOL     m_bIsGuestUser
            m_mapOngoingQuest  MAP<INT,KSubQuestInfo>  ; i32 count, then count × (key, value), ascending key order
                key:
                    INT
                value:
                    KSubQuestInfo
                        m_mapSubQuestInfo  MAP<INT,KSubQuestData>  ; i32 count, then count × (key, value), ascending key order
                            key:
                                INT
                            value:
                                KSubQuestData
                                    INT      m_iInInventoryItemCount
                                    BOOL     m_bSussece
            INT      m_iTitleID
            INT      m_iGuildUID
            WSTRING  m_wstrGuildName
            UCHAR    m_ucMemberShipGrade
            m_vecPet  VECTOR<KPetInfo>  ; i32 count, then count × element, in order
                KPetInfo
                    INT64    m_iPetUID
                    INT      m_iPetID
                    WSTRING  m_wstrPetName
                    CHAR     m_cEvolutionStep
                    SHORT    m_sSatiety
                    INT      m_iIntimacy
                    SHORT    m_sExtroversion
                    SHORT    m_sEmotion
                    BOOL     m_bAutoFeed
                    WSTRING  m_wstrLastFeedDate
                    WSTRING  m_wstrLastSummonDate
                    WSTRING  m_wstrRegDate
                    BOOL     m_bAutoLooting
                    BOOL     m_bFreeAutoLooting
                    WSTRING  m_wstrDestroyDate
            m_setQuestInfo  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bUseItem
            BOOL     m_bComeBackUser
            BOOL     m_bHenirReward
            m_setUseSkillBuffInPlay  SET<INT>  ; i32 count, then count × element (ascending key order)
                INT
            BOOL     m_bEnterCashShop
            INT64    m_iRidingPetUID
            USHORT   m_usRidingPetID
            CHAR     m_cWeddingStatus
            INT64    m_iLoverUnitUID
            INT      m_iEventQuestClearCount
            INT      m_iExchangeCount
```

#### `KEGS_RELEASE_PET_ACK`
event **`0x4F8`** (`EGS_RELEASE_PET_ACK`) · direction **?** · PutInto `0x32A5A510` · GetFrom `0x32A5A550`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iOK
INT64    m_iPetUID
```

#### `KEGS_RELEASE_PET_REQ`
event **id not resolved** · direction **?** · PutInto `0x32A5A4E0` · GetFrom `0x32A5A500`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iPetUID
```

> **Note:** No SERVER_EVENT_ID match found for this struct (send site may use a variable event id).

#### `KEGS_REWARD_TO_RECOMMEND_USER_NOT`
event **`0x1D6`** (`EGS_REWARD_TO_RECOMMEND_USER_NOT`) · direction **?** · PutInto `0x32A4C0D0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
CHAR     m_cLevel
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
```

#### `KEGS_REWARD_TO_TUTORIAL_USER_NOT`
event **`0x1D7`** (`EGS_REWARD_TO_TUTORIAL_USER_NOT`) · direction **?** · PutInto `0x32A4C160`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
WSTRING  ?  ; (const struct std::basic_string<wchar_t, struct std::cha  (resolved)
CHAR     m_cLevel
MAP<INT,INT>            ; i32 count, then count × (key, value), ascending key order
    key:
        INT
    value:
        INT
BOOL     m_bGraduation
```

#### `KEGS_UNSUMMON_RIDING_PET_NOT`
event **`0x42D`** (`EGS_UNSUMMON_RIDING_PET_NOT`) · direction **?** · PutInto `0x32A57E10` · GetFrom `0x32A57E30`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
```

#### `KEGS_UPDATE_FRIEND_INFO_ACK`
event **`0x246`** (`EGS_UPDATE_FRIEND_INFO_ACK`) · direction **?** · PutInto `0x32A4E940` · GetFrom `0x32A4E990`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iOK
WSTRING  m_wstrFriendNickName
INT64    m_iFriendUnitUID  (resolved)
INT      m_iChannelID
```

#### `KEGS_UPDATE_FRIEND_INFO_REQ`
event **`0x245`** (`EGS_UPDATE_FRIEND_INFO_REQ`) · direction **?** · PutInto `0x32A4E8E0` · GetFrom `0x32A4E910`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bDelete
WSTRING  m_wstrFriendNickName
```

#### `KEGS_UPDATE_MOVE_TO_PARTY_MEMBER_INFO_NOT`
event **`0x37E`** (`EGS_UPDATE_MOVE_TO_PARTY_MEMBER_INFO_NOT`) · direction **?** · PutInto `0x32A54C70` · GetFrom `0x32A54C90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
BOOL     m_bIsOn
```

#### `KEGS_UPDATE_RIDING_PET_NOT`
event **`0x433`** (`EGS_UPDATE_RIDING_PET_NOT`) · direction **?** · PutInto `0x32A57FF0` · GetFrom `0x32A58030`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iRidingPetUID
FLOAT    m_fStamina  (resolved)
```

#### `KEGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_REQ`
event **`0x3F1`** (`EGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_REQ`) · direction **?** · PutInto `0x32A56190` · GetFrom `0x32A561B0`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
SHORT    m_sSlotID
```

#### `KEGS_USE_SKILL_BUFF_IN_PLAY_BROAD_NOT`
event **`0x38F`** (`EGS_USE_SKILL_BUFF_IN_PLAY_BROAD_NOT`) · direction **?** · PutInto `0x32A54E40` · GetFrom `0x32A54E90`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT64    m_iUnitUID
INT      m_iSkillID
BOOL     m_bOn
```

#### `KEGS_USE_SKILL_BUFF_IN_PLAY_NOT`
event **`0x38E`** (`EGS_USE_SKILL_BUFF_IN_PLAY_NOT`) · direction **?** · PutInto `0x32A54DE0` · GetFrom `0x32A54E10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
INT      m_iSkillID
BOOL     m_bOn
```

#### `KEGS_WEDDING_ITEM_INFO_REQ`
event **`0x404`** (`EGS_WEDDING_ITEM_INFO_REQ`) · direction **?** · PutInto `0x32A56B00` · GetFrom `0x32A56B10`

Payload (inside `KEvent.m_kbuff`, after the envelope — §4):
```text
VECTOR<INT64>           ; i32 count, then count × element, in order
    INT64
```

---

## 7. Caveats and known gaps

1. **Direction `?` (54 packets).** No send or receive call-site evidence exists for these. Most are named in `data/x2.exe.c` only inside their own `SerializeHelper` definitions — the client compiles the serializer but never builds nor parses the packet, so they are server-side payloads kept in the binary for symmetry; one (`KEGS_ADD_ON_STAT_REQ`) is referenced only through its nested enum `KEGS_ADD_ON_STAT_REQ::ADD_ON_STAT` and log printers; and two — `KEGS_BUFF_SKILL_INFO_CONVEY_NOT`, `KEGS_JOIN_PARTY_INVITE_DENY_NOT` — are named nowhere at all, i.e. dead struct/enum entries (`DEAD_PACKETS` in `analysis/audit_wire_order.py`). Layouts are still fully documented from `x2.exe.h`. Direction is inferred from call sites alone (§6): a `SendPacket<KEGS_X …>(...)` invocation (the template argument may carry `const` or nest a container) or a `SerializeHelper::PutInto` on a declared packet local counts as C2S evidence; a `SerializeHelper::GetFrom` on a declared packet local counts as S2C evidence. A function that *is* the packet serializer body is never counted as evidence for it, so IDA type confusion at the call site (`(std::set<int> *)&kEvent`, `(KSerializer *)&g`, …) no longer hides the packet. The send side of this inference is complete: every non-template `SendPacket(` reference in `data/x2.exe.c` is either the `KSession::SendPacket(KSession*, KEvent*)` definition, one of the 302 call sites inside its `SendPacket<T>` instantiation bodies, or one of the three session-level control sends (`OnAcceptConnection`, `SendID`, `Tick` — the handshake and heartbeat of §3.7), so there is no hand-rolled path by which this client could send a `KEGS_*` payload without a typed `SendPacket<KEGS_X>` instantiation; a missing instantiation is therefore conclusive evidence that the client never sends the packet. 14 packets are marked `BOTH` — the client both builds and parses them (internal relay, GM tooling, or a shared request/notify struct).
2. **14 packets without a `SerializeHelper::PutInto` body** (map/set/string-heavy; written inline via `KSerializer::Put<container>` or raw member writes): `KEGS_BOSS_FIELD_LOG_NOT`, `KEGS_BUFF_SKILL_INFO_CONVEY_NOT`, `KEGS_CHANGE_RANDOM_QUEST_NOT`, `KEGS_CUBE_IN_ITEM_MAPPING_NOT`, `KEGS_ENTRY_POINT_GET_CHANNEL_LIST_ACK`, `KEGS_EXPAND_BANK_SLOT_NOT`, `KEGS_FRIEND_POSITION_UPDATE_NOT`, `KEGS_GET_MY_BANK_INFO_ACK`, `KEGS_GET_WISH_LIST_ACK`, `KEGS_JOIN_PARTY_INVITE_DENY_NOT`, `KEGS_PVP_NPC_UNIT_INFO_TO_SERVER_REQ`, `KEGS_UPDATE_AUTO_PARTY_BONUS_INFO_NOT`, `KEGS_UPDATE_CODE_EVENT_NOT`, `KEGS_UPDATE_DUNGEON_STATUS_NOT`. Layouts are documented from `x2.exe.h` where available; per-packet notes give the container shape. `KEGS_BOSS_FIELD_LOG_NOT` is written by `SerializeHelper::PutInto` @`0x32A40440` as two consecutive `KSerializer::Put<std::map<__int64,__int64>>` calls (verified at its send site @`0x32E50F00`).
3. **67 packets without a located `GetFrom` body** — the send-side layout is authoritative; the receive path deserializes identically (the serializer is symmetric). Names include the GM `KEGS_ADMIN_*_REQ` family and several `*_NOT` packets.
4. **3 packets without a resolved event id:** `KEGS_JOIN_PARTY_INVITE_DENY_NOT`, `KEGS_PVP_KILL_DIE_INFO_NOT`, `KEGS_RELEASE_PET_REQ` — no `SERVER_EVENT_ID` enumerator maps to their struct name; their send sites likely pass a variable event id.
5. **Field typing.** 229 packets whose serializer bodies write members through manual loops or inlined nested structs are rendered from their `x2.exe.h` struct layout instead (member cross-check noted per packet). In the extractor-clean payloads every field slot resolves to a known wire type after expression/member-based re-typing (e.g. `LODWORD(...)` → FLOAT, `basic_string<wchar_t>` → WSTRING, member-name index). Fields that could not be tied to a declaration remain positional and ordered, so a byte-level parser can still walk them given the struct layouts.
6. **Parser coverage.** The stage-1 struct parser missed 8 definitions written with a `const struct` prefix (`KRoomSlotInfo`, `KBuffFactor`, `KRoomInfo`, `KStat`, `KState`, `KEGS_LEAVE_BATTLE_FIELD_NOT`, `KTETFormatTextureUV`, `KXETFormatAniData`). `render_spec.py` re-parses them from `x2.exe.h` at render time, so element expansion works in §6; `KEGS_LEAVE_BATTLE_FIELD_NOT` is therefore **not** one of the 772 catalog entries (its layout: `KRoomSlotInfo m_JoinSlot; gap199[16]; int m_StartPosIndex;`).
7. **IDA artifacts.** Some decompiled functions are mislabeled or merged (e.g. calls into `0x33363xxx` appear under `CxImageJPG::CxExifInfo`); several `KncSecurity` parameter types are wrong (e.g. `KSADatabase::GetSA` typed with a `_Tree_node<pair<u16,LanguageInfo>*>`). Offsets and usage were trusted over type names throughout. Opcode-level spot checks were done against `objdump -D -b binary -m i386` output (`file_offset = VA − 0x32830C00`).
8. **No dynamic verification.** Everything here is static. The crypto constants (default SA keys, IV alphabet, padding scheme, ICV length) were double-checked at the decompilation and (for the serializer primitives) disassembly level, but no live capture was available to confirm.
9. **Strings.** `STRING`/`WSTRING` lengths are byte counts; `WSTRING` is UTF-16LE with the byte length transmitted (odd byte lengths are rejected by the reader).
10. **Serializer order is authoritative, and it deviates from declaration order in 4 packets.** The wire layout follows the `SerializeHelper::PutInto`/`GetFrom` bodies, which normally visit every declared member once in `x2.exe.h` declaration order — but four packets were verified (line-by-line against the decompiled bodies) to deviate: `KEGS_RECEIVE_LETTER_NOT` (PutInto `0x32A4C710` writes `m_cScriptType` before `m_wstrLetterTitle`), `KEGS_RELATIONSHIP_INFO_ACK` (Put `0x32A565F0` / Get `0x32A56740` write `m_cMyPosition` before `m_wstrMyChannelName`), `KEGS_RESET_SKILL_ACK` (Put `0x32A4D2A0` / Get `0x32A4D310` write `m_iActiveSkillPageNumber` second, not last), and `KEGS_REPAIR_ITEM_REQ` (Put `0x32A49E80` / Get `0x32A49E90` serialize only `m_vecItemUID` — the declared `m_iItemUID` never reaches the wire). §6 renders these four in serializer-body order with per-packet deviation notes; the remaining 768 were cross-checked programmatically (`analysis/protocol_ref.py --self-test`, T11: 533 payload-compatible / 0 conflicting / 239 artifact-skipped) and follow declaration order. A whole-binary body audit (`analysis/audit_wire_order.py`, also self-test T12) then verified the first-occurrence member order of every located `PutInto`/`GetFrom` body against its declared layout — handling IDA's first-member whole-object casts and offset-0 folding: **753 exact matches, the 4 deviations re-confirmed, 1 reviewed false positive** (`KEGS_SELECT_UNIT_1_NOT`: IDA type confusion hides 8 members behind offset-anchored casts of the wrong neighbours; both bodies were verified member-by-member — all 18 are serialized in declaration order), 1 GetFrom-only packet, 11 packets the catalog never indexed a serializer VA for but which are proven present through their handler/sender call sites (`HANDLER_EVIDENCE`), and 2 dead struct/enum entries with no serializer at all (`DEAD_PACKETS`). Zero unexplained discrepancies.
11. **Function and handler names do not identify the payload type.** Every packet attribution here — direction included — is inferred from the *type at the serializer call site*, never from a function name. Five verified counterexamples show a client event handler whose name implies one packet while its `SerializeHelper::GetFrom` call target is another (call targets resolved from the disassembly, `file_offset = VA − 0x32830C00`):

| handler name in `x2.exe.c` | handler VA | `GetFrom` target VA | payload actually read |
|---|---|---|---|
| `CX2PetManager::Handler_EGS_CHANGE_PET_NAME_ACK` | `0x32B4B900` | `0x32A51DF0` | `KEGS_CREATE_PET_ACK` |
| `CX2PartyManager::Handler_EGS_DEFENCE_DUNGEON_GAME_START_NOT` | `0x32B9A740` | `0x32A49170` | `KEGS_PARTY_GAME_START_NOT` |
| `CX2StatePvPLobby::Handler_EGS_QUICK_JOIN_ACK` | `0x32EF5620` | `0x32A42FA0` | `KEGS_JOIN_ROOM_ACK` |
| `CX2RidingPetManager::Handler_EGS_UNSUMMON_RIDING_PET_NOT` | `0x32C74230` | `0x32A57D00` | `KEGS_SUMMON_RIDING_PET_NOT` |
| `CX2Game::Handler_EGS_NPC_UNIT_DIE_ACK` | `0x32B5E6C0` | `0x32A32DB0` | `KPacketOK` |

The four non-`KPacketOK` payloads are already catalogued as S2C on type-based evidence, while the four packets their handler names suggest correctly stay `?` — nothing in this binary builds or parses them. `KPacketOK` and `KEGS_NPC_UNIT_DIE_ACK` do happen to share an identical layout (`int m_iOK`), so `CX2Game::Handler_EGS_NPC_UNIT_DIE_ACK` — registered in four vtables — reads one int for event `EGS_NPC_UNIT_DIE_ACK`; its label is still left `?` rather than inferred from a name that the rows above show to be unreliable.

An independent channel confirms this. The client's event dispatchers (Appendix D) are keyed by event id, so they say what each *event* carries without regard to names: four of the five rows above are events the client does dispatch, and at every one of those dispatch sites the payload read is the *other* struct — `EGS_QUICK_JOIN_ACK` reads `KEGS_JOIN_ROOM_ACK`, `EGS_CHANGE_PET_NAME_ACK` reads `KEGS_CREATE_PET_ACK`, `EGS_DEFENCE_DUNGEON_GAME_START_NOT` reads `KEGS_PARTY_GAME_START_NOT`, `EGS_UNSUMMON_RIDING_PET_NOT` reads `KEGS_SUMMON_RIDING_PET_NOT` (Appendix D.6). Each of those four structs still has a `SerializeHelper::GetFrom` that no call site reaches, which is exactly why §6 leaves the event name's own struct `?`: the event is received, the struct is unused.

## Appendix A — full SERVER_EVENT_ID table

`enum SERVER_EVENT_ID : __int32` at `x2.exe.h:42967` — 1305 enumerators, `0x14`–`0x52C` contiguous. Ids `0x0` (heartbeat) and `0x1` (SA handshake) are reserved by the security layer and do not appear in the enum. Prefixes: `EGS_` (game), `ECH_` (chat), `ENX_` (nx/cash), `ELG_` (lg); suffixes `_REQ` (client→server request), `_ACK` (response), `_NOT` (notification). `KEGS_ADMIN_*` = GM commands.

| id | name | id | name | id | name |
|---|---|---|---|---|---|
| `0x14` EVENT_X2_STARTUP | `0x1C7` EGS_LEAVE_PERSONAL_SHOP_ACK | `0x37A` EGS_BATTLE_FIELD_EVENT_MESSAGE_NOT |
| `0x15` EGS_GOOD_JOB_1_REQ | `0x1C8` EGS_UPDATE_SQUARE_PERSONAL_SHOP_INFO_NOT | `0x37B` EGS_UPDATE_BATTLE_FIELD_USER_POS_NOT |
| `0x16` EGS_GOOD_JOB_2_REQ | `0x1C9` EGS_ADMIN_CHANGE_UNIT_CLASS_REQ | `0x37C` EGS_QUICK_START_DUNGEON_GAME_REQ |
| `0x17` EGS_GOOD_JOB_3_REQ | `0x1CA` EGS_ADMIN_CHANGE_UNIT_CLASS_ACK | `0x37D` EGS_QUICK_START_DUNGEON_GAME_ACK |
| `0x18` EGS_GOOD_JOB_4_REQ | `0x1CB` EGS_CHANGE_TRADE_NOT | `0x37E` EGS_UPDATE_MOVE_TO_PARTY_MEMBER_INFO_NOT |
| `0x19` EGS_GOOD_JOB_5_REQ | `0x1CC` EGS_RESOLVE_ITEM_REQ | `0x37F` EGS_AUTO_PARTY_DUNGEON_GAME_REQ |
| `0x1A` EGS_CONNECT_REQ | `0x1CD` EGS_RESOLVE_ITEM_ACK | `0x380` EGS_AUTO_PARTY_DUNGEON_GAME_ACK |
| `0x1B` EGS_CONNECT_ACK | `0x1CE` EGS_ENCHANT_ITEM_REQ | `0x381` EGS_REG_AUTO_PARTY_WAIT_LIST_SUCCESS_NOT |
| `0x1C` EGS_NEW_USER_JOIN_REQ | `0x1CF` EGS_ENCHANT_ITEM_ACK | `0x382` EGS_CANCEL_AUTO_PARTY_MAKING_REQ |
| `0x1D` EGS_NEW_USER_JOIN_ACK | `0x1D0` EGS_SOCKET_ITEM_REQ | `0x383` EGS_CANCEL_AUTO_PARTY_MAKING_ACK |
| `0x1E` EGS_VERIFY_ACCOUNT_REQ | `0x1D1` EGS_SOCKET_ITEM_ACK | `0x384` EGS_UNREG_AUTO_PARTY_WAIT_LIST_NOT |
| `0x1F` EGS_VERIFY_ACCOUNT_ACK | `0x1D2` EGS_ITEM_EXPIRATION_NOT | `0x385` EGS_AUTO_PARTY_MAKING_SUCCESS_NOT |
| `0x20` EGS_SEND_STATISTICS_LOCLOG_REQ | `0x1D3` EGS_RECOMMEND_USER_REQ | `0x386` EGS_AUTO_PARTY_MAKING_SUCCESS_REPLY_NOT |
| `0x21` EGS_SEND_STATISTICS_DBLOG_REQ | `0x1D4` EGS_RECOMMEND_USER_ACK | `0x387` EGS_AUTO_PARTY_CLOSE_NOT |
| `0x22` EGS_MY_UNIT_AND_INVENTORY_INFO_LIST_REQ | `0x1D5` EGS_RECOMMEND_USER_RESULT_NOT | `0x388` EGS_REGROUP_PARTY_NOT |
| `0x23` EGS_MY_UNIT_AND_INVENTORY_INFO_LIST_ACK | `0x1D6` EGS_REWARD_TO_RECOMMEND_USER_NOT | `0x389` EGS_REQUEST_GET_AUTO_PARTY_BONUS_INFO_NOT |
| `0x24` EGS_CREATE_UNIT_REQ | `0x1D7` EGS_REWARD_TO_TUTORIAL_USER_NOT | `0x38A` EGS_UPDATE_AUTO_PARTY_BONUS_INFO_NOT |
| `0x25` EGS_CREATE_UNIT_ACK | `0x1D8` EGS_GET_POST_LETTER_LIST_REQ | `0x38B` EGS_UPDATE_PLAY_STATUS_NOT |
| `0x26` EGS_DELETE_UNIT_REQ | `0x1D9` EGS_GET_POST_LETTER_LIST_ACK | `0x38C` EGS_UPDATE_PARTY_MEMBER_STATUS_NOT |
| `0x27` EGS_DELETE_UNIT_ACK | `0x1DA` EGS_NEW_POST_LETTER_INFO_NOT | `0x38D` EGS_GAME_START_TIME_COUNT_NOT |
| `0x28` EGS_SELECT_UNIT_REQ | `0x1DB` EGS_SEND_LETTER_REQ | `0x38E` EGS_USE_SKILL_BUFF_IN_PLAY_NOT |
| `0x29` EGS_SELECT_UNIT_ACK | `0x1DC` EGS_SEND_LETTER_ACK | `0x38F` EGS_USE_SKILL_BUFF_IN_PLAY_BROAD_NOT |
| `0x2A` EGS_SELECT_UNIT_1_NOT | `0x1DD` EGS_RECEIVE_LETTER_NOT | `0x390` EGS_CRITERION_EVENT_NOT |
| `0x2B` EGS_SELECT_UNIT_2_NOT | `0x1DE` EGS_READ_LETTER_REQ | `0x391` EGS_SERVER_CHECK_HACK_USER_REQ |
| `0x2C` EGS_SELECT_UNIT_3_NOT | `0x1DF` EGS_READ_LETTER_ACK | `0x392` EGS_SERVER_CHECK_HACK_USER_ACK |
| `0x2D` EGS_SELECT_UNIT_4_NOT | `0x1E0` EGS_GET_ITEM_FROM_LETTER_REQ | `0x393` EGS_CHECK_HACK_USER_PACKET_REQUEST_NOT |
| `0x2E` EGS_SELECT_UNIT_5_NOT | `0x1E1` EGS_GET_ITEM_FROM_LETTER_ACK | `0x394` EGS_KEYBOARD_MAPPING_INFO_WRITE_REQ |
| `0x2F` EGS_GET_MY_INVENTORY_REQ | `0x1E2` EGS_DELETE_LETTER_REQ | `0x395` EGS_KEYBOARD_MAPPING_INFO_WRITE_ACK |
| `0x30` EGS_GET_MY_INVENTORY_ACK | `0x1E3` EGS_DELETE_LETTER_ACK | `0x396` EGS_KEYBOARD_MAPPING_INFO_NOT |
| `0x31` EGS_SELECT_UNIT_INVENTORY_INFO_NOT | `0x1E4` EGS_RENEWAL_LETTER_REQ | `0x397` EGS_CHAT_OPTION_INFO_WRITE_REQ |
| `0x32` EGS_STATE_CHANGE_SERVER_SELECT_REQ | `0x1E5` EGS_RENEWAL_LETTER_ACK | `0x398` EGS_CHAT_OPTION_INFO_WRITE_ACK |
| `0x33` EGS_STATE_CHANGE_SERVER_SELECT_ACK | `0x1E6` EGS_RESTORE_SPIRIT_NOT | `0x399` EGS_CHAT_OPTION_INFO_NOT |
| `0x34` EGS_GET_SERVER_SET_DATA_REQ | `0x1E7` EGS_CASH_PRODUCT_INFO_REQ | `0x39A` EGS_ADMIN_CASH_SKILL_POINT_DATE_CHANGE_REQ |
| `0x35` EGS_GET_SERVER_SET_DATA_ACK | `0x1E8` EGS_CASH_PRODUCT_INFO_ACK | `0x39B` EGS_ADMIN_CASH_SKILL_POINT_DATE_CHANGE_ACK |
| `0x36` EGS_SELECT_SERVER_SET_REQ | `0x1E9` EGS_BUY_CASH_ITEM_REQ | `0x39C` EGS_BEFORE_SHUT_DOWN_MESSAGE_NOT |
| `0x37` EGS_SELECT_SERVER_SET_ACK | `0x1EA` EGS_BUY_CASH_ITEM_ACK | `0x39D` EGS_UPDATE_EVENT_MONEY_NOT |
| `0x38` EGS_CHECK_CHANNEL_CHANGE_REQ | `0x1EB` EGS_PRESENT_CASH_ITEM_REQ | `0x39E` ECH_WAIT_QUEUE_MESSAGE_NOT |
| `0x39` EGS_CHECK_CHANNEL_CHANGE_ACK | `0x1EC` EGS_PRESENT_CASH_ITEM_ACK | `0x39F` EGS_UPDATE_BUFF_INFO_NOT |
| `0x3A` EGS_CONNECT_CHANNEL_CHANGE_REQ | `0x1ED` EGS_BUY_CASH_ITEM_AUTOMATIC_PAYMENT_REQ | `0x3A0` EGS_UPDATE_BUFF_INFO_IN_ROOM_NOT |
| `0x3B` EGS_CONNECT_CHANNEL_CHANGE_ACK | `0x1EE` EGS_BUY_CASH_ITEM_AUTOMATIC_PAYMENT_ACK | `0x3A1` EGS_UPDATE_USER_UNIT_BUFF_INFO_NOT |
| `0x3C` EGS_JOIN_FIELD_CHANNEL_CHANGE_REQ | `0x1EF` EGS_AUTO_PAYMENT_RESURRECTION_STONE_NOT | `0x3A2` EGS_UPDATE_USER_UNIT_BUFF_INFO_BROAD_NOT |
| `0x3D` EGS_JOIN_FIELD_CHANNEL_CHANGE_ACK | `0x1F0` EGS_DEL_TUTORIAL_REQ | `0x3A3` EGS_UPDATE_NPC_UNIT_BUFF_INFO_NOT |
| `0x3E` ECH_GET_CHANNEL_LIST_REQ | `0x1F1` EGS_DEL_TUTORIAL_ACK | `0x3A4` EGS_UPDATE_NPC_UNIT_BUFF_INFO_BROAD_NOT |
| `0x3F` ECH_GET_CHANNEL_LIST_ACK | `0x1F2` EGS_DEL_TUTORIAL_NOT | `0x3A5` EGS_ADMIN_CHEAT_GET_ALL_SKILL_REQ |
| `0x40` ECH_GET_CHANNEL_LIST_NOT | `0x1F3` EGS_TUTORIAL_UPDATE_UNIT_INFO_NOT | `0x3A6` EGS_ADMIN_CHEAT_GET_ALL_SKILL_ACK |
| `0x41` EGS_GET_CHANNEL_LIST_REQ | `0x1F4` EGS_REQUEST_TUTORIAL_REQ | `0x3A7` EGS_CHECK_THE_ARCHUANGEL_S_COIN_EVENT_LETTER_REQ |
| `0x42` EGS_GET_CHANNEL_LIST_ACK | `0x1F5` EGS_REQUEST_TUTORIAL_ACK | `0x3A8` EGS_CHECK_THE_ARCHUANGEL_S_COIN_EVENT_LETTER_ACK |
| `0x43` EGS_STATE_CHANGE_UNIT_SELECT_REQ | `0x1F6` EGS_REQUEST_TUTORIAL_NOT | `0x3A9` EGS_UDP_CHECK_KICK_USER_NOT |
| `0x44` EGS_STATE_CHANGE_UNIT_SELECT_ACK | `0x1F7` EGS_REQUEST_TUTORIAL_REPLY_NOT | `0x3AA` EGS_UDP_KICK_GAMEEDIT_NOT |
| `0x45` EGS_ENTER_EQUIP_SHOP_REQ | `0x1F8` EGS_TUTORIAL_STUDENT_LIST_REQ | `0x3AB` EGS_PVP_EVENT_INFO_NOT |
| `0x46` EGS_ENTER_EQUIP_SHOP_ACK | `0x1F9` EGS_TUTORIAL_STUDENT_LIST_ACK | `0x3AC` EGS_BINGO_EVENT_INFO_REQ |
| `0x47` EGS_ENTER_NPC_HOUSE_REQ | `0x1FA` EGS_CASH_PRODUCT_INFO_CHANGED_NOT | `0x3AD` EGS_BINGO_EVENT_INFO_ACK |
| `0x48` EGS_ENTER_NPC_HOUSE_ACK | `0x1FB` EGS_CURRENT_TIME_REQ | `0x3AE` EGS_BINGO_EVENT_LOTTERY_REQ |
| `0x49` EGS_OPEN_PVP_ROOM_LIST_REQ | `0x1FC` EGS_CURRENT_TIME_ACK | `0x3AF` EGS_BINGO_EVENT_LOTTERY_ACK |
| `0x4A` EGS_OPEN_PVP_ROOM_LIST_ACK | `0x1FD` EGS_GET_WISH_LIST_REQ | `0x3B0` EGS_BINGO_EVENT_MIX_REQ |
| `0x4B` EGS_CHANGE_PVP_ROOM_LIST_REQ | `0x1FE` EGS_GET_WISH_LIST_ACK | `0x3B1` EGS_BINGO_EVENT_MIX_ACK |
| `0x4C` EGS_CHANGE_PVP_ROOM_LIST_ACK | `0x1FF` EGS_MODIFY_WISH_LIST_REQ | `0x3B2` EGS_BINGO_EVENT_RESET_REQ |
| `0x4D` EGS_INVITE_PVP_ROOM_REQ | `0x200` EGS_MODIFY_WISH_LIST_ACK | `0x3B3` EGS_BINGO_EVENT_RESET_ACK |
| `0x4E` EGS_INVITE_PVP_ROOM_ACK | `0x201` EGS_GUEST_USER_LIMIT_LEVEL_NOT | `0x3B4` EGS_BINGO_EVENT_INIT_REQ |
| `0x4F` EGS_INVITE_PVP_ROOM_NOT | `0x202` EGS_AGREE_HACK_USER_REQ | `0x3B5` EGS_BINGO_EVENT_INIT_ACK |
| `0x50` EGS_ROOM_LIST_REQ | `0x203` EGS_AGREE_HACK_USER_ACK | `0x3B6` EGS_EARTH_QUAKE_NOT |
| `0x51` EGS_ROOM_LIST_ACK | `0x204` EGS_REPORT_HACK_USER_NOT | `0x3B7` EGS_VISIT_CASH_SHOP_NOT |
| `0x52` EGS_SQUARE_LIST_REQ | `0x205` EGS_GET_PURCHASED_PACKAGE_CASH_ITEM_REQ | `0x3B8` EGS_BATTLE_FIELD_DANGEROUS_VALUE_NOT |
| `0x53` EGS_SQUARE_LIST_ACK | `0x206` EGS_GET_PURCHASED_PACKAGE_CASH_ITEM_ACK | `0x3B9` EGS_UDP_KICK_STATE_CHANGE_FIELD_NOT |
| `0x54` EGS_PARTY_LIST_REQ | `0x207` EGS_STOP_DUNGEON_CONTINUE_TIME_REQ | `0x3BA` EGS_UDP_PING_SCORE_NOT |
| `0x55` EGS_PARTY_LIST_ACK | `0x208` EGS_STOP_DUNGEON_CONTINUE_TIME_ACK | `0x3BB` EGS_CHECK_PING_SCORE_CHANGE_HOST_NOT |
| `0x56` EGS_GOOD_JOB_6_REQ | `0x209` EGS_NEW_PRESENT_CASH_INVENTORY_NOT | `0x3BC` EGS_FORCE_RELAY_REQ |
| `0x57` EGS_GOOD_JOB_7_REQ | `0x20A` EGS_CHECK_PRESENT_CASH_INVENTORY_NOT | `0x3BD` EGS_FORCE_RELAY_NOT |
| `0x58` EGS_GOOD_JOB_8_REQ | `0x20B` EGS_PRESENT_MESSAGE_TO_RECEIVER_NOT | `0x3BE` EGS_AUTO_PARTY_WAIT_USER_COUNT_NOT |
| `0x59` EGS_GOOD_JOB_9_REQ | `0x20C` EGS_NPROTECT_HACKING_USER_NOT | `0x3BF` EGS_ADMIN_OBSERVER_MODE_REQ |
| `0x5A` EGS_GOOD_JOB_10_REQ | `0x20D` EGS_NEW_RECORD_RANKING_SUCCESS_NOT | `0x3C0` EGS_ADMIN_OBSERVER_MODE_ACK |
| `0x5B` EGS_CREATE_ROOM_REQ | `0x20E` EGS_GET_RANKING_INFO_REQ | `0x3C1` EGS_ADMIN_HERO_PVP_USER_LIST_REQ |
| `0x5C` EGS_CREATE_ROOM_ACK | `0x20F` EGS_GET_RANKING_INFO_ACK | `0x3C2` EGS_ADMIN_HERO_PVP_USER_LIST_ACK |
| `0x5D` EGS_CREATE_TUTORIAL_ROOM_REQ | `0x210` EGS_ATTRIB_ENCHANT_ITEM_REQ | `0x3C3` EGS_ADMIN_NOTIFY_HERO_PVP_USER_REQ |
| `0x5E` EGS_CREATE_TUTORIAL_ROOM_ACK | `0x211` EGS_ATTRIB_ENCHANT_ITEM_ACK | `0x3C4` EGS_ADMIN_NOTIFY_HERO_PVP_USER_ACK |
| `0x5F` EGS_JOIN_ROOM_REQ | `0x212` EGS_IDENTIFY_ITEM_REQ | `0x3C5` EGS_ADMIN_NOTIFY_HERO_PVP_USER_NOT |
| `0x60` EGS_JOIN_ROOM_ACK | `0x213` EGS_IDENTIFY_ITEM_ACK | `0x3C6` EGS_BAD_ATTITUDE_USER_CHECK_INFO_NOT |
| `0x61` EGS_JOIN_ROOM_NOT | `0x214` EGS_GOOD_JOB_21_REQ | `0x3C7` EGS_BAD_ATTITUDE_USER_NOT |
| `0x62` EGS_JOIN_SQUARE_REQ | `0x215` EGS_GOOD_JOB_22_REQ | `0x3C8` EGS_FORCED_EXIT_VOTE_REQ |
| `0x63` EGS_JOIN_SQUARE_ACK | `0x216` EGS_GOOD_JOB_23_REQ | `0x3C9` EGS_FORCED_EXIT_VOTE_ACK |
| `0x64` EGS_JOIN_SQUARE_NOT | `0x217` EGS_GOOD_JOB_24_REQ | `0x3CA` EGS_BAD_ATTITUDE_USER_MSG_NOT |
| `0x65` EGS_QUICK_JOIN_REQ | `0x218` EGS_GOOD_JOB_25_REQ | `0x3CB` EGS_DEFENCE_DUNGEON_WAVE_ID_NOT |
| `0x66` EGS_QUICK_JOIN_ACK | `0x219` EGS_GET_POST_BLACK_LIST_REQ | `0x3CC` EGS_EXIST_FIRST_SELECT_UNIT_REWARD_NOT |
| `0x67` EGS_LEAVE_ROOM_REQ | `0x21A` EGS_GET_POST_BLACK_LIST_ACK | `0x3CD` EGS_SYNC_DUNGEON_TIMER_NOT |
| `0x68` EGS_LEAVE_ROOM_ACK | `0x21B` EGS_NEW_POST_BLACK_LIST_REQ | `0x3CE` EGS_SUPPORT_MATERIAL_EVENT_TIME_REQ |
| `0x69` EGS_LEAVE_ROOM_NOT | `0x21C` EGS_NEW_POST_BLACK_LIST_ACK | `0x3CF` EGS_SUPPORT_MATERIAL_EVENT_TIME_ACK |
| `0x6A` EGS_LEAVE_SQUARE_REQ | `0x21D` EGS_DEL_POST_BLACK_LIST_REQ | `0x3D0` EGS_CHECK_EXIST_MONSTER_UID_REQ |
| `0x6B` EGS_LEAVE_SQUARE_ACK | `0x21E` EGS_DEL_POST_BLACK_LIST_ACK | `0x3D1` EGS_CHECK_EXIST_MONSTER_UID_ACK |
| `0x6C` EGS_LEAVE_SQUARE_NOT | `0x21F` EGS_EQUIP_TITLE_REQ | `0x3D2` EGS_NPC_UNIT_CREATE_MIDDLE_BOSS_NOT |
| `0x6D` EGS_LEAVE_GAME_REQ | `0x220` EGS_EQUIP_TITLE_ACK | `0x3D3` EGS_ADMIN_BATTLE_FIELD_INCREASE_DANGER_REQ |
| `0x6E` EGS_LEAVE_GAME_ACK | `0x221` EGS_TITLE_EXPIRATION_NOT | `0x3D4` EGS_ADMIN_BATTLE_FIELD_INCREASE_DANGER_ACK |
| `0x6F` EGS_LEAVE_GAME_NOT | `0x222` EGS_NEW_MISSION_NOT | `0x3D5` EGS_SYNC_BATTLE_FIELD_DAMAGED_MAP_REQ |
| `0x70` EGS_BAN_USER_REQ | `0x223` EGS_UPDATE_MISSION_NOT | `0x3D6` EGS_SYNC_BATTLE_FIELD_DAMAGED_MAP_ACK |
| `0x71` EGS_BAN_USER_ACK | `0x224` EGS_REWARD_TITLE_NOT | `0x3D7` EGS_SYNC_BATTLE_FIELD_DAMAGED_MAP_NOT |
| `0x72` EGS_BAN_USER_NOT | `0x225` EGS_USE_ITEM_IN_INVENTORY_REQ | `0x3D8` EGS_BATTLE_FIELD_NPC_DAMAGED_MAP_REQ |
| `0x73` EGS_CHANGE_TEAM_REQ | `0x226` EGS_USE_ITEM_IN_INVENTORY_ACK | `0x3D9` EGS_BATTLE_FIELD_NPC_DAMAGED_MAP_ACK |
| `0x74` EGS_CHANGE_TEAM_ACK | `0x227` EGS_ADMIN_GET_TITLE_CHEAT_REQ | `0x3DA` EGS_LOCAL_RANKING_USER_INFO_READ_REQ |
| `0x75` EGS_CHANGE_TEAM_NOT | `0x228` EGS_ADMIN_GET_TITLE_CHEAT_ACK | `0x3DB` EGS_LOCAL_RANKING_USER_INFO_READ_ACK |
| `0x76` EGS_CHANGE_READY_REQ | `0x229` EGS_DUNGEON_REQUIRE_ITEM_MESSAGE_NOT | `0x3DC` EGS_LOCAL_RANKING_USER_INFO_WRITE_REQ |
| `0x77` EGS_CHANGE_READY_ACK | `0x22A` EGS_EXPAND_CHAR_SLOT_NOT | `0x3DD` EGS_LOCAL_RANKING_USER_INFO_WRITE_ACK |
| `0x78` EGS_CHANGE_READY_NOT | `0x22B` EGS_RESTORE_ITEM_REQ | `0x3DE` EGS_LOCAL_RANKING_INQUIRY_REQ |
| `0x79` EGS_CHANGE_PITIN_REQ | `0x22C` EGS_RESTORE_ITEM_ACK | `0x3DF` EGS_LOCAL_RANKING_INQUIRY_ACK |
| `0x7A` EGS_CHANGE_PITIN_ACK | `0x22D` EGS_ENCHANT_ATTACH_ITEM_REQ | `0x3E0` EGS_LOCAL_RANKING_RANK_UP_NOT |
| `0x7B` EGS_CHANGE_PITIN_NOT | `0x22E` EGS_ENCHANT_ATTACH_ITEM_ACK | `0x3E1` EGS_SYSTEM_INFO |
| `0x7C` EGS_CHANGE_MAP_REQ | `0x22F` EGS_ITEM_EXCHANGE_REQ | `0x3E2` EGS_TCP_PING |
| `0x7D` EGS_CHANGE_MAP_ACK | `0x230` EGS_ITEM_EXCHANGE_ACK | `0x3E3` EGS_KOG_GAME_PERFORMANCE_VILLAGE_LOG |
| `0x7E` EGS_CHANGE_MAP_NOT | `0x231` EGS_STATE_CHANGE_FIELD_REQ | `0x3E4` EGS_KOG_GAME_PERFORMANCE_FIELD_LOG |
| `0x7F` EGS_CHANGE_SLOT_OPEN_REQ | `0x232` EGS_STATE_CHANGE_FIELD_ACK | `0x3E5` EGS_KOG_GAME_PERFORMANCE_DUNGEON_LOG |
| `0x80` EGS_CHANGE_SLOT_OPEN_ACK | `0x233` EGS_FIELD_LOADING_COMPLETE_REQ | `0x3E6` EGS_KOG_GAME_PERFORMANCE_PVP_LOG |
| `0x81` EGS_CHANGE_SLOT_OPEN_NOT | `0x234` EGS_FIELD_LOADING_COMPLETE_ACK | `0x3E7` EGS_GET_ACTIVE_LAGCHECK_REQ |
| `0x82` EGS_CHANGE_PLAY_TIME_LIMIT_REQ | `0x235` EGS_LEAVE_FIELD_NOT | `0x3E8` EGS_GET_ACTIVE_LAGCHECK_ACK |
| `0x83` EGS_CHANGE_PLAY_TIME_LIMIT_ACK | `0x236` EGS_CHANGE_USER_LIST_IN_SECTOR_NOT | `0x3E9` EGS_ADMIN_HERO_PVP_USER_ADD_REQ |
| `0x84` EGS_CHANGE_PLAY_TIME_LIMIT_NOT | `0x237` EGS_FIELD_UNIT_SYNC_DATA_NOT | `0x3EA` EGS_ADMIN_HERO_PVP_USER_ADD_ACK |
| `0x85` EGS_CHANGE_WINNING_NUM_KILL_REQ | `0x238` ETR_REG_UID | `0x3EB` EGS_ADMIN_HERO_PVP_USER_REMOVE_REQ |
| `0x86` EGS_CHANGE_WINNING_NUM_KILL_ACK | `0x239` ETR_UNIT_DISCONNECT | `0x3EC` EGS_ADMIN_HERO_PVP_USER_REMOVE_ACK |
| `0x87` EGS_CHANGE_WINNING_NUM_KILL_NOT | `0x23A` EGS_FIELD_UNIT_SYNC_DATA_BROAD_NOT | `0x3ED` EGS_ADMIN_HERO_PVP_USER_CONNECTION_NOT |
| `0x88` EGS_CHAT_REQ | `0x23B` EGS_COMMUNITY_USER_LIST_REQ | `0x3EE` EGS_DECISION_ENTER_DEFENCE_DUNGEON_NOT |
| `0x89` EGS_CHAT_ACK | `0x23C` EGS_COMMUNITY_USER_LIST_ACK | `0x3EF` EGS_DEFENCE_DUNGEON_GAME_START_NOT |
| `0x8A` EGS_CHAT_NOT | `0x23D` EGS_OPTION_UPDATE_REQ | `0x3F0` EGS_CHANGE_GAME_STAT_INFO_IN_ROOM_NOT |
| `0x8B` EGS_CHANGE_MOTION_REQ | `0x23E` EGS_OPTION_UPDATE_ACK | `0x3F1` EGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_REQ |
| `0x8C` EGS_CHANGE_MOTION_ACK | `0x23F` EGS_DISCONNECT_FOR_SERVER_SELECT_REQ | `0x3F2` EGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_ACK |
| `0x8D` EGS_CHANGE_MOTION_NOT | `0x240` EGS_DISCONNECT_FOR_SERVER_SELECT_ACK | `0x3F3` EGS_USE_DEFENCE_DUNGEON_QUICK_SLOT_NOT |
| `0x8E` EGS_STATE_CHANGE_GAME_START_REQ | `0x241` EGS_DISCONNECT_FOR_CHANNEL_CHANGE_REQ | `0x3F4` EGS_UPDATE_INVENTORY_SLOT_INFO_NOT |
| `0x8F` EGS_STATE_CHANGE_GAME_START_ACK | `0x242` EGS_DISCONNECT_FOR_CHANNEL_CHANGE_ACK | `0x3F5` EGS_LOCAL_RANKING_WATCH_UNIT_REQ |
| `0x90` EGS_STATE_CHANGE_GAME_START_NOT | `0x243` ECH_DISCONNECT_REQ | `0x3F6` EGS_LOCAL_RANKING_WATCH_UNIT_ACK |
| `0x91` EGS_STATE_CHANGE_GAME_INTRUDE_REQ | `0x244` ECH_DISCONNECT_ACK | `0x3F7` EGS_COUPLE_PROPOSE_REQ |
| `0x92` EGS_STATE_CHANGE_GAME_INTRUDE_ACK | `0x245` EGS_UPDATE_FRIEND_INFO_REQ | `0x3F8` EGS_COUPLE_PROPOSE_ACK |
| `0x93` EGS_STATE_CHANGE_GAME_INTRUDE_NOT | `0x246` EGS_UPDATE_FRIEND_INFO_ACK | `0x3F9` EGS_COUPLE_PROPOSE_NOT |
| `0x94` EGS_GAME_LOADING_REQ | `0x247` EGS_DELETE_NICK_NAME_SUCCESS_NOT | `0x3FA` EGS_COUPLE_PROPOSE_AGREE_NOT |
| `0x95` EGS_GAME_LOADING_ACK | `0x248` EGS_GET_MY_MESSENGER_SN_REQ | `0x3FB` EGS_COUPLE_PROPOSE_RESULT_NOT |
| `0x96` EGS_GAME_LOADING_NOT | `0x249` EGS_GET_MY_MESSENGER_SN_ACK | `0x3FC` EGS_COUPLE_MAKING_SUCCESS_NOT |
| `0x97` EGS_GAME_LOADING_ALL_UNIT_OK_NOT | `0x24A` EGS_CHAR_LEVEL_UP_NOT | `0x3FD` EGS_RELATIONSHIP_INFO_REQ |
| `0x98` EGS_GAME_P2P_CONNECT_RESULT_REQ | `0x24B` EGS_DECREASE_ENDURANCE_NOT | `0x3FE` EGS_RELATIONSHIP_INFO_ACK |
| `0x99` EGS_GAME_P2P_CONNECT_RESULT_ACK | `0x24C` EGS_ZERO_ENDURANCE_ITEM_IN_ROOM_NOT | `0x3FF` EGS_RELATIONSHIP_EFFECT_NOT |
| `0x9A` EGS_PLAY_START_NOT | `0x24D` EGS_DECREASE_SPIRIT_NOT | `0x400` EGS_WEDDING_PROPOSE_REQ |
| `0x9B` EGS_INTRUDE_START_REQ | `0x24E` EGS_USE_MEGAPHONE_REQ | `0x401` EGS_WEDDING_PROPOSE_ACK |
| `0x9C` EGS_INTRUDE_START_ACK | `0x24F` EGS_USE_MEGAPHONE_ACK | `0x402` EGS_CHECK_NICK_NAME_REQ |
| `0x9D` EGS_INTRUDE_START_NOT | `0x250` EGS_MEGAPHONE_MESSAGE_NOT | `0x403` EGS_CHECK_NICK_NAME_ACK |
| `0x9E` EGS_CURRENT_KILL_SCORE_NOT | `0x251` EGS_PARTY_FEVER_POINT_NOT | `0x404` EGS_WEDDING_ITEM_INFO_REQ |
| `0x9F` EGS_CURRENT_TEAM_KILL_SCORE_NOT | `0x252` EGS_CHANGE_PARTY_FEVER_STATE_NOT | `0x405` EGS_WEDDING_ITEM_INFO_ACK |
| `0xA0` EGS_REMAINING_PLAY_TIME_NOT | `0x253` EGS_ADMIN_INCREASE_PARTY_FEVER_POINT_NOT | `0x406` EGS_CALL_MY_LOVER_REQ |
| `0xA1` EGS_PLAY_TIME_OUT_NOT | `0x254` EGS_REQUEST_FRIEND_REQ | `0x407` EGS_CALL_MY_LOVER_ACK |
| `0xA2` EGS_MY_USER_UNIT_INFO_TO_SERVER_REQ | `0x255` EGS_REQUEST_FRIEND_ACK | `0x408` EGS_CALL_MY_LOVER_VILLAGE_NOT |
| `0xA3` EGS_MY_USER_UNIT_INFO_TO_SERVER_ACK | `0x256` EGS_REQUEST_FRIEND_NOT | `0x409` EGS_CALL_MY_LOVER_ROOM_NOT |
| `0xA4` EGS_DUNGEON_PLAY_INFO_TO_SERVER_NOT | `0x257` EGS_ACCEPT_FRIEND_REQ | `0x40A` EGS_CALL_MY_LOVER_AGREE_VILLAGE_NOT |
| `0xA5` EGS_USER_UNIT_RE_BIRTH_POS_REQ | `0x258` EGS_ACCEPT_FRIEND_ACK | `0x40B` EGS_CALL_MY_LOVER_STATE_CHANGE_FIELD_NOT |
| `0xA6` EGS_USER_UNIT_RE_BIRTH_POS_ACK | `0x259` EGS_ACCEPT_FRIEND_NOT | `0x40C` EGS_CALL_MY_LOVER_AGREE_ROOM_NOT |
| `0xA7` EGS_USER_UNIT_RE_BIRTH_NOT | `0x25A` EGS_DENY_FRIEND_REQ | `0x40D` EGS_CALL_MY_LOVER_JOIN_BATTLE_FIELD_NOT |
| `0xA8` EGS_USER_UNIT_CREATE_REQ | `0x25B` EGS_DENY_FRIEND_ACK | `0x40E` EGS_CALL_MY_LOVER_AGREE_RESULT_NOT |
| `0xA9` EGS_USER_UNIT_CREATE_ACK | `0x25C` EGS_DENY_FRIEND_NOT | `0x40F` EGS_CALL_MY_LOVER_JOIN_BATTLE_FIELD_FAILD_NOT |
| `0xAA` EGS_USER_UNIT_CREATE_NOT | `0x25D` EGS_BLOCK_FRIEND_REQ | `0x410` EGS_JOIN_WEDDING_HALL_REQ |
| `0xAB` EGS_USER_UNIT_DIE_REQ | `0x25E` EGS_BLOCK_FRIEND_ACK | `0x411` EGS_JOIN_WEDDING_HALL_ACK |
| `0xAC` EGS_USER_UNIT_DIE_ACK | `0x25F` EGS_BLOCK_FRIEND_NOT | `0x412` EGS_JOIN_WEDDING_HALL_NOT |
| `0xAD` EGS_USER_UNIT_DIE_NOT | `0x260` EGS_UNBLOCK_FRIEND_REQ | `0x413` EGS_LEAVE_WEDDING_HALL_REQ |
| `0xAE` EGS_USER_UNIT_DIE_COMPLETE_REQ | `0x261` EGS_UNBLOCK_FRIEND_ACK | `0x414` EGS_LEAVE_WEDDING_HALL_ACK |
| `0xAF` EGS_USER_UNIT_DIE_COMPLETE_ACK | `0x262` EGS_UNBLOCK_FRIEND_NOT | `0x415` EGS_LEAVE_WEDDING_HALL_NOT |
| `0xB0` EGS_USER_UNIT_DIE_COMPLETE_NOT | `0x263` EGS_DELETE_FRIEND_REQ | `0x416` EGS_CHECK_BREAK_UP_REQ |
| `0xB1` EGS_NPC_UNIT_CREATE_REQ | `0x264` EGS_DELETE_FRIEND_ACK | `0x417` EGS_CHECK_BREAK_UP_ACK |
| `0xB2` EGS_NPC_UNIT_CREATE_ACK | `0x265` EGS_DELETE_FRIEND_NOT | `0x418` EGS_BREAK_UP_REQ |
| `0xB3` EGS_NPC_UNIT_CREATE_NOT | `0x266` EGS_MOVE_FRIEND_REQ | `0x419` EGS_BREAK_UP_ACK |
| `0xB4` EGS_NPC_UNIT_DIE_REQ | `0x267` EGS_MOVE_FRIEND_ACK | `0x41A` EGS_BREAK_UP_NOT |
| `0xB5` EGS_NPC_UNIT_DIE_ACK | `0x268` EGS_MAKE_FRIEND_GROUP_REQ | `0x41B` EGS_START_WEDDING_REQ |
| `0xB6` EGS_NPC_UNIT_DIE_NOT | `0x269` EGS_MAKE_FRIEND_GROUP_ACK | `0x41C` EGS_START_WEDDING_ACK |
| `0xB7` EGS_DUNGEON_STAGE_LOAD_REQ | `0x26A` EGS_RENAME_FRIEND_GROUP_REQ | `0x41D` EGS_START_WEDDING_ASK_REQ |
| `0xB8` EGS_DUNGEON_STAGE_LOAD_ACK | `0x26B` EGS_RENAME_FRIEND_GROUP_ACK | `0x41E` EGS_START_WEDDING_ASK_ACK |
| `0xB9` EGS_DUNGEON_STAGE_LOAD_NOT | `0x26C` EGS_DELETE_FRIEND_GROUP_REQ | `0x41F` EGS_START_WEDDING_AGREE_NOT |
| `0xBA` EGS_DUNGEON_STAGE_LOAD_COMPLETE_REQ | `0x26D` EGS_DELETE_FRIEND_GROUP_ACK | `0x420` EGS_START_WEDDING_NOT |
| `0xBB` EGS_DUNGEON_STAGE_LOAD_COMPLETE_ACK | `0x26E` EGS_FRIEND_POSITION_UPDATE_NOT | `0x421` EGS_CHANGE_LOVE_WORD_REQ |
| `0xBC` EGS_DUNGEON_STAGE_LOAD_COMPLETE_NOT | `0x26F` EGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_REQ | `0x422` EGS_CHANGE_LOVE_WORD_ACK |
| `0xBD` EGS_DUNGEON_STAGE_START_NOT | `0x270` EGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_ACK | `0x423` EGS_CHANGE_LOVE_WORD_NOT |
| `0xBE` EGS_DUNGEON_SUB_STAGE_OPEN_REQ | `0x271` EGS_DUNGEON_SECRET_STAGE_ENTER_CHECK_NOT | `0x424` EGS_ADMIN_CHANGE_COUPLE_DATE_REQ |
| `0xBF` EGS_DUNGEON_SUB_STAGE_OPEN_ACK | `0x272` EGS_DUNGEON_SECRET_STAGE_ENTER_SELECT_NOT | `0x425` EGS_ADMIN_CHANGE_COUPLE_DATE_ACK |
| `0xC0` EGS_DUNGEON_SUB_STAGE_OPEN_NOT | `0x273` EGS_DUNGEON_SECRET_STAGE_ENTER_RESULT_NOT | `0x426` EGS_GET_RIDING_PET_LIST_REQ |
| `0xC1` EGS_DUNGEON_SUB_STAGE_GO_NEXT_REQ | `0x274` EGS_ADMIN_GET_ITEM_SET_NOT | `0x427` EGS_GET_RIDING_PET_LIST_ACK |
| `0xC2` EGS_DUNGEON_SUB_STAGE_GO_NEXT_ACK | `0x275` EGS_ADMIN_GUEST_USER_MODE_NOT | `0x428` EGS_SUMMON_RIDING_PET_REQ |
| `0xC3` EGS_DUNGEON_SUB_STAGE_GO_NEXT_ALL_NOT | `0x276` EGS_GET_MY_BANK_INFO_REQ | `0x429` EGS_SUMMON_RIDING_PET_ACK |
| `0xC4` EGS_DUNGEON_SUB_STAGE_LOAD_COMPLETE_REQ | `0x277` EGS_GET_MY_BANK_INFO_ACK | `0x42A` EGS_SUMMON_RIDING_PET_NOT |
| `0xC5` EGS_DUNGEON_SUB_STAGE_LOAD_COMPLETE_ACK | `0x278` EGS_EXPAND_BANK_SLOT_NOT | `0x42B` EGS_UNSUMMON_RIDING_PET_REQ |
| `0xC6` EGS_DUNGEON_SUB_STAGE_START_NOT | `0x279` EGS_HACKSHIELD_CHECK_REQ | `0x42C` EGS_UNSUMMON_RIDING_PET_ACK |
| `0xC7` EGS_END_GAME_REQ | `0x27A` EGS_HACKSHIELD_CHECK_ACK | `0x42D` EGS_UNSUMMON_RIDING_PET_NOT |
| `0xC8` EGS_END_GAME_ACK | `0x27B` EGS_SEAL_ITEM_REQ | `0x42E` EGS_CREATE_RIDING_PET_REQ |
| `0xC9` EGS_END_GAME_NOT | `0x27C` EGS_SEAL_ITEM_ACK | `0x42F` EGS_CREATE_RIDING_PET_ACK |
| `0xCA` EGS_END_GAME_DUNGEON_RESULT_DATA_NOT | `0x27D` EGS_UNSEAL_ITEM_REQ | `0x430` EGS_RELEASE_RIDING_PET_REQ |
| `0xCB` EGS_END_GAME_PVP_RESULT_DATA_NOT | `0x27E` EGS_UNSEAL_ITEM_ACK | `0x431` EGS_RELEASE_RIDING_PET_ACK |
| `0xCC` EGS_STATE_CHANGE_RESULT_REQ | `0x27F` ECH_VERIFY_ACCOUNT_REQ | `0x432` EGS_RELEASE_RIDING_PET_NOT |
| `0xCD` EGS_STATE_CHANGE_RESULT_ACK | `0x280` ECH_VERIFY_ACCOUNT_ACK | `0x433` EGS_UPDATE_RIDING_PET_NOT |
| `0xCE` EGS_STATE_CHANGE_RESULT_NOT | `0x281` EGS_CREATE_GUILD_REQ | `0x434` EGS_ITEM_EVALUATE_REQ |
| `0xCF` EGS_START_REWARD_BOX_SELECT_REQ | `0x282` EGS_CREATE_GUILD_ACK | `0x435` EGS_ITEM_EVALUATE_ACK |
| `0xD0` EGS_START_REWARD_BOX_SELECT_ACK | `0x283` EGS_GUILD_INFO_NOT | `0x436` EGS_RESTORE_ITEM_EVALUATE_REQ |
| `0xD1` EGS_START_REWARD_BOX_SELECT_NOT | `0x284` EGS_GET_GUILD_USER_LIST_REQ | `0x437` EGS_RESTORE_ITEM_EVALUATE_ACK |
| `0xD2` EGS_SELECT_REWARD_BOX_REQ | `0x285` EGS_GET_GUILD_USER_LIST_ACK | `0x438` EGS_ITEM_CONVERT_REQ |
| `0xD3` EGS_SELECT_REWARD_BOX_ACK | `0x286` EGS_GUILD_MEMBER_INFO_NOT | `0x439` EGS_ITEM_CONVERT_ACK |
| `0xD4` EGS_SELECT_REWARD_BOX_NOT | `0x287` EGS_GUILD_MESSAGE_NOT | `0x43A` EGS_ENTER_DEFENCE_DUNGEON_POPUP_NOT |
| `0xD5` EGS_CHANGE_DUNGEON_DIFFICULTY_REQ | `0x288` EGS_INVITE_GUILD_REQ | `0x43B` EGS_ENTER_DEFENCE_DUNGEON_POPUP_REPLY_NOT |
| `0xD6` EGS_CHANGE_DUNGEON_DIFFICULTY_ACK | `0x289` EGS_INVITE_GUILD_ACK | `0x43C` EGS_LEAVE_ROOM_BEFORE_DEFENCE_DUNGEON_START_NOT |
| `0xD7` EGS_CHANGE_DUNGEON_DIFFICULTY_NOT | `0x28A` EGS_INVITE_GUILD_NOT | `0x43D` EGS_SEND_LOVE_LETTER_EVENT_REQ |
| `0xD8` EGS_DROP_ITEM_NOT | `0x28B` EGS_INVITE_GUILD_REPLY_REQ | `0x43E` EGS_SEND_LOVE_LETTER_EVENT_ACK |
| `0xD9` EGS_GET_ITEM_REQ | `0x28C` EGS_INVITE_GUILD_REPLY_ACK | `0x43F` EGS_FIELD_WORKINGS_BLOCK_LOG_REQ |
| `0xDA` EGS_GET_ITEM_ACK | `0x28D` EGS_INVITE_GUILD_REPLY_DENY_NOT | `0x440` EGS_FIELD_WORKINGS_BLOCK_LOG_ACK |
| `0xDB` EGS_GET_ITEM_NOT | `0x28E` EGS_JOIN_GUILD_SUCCESS_NOT | `0x441` EGS_DUNGEON_KILLALLNPC_CHECK_NOT |
| `0xDC` EGS_GET_ITEM_REALTIME_NOT | `0x28F` EGS_CHANGE_GUILD_MEMBER_GRADE_REQ | `0x442` EGS_HACKING_USER_PROCESS_NAME_RECORD_NOT |
| `0xDD` EGS_GET_ITEM_TEMP_INVENTORY_NOT | `0x290` EGS_CHANGE_GUILD_MEMBER_GRADE_ACK | `0x443` EGS_CHANGE_MY_UNIT_INFO_NOT |
| `0xDE` EGS_GET_TEMP_ITEM_REQ | `0x291` EGS_CHANGE_GUILD_MESSAGE_REQ | `0x444` EGS_ADMIN_AUTO_GET_ALL_SKILL_REQ |
| `0xDF` EGS_GET_TEMP_ITEM_ACK | `0x292` EGS_CHANGE_GUILD_MESSAGE_ACK | `0x445` EGS_ADMIN_AUTO_GET_ALL_SKILL_ACK |
| `0xE0` EGS_DELETE_TEMP_ITEM_REQ | `0x293` EGS_KICK_GUILD_MEMBER_REQ | `0x446` EGS_ADMIN_GET_SKILL_REQ |
| `0xE1` EGS_DELETE_TEMP_ITEM_ACK | `0x294` EGS_KICK_GUILD_MEMBER_ACK | `0x447` EGS_ADMIN_GET_SKILL_ACK |
| `0xE2` EGS_UPDATE_UNIT_INFO_NOT | `0x295` EGS_CHANGE_GUILD_MEMBER_MESSAGE_REQ | `0x448` EGS_COUPON_LIST_REQ |
| `0xE3` EGS_REFRESH_ROOM_REQ | `0x296` EGS_CHANGE_GUILD_MEMBER_MESSAGE_ACK | `0x449` EGS_COUPON_LIST_ACK |
| `0xE4` EGS_REFRESH_ROOM_ACK | `0x297` EGS_DISBAND_GUILD_REQ | `0x44A` EGS_REGIST_COUPON_REQ |
| `0xE5` EGS_NOTIFY_MSG_REQ | `0x298` EGS_DISBAND_GUILD_ACK | `0x44B` EGS_REGIST_COUPON_ACK |
| `0xE6` EGS_NOTIFY_MSG_NOT | `0x299` EGS_CHANGE_GUILD_NAME_CHECK_REQ | `0x44C` EGS_USE_ITEM_COUPON_REQ |
| `0xE7` EGS_ADMIN_SERVER_STATUS_REQ | `0x29A` EGS_CHANGE_GUILD_NAME_CHECK_ACK | `0x44D` EGS_USE_ITEM_COUPON_ACK |
| `0xE8` EGS_ADMIN_SERVER_STATUS_ACK | `0x29B` EGS_CHANGE_GUILD_NAME_REQ | `0x44E` EGS_COUPON_TARGET_ITEM_REQ |
| `0xE9` EGS_CLIENT_QUIT_REQ | `0x29C` EGS_CHANGE_GUILD_NAME_ACK | `0x44F` EGS_COUPON_TARGET_ITEM_ACK |
| `0xEA` EGS_CLIENT_QUIT_ACK | `0x29D` EGS_GOOD_JOB_26_REQ | `0x450` EGS_DISCOUNT_COUPON_INQUIRY_REQ |
| `0xEB` EGS_ADMIN_MODIFY_UNIT_LEVEL_REQ | `0x29E` EGS_GOOD_JOB_27_REQ | `0x451` EGS_DISCOUNT_COUPON_INQUIRY_ACK |
| `0xEC` EGS_ADMIN_MODIFY_UNIT_LEVEL_ACK | `0x29F` EGS_GOOD_JOB_28_REQ | `0x452` EGS_DISCOUNT_COUPON_LIST_INQUIRY_REQ |
| `0xED` EGS_CHANGE_OPTION_PLAY_GUIDE_REQ | `0x2A0` EGS_GOOD_JOB_29_REQ | `0x453` EGS_DISCOUNT_COUPON_LIST_INQUIRY_ACK |
| `0xEE` EGS_CHANGE_OPTION_PLAY_GUIDE_ACK | `0x2A1` EGS_GOOD_JOB_30_REQ | `0x454` EGS_PRESENT_CASH_ITEM_COUPON_REQ |
| `0xEF` EGS_BUY_ED_ITEM_REQ | `0x2A2` EGS_CHANGE_JOB_CASH_ITEM_NOT | `0x455` EGS_PRESENT_CASH_ITEM_COUPON_ACK |
| `0xF0` EGS_BUY_ED_ITEM_ACK | `0x2A3` EGS_CHANGE_USER_INFO_NOT | `0x456` EGS_ACCOUNT_BLOCK_USER_POPUP_NOT |
| `0xF1` EGS_SELL_ED_ITEM_REQ | `0x2A4` EGS_TRAFFIC_ATTACKER_NOT | `0x457` EGS_JUMPING_CHARACTER_GUIDE_NOT |
| `0xF2` EGS_SELL_ED_ITEM_ACK | `0x2A5` EGS_GET_GUILD_SKILL_REQ | `0x458` EGS_JUMPING_CHARACTER_NOT |
| `0xF3` EGS_NEW_QUEST_REQ | `0x2A6` EGS_GET_GUILD_SKILL_ACK | `0x459` EGS_JUMPING_CHARACTER_REQ |
| `0xF4` EGS_NEW_QUEST_ACK | `0x2A7` EGS_GET_GUILD_SKILL_NOT | `0x45A` EGS_JUMPING_CHARACTER_ACK |
| `0xF5` EGS_NEW_QUEST_NOT | `0x2A8` EGS_RESET_GUILD_SKILL_REQ | `0x45B` EGS_ITEM_EXTRACT_REQ |
| `0xF6` EGS_UPDATE_QUEST_REQ | `0x2A9` EGS_RESET_GUILD_SKILL_ACK | `0x45C` EGS_ITEM_EXTRACT_ACK |
| `0xF7` EGS_UPDATE_QUEST_ACK | `0x2AA` EGS_RESET_GUILD_SKILL_NOT | `0x45D` EGS_USE_FINALITY_SKILL_REQ |
| `0xF8` EGS_UPDATE_QUEST_NOT | `0x2AB` EGS_INIT_GUILD_SKILL_REQ | `0x45E` EGS_USE_FINALITY_SKILL_ACK |
| `0xF9` EGS_QUEST_COMPLETE_REQ | `0x2AC` EGS_INIT_GUILD_SKILL_ACK | `0x45F` EGS_BATTLE_FIELD_BOSS_GATE_OPEN_NOT |
| `0xFA` EGS_QUEST_COMPLETE_ACK | `0x2AD` EGS_INIT_GUILD_SKILL_NOT | `0x460` EGS_BATTLE_FIELD_BOSS_GATE_CLOSE_NOT |
| `0xFB` EGS_ADMIN_QUEST_COMPLETE_REQ | `0x2AE` EGS_EXPIRE_GUILD_CASH_SKILL_POINT_NOT | `0x461` EGS_BOSS_FIELD_INTRUDE_RESTRICTION_REQ |
| `0xFC` EGS_QUEST_COMPLETE_NOT | `0x2AF` EGS_CHANGE_SKILL_INFO_IN_ROOM_NOT | `0x462` EGS_BOSS_FIELD_INTRUDE_RESTRICTION_ACK |
| `0xFD` EGS_ALL_COMPLETED_QUEST_COMPLETE_REQ | `0x2B0` EGS_ADMIN_GET_GUILD_SKILL_POINT_REQ | `0x463` EGS_BOSS_FIELD_CLOSE_PROCESS_NOT |
| `0xFE` EGS_ALL_COMPLETED_QUEST_COMPLETE_ACK | `0x2B1` EGS_ADMIN_GET_GUILD_SKILL_POINT_ACK | `0x464` EGS_BOSS_FIELD_RETURN_PROCESS_NOT |
| `0xFF` EGS_GIVE_UP_QUEST_REQ | `0x2B2` EGS_TIME_EVENT_INFO_NOT | `0x465` EGS_ADMIN_BOSS_FIELD_GATE_OPEN_REQ |
| `0x100` EGS_GATHER_GIVE_UP_QUEST_REQ | `0x2B3` EGS_CREATE_PVP_ITEM_REQ | `0x466` EGS_ADMIN_BOSS_FIELD_GATE_OPEN_ACK |
| `0x101` EGS_GIVE_UP_QUEST_ACK | `0x2B4` EGS_CREATE_PVP_ITEM_ACK | `0x467` EGS_ADMIN_BOSS_FIELD_GATE_CLOSE_NOT |
| `0x102` EGS_TALK_WITH_NPC_REQ | `0x2B5` EGS_CREATE_PVP_ITEM_NOT | `0x468` EGS_ADMIN_GET_TOTAL_DANGEROUS_VALUE_REQ |
| `0x103` EGS_TALK_WITH_NPC_ACK | `0x2B6` EGS_CHANGE_PVP_ITEM_NOT | `0x469` EGS_ADMIN_GET_TOTAL_DANGEROUS_VALUE_ACK |
| `0x104` EGS_GOOD_JOB_11_REQ | `0x2B7` EGS_CHANGE_PVP_ITEMMODE_REQ | `0x46A` EGS_ADMIN_SET_TOTAL_DANGEROUS_VALUE_REQ |
| `0x105` EGS_GOOD_JOB_12_REQ | `0x2B8` EGS_CHANGE_PVP_ITEMMODE_ACK | `0x46B` EGS_ADMIN_SET_TOTAL_DANGEROUS_VALUE_ACK |
| `0x106` EGS_GOOD_JOB_13_REQ | `0x2B9` EGS_CHANGE_PVP_ITEMMODE_NOT | `0x46C` EGS_NPC_UNIT_CREATE_BOSS_NOT |
| `0x107` EGS_GOOD_JOB_14_REQ | `0x2BA` EGS_CHECK_TIME_EVENT_COMPLETE_REQ | `0x46D` EGS_SOCKET_EXPAND_ITEM_REQ |
| `0x108` EGS_GOOD_JOB_15_REQ | `0x2BB` EGS_CHECK_TIME_EVENT_COMPLETE_ACK | `0x46E` EGS_SOCKET_EXPAND_ITEM_ACK |
| `0x109` EGS_CHANGE_INVENTORY_SLOT_ITEM_REQ | `0x2BC` EGS_CLEAR_TEMP_INVENTORY_NOT | `0x46F` EGS_BOSS_FIELD_LOG_NOT |
| `0x10A` EGS_CHANGE_INVENTORY_SLOT_ITEM_ACK | `0x2BD` EGS_CHANGE_PVP_GAME_OPTION_REQ | `0x470` EGS_DUNGEON_SUB_STAGE_CLEAR_REQ |
| `0x10B` EGS_CHANGE_EQUIPPED_ITEM_IN_SQUARE_NOT | `0x2BE` EGS_CHANGE_PVP_GAME_OPTION_ACK | `0x471` EGS_DUNGEON_SUB_STAGE_CLEAR_ACK |
| `0x10C` EGS_CHANGE_EQUIPPED_ITEM_IN_ROOM_NOT | `0x2BF` EGS_CHANGE_PVP_GAME_OPTION_NOT | `0x472` EGS_SECRET_STAGE_LOAD_REQ |
| `0x10D` EGS_CHANGE_EQUIPPED_ITEM_IN_FIELD_NOT | `0x2C0` EGS_DUNGEON_KILLALLNPC_CHECK_REQ | `0x473` EGS_EXPAND_BANK_SLOT_ED_REQ |
| `0x10E` EGS_GAME_LOADING_TIME_OUT_NOT | `0x2C1` EGS_DUNGEON_KILLALLNPC_CHECK_ACK | `0x474` EGS_EXPAND_BANK_SLOT_ED_ACK |
| `0x10F` EGS_DELETE_ITEM_REQ | `0x2C2` EGS_REQUEST_HACKSHIELD_CHECK_NOT | `0x475` EGS_GET_NEXT_BANK_ED_REQ |
| `0x110` EGS_DELETE_ITEM_ACK | `0x2C3` EGS_GET_GUILD_AD_LIST_REQ | `0x476` EGS_GET_NEXT_BANK_ED_ACK |
| `0x111` EGS_ADMIN_CHANGE_AUTH_LEVEL_REQ | `0x2C4` EGS_GET_GUILD_AD_LIST_ACK | `0x477` EGS_EXPAND_INVENTORY_ED_REQ |
| `0x112` EGS_ADMIN_CHANGE_AUTH_LEVEL_ACK | `0x2C5` EGS_GET_GUILD_SKILL_IN_BOARD_REQ | `0x478` EGS_EXPAND_INVENTORY_ED_ACK |
| `0x113` EGS_ADMIN_GET_AUTH_LEVEL_LIST_REQ | `0x2C6` EGS_GET_GUILD_SKILL_IN_BOARD_ACK | `0x479` EGS_GET_NEXT_INVENTORY_ED_REQ |
| `0x114` EGS_ADMIN_GET_AUTH_LEVEL_LIST_ACK | `0x2C7` EGS_REGISTRATION_GUILD_AD_REQ | `0x47A` EGS_GET_NEXT_INVENTORY_ED_ACK |
| `0x115` EGS_CHECK_INVALID_ROOM_NOT | `0x2C8` EGS_REGISTRATION_GUILD_AD_ACK | `0x47B` EGS_KOM_FILE_CHECK_LOG_REQ |
| `0x116` EGS_RESULT_SUCCESS_REQ | `0x2C9` EGS_MODIFY_REG_GUILD_AD_REQ | `0x47C` EGS_KOM_FILE_CHECK_LOG_ACK |
| `0x117` EGS_RESULT_SUCCESS_ACK | `0x2CA` EGS_MODIFY_REG_GUILD_AD_ACK | `0x47D` EGS_GET_NEXT_SKILL_PAGE_ED_REQ |
| `0x118` EGS_RESULT_ALL_UNIT_SUCCESS_NOT | `0x2CB` EGS_APPLY_JOIN_GUILD_REQ | `0x47E` EGS_GET_NEXT_SKILL_PAGE_ED_ACK |
| `0x119` EGS_USE_QUICK_SLOT_REQ | `0x2CC` EGS_APPLY_JOIN_GUILD_ACK | `0x47F` EGS_EXPAND_SKILL_PAGE_REQ |
| `0x11A` EGS_USE_QUICK_SLOT_ACK | `0x2CD` EGS_GET_APPLY_JOIN_GUILD_LIST_REQ | `0x480` EGS_EXPAND_SKILL_PAGE_ACK |
| `0x11B` EGS_USE_QUICK_SLOT_NOT | `0x2CE` EGS_GET_APPLY_JOIN_GUILD_LIST_ACK | `0x481` EGS_DECIDE_TO_USE_THIS_SKILL_PAGE_REQ |
| `0x11C` EGS_ADMIN_CHANGE_ED_REQ | `0x2CF` EGS_ACCEPT_JOIN_GUILD_REQ | `0x482` EGS_DECIDE_TO_USE_THIS_SKILL_PAGE_ACK |
| `0x11D` EGS_ADMIN_CHANGE_ED_ACK | `0x2D0` EGS_ACCEPT_JOIN_GUILD_ACK | `0x483` EGS_CHARACTER_LIST_REQ |
| `0x11E` EGS_SEARCH_UNIT_REQ | `0x2D1` EGS_DELETE_APPLY_JOIN_GUILD_REQ | `0x484` EGS_CHARACTER_LIST_1ST_ACK |
| `0x11F` EGS_SEARCH_UNIT_ACK | `0x2D2` EGS_DELETE_APPLY_JOIN_GUILD_ACK | `0x485` EGS_CHARACTER_LIST_2ND_REQ |
| `0x120` EGS_GET_CONNECTION_UNIT_INFO_REQ | `0x2D3` EGS_GET_RECOMMEND_USER_LIST_REQ | `0x486` EGS_CHARACTER_LIST_ACK |
| `0x121` EGS_GET_CONNECTION_UNIT_INFO_ACK | `0x2D4` EGS_GET_RECOMMEND_USER_LIST_ACK | `0x487` EGS_CREATE_NEW_UNIT_REQ |
| `0x122` EGS_WATCH_UNIT_REQ | `0x2D5` EGS_RECOMMEND_USER_INFO_NOT | `0x488` EGS_ENTRY_POINT_DELETE_UNIT_REQ |
| `0x123` EGS_WATCH_UNIT_ACK | `0x2D6` EGS_PC_BANG_AUTH_RESULT_NOT | `0x489` EGS_ENTRY_POINT_CHECK_NICK_NAME_REQ |
| `0x124` EGS_SQUARE_UNIT_SYNC_DATA_REQ | `0x2D7` EGS_EVENT_QUEST_INFO_NOT | `0x48A` EGS_ENTRY_POINT_CHECK_NICK_NAME_ACK |
| `0x125` EGS_SQUARE_UNIT_SYNC_DATA_NOT | `0x2D8` EGS_HACKING_TOOL_LIST_NOT | `0x48B` EGS_GET_CREATE_UNIT_TODAY_COUNT_REQ |
| `0x126` EGS_GET_SKILL_REQ | `0x2D9` EGS_ATTENDANCE_CHECK_REQ | `0x48C` EGS_GET_CREATE_UNIT_TODAY_COUNT_1ST_ACK |
| `0x127` EGS_GET_SKILL_ACK | `0x2DA` EGS_ATTENDANCE_CHECK_ACK | `0x48D` EGS_GET_CREATE_UNIT_TODAY_COUNT_ACK |
| `0x128` EGS_CHANGE_SKILL_SLOT_REQ | `0x2DB` EGS_GET_WEB_POINT_NOT | `0x48E` EGS_ENTRY_POINT_GET_CHANNEL_LIST_REQ |
| `0x129` EGS_CHANGE_SKILL_SLOT_ACK | `0x2DC` EGS_SEARCH_TRADE_BOARD_REQ | `0x48F` EGS_ENTRY_POINT_GET_CHANNEL_LIST_ACK |
| `0x12A` EGS_CHANGE_SKILL_SLOT_NOT | `0x2DD` EGS_SEARCH_TRADE_BOARD_ACK | `0x490` EGS_ENTRY_POINT_CHANGE_NICK_NAME_REQ |
| `0x12B` EGS_ADMIN_CHANGE_SKILL_POINT_REQ | `0x2DE` EGS_EXPAND_SKILL_NOTE_PAGE_NUM_NOT | `0x491` EGS_GET_SECOND_SECURITY_INFO_REQ |
| `0x12C` EGS_ADMIN_CHANGE_SKILL_POINT_ACK | `0x2DF` EGS_REG_SKILL_NOTE_MEMO_REQ | `0x492` EGS_GET_SECOND_SECURITY_INFO_ACK |
| `0x12D` EGS_ADMIN_INIT_SKILL_TREE_REQ | `0x2E0` EGS_REG_SKILL_NOTE_MEMO_ACK | `0x493` EGS_GET_NAVER_ACCESS_TOKEN_REQ |
| `0x12E` EGS_ADMIN_INIT_SKILL_TREE_ACK | `0x2E1` EGS_DUNGEON_EFFECT_REMAINING_TIME_NOT | `0x494` EGS_GET_NAVER_ACCESS_TOKEN_ACK |
| `0x12F` EGS_INIT_SKILL_TREE_REQ | `0x2E2` EGS_DUNGEON_EFFECT_TIME_OUT_NOT | `0x495` ECH_SECURITY_AUTH_REQ |
| `0x130` EGS_INIT_SKILL_TREE_ACK | `0x2E3` EGS_ERROR_POPUP_NOT | `0x496` ECH_SECURITY_AUTH_ACK |
| `0x131` EGS_RESET_SKILL_REQ | `0x2E4` EGS_GET_CLIENT_SCRIPT_REQ | `0x497` ECH_SECURITY_INFO_NOT |
| `0x132` EGS_RESET_SKILL_ACK | `0x2E5` EGS_GET_CLIENT_SCRIPT_ACK | `0x498` EGS_USE_GIANT_CARD_REQ |
| `0x133` EGS_UPDATE_CASH_SKILL_POINT_NOT | `0x2E6` EGS_SERVER_CHECK_HACK_USER_NOT | `0x499` EGS_USE_GIANT_CARD_ACK |
| `0x134` EGS_EXPIRE_CASH_SKILL_POINT_NOT | `0x2E7` EGS_CREATE_PET_REQ | `0x49A` EGS_EXCHANGE_CASH_REQ |
| `0x135` EGS_EXPAND_SKILL_SLOT_NOT | `0x2E8` EGS_CREATE_PET_ACK | `0x49B` EGS_EXCHANGE_CASH_ACK |
| `0x136` EGS_EXPIRE_SKILL_SLOT_NOT | `0x2E9` EGS_GET_PET_LIST_REQ | `0x49C` EGS_BONUS_CASH_EVENT_NOT |
| `0x137` EGS_UNSEAL_SKILL_NOT | `0x2EA` EGS_GET_PET_LIST_ACK | `0x49D` EGS_BILL_PRODUCT_INFO_REQ |
| `0x138` EGS_ADMIN_KICK_USER_REQ | `0x2EB` EGS_SUMMON_PET_REQ | `0x49E` EGS_BILL_PRODUCT_INFO_ACK |
| `0x139` EGS_ADMIN_KICK_USER_ACK | `0x2EC` EGS_SUMMON_PET_ACK | `0x49F` EGS_BILL_INVENTORY_INQUIRY_REQ |
| `0x13A` ELG_ADMIN_KICK_USER_REQ | `0x2ED` EGS_SUMMON_PET_NOT | `0x4A0` EGS_BILL_INVENTORY_INQUIRY_ACK |
| `0x13B` ELG_ADMIN_KICK_USER_ACK | `0x2EE` EGS_COMMANDS_FOR_PETS_REQ | `0x4A1` EGS_BILL_GET_PURCHASED_CASH_ITEM_REQ |
| `0x13C` EGS_INVITE_PARTY_REQ | `0x2EF` EGS_COMMANDS_FOR_PETS_ACK | `0x4A2` EGS_BILL_GET_PURCHASED_CASH_ITEM_ACK |
| `0x13D` EGS_INVITE_PARTY_ACK | `0x2F0` EGS_PET_ACTION_NOT | `0x4A3` EGS_CHARGE_POINT_NOT |
| `0x13E` EGS_INVITE_PARTY_NOT | `0x2F1` EGS_CHANGED_PET_SATIETY_NOT | `0x4A4` EGS_CHECK_GOLD_TICKET_KEY_NOT |
| `0x13F` EGS_INVITE_PARTY_REPLY_NOT | `0x2F2` EGS_CHANGED_PET_INTIMACY_NOT | `0x4A5` EGS_CHANGE_PVP_ROOM_PUBLIC_REQ |
| `0x140` EGS_INVITE_PARTY_DENY_NOT | `0x2F3` EGS_CHANGED_PET_SATIETY_INTIMACY_NOT | `0x4A6` EGS_CHANGE_PVP_ROOM_PUBLIC_ACK |
| `0x141` EGS_JOIN_PARTY_NOT | `0x2F4` EGS_FEED_PETS_REQ | `0x4A7` EGS_CHANGE_PVP_ROOM_PUBLIC_NOT |
| `0x142` EGS_CLOSE_PARTY_NOT | `0x2F5` EGS_FEED_PETS_ACK | `0x4A8` EGS_CHANGE_PVP_ROOM_NAME_REQ |
| `0x143` EGS_UPDATE_PARTY_USER_INFO_NOT | `0x2F6` EGS_FIRST_FEED_PETS_NOT | `0x4A9` EGS_CHANGE_PVP_ROOM_NAME_ACK |
| `0x144` EGS_UPDATE_PARTY_UID_NOT | `0x2F7` EGS_SET_AUTO_FEED_PETS_REQ | `0x4AA` EGS_CHANGE_PVP_ROOM_NAME_NOT |
| `0x145` EGS_LEAVE_PARTY_REQ | `0x2F8` EGS_SET_AUTO_FEED_PETS_ACK | `0x4AB` EGS_ADMIN_DELETE_GUILD_ADD_NOT |
| `0x146` EGS_LEAVE_PARTY_ACK | `0x2F9` EGS_AUTO_FEED_NOT | `0x4AC` EGS_ADMIN_DELETE_HENIR_RANKING_RANK_NOT |
| `0x147` EGS_LEAVE_PARTY_NOT | `0x2FA` EGS_PET_EVOLUTION_REQ | `0x4AD` EGS_ADMIN_DELETE_HENIR_RANKING_NICKNAME_NOT |
| `0x148` EGS_PARTY_CHANGE_READY_REQ | `0x2FB` EGS_PET_EVOLUTION_ACK | `0x4AE` EGS_ADMIN_DELETE_HENIR_RANKING_UNITUID_NOT |
| `0x149` EGS_PARTY_CHANGE_READY_ACK | `0x2FC` EGS_PET_EVOLUTION_NOT | `0x4AF` EGS_NEW_CHARACTER_TRADE_BLOCK_MSG_NOT |
| `0x14A` EGS_PARTY_CHANGE_READY_NOT | `0x2FD` EGS_ADMIN_CHANGE_PET_INFO_NOT | `0x4B0` EGS_USER_COMMUNITY_SURVEY_NEW_REQ |
| `0x14B` EGS_PARTY_CHANGE_DUNGEON_REQ | `0x2FE` EGS_CHANGE_PET_NAME_REQ | `0x4B1` EGS_USER_COMMUNITY_SURVEY_NEW_ACK |
| `0x14C` EGS_PARTY_CHANGE_DUNGEON_ACK | `0x2FF` EGS_CHANGE_PET_NAME_ACK | `0x4B2` EGS_NPROTECT_CSAUTH3_CHECK_NOT |
| `0x14D` EGS_PARTY_CHANGE_DUNGEON_NOT | `0x300` EGS_RESET_PERIOD_ITEM_NOT | `0x4B3` EGS_NPROTECT_CSAUTH3_RESPONE_NOT |
| `0x14E` EGS_PARTY_GAME_START_REQ | `0x301` EGS_ADMIN_SHOW_ED_CHEAT_REQ | `0x4B4` EGS_NPROTECT_CSAUTH3_GAMEHACK_REPORT_NOT |
| `0x14F` EGS_PARTY_GAME_START_ACK | `0x302` EGS_ADMIN_SHOW_ED_CHEAT_ACK | `0x4B5` EGS_PVP_REMATCH_REQ |
| `0x150` EGS_PARTY_GAME_START_NOT | `0x303` EGS_MODULE_INFO_UPDATE_NOT | `0x4B6` EGS_PVP_REMATCH_ACK |
| `0x151` EGS_PARTY_GAME_START_OPINION_CHECK_NOT | `0x304` EGS_CASH_ITEM_REFUND_REQ | `0x4B7` EGS_PVP_REMATCH_NOT |
| `0x152` EGS_PARTY_GAME_START_OPINION_CHECK_REPLY_NOT | `0x305` EGS_CASH_ITEM_REFUND_ACK | `0x4B8` EGS_RESTORE_UNIT_REQ |
| `0x153` EGS_PARTY_GAME_START_FAILED_NOT | `0x306` EGS_ATTRIB_ATTACH_ITEM_REQ | `0x4B9` EGS_RESTORE_UNIT_ACK |
| `0x154` EGS_PARTY_CHANGE_HOST_REQ | `0x307` EGS_ATTRIB_ATTACH_ITEM_ACK | `0x4BA` EGS_FINAL_DELETE_UNIT_REQ |
| `0x155` EGS_PARTY_CHANGE_HOST_ACK | `0x308` EGS_SKILL_SLOT_CHANGE_ITEM_NOT | `0x4BB` EGS_FINAL_DELETE_UNIT_ACK |
| `0x156` EGS_PARTY_CHANGE_HOST_NOT | `0x309` EGS_WORLD_TRIGGER_RELOCATION_REQ | `0x4BC` EGS_RESOLVE_ITEM_AVATAR_REQ |
| `0x157` EGS_PARTY_BAN_USER_REQ | `0x30A` EGS_WORLD_TRIGGER_RELOCATION_ACK | `0x4BD` EGS_RESOLVE_ITEM_AVATAR_ACK |
| `0x158` EGS_PARTY_BAN_USER_ACK | `0x30B` EGS_WORLD_TRIGGER_RELOCATION_NOT | `0x4BE` EGS_SYNTHESIS_SOCKET_GROUPID_REQ |
| `0x159` EGS_PARTY_BAN_USER_NOT | `0x30C` EGS_BUFF_SKILL_INFO_CONVEY_REQ | `0x4BF` EGS_SYNTHESIS_SOCKET_GROUPID_ACK |
| `0x15A` EGS_PARTY_CHANGE_GET_ITEM_TYPE_REQ | `0x30D` EGS_BUFF_SKILL_INFO_CONVEY_ACK | `0x4C0` EGS_SYNTHESIS_ITEM_REQ |
| `0x15B` EGS_PARTY_CHANGE_GET_ITEM_TYPE_ACK | `0x30E` EGS_BUFF_SKILL_INFO_CONVEY_NOT | `0x4C1` EGS_SYNTHESIS_ITEM_ACK |
| `0x15C` EGS_PARTY_CHANGE_GET_ITEM_TYPE_NOT | `0x30F` EGS_WORLD_MISSION_UPDATE_NOT | `0x4C2` ECH_GET_SERVERGROUP_LIST_REQ |
| `0x15D` EGS_PARTY_CHANGE_NUM_OF_PER_REQ | `0x310` EGS_UPDATE_WORLD_BUFF_NOT | `0x4C3` ECH_GET_SERVERGROUP_LIST_ACK |
| `0x15E` EGS_PARTY_CHANGE_NUM_OF_PER_ACK | `0x311` EGS_CREATE_ATTRIB_NPC_NOT | `0x4C4` ECH_GET_SERVERGROUP_LIST_NOT |
| `0x15F` EGS_PARTY_CHANGE_NUM_OF_PER_NOT | `0x312` EGS_GOOD_JOB_31_REQ | `0x4C5` EGS_ANTI_ADDICTION_NOT |
| `0x160` EGS_PARTY_LIMIT_LEVEL_REQ | `0x313` EGS_GOOD_JOB_32_REQ | `0x4C6` EGS_EPAY_INFO_NOT |
| `0x161` EGS_PARTY_LIMIT_LEVEL_ACK | `0x314` EGS_GOOD_JOB_33_REQ | `0x4C7` EGS_IDENTITY_CONFIRM_POPUP_MESSAGE_NOT |
| `0x162` EGS_PARTY_LIMIT_LEVEL_NOT | `0x315` EGS_GOOD_JOB_34_REQ | `0x4C8` EGS_XTRAP_REQ |
| `0x163` EGS_BAN_PARTY_USER_REQ | `0x316` EGS_GOOD_JOB_35_REQ | `0x4C9` EGS_XTRAP_ACK |
| `0x164` EGS_BAN_PARTY_USER_ACK | `0x317` EGS_CREATE_PSHOP_AGENCY_REQ | `0x4CA` EGS_TOGGLE_INVISIBLE_REQ |
| `0x165` EGS_BAN_PARTY_USER_NOT | `0x318` EGS_CREATE_PSHOP_AGENCY_ACK | `0x4CB` EGS_TOGGLE_INVISIBLE_NOT |
| `0x166` EGS_RESURRECT_TO_CONTINUE_DUNGEON_REQ | `0x319` EGS_CHANGE_PSHOP_AGENCY_EXPIRATION_NOT | `0x4CC` EGS_CATCH_HACKUSER_INFO_NOT |
| `0x167` EGS_RESURRECT_TO_CONTINUE_DUNGEON_ACK | `0x31A` EGS_REG_PSHOP_AGENCY_ITEM_REQ | `0x4CD` EGS_GET_SHARE_BANK_REQ |
| `0x168` EGS_RESURRECT_TO_CONTINUE_DUNGEON_NOT | `0x31B` EGS_REG_PSHOP_AGENCY_ITEM_ACK | `0x4CE` EGS_GET_SHARE_BANK_ACK |
| `0x169` EGS_NEW_BLACKLIST_USER_REQ | `0x31C` EGS_JOIN_MY_PSHOP_AGENCY_REQ | `0x4CF` EGS_UPDATE_ITEM_POSITION_NOT |
| `0x16A` EGS_NEW_BLACKLIST_USER_ACK | `0x31D` EGS_JOIN_MY_PSHOP_AGENCY_ACK | `0x4D0` EGS_SHARE_BANK_UPDATE_OK_NOT |
| `0x16B` EGS_DEL_BLACKLIST_USER_REQ | `0x31E` EGS_LEAVE_PSHOP_AGENCY_REQ | `0x4D1` EGS_SHARING_BACK_OPEN_NOT |
| `0x16C` EGS_DEL_BLACKLIST_USER_ACK | `0x31F` EGS_LEAVE_PSHOP_AGENCY_ACK | `0x4D2` EGS_ADVERTISEMENT_EVENT_INFO_NOT |
| `0x16D` EGS_UPDATE_COMMUNITY_OPTION_REQ | `0x320` EGS_PSHOP_AGENCY_MESSAGE_NOT | `0x4D3` EGS_GET_ADVERTISEMENT_EVENT_REQ |
| `0x16E` EGS_UPDATE_COMMUNITY_OPTION_ACK | `0x321` EGS_STOP_SALE_PSHOP_AGENCY_REQ | `0x4D4` EGS_GET_ADVERTISEMENT_EVENT_ACK |
| `0x16F` EGS_SKIP_CONTINUE_DUNGEON_NOT | `0x322` EGS_STOP_SALE_PSHOP_AGENCY_ACK | `0x4D5` EGS_WARP_BY_BUTTON_REQ |
| `0x170` EGS_CHECK_SUM_REQ | `0x323` EGS_PICK_UP_FROM_PSHOP_AGENCY_REQ | `0x4D6` EGS_WARP_BY_BUTTON_ACK |
| `0x171` EGS_CHECK_SUM_ACK | `0x324` EGS_PICK_UP_FROM_PSHOP_AGENCY_ACK | `0x4D7` EGS_UPDATE_MAX_LEVEL_NOT |
| `0x172` EGS_KNM_REQUEST_NEW_FRIEND_INFO_REQ | `0x325` EGS_ADMIN_PSHOP_AGENCY_CHEAT_REQ | `0x4D8` EGS_UPDATE_DUNGEON_STATUS_NOT |
| `0x173` EGS_KNM_REQUEST_NEW_FRIEND_INFO_ACK | `0x326` EGS_SECOND_SECURITY_INFO_NOT | `0x4D9` EGS_UPDATE_CODE_EVENT_NOT |
| `0x174` EGS_KNM_INVITE_REQ | `0x327` EGS_AUTH_SECOND_SECURITY_REQ | `0x4DA` EGS_UPDATE_WARP_VIP_NOT |
| `0x175` EGS_KNM_INVITE_ACK | `0x328` EGS_AUTH_SECOND_SECURITY_ACK | `0x4DB` EGS_CLIENT_DIRECT_CONNECT_AUTH_PCBAG_REQ |
| `0x176` EGS_KNM_INVITE_NOT | `0x329` EGS_CREATE_SECOND_SECURITY_REQ | `0x4DC` EGS_CLIENT_DIRECT_CONNECT_AUTH_PCBAG_ACK |
| `0x177` EGS_KNM_INVITE_RESULT_NOT | `0x32A` EGS_CREATE_SECOND_SECURITY_ACK | `0x4DD` EGS_OPEN_RANDOM_ITEM_DEVELOPER_REQ |
| `0x178` EGS_KNM_TOGETHER_REQ | `0x32B` EGS_DELETE_SECOND_SECURITY_REQ | `0x4DE` EGS_OPEN_RANDOM_ITEM_DEVELOPER_ACK |
| `0x179` EGS_KNM_TOGETHER_ACK | `0x32C` EGS_DELETE_SECOND_SECURITY_ACK | `0x4DF` EGS_CLIENT_POPRT_CHANGE_REQUEST_INFO_NOT |
| `0x17A` EGS_REQUEST_TRADE_REQ | `0x32D` EGS_DELETE_SECOND_SECURITY_VERIFY_REQ | `0x4E0` EGS_EVENT_QUEST_CHECK_FOR_ADMIN_NOT |
| `0x17B` EGS_REQUEST_TRADE_ACK | `0x32E` EGS_DELETE_SECOND_SECURITY_VERIFY_ACK | `0x4E1` EGS_SKILL_USE_REQ |
| `0x17C` EGS_REQUEST_TRADE_NOT | `0x32F` EGS_CHANGE_SECOND_SECURITY_PW_REQ | `0x4E2` EGS_READY_TO_SOSUN_EVENT_REQ |
| `0x17D` EGS_REQUEST_TRADE_REPLY_NOT | `0x330` EGS_CHANGE_SECOND_SECURITY_PW_ACK | `0x4E3` EGS_READY_TO_SOSUN_EVENT_ACK |
| `0x17E` EGS_REQUEST_TRADE_DENY_NOT | `0x331` EGS_COMPARE_SECOND_SECURITY_PW_REQ | `0x4E4` EGS_MOMOTI_QUIZ_EVENT_REQ |
| `0x17F` EGS_CREATE_TRADE_NOT | `0x332` EGS_COMPARE_SECOND_SECURITY_PW_ACK | `0x4E5` EGS_MOMOTI_QUIZ_EVENT_ACK |
| `0x180` EGS_BREAK_TRADE_REQ | `0x333` EGS_CHECK_SECOND_SECURITY_PW_CHRACTER_LIST_REQ | `0x4E6` ECH_GET_SERVER_TIME_REQ |
| `0x181` EGS_BREAK_TRADE_ACK | `0x334` EGS_CHECK_SECOND_SECURITY_PW_CHRACTER_LIST_ACK | `0x4E7` ECH_GET_SERVER_TIME_ACK |
| `0x182` EGS_BREAK_TRADE_NOT | `0x335` EGS_PARTY_CHANGE_CHECK_MIN_LEVEL_REQ | `0x4E8` EGS_QUEST_POINT_COUNT_SYSTEM_NOT |
| `0x183` EGS_TRADE_USER_INFO_NOT | `0x336` EGS_PARTY_CHANGE_CHECK_MIN_LEVEL_ACK | `0x4E9` EGS_EXCHANGE_CASH_CLIENT_NOT |
| `0x184` EGS_JOIN_TRADE_NOT | `0x337` EGS_PARTY_CHANGE_CHECK_MIN_LEVEL_NOT | `0x4EA` EGS_GOD_SUPPORT_EVENT_TIME_NOT |
| `0x185` EGS_UPDATE_TRADE_ITEM_REQ | `0x338` EGS_EAT_SPECIAL_FEED_NOT | `0x4EB` EGS_USE_PROPOSE_ITEM_REQ |
| `0x186` EGS_UPDATE_TRADE_ITEM_ACK | `0x339` EGS_COME_BACK_USER_NOT | `0x4EC` EGS_USE_PROPOSE_ITEM_ACK |
| `0x187` EGS_UPDATE_TRADE_ITEM_NOT | `0x33A` EGS_COME_BACK_BUFF_NOT | `0x4ED` EGS_EVENT_PROPOSE_NOT |
| `0x188` EGS_UPDATE_TRADE_ED_REQ | `0x33B` EGS_CHANGE_PARTY_TYPE_REQ | `0x4EE` EGS_EVENT_PROPOSE_ACK |
| `0x189` EGS_UPDATE_TRADE_ED_ACK | `0x33C` EGS_CHANGE_PARTY_TYPE_ACK | `0x4EF` EGS_EVENT_PROPOSE_AGREE_NOT |
| `0x18A` EGS_UPDATE_TRADE_ED_NOT | `0x33D` EGS_CHANGE_PARTY_TYPE_NOT | `0x4F0` EGS_EVENT_PROPOSE_RESULT_NOT |
| `0x18B` EGS_OFFER_TRADE_REQ | `0x33E` EGS_PVP_PARTY_CHANGE_MATCH_INFO_REQ | `0x4F1` EGS_EVENT_PROPOSE_RESULT_ACCEPTOR_NOT |
| `0x18C` EGS_OFFER_TRADE_ACK | `0x33F` EGS_PVP_PARTY_CHANGE_MATCH_INFO_ACK | `0x4F2` EGS_USE_DIVORCE_ITEM_REQ |
| `0x18D` EGS_OFFER_TRADE_NOT | `0x340` EGS_PVP_PARTY_CHANGE_MATCH_INFO_NOT | `0x4F3` EGS_USE_DIVORCE_ITEM_ACK |
| `0x18E` EGS_APPROVE_TRADE_REQ | `0x341` EGS_REQUEST_MATCH_MAKING_REQ | `0x4F4` EGS_DIVORCE_NOT |
| `0x18F` EGS_APPROVE_TRADE_ACK | `0x342` EGS_REQUEST_MATCH_MAKING_ACK | `0x4F5` EGS_CHANGE_PET_ID_NOT |
| `0x190` EGS_APPROVE_TRADE_NOT | `0x343` EGS_REG_MATCH_WAIT_LIST_SUCCESS_NOT | `0x4F6` EGS_USE_SPIRIT_REWARD_REQ |
| `0x191` EGS_TRADE_COMPLETE_NOT | `0x344` EGS_CANCEL_MATCH_MAKING_REQ | `0x4F7` EGS_USE_SPIRIT_REWARD_ACK |
| `0x192` EGS_REPAIR_ITEM_REQ | `0x345` EGS_CANCEL_MATCH_MAKING_ACK | `0x4F8` EGS_RELEASE_PET_ACK |
| `0x193` EGS_REPAIR_ITEM_ACK | `0x346` EGS_UNREG_MATCH_WAIT_LIST_NOT | `0x4F9` EGS_RELEASE_PET_NOT |
| `0x194` EGS_REPAIR_ITEM_NOT | `0x347` EGS_MATCH_CLOSE_NOT | `0x4FA` EGS_SHOW_DISCONNECT_REASON_NOT |
| `0x195` EGS_CREATE_TC_ROOM_REQ | `0x348` EGS_MATCH_MAKING_SUCCESS_NOT | `0x4FB` EGS_CUBE_IN_ITEM_MAPPING_NOT |
| `0x196` EGS_CREATE_TC_ROOM_ACK | `0x349` EGS_MATCH_MAKING_SUCCESS_REPLY_NOT | `0x4FC` EGS_USE_RECRUIT_TICKET_REQ |
| `0x197` EGS_END_TC_GAME_REQ | `0x34A` EGS_GAME_START_PVP_MATCH_NOT | `0x4FD` EGS_USE_RECRUIT_TICKET_ACK |
| `0x198` EGS_END_TC_GAME_ACK | `0x34B` EGS_PVP_NPC_UNIT_RE_BIRTH_POS_REQ | `0x4FE` EGS_REGISTER_RECRUITER_REQ |
| `0x199` EGS_SET_TC_REMAINING_TIME_REQ | `0x34C` EGS_PVP_NPC_UNIT_RE_BIRTH_POS_ACK | `0x4FF` EGS_REGISTER_RECRUITER_ACK |
| `0x19A` EGS_SET_TC_REMAINING_TIME_ACK | `0x34D` EGS_PVP_NPC_UNIT_INFO_TO_SERVER_REQ | `0x500` EGS_REGISTER_RECRUITER_NOT |
| `0x19B` EGS_LEAVE_TC_ROOM_REQ | `0x34E` EGS_PVP_NPC_UNIT_INFO_TO_SERVER_ACK | `0x501` EGS_RECRUIT_RECRUITER_INFO_NOT |
| `0x19C` EGS_LEAVE_TC_ROOM_ACK | `0x34F` EGS_OUT_USER_RETAINING_REQ | `0x502` EGS_GET_RECRUIT_RECRUITER_LIST_REQ |
| `0x19D` EGS_OPEN_RANDOM_ITEM_REQ | `0x350` EGS_OUT_USER_RETAINING_ACK | `0x503` EGS_GET_RECRUIT_RECRUITER_LIST_ACK |
| `0x19E` EGS_OPEN_RANDOM_ITEM_ACK | `0x351` EGS_RETAINING_SELECT_REWARD_REQ | `0x504` EGS_GET_EVENT_INFO_REQ |
| `0x19F` EGS_ITEM_MANUFACTURE_REQ | `0x352` EGS_RETAINING_SELECT_REWARD_ACK | `0x505` EGS_GET_EVENT_INFO_ACK |
| `0x1A0` EGS_ITEM_MANUFACTURE_ACK | `0x353` EGS_ADMIN_NPC_UNIT_CREATE_REQ | `0x506` ESG_REWARD_DB_DATA_NOT |
| `0x1A1` EGS_KNPROTECT_AUTH_CHECK_NOT | `0x354` EGS_ADMIN_NPC_UNIT_CREATE_ACK | `0x507` EGS_EVENT_NOTE_VIEW_REQ |
| `0x1A2` EGS_KNPROTECT_USER_SHOWDOWN_NOT | `0x355` EGS_ADMIN_NPC_UNIT_CREATE_NOT | `0x508` EGS_EVENT_NOTE_VIEW_ACK |
| `0x1A3` ENX_USER_LOGIN_NOT | `0x356` EGS_CHECK_MACHINE_ID_REQ | `0x509` EGS_GLOBAL_MISSION_UPDATE_NOT |
| `0x1A4` EGS_ADD_ON_STAT_REQ | `0x357` EGS_CHECK_MACHINE_ID_ACK | `0x50A` EGS_2013_EVENT_MISSION_COMPLETE_REQ |
| `0x1A5` EGS_ADD_ON_STAT_ACK | `0x358` EGS_TOONILAND_USER_ID_NOT | `0x50B` EGS_2013_EVENT_MISSION_COMPLETE_ACK |
| `0x1A6` EGS_ADD_ON_STAT_NOT | `0x359` EGS_ADMIN_CHANNELING_CODE_CHEAT_NOT | `0x50C` EGS_2014_EVENT_MISSION_COMPLETE_REQ |
| `0x1A7` EGS_APPLY_COUPON_REQ | `0x35A` EGS_HENIR_REWARD_COUNT_NOT | `0x50D` EGS_2014_EVENT_MISSION_COMPLETE_ACK |
| `0x1A8` EGS_APPLY_COUPON_ACK | `0x35B` EGS_ADMIN_HENIR_REWARD_CHEAT_NOT | `0x50E` EGS_UNLIMITED_SECOND_CHANGE_JOB_NOT |
| `0x1A9` EGS_PURCHASED_CASH_ITEM_LIST_REQ | `0x35C` EGS_GOOD_JOB_36_REQ | `0x50F` EGS_START_CHECK_POWER_REQ |
| `0x1AA` EGS_PURCHASED_CASH_ITEM_LIST_ACK | `0x35D` EGS_GOOD_JOB_37_REQ | `0x510` EGS_START_CHECK_POWER_ACK |
| `0x1AB` EGS_GET_PURCHASED_CASH_ITEM_REQ | `0x35E` EGS_GOOD_JOB_38_REQ | `0x511` EGS_UPDATE_CHECK_POWER_NOT |
| `0x1AC` EGS_GET_PURCHASED_CASH_ITEM_ACK | `0x35F` EGS_GOOD_JOB_39_REQ | `0x512` EGS_SET_MULTIPLYER |
| `0x1AD` EGS_FRAME_AVERAGE_REQ | `0x360` EGS_GOOD_JOB_40_REQ | `0x513` EGS_CHECK_POWER_RESULT_NOT |
| `0x1AE` EGS_FRAME_AVERAGE_ACK | `0x361` EGS_CHANGE_RANDOM_QUEST_NOT | `0x514` EGS_BUY_UI_SETTING_REQ |
| `0x1AF` EGS_CHANGE_NICK_NAME_REQ | `0x362` ECH_HACKING_TOOL_LIST_REQ | `0x515` EGS_BUY_UI_SETTING_ACK |
| `0x1B0` EGS_CHANGE_NICK_NAME_ACK | `0x363` ECH_HACKING_TOOL_LIST_ACK | `0x516` EGS_GET_TIME_CONTROL_ITME_LIST_NOT |
| `0x1B1` EGS_ADMIN_CHANGE_SPIRIT_REQ | `0x364` EGS_ADMIN_ED_MONITORING_CHEAT_NOT | `0x517` EGS_GET_TIME_CONTROL_ITME_TALK_LIST_REQ |
| `0x1B2` EGS_ADMIN_CHANGE_SPIRIT_ACK | `0x365` EGS_ED_MONITORING_BLOCK_REQ | `0x518` EGS_GET_TIME_CONTROL_ITME_TALK_LIST_ACK |
| `0x1B3` EGS_ADMIN_SET_PC_BANG_REQ | `0x366` EGS_ED_MONITORING_BLOCK_ACK | `0x519` EGS_EVENT_CHUNG_GIVE_ITEM_NOT |
| `0x1B4` EGS_ADMIN_SET_PC_BANG_ACK | `0x367` EGS_COMMUNITY_USER_LIST_MONITORING_MODE_REQ | `0x51A` EGS_EVENT_CHUNG_GIVE_ITEM_REQ |
| `0x1B5` EGS_ADMIN_CHANGE_VSPOINT_REQ | `0x368` EGS_CASH_SHOP_OPEN_NOT | `0x51B` EGS_EVENT_CHUNG_GIVE_ITEM_ACK |
| `0x1B6` EGS_ADMIN_CHANGE_VSPOINT_ACK | `0x369` EGS_SHUT_DOWN_MESSAGE_NOT | `0x51C` EGS_EVENT_COBO_DUNGEON_FIELD_NOT |
| `0x1B7` EGS_CHECK_BALANCE_REQ | `0x36A` ECH_NEW_SERVER_SN_NOT | `0x51D` EGS_EVENT_COBO_DUNGEON_FIELD_REQ |
| `0x1B8` EGS_CHECK_BALANCE_ACK | `0x36B` EGS_BUY_UNIT_CLASS_CHANGE_NOT | `0x51E` EGS_EVENT_COBO_DUNGEON_FIELD_ACK |
| `0x1B9` EGS_CREATE_PERSONAL_SHOP_REQ | `0x36C` EGS_CHANGE_PVP_ITEM_POS_REQ | `0x51F` EGS_EVENT_COBO_DUNGEON_CLEAR_COUNT_NOT |
| `0x1BA` EGS_CREATE_PERSONAL_SHOP_ACK | `0x36D` EGS_CHANGE_PVP_ITEM_POS_ACK | `0x520` EGS_EVENT_COBO_FIELD_MONSTER_KILL_NOT |
| `0x1BB` EGS_REG_PERSONAL_SHOP_ITEM_REQ | `0x36E` EGS_CHANGE_PVP_ITEM_POS_NOT | `0x521` EGS_EVENT_COBO_ITEM_GIVE_CHEAT_NOT |
| `0x1BC` EGS_REG_PERSONAL_SHOP_ITEM_ACK | `0x36F` EGS_SORT_CATEGORY_ITEM_REQ | `0x522` EGS_EVENT_VALENTINE_DUNGEON_GIVE_ITEM_NOT |
| `0x1BD` EGS_BUY_PERSONAL_SHOP_ITEM_REQ | `0x370` EGS_SORT_CATEGORY_ITEM_ACK | `0x523` EGS_EVENT_VALENTINE_DUNGEON_GIVE_ITEM_CHEAT_NOT |
| `0x1BE` EGS_BUY_PERSONAL_SHOP_ITEM_ACK | `0x371` EGS_JOIN_BATTLE_FIELD_REQ | `0x524` ECH_PCBANG_IP_AND_MAC_INFO_NOT |
| `0x1BF` EGS_BUY_PERSONAL_SHOP_ITEM_COMPLETE_NOT | `0x372` EGS_JOIN_BATTLE_FIELD_ACK | `0x525` EGS_MANUFACTURE_PERIOD_SETTING_REQ |
| `0x1C0` EGS_UPDATE_PERSONAL_SHOP_ITEM_INFO_NOT | `0x373` EGS_JOIN_BATTLE_FIELD_NOT | `0x526` EGS_MANUFACTURE_PERIOD_SETTING_ACK |
| `0x1C1` EGS_BREAK_PERSONAL_SHOP_REQ | `0x374` EGS_LEAVE_BATTLE_FIELD_NOT | `0x527` EGS_CASH_DIRECT_CHARGE_CN_REQ |
| `0x1C2` EGS_BREAK_PERSONAL_SHOP_ACK | `0x375` EGS_BATTLE_FIELD_JOIN_USER_LOAD_COMPLETE_NOT | `0x528` EGS_CASH_DIRECT_CHARGE_CN_ACK |
| `0x1C3` EGS_BREAK_PERSONAL_SHOP_NOT | `0x376` EGS_BATTLE_FIELD_NPC_LOAD_NOT | `0x529` EGS_CASH_DIRECT_CHARGE_CN_NOT |
| `0x1C4` EGS_JOIN_PERSONAL_SHOP_REQ | `0x377` EGS_BATTLE_FIELD_NPC_LOAD_COMPLETE_REQ | `0x52A` EGS_4TH_ANNIV_EVENT_REWARD_REQ |
| `0x1C5` EGS_JOIN_PERSONAL_SHOP_ACK | `0x378` EGS_BATTLE_FIELD_NPC_LOAD_COMPLETE_ACK | `0x52B` EGS_4TH_ANNIV_EVENT_REWARD_ACK |
| `0x1C6` EGS_LEAVE_PERSONAL_SHOP_REQ | `0x379` EGS_BATTLE_FIELD_NPC_P2P_SYNC_NOT | `0x52C` EGS_CLIENT_EVENT_ID_END |

## Appendix B — key function address map

VA = virtual address in `x2.exe` (ImageBase `0x32830000`). For raw-file disassembly: `file_offset = VA − 0x32830C00`. Line refs are into `data/x2.exe.c`.

| component | function | VA / line |
|---|---|---|
| framing | KSession::SendPacket (KEvent*) | `x2.exe.c:2545339–2545700` |
| framing | SendPacket<KEGS_X> template (example) | `0x32E50F00` |
| framing | KSocketObject::SendData (call) | `x2.exe.c:2545653` |
| framing | KSkSession::OnRecvCompleted | `x2.exe.c:2544556` |
| framing | KSkSession::OnAcceptConnection (SA handshake, event 1) | `0x333B43F0` |
| framing | KSession::Tick (heartbeat, event 0) | `x2.exe.c:2545700` |
| serializer | SerializeHelper::PutInto (nested/BUFFER) | `0x333C50C0` |
| serializer | SerializeHelper::GetFrom (nested/BUFFER) | `0x333C5040` |
| serializer | KSerBuffer::Write / Read | `0x333C52C0 / asserts SerBuffer.cpp:0x27-28` |
| serializer | KSerBuffer::Compress / UnCompress | `0x333C4EB0 / 0x333C5190` |
| serializer | WriteTag / ReadAndCheckTag | `0x333C4D40 / 0x333C4D00` |
| serializer | BeginWriting / BeginReading / EndReading | `0x333C3CF0 / 0x333C3CB0 / 0x333C3D30` |
| serializer | GetRaw / GetReadLength / Put(u32) | `0x333C4690 / 0x333C4750 / 0x333C4A40` |
| serializer | ByteOrder::Swap* helpers | `0x333C53D0–0x333C54C0` |
| serializer | primitive Put/Get overloads | `see §2.2 table` |
| serializer | Put<map<i64,i64>> / Put<map<int,int>> | `x2.exe.c:628749 / 628924` |
| serializer | Put<set<i64>> / Put<vector<short>> / Put<vector<int>> | `x2.exe.c:629626 / 629665 / 629730` |
| serializer | Put<vector<KRoomSlotInfo>> (stride 425) | `x2.exe.c:630524` |
| serializer | Put<set<int>> / Get<set<int>> | `x2.exe.c:629587 / 607918` |
| envelope | SerializeHelper::PutInto(KEvent*) | `0x333B1F80` |
| envelope | SerializeHelper::GetFrom(KEvent*) | `0x333B1D90` |
| dispatch | CX2Main::MsgProc (client) | `x2.exe.c:530498` |
| dispatch | CX2ChatBox::UICustomEventProc (client) | `x2.exe.c:470380` |
| security | KSecureBuffer::Create_Local (blob assembly) | `x2.exe.c:2564715` |
| security | KSecureBuffer::GenerateCrypt_Local / GeneratePadding_Local | `x2.exe.c:2564865 / 2564962` |
| security | KSecureBuffer::GenerateIV_Local | `x2.exe.c:2564920` |
| security | KSecureBuffer::GetMaxPadSize_Local / GetDataPtr | `x2.exe.c:2565151 / 2565140` |
| security | KSecureBuffer::GetPayload_Local (decrypt+unpad) | `x2.exe.c:2565282` |
| security | KSecureBuffer::GetSize / IsAuthentic_Local | `0x333CFFB0 / 0x333CFFC0` |
| security | KSecureBuffer::IsValidICV_Local / IsValidPadding | `0x333D0040 / x2.exe.c:2565821` |
| security | KSecurityAssociation::Decryption / Encryption | `x2.exe.c:2563128 / 2563253` |
| security | KSecurityAssociation::GenerateICV (HMAC-MD5, 10 B) | `x2.exe.c:2563367` |
| security | KSecurityAssociation::GetSequenceNum / IncrSequenceNum | `0x333CDB40 / 0x333CDB70` |
| security | KSecurityAssociation::IsValidSequenceNum | `0x333CDB80` |
| security | KSecurityAssociation::ResetRandomizeKey (MT19937) | `x2.exe.c:2563553` |
| security | KSecurityAssociation ctors / dtor | `x2.exe.c:2562501 / 2562514 / 2562788` |
| security | SerializeHelper::PutInto / GetFrom (KSecurityAssociation) | `0x333CDBD0 / 0x333CDAC0` |
| security | CipherModeBase::SetKey / DES::GetValidKeyLength | `0x333CDB60 / 0x333CDB50` |
| security | KSADatabase ctor / CreateNewSA | `x2.exe.c:2563860 / 2563980` |

CryptoPP RTTI/name strings (file offsets in `data/x2.exe`): `0xE05660`, `0xE05B90`, `0xE05F3E`, `0xE061F8`, `0xE062B8`, `0xE06336`, `0xE01E58`, `0xC9DC80`, `0xD50AFC`, `0xD50D60`, `0xD52070`. Leaked source paths: `KncSecurity\SecureBuffer.cpp`, `KncSecurity\SADatabase.cpp`, `Trunk\X2ServerProtocol\Socket\Session.cpp(.h:153)`, `Serializer\Serializer.cpp`, `Serializer\SerBuffer.cpp` (all under `KNCSDK\Include_2010`).

## Appendix C — tooling and reproduction

| step | tool | output |
|---|---|---|
| 1. struct layouts | `analysis/extract_protocols.py` (parses `x2.exe.h`) | `analysis/structs.pkl` (9,057 structs) |
| 2. event ids | enum scan of `x2.exe.h:42967` | `analysis/event_id_table.txt` (1,305), `analysis/enum_struct_map.json` |
| 3. serializers | `analysis/extract3.py` (indexes `//----- (ADDR)` bodies, PutInto/GetFrom/Put<T>/Get<T>, SendPacket call sites) | `analysis/protocol_catalog.json` (772), `analysis/sendpacket_ids.json` |
| 4. this document | `analysis/render_spec.py` | `analysis/PROTOCOL_SPEC.md`, `analysis/protocol_types.d.ts` |
| 5. reference codec | `analysis/protocol_ref.py` (stdlib-only: DES, KNC padding, HMAC-MD5, framing, serializer, schema, `encode_packet`/`decode_packet`) | `--self-test` T1–T13 (13/13) |
| 6. wire-order audit | `analysis/audit_wire_order.py` (first-occurrence member order of all 1,463 located decompiled bodies vs declared layouts; handles first-member whole-object casts; re-checks the HANDLER_EVIDENCE / DEAD_PACKETS tables) | 753 match · 3 known-order · 1 known-exclude · 1 reviewed · 1 get-only · 11 handler-verified · 2 dead · **0 unexplained** |
| 7. event dispatch | `analysis/extract_dispatch.py` (validates each `switch` as an event dispatcher by requiring the called handler's event id to equal the case label, then reads the payload type at the serializer call site) | `analysis/event_dispatch.json` (1,305 ids → 41 dispatchers, 679 case blocks) |

Reference disassembly: `analysis/text_disasm.txt` (full `objdump -D -b binary -m i386` of `.text`, 0x400–0xC5DB7F; ~195 MB — grep, don't open). PE layout: `.text` RVA `0x1000` raw `0x400` vsize `0xC5D77F`; `.rdata` `0xC5F000`/`0xC5DC00`; `.data` `0xDF5000`/`0xDF3600`; `.rsrc` `0xE22000`/`0xE07000`.
## Appendix D — event dispatch and payload-less events

§6 is keyed by `KEGS_*` **struct**, so it can only describe events that own a dedicated payload struct. `enum SERVER_EVENT_ID` declares **1,305** event ids; `analysis/extract_dispatch.py` recovers what this client does with each of them from its own `switch` statements and records the result per id in `analysis/event_dispatch.json`.

### D.1 How a `switch` was qualified as an event dispatcher

A `case <const>:` label counts only when the handler it calls agrees on the same event id — `case 0x68u: … Handler_EGS_LEAVE_ROOM_ACK`, with `EGS_LEAVE_ROOM_ACK == 0x68`. **41** of the 67 `*::UIServerEventProc` functions pass that test (at least 2 agreeing blocks, or at least 1 in a function with 3 or more cases); together they hold **679** case blocks. The `UICustomEventProc` family scores zero agreements and is excluded: its case values are UI event codes that merely collide with the id range (`case 0x659a:` sitting beside `Handler_EGS_GET_CONNECTION_UNIT_INFO_REQ`, whose id is `0x120`).

Three extraction rules matter:

* a case block ends at the next `case`, at `default:`, or at the end of the function. Without the `default:` cut, the tail of the function — usually a second, non-switch dispatch path — leaks into the last block and contributes payload types that belong to no event;
* payload types are taken from the serializer call site (explicit IDA cast, the declared type of the local passed to `GetFrom`, or `KSerializer::Get<T>`) and scanned statement by statement, because IDA often casts the serializer argument itself: `GetFrom((KSerializer *)&v92[0].m_handle.m_uiMagic, (KPacketOK *)&ks.m_tagsEnabled)`;
* a block that only forwards the raw window message is followed into the handler body (**702** such follows). Handler *names* are never used as the payload type — caveat 11.

### D.2 Dispatchers

| class::function | VA | `x2.exe.c` | cases | agreeing | blocks also calling another event's handler |
|---|---|---|---|---|---|
| `CX2State::UIServerEventProc` | `0x329CDEE0` | 506256 | 105 | 41 | 1 |
| `CX2StateDungeonGame::UIServerEventProc` | `0x32D84540` | 1270199 | 60 | 18 | — |
| `CX2PartyManager::UIServerEventProc` | `0x32B947D0` | 866974 | 49 | 25 | 1 |
| `CX2StatePVPGame::UIServerEventProc` | `0x32F0CDD0` | 1583266 | 45 | 14 | 1 |
| `CX2StatePVPRoom::UIServerEventProc` | `0x32EFFC50` | 1574013 | 36 | 15 | — |
| `CX2StateBattleField::UIServerEventProc` | `0x32D77E00` | 1261485 | 33 | 13 | — |
| `CX2StateServerSelect::UIServerEventProc` | `0x32D99C90` | 1287248 | 33 | 26 | — |
| `CX2SkillTree::UIServerEventProc` | `0x32C3CDD0` | 1001016 | 22 | 16 | — |
| `CX2Community::UIServerEventProc` | `0x32BAAE90` | 883514 | 21 | 11 | — |
| `CX2StateDungeonRoom::UIServerEventProc` | `0x32F19E90` | 1593040 | 21 | 3 | — |
| `CX2UIInventory::UIServerEventProc` | `0x32BD3B60` | 915404 | 19 | 16 | — |
| `CX2UIPersonalTrade::UIServerEventProc` | `0x331E5D70` | 2115844 | 17 | 8 | — |
| `CX2PetManager::UIServerEventProc` | `0x32B3E040` | 795103 | 16 | 11 | — |
| `CX2UIPersonalShop::UIServerEventProc` | `0x32C04520` | 954151 | 15 | 7 | 3 |
| `CX2GuildManager::UIServerEventProc` | `0x32CFF3E0` | 1162624 | 15 | 14 | — |
| `CX2RelationshipManager::UIServerEventProc` | `0x32D0F2E0` | 1174841 | 12 | 9 | — |
| `CX2StateMenu::UIServerEventProc` | `0x32ED0710` | 1537849 | 12 | 2 | 2 |
| `CX2StateField::UIServerEventProc` | `0x32F28160` | 1603588 | 12 | 7 | — |
| `CX2PostBox::UIServerEventProc` | `0x32CA85F0` | 1091478 | 11 | 11 | — |
| `CX2StateDungeonResult::UIServerEventProc` | `0x32F38520` | 1615436 | 10 | 2 | — |
| `CX2CashShop::UIServerEventProc` | `0x32C8F250` | 1071438 | 8 | 8 | — |
| `CX2BossRaidManager::UIServerEventProc` | `0x32D92120` | 1281319 | 8 | 4 | — |
| `CX2UIGuildBoard::UIServerEventProc` | `0x332107C0` | 2149729 | 8 | 7 | 1 |
| `CX2ChatBox::UIServerEventProc` | `0x329A8960` | 475530 | 7 | 6 | — |
| `CX2RidingPetManager::UIServerEventProc` | `0x32C6F100` | 1044496 | 7 | 6 | — |
| `CX2TutorSystem::UIServerEventProc` | `0x32EB93E0` | 1519587 | 7 | 5 | — |
| `CX2StatePVPResult::UIServerEventProc` | `0x32F2DE40` | 1607856 | 7 | 5 | — |
| `CX2UIQuestNew::UIServerEventProc` | `0x32CE4810` | 1139745 | 6 | 4 | — |
| `CX2SecurityPad::UIServerEventProc` | `0x32E7BE20` | 1469474 | 6 | 5 | — |
| `CX2StatePvPLobby::UIServerEventProc` | `0x32EF3140` | 1564401 | 6 | 5 | 1 |
| `CX2StateWeddingGame::UIServerEventProc` | `0x32F459C0` | 1625634 | 6 | 5 | 2 |
| `CX2UIShop::UIServerEventProc` | `0x331F1480` | 2124544 | 6 | 3 | — |
| `CX2TitleManager::UIServerEventProc` | `0x32D54A50` | 1234847 | 5 | 3 | — |
| `CX2StateTrainingGame::UIServerEventProc` | `0x32F40DA0` | 1621735 | 5 | 1 | 1 |
| `CX2PremiumBuffManager::UIServerEventProc` | `0x32D1E200` | 1187457 | 4 | 3 | — |
| `CX2UIHeroMatch::UIServerEventProc` | `0x331DC450` | 2108138 | 4 | 4 | — |
| `CX2TFieldGame::UIServerEventProc` | `0x32C1EF20` | 975669 | 3 | 3 | — |
| `CX2StateCreateUnit::UIServerEventProc` | `0x32EE7850` | 1555246 | 3 | 3 | — |
| `CX2StateSquareGame::UIServerEventProc` | `0x32F24D90` | 1601390 | 3 | 2 | 1 |
| `CX2UIQuickSlot::UIServerEventProc` | `0x32F531A0` | 1637225 | 3 | 3 | — |
| `CX2UIPrivateBank::UIServerEventProc` | `0x3321DD60` | 2160195 | 3 | 1 | — |

The last column is not a contradiction: receiving an ACK and then sending the follow-up request happens in the same block (`case 0x1BE` `EGS_BUY_PERSONAL_SHOP_ITEM_ACK` also calls `Handler_EGS_LEAVE_PERSONAL_SHOP_REQ`). 14 of 679 blocks carry such an extra call.

### D.3 What the wire carries, per event id

| payload class | events | meaning |
|---|---|---|
| `own-struct` | 375 | the event's own `KEGS_*` struct, catalogued in §6 |
| `shared-struct` | 98 | a generic payload with no event of its own: 94 read `KPacketOK` (one `int`), 2 `KQuestAck`, 1 `KPacketReason`, 1 `KTutorialUnitInfo` |
| `aliased-struct` | 35 | another event's `KEGS_*` struct is read instead — D.4 |
| `primitive` | 4 | a bare scalar read straight off the wire — D.4 |
| `empty-packet` | 35 | dispatched, nothing read: the envelope alone carries the event — D.5 |
| `unread-at-dispatch` | 31 | a catalogued struct exists but no read is reachable from the dispatch site (IDA renamed the handler, or the call goes through a vtable slot) |
| `not-dispatched` | 727 | no validated dispatch site in this client |

### D.4 Events whose payload is not their own struct

These are the cases a struct-keyed catalog cannot express: the event id and the payload type disagree. One struct can serve several events — `KEGS_JOIN_ROOM_NOT` is read for 3 event ids; `KEGS_JOIN_ROOM_ACK` is read for 2 event ids; `KEGS_SEARCH_UNIT_ACK` is read for 2 event ids — and a single event can be answered with the request struct it belongs to (`EGS_PARTY_CHANGE_DUNGEON_NOT` reads `KEGS_PARTY_CHANGE_DUNGEON_REQ`).

| event id | event | §6 struct for this event | payload actually read |
|---|---|---|---|
| `0x0066` | `EGS_QUICK_JOIN_ACK` | `KEGS_QUICK_JOIN_ACK` | `KEGS_JOIN_ROOM_ACK` |
| `0x00e6` | `EGS_NOTIFY_MSG_NOT` | `—` | `KEGS_NOTIFY_MSG_REQ` |
| `0x0121` | `EGS_GET_CONNECTION_UNIT_INFO_ACK` | `—` | `KEGS_SEARCH_UNIT_ACK` |
| `0x014d` | `EGS_PARTY_CHANGE_DUNGEON_NOT` | `—` | `KEGS_PARTY_CHANGE_DUNGEON_REQ` |
| `0x016c` | `EGS_DEL_BLACKLIST_USER_ACK` | `—` | `KEGS_NEW_BLACKLIST_USER_ACK` |
| `0x0194` | `EGS_REPAIR_ITEM_NOT` | `—` | `KEGS_CHANGE_EQUIPPED_ITEM_IN_SQUARE_NOT` |
| `0x01e5` | `EGS_RENEWAL_LETTER_ACK` | `—` | `KEGS_NEW_POST_LETTER_INFO_NOT` |
| `0x01ec` | `EGS_PRESENT_CASH_ITEM_ACK` | `—` | `KEGS_BUY_CASH_ITEM_ACK` |
| `0x0206` | `EGS_GET_PURCHASED_PACKAGE_CASH_ITEM_ACK` | `—` | `KEGS_GET_PURCHASED_CASH_ITEM_ACK` |
| `0x021e` | `EGS_DEL_POST_BLACK_LIST_ACK` | `—` | `KEGS_NEW_POST_BLACK_LIST_ACK` |
| `0x0228` | `EGS_ADMIN_GET_TITLE_CHEAT_ACK` | `—` | `KEGS_ADMIN_CHANGE_UNIT_CLASS_ACK` |
| `0x027e` | `EGS_UNSEAL_ITEM_ACK` | `—` | `KEGS_SEAL_ITEM_ACK` |
| `0x028e` | `EGS_JOIN_GUILD_SUCCESS_NOT` | `—` | `KEGS_GUILD_INFO_NOT` |
| `0x02ca` | `EGS_MODIFY_REG_GUILD_AD_ACK` | `—` | `KEGS_REGISTRATION_GUILD_AD_ACK` |
| `0x02ff` | `EGS_CHANGE_PET_NAME_ACK` | `KEGS_CHANGE_PET_NAME_ACK` | `KEGS_CREATE_PET_ACK` |
| `0x030b` | `EGS_WORLD_TRIGGER_RELOCATION_NOT` | `—` | `KEGS_WORLD_TRIGGER_RELOCATION_REQ` |
| `0x0318` | `EGS_CREATE_PSHOP_AGENCY_ACK` | `—` | `KEGS_CREATE_PERSONAL_SHOP_ACK` |
| `0x031b` | `EGS_REG_PSHOP_AGENCY_ITEM_ACK` | `—` | `KEGS_REG_PERSONAL_SHOP_ITEM_ACK` |
| `0x0340` | `EGS_PVP_PARTY_CHANGE_MATCH_INFO_NOT` | `—` | `KEGS_PVP_PARTY_CHANGE_MATCH_INFO_REQ` |
| `0x036e` | `EGS_CHANGE_PVP_ITEM_POS_NOT` | `—` | `KEGS_CHANGE_PVP_ITEM_POS_REQ` |
| `0x0373` | `EGS_JOIN_BATTLE_FIELD_NOT` | `—` | `KEGS_JOIN_ROOM_NOT` |
| `0x03c5` | `EGS_ADMIN_NOTIFY_HERO_PVP_USER_NOT` | `—` | `KEGS_ADMIN_NOTIFY_HERO_PVP_USER_REQ` |
| `0x03d7` | `EGS_SYNC_BATTLE_FIELD_DAMAGED_MAP_NOT` | `—` | `KEGS_BATTLE_FIELD_NPC_DAMAGED_MAP_ACK` |
| `0x03ea` | `EGS_ADMIN_HERO_PVP_USER_ADD_ACK` | `—` | `KEGS_ADMIN_HERO_PVP_USER_ADD_REQ` |
| `0x03ec` | `EGS_ADMIN_HERO_PVP_USER_REMOVE_ACK` | `—` | `KEGS_ADMIN_HERO_PVP_USER_ADD_REQ` |
| `0x03ef` | `EGS_DEFENCE_DUNGEON_GAME_START_NOT` | `KEGS_DEFENCE_DUNGEON_GAME_START_NOT` | `KEGS_PARTY_GAME_START_NOT` |
| `0x0412` | `EGS_JOIN_WEDDING_HALL_NOT` | `—` | `KEGS_JOIN_ROOM_NOT` |
| `0x041f` | `EGS_START_WEDDING_AGREE_NOT` | `—` | `KEGS_START_WEDDING_ASK_ACK` |
| `0x0422` | `EGS_CHANGE_LOVE_WORD_ACK` | `—` | `KEGS_COUPLE_PROPOSE_ACK` |
| `0x042d` | `EGS_UNSUMMON_RIDING_PET_NOT` | `KEGS_UNSUMMON_RIDING_PET_NOT` | `KEGS_SUMMON_RIDING_PET_NOT` |
| `0x047e` | `EGS_GET_NEXT_SKILL_PAGE_ED_ACK` | `—` | `KEGS_GET_NEXT_BANK_ED_ACK` |
| `0x048a` | `EGS_ENTRY_POINT_CHECK_NICK_NAME_ACK` | `—` | `KEGS_CHECK_NICK_NAME_ACK` |
| `0x04a2` | `EGS_BILL_GET_PURCHASED_CASH_ITEM_ACK` | `—` | `KEGS_GET_PURCHASED_CASH_ITEM_ACK` |
| `0x04d2` | `EGS_ADVERTISEMENT_EVENT_INFO_NOT` | `—` | `KEGS_TIME_EVENT_INFO_NOT` |
| `0x0513` | `EGS_CHECK_POWER_RESULT_NOT` | `—` | `KEGS_UPDATE_CHECK_POWER_NOT` |
| `0x00a0` | `EGS_REMAINING_PLAY_TIME_NOT` | `—` | `float` (bare scalar) |
| `0x02b9` | `EGS_CHANGE_PVP_ITEMMODE_NOT` | `—` | `bool` (bare scalar) |
| `0x0337` | `EGS_PARTY_CHANGE_CHECK_MIN_LEVEL_NOT` | `—` | `bool` (bare scalar) |
| `0x03cf` | `EGS_SUPPORT_MATERIAL_EVENT_TIME_ACK` | `—` | `bool` (bare scalar) |

### D.5 Empty-packet events

Dispatched, and nothing is read from the payload: the block acts on the fact of the event alone (`EGS_BAN_USER_NOT` calls `SetBan(true)`, `EGS_START_REWARD_BOX_SELECT_NOT` sets a flag, `EGS_USER_UNIT_RE_BIRTH_POS_ACK` only drops the queued packet). The server may still write fields here; this client does not read them.

| event id | event | states dispatching it |
|---|---|---|
| `0x0072` | `EGS_BAN_USER_NOT` | 4 |
| `0x0097` | `EGS_GAME_LOADING_ALL_UNIT_OK_NOT` | 2 |
| `0x00a1` | `EGS_PLAY_TIME_OUT_NOT` | 3 |
| `0x00a6` | `EGS_USER_UNIT_RE_BIRTH_POS_ACK` | 1 |
| `0x00d0` | `EGS_START_REWARD_BOX_SELECT_ACK` | 1 |
| `0x00d1` | `EGS_START_REWARD_BOX_SELECT_NOT` | 1 |
| `0x00d7` | `EGS_CHANGE_DUNGEON_DIFFICULTY_NOT` | 1 |
| `0x00ea` | `EGS_CLIENT_QUIT_ACK` | 1 |
| `0x010e` | `EGS_GAME_LOADING_TIME_OUT_NOT` | 2 |
| `0x0136` | `EGS_EXPIRE_SKILL_SLOT_NOT` | 1 |
| `0x0159` | `EGS_PARTY_BAN_USER_NOT` | 1 |
| `0x015c` | `EGS_PARTY_CHANGE_GET_ITEM_TYPE_NOT` | 1 |
| `0x015f` | `EGS_PARTY_CHANGE_NUM_OF_PER_NOT` | 1 |
| `0x018d` | `EGS_OFFER_TRADE_NOT` | 1 |
| `0x0190` | `EGS_APPROVE_TRADE_NOT` | 1 |
| `0x01c0` | `EGS_UPDATE_PERSONAL_SHOP_ITEM_INFO_NOT` | 1 |
| `0x01fa` | `EGS_CASH_PRODUCT_INFO_CHANGED_NOT` | 1 |
| `0x0201` | `EGS_GUEST_USER_LIMIT_LEVEL_NOT` | 1 |
| `0x020d` | `EGS_NEW_RECORD_RANKING_SUCCESS_NOT` | 1 |
| `0x0240` | `EGS_DISCONNECT_FOR_SERVER_SELECT_ACK` | 1 |
| `0x0242` | `EGS_DISCONNECT_FOR_CHANNEL_CHANGE_ACK` | 1 |
| `0x0244` | `ECH_DISCONNECT_ACK` | 1 |
| `0x0247` | `EGS_DELETE_NICK_NAME_SUCCESS_NOT` | 1 |
| `0x02a4` | `EGS_TRAFFIC_ATTACKER_NOT` | 1 |
| `0x02bc` | `EGS_CLEAR_TEMP_INVENTORY_NOT` | 1 |
| `0x0339` | `EGS_COME_BACK_USER_NOT` | 1 |
| `0x040e` | `EGS_CALL_MY_LOVER_AGREE_RESULT_NOT` | 1 |
| `0x041d` | `EGS_START_WEDDING_ASK_REQ` | 1 |
| `0x043a` | `EGS_ENTER_DEFENCE_DUNGEON_POPUP_NOT` | 1 |
| `0x043c` | `EGS_LEAVE_ROOM_BEFORE_DEFENCE_DUNGEON_START_NOT` | 1 |
| `0x0441` | `EGS_DUNGEON_KILLALLNPC_CHECK_NOT` | 1 |
| `0x0463` | `EGS_BOSS_FIELD_CLOSE_PROCESS_NOT` | 1 |
| `0x0464` | `EGS_BOSS_FIELD_RETURN_PROCESS_NOT` | 1 |
| `0x04c4` | `ECH_GET_SERVERGROUP_LIST_NOT` | 1 |
| `0x04d0` | `EGS_SHARE_BANK_UPDATE_OK_NOT` | 1 |

### D.6 Coverage, and an independent check on the §6 directions

| | events |
|---|---|
| event ids declared | 1,305 |
| with a catalogued `KEGS_*` struct | 769 |
| dispatched by this client | 578 |
| dispatched **and** catalogued | 407 |
| **dispatched but not catalogued** | **171** |
| catalogued but not dispatched | 362 |

The 171 dispatched-but-uncatalogued events are new protocol surface: 97 `shared-struct`, 35 `empty-packet`, 31 `aliased-struct`, 4 `primitive`, 4 `own-struct`.

Cross-tabulating that result against the §6 direction labels is an independent check on them:

| §6 direction | dispatched | not dispatched |
|---|---|---|
| `C2S` | 0 | 276 |
| `S2C` | 397 | 31 |
| `BOTH` | 5 | 9 |
| `?` | 5 | 46 |

All 276 C2S packets are absent from the dispatch tables, as a client-built packet must be. 397 of 428 S2C packets are dispatched; the 31 that are not have a serializer but no handler — the client ships the struct for packets it never acts on.

The 5 dispatched `?` packets are exactly the five handler-name counterexamples of caveat 11, and the dispatcher channel explains them from the other side:

| event id | event | §6 struct | what the dispatch site reads |
|---|---|---|---|
| `0x0066` | `EGS_QUICK_JOIN_ACK` | `KEGS_QUICK_JOIN_ACK` | `KEGS_JOIN_ROOM_ACK` |
| `0x00b5` | `EGS_NPC_UNIT_DIE_ACK` | `KEGS_NPC_UNIT_DIE_ACK` | no read reachable from the dispatch site |
| `0x02ff` | `EGS_CHANGE_PET_NAME_ACK` | `KEGS_CHANGE_PET_NAME_ACK` | `KEGS_CREATE_PET_ACK` |
| `0x03ef` | `EGS_DEFENCE_DUNGEON_GAME_START_NOT` | `KEGS_DEFENCE_DUNGEON_GAME_START_NOT` | `KEGS_PARTY_GAME_START_NOT` |
| `0x042d` | `EGS_UNSUMMON_RIDING_PET_NOT` | `KEGS_UNSUMMON_RIDING_PET_NOT` | `KEGS_SUMMON_RIDING_PET_NOT` |

Each of those five structs has a `SerializeHelper::GetFrom` in the binary that no call site reaches, which is why §6 leaves them `?`. The event *is* received; the struct is what goes unused, so `?` stays the correct label for the struct. The other 49 `?` packets have neither a send site nor a dispatch site: 46 are not dispatched and 3 carry no event id at all (`KEGS_JOIN_PARTY_INVITE_DENY_NOT`, `KEGS_PVP_KILL_DIE_INFO_NOT`, `KEGS_RELEASE_PET_REQ`).


*Supervised static reverse engineering for interoperability/research purposes. Generated 2026-12-03.*
