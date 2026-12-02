# Elsword Web — Architecture

Faithful Web reproduction of Elsword HK 2014-03-13 (`x2.exe` + `data/*.kom`).
Stack: **TypeScript 7.1.0-beta + Bun 1.4.5 + WebGPU (WGSL)**.
Decisions: D (all systems in parallel) / C (KOM unpacker + local mount) /
A (Bun WebSocket, keep KEGS IDs) / A (WebGPU only).

## Source of truth

| Artifact | Role |
|---|---|
| `data/x2.exe` (14.7 MB) | Original client binary |
| `data/x2.exe.c` (2.61M lines) | IDA decompile (Hex-Rays 9.5), PDB symbols |
| `data/x2.exe.h` (446K lines) | IDA types: 212 `CX2*`, 957 `KEGS_*`, `SERVER_EVENT_ID` (1305), `X2_STATE` (27) |
| `data/data001–150.kom`, `datai001–023.kom` | 173 archives, 97,893 members, 4.94 GB raw |
| `data/general.ess` | UTF-16LE string table (STR_IDs) |
| `data/arrow.x`, `ui/arrow.x` | XSkinMesh (DirectX .x text) |
| `data/movie/*.avi`, `data/music/*.ogg` | Create-unit movies, BGM |

## KOM format (verified)

`KGCMassFileManager::CMassFile::LoadMassFile` (x2.exe.c:300715):
60-byte header (`KOG GC TEAM MASSFILE V.0.3.` + u32 fileCount + bool compressed),
u32 at 60/64 (unused), u32 XML length at 68, XML manifest at 72,
then member bytes contiguous in XML order.
`_GetMemberFile` (x2.exe.c:302912): read `CompressedSize` bytes at `offSet`,
then `uncompress()` (zlib). XML `Checksum` = Adler-32 of stored bytes.

- Algorithm 0 (93,354 files): stored = zlib(plaintext).
- Algorithm 2 (4,539 files, all `.lua`): stored = XORCRCDecrypt(zlib(plaintext)).
  XORCRC (`XORCRCDecrypt`, keys at x2.exe.c:37018) is a CRC-32-feedback
  stream cipher keyed by lowercase filename + compressedSize.
  Plaintext is **Lua 5.1 bytecode** (custom header `1B 4B 4C 81…`,
  `lua_tinker` VM) — see `docs/LUA.md`.

## Protocol

`SERVER_EVENT_ID` (1305 values, `src/protocol/events.ts`, generated from
`x2.exe.h`). Original transport: `KSession` (TCP) + `CKTDNUDP` (UDP P2P),
`KSerBuffer` encrypted streams. Web port: WebSocket binary frames
`[u16 eventId LE][KEGS payload]`, same event semantics (`src/protocol/packet.ts`).

## Engine mapping

| Original (D3D9) | Web port |
|---|---|
| `CKTDXDevice` / `CKTDGXRenderer` | `src/engine/device.ts`, `renderer.ts` (WebGPU/WGSL) |
| `CKTDGXSkinAnim` (XSkinMesh + XET) | WGSL skinning shader (bone weights) |
| `CKTDGParticleSystem`, `CKTDGSlashTrace` | TODO (same class names) |
| `CKTDGFontManager` (FreeType) | TODO (Canvas/SDF) |
| `CKTDGUIDialogManager` + `.tet`/`.lua` UI | TODO (DOM/Canvas, original strings only) |
| `CX2Main` + `X2_STATE` (27) | `src/client/states.ts`, `main.ts` |

## Layout

```
src/kom/        KOM reader + XORCRC (verified against data/)
src/protocol/   events.ts (generated), packet.ts
src/engine/     WebGPU device + renderer
src/client/     CX2Main port, X2_STATE machine
src/server/     Bun WebSocket game server (fresh, KEGS semantics)
src/tools/      kom-scan, kom-extract
docs/           ARCHITECTURE.md, LUA.md, PROGRESS.md
```

## Run

```sh
bun install            # typescript@7.1.0-beta
bun run src/tools/kom-scan.ts data
bun run src/server/main.ts   # :8080
bun run --hot src/client/main.ts  # (browser bundle via bun build)
```
