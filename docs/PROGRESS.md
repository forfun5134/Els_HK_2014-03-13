# Progress

Branch: `arena/9bb5f776-els-hk-2014-03-13`. Original client: `data/` (173 KOM archives, 97,893 members).

## Status

| Area | Status | Code |
|---|---|---|
| KOM header/index parse | Done | `src/kom/kom.ts` |
| KOM Algorithm 2 (XOR-CRC) decrypt | Done | `src/kom/xor-crc.ts` |
| KOM extraction tool | Done | `src/tools/kom-extract.ts` |
| KOM inventory tool | Done | `src/tools/kom-scan.ts` |
| Binary X container + MSZIP | Done (see open items) | `src/engine/xbinary.ts` |
| Pure-TS inflate with dictionary | Done, self-tested vs zlib | `src/engine/inflate.ts` |
| Binary X token parser (generic tree) | Done | `src/engine/xbinary.ts` |
| Binary X → renderable model | Done | `src/engine/xmodel.ts` |
| Binary X coverage tool | Done | `src/tools/scan-binary-x.ts` |
| Text X (XSkinMesh) parser | Done | `src/engine/xmesh.ts` |
| DDS decode (DXT1/3/5 colour, DXT3 alpha) | Done; DXT5 alpha pending | `src/engine/dds.ts` |
| TET UI layout | Done | `src/engine/tet.ts` |
| XET texture list | Done | `src/engine/xet.ts` |
| general.ess string table | Split done; semantics open | `src/engine/ess.ts` |
| Protocol event IDs | Done (1305 events) | `src/protocol/events.ts` |
| Game server (WebSocket) | Partial: handshake, account, unit list/create/select | `src/server/main.ts` |
| WebGPU renderer | Skinning shader only; render is clear-only | `src/engine/renderer.ts` |
| Lua bytecode VM | Not started (format partly reversed) | `docs/LUA.md` |

## Verified facts

- **Binary X** (`xof 0303bzip0032`): after the 16-byte header, `u32 total` (incl. header), then MSZIP blocks `u16 uncSize, u16 compSize, "CK", raw deflate[compSize-2]`. `compSize` counts the `CK` signature, so each block spans `4 + compSize` bytes. Each block after the first uses the previous block's last 32 KB as a preset dictionary.
- **Token stream**: template section (`TEMPLATE`), then data objects that start with a template-name `NAME`, optional instance `NAME`, `OBRACE`, body, `CBRACE`. Scalars and arrays arrive as merged INTEGER_LIST / FLOAT_LIST records, so positional reading is required (`SkinWeights` = `[nWeights, indices...]` ints and `[weights..., matrix16]` floats).
- **Coverage**: 25,153 / 25,204 binary members decode and parse. 7,328 are skinned. 105,473 meshes convert to model data.
- **Skinning**: `AirSlash01.X` converts with all 180 vertices weighted, weights summing to 1, and valid joint indices.
- **Checksums**: KOM `Checksum` = Adler-32 of the stored (zlib-wrapped) bytes. Verified on the failing members below.

## Open items

1. **51 binary members do not inflate** (0.2%). Examples: `data007.kom:Motion_WALLY_ZERO_FD_BOSS.x`, `data015.kom:Mesh_Arme_Cash_Upbody860_Sorted.X`, `data023.kom:Square_Town8.Y`. Their stored Adler-32 matches, so the archive holds these exact bytes. Both zlib and our inflate reject the first MSZIP block, so the encoding differs from the standard case. Not yet identified.
2. **Renderer**: no textured or skinned draw yet. Next: upload `ModelMesh` vertices, bind DDS textures, and apply bone matrices from frame animation.
3. **Animation**: `AnimationSet` / `AnimationKey` (keyType 4 matrix, 2 scale/position, 1 rotation quaternion) is parsed as raw lists, not interpreted yet.
4. **Lua**: bytecode is a custom header (`1B 4B 4C 81 02`), not standard Lua 5.1. Format reversal and a VM are pending.
5. **general.ess**: entry semantics unknown.
6. **DDS**: DXT5 alpha not decoded.
7. **Server**: only the handshake path is implemented; other `KEGS_*` events are logged and ignored.
