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
| Binary X → renderable model (frames, meshes, skins, animation channels) | Done | `src/engine/xmodel.ts` |
| Animation playback (rotation/scale/position/matrix keys) | Done; CPU-verified, GPU untested | `src/engine/anim.ts` |
| Binary X coverage tool | Done | `src/tools/scan-binary-x.ts` |
| Text X (XSkinMesh) parser | Done | `src/engine/xmesh.ts` |
| DDS decode (DXT1/3/5, RGB24/32) | Done; 1 malformed file | `src/engine/dds.ts` |
| TET UI layout | Done | `src/engine/tet.ts` |
| XET texture list | Done | `src/engine/xet.ts` |
| general.ess string table | Split done; semantics open | `src/engine/ess.ts` |
| Protocol event IDs | Done (1305 events) | `src/protocol/events.ts` |
| Game server (WebSocket) | Partial: handshake, account, unit list/create/select | `src/server/main.ts` |
| WebGPU renderer | Skinned textured mesh pipeline; model upload + orbit camera in client | `src/engine/renderer.ts`, `src/client/main.ts` |
| Asset service | Lazy KOM index + `/asset/<name>` in dev server | `src/server/assets.ts`, `src/server/serve.ts` |
| TGA decoder | Types 2/10 (+ colour-mapped/grey), 8–32 bpp | `src/engine/tga.ts` |
| CPU model preview | Rasterizer with the shader's transform chain, PNG output | `src/tools/preview-model.ts` |
| Lua bytecode VM | Not started (format partly reversed) | `docs/LUA.md` |

## Verified facts

- **Binary X** (`xof 0303bzip0032`): after the 16-byte header, `u32 total` (incl. header), then MSZIP blocks `u16 uncSize, u16 compSize, "CK", raw deflate[compSize-2]`. `compSize` counts the `CK` signature, so each block spans `4 + compSize` bytes. Each block after the first uses the previous block's last 32 KB as a preset dictionary.
- **Token stream**: template section (`TEMPLATE`), then data objects that start with a template-name `NAME`, optional instance `NAME`, `OBRACE`, body, `CBRACE`. Scalars and arrays arrive as merged INTEGER_LIST / FLOAT_LIST records, so positional reading is required (`SkinWeights` = `[nWeights, indices...]` ints and `[weights..., matrix16]` floats).
- **Coverage**: 25,153 / 25,204 binary members decode and parse. 7,328 are skinned. 105,473 meshes convert to model data.
- **Skinning**: `AirSlash01.X` converts with all 180 vertices weighted, weights summing to 1, and valid joint indices.
- **Checksums**: KOM `Checksum` = Adler-32 of the stored (zlib-wrapped) bytes. Verified on the failing members below.

## Session 3 verification

- DDS: 132 DXT5 (123 with varied alpha), 133 DXT3, 133 DXT1, 103 RGB decode; `Black_Drain.dds`, `darkness_attacka_ice_sphere.dds` viewed as PNG and correct.
- TGA: 354 / 354 sampled decode (`sp1a-2.tga` fire effect viewed, correct).
- Skinning: rest-pose skinned positions equal `pos * meshWorld` (max error 0.000) on `AirSlash01.X`.
- CPU preview of `AirSlash01.X` renders the slash arc with its fire texture.
- Serve: `/`, `/main.js` (no localhost references), `/asset/<name>` (200/404), `/ws` (426 plain, game handshake returns EGS_CONNECT_ACK).
- Animation: `AirSlash01.X` has 7 channels over 1,760 ticks (0.37 s at 4,800 ticks/s). Posed frame at t=0.2 renders as a deformed slash arc (`src/tools/preview-model.ts <name> <png> <size> <t>`).
- **Not verified**: WebGPU rendering in a browser (no browser in the sandbox). Front-face culling is off; winding is consistent with stored normals (CPU preview: 120/120).

## Open items

1. **51 binary members do not inflate** (0.2%; scan 25,204 binary X → 25,153 parsed, 7,328 skinned models; errors are `truncated stored data`/`truncated stored block`). Examples: `data007.kom:Motion_WALLY_ZERO_FD_BOSS.x`, `data015.kom:Mesh_Arme_Cash_Upbody860_Sorted.X`, `data023.kom:Square_Town8.Y`. Their stored Adler-32 matches, so the archive holds these exact bytes. Investigated: blocks 0 and 1 of `data007.kom:Motion_WALLY_ZERO_FD_BOSS.x` decode and consume their input exactly (checked against Node zlib with the previous 32 KB as dictionary). Block 2 fails with `distance too far back` without a dictionary and `invalid stored block lengths` with any candidate dictionary (previous block tail or two-blocks-back tail). Node zlib rejects it the same way, so the stored bytes are most likely damaged in the archive or use a non-standard encoder. Treated as unrecoverable; the loader skips them and the scan reports them.
2. **Renderer**: rest-pose skinned draw is implemented but unverified on a real GPU. Animation (bone matrices over time) is not applied yet.
   - 1 DDS (`field_Peita_stage1_bluegate.dds`) has a malformed FourCC `?` and is rejected.
3. **Animation**: the first AnimationSet plays as one clip. Matrix keys are interpolated element-wise (no decomposition), so rotations in matrix keys may shrink mid-key. Multi-clip selection is not implemented.
4. **Lua**: bytecode is a custom header (`1B 4B 4C 81 02`), not standard Lua 5.1. Format reversal and a VM are pending.
5. **general.ess**: entry semantics unknown.
6. **DDS**: DXT5 alpha not decoded.
7. **Server**: only the handshake path is implemented; other `KEGS_*` events are logged and ignored.
