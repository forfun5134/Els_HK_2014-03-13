/**
 * XORCRCDecrypt — Elsword KOM Lua decryption.
 *
 * Reverse-engineered from x2.exe (IDA export, PDB symbols applied):
 *  - `XORCRCDecrypt`::`2'::s_aiXorKeys[5] at x2.exe.c:37018
 *  - Decryption loop in KLuabinder / KLuaManager Lua-load path
 *    (e.g. x2.exe.c:285178, 338275, 353574, ...).
 *
 * Algorithm (all arithmetic little-endian, CRC-32 IEEE poly 0xEDB88320):
 *  1. Keystream Src (20 bytes) = for each of 5 keys: (key ^ 0x38D2DFA4) as LE u32.
 *  2. Seed = lowercase filename bytes (low byte, plus high byte if non-zero,
 *     capped at 260 bytes) followed by compressedSize as LE bytes,
 *     stopping early when the remaining value is zero (max 4 bytes).
 *  3. state = CRC32(seed XOR repeating Src), init 0xFFFFFFFF, no final complement.
 *  4. Rotate Src left by (seed.length % 20).
 *  5. For each byte: v40 = (state & 0xFF) ^ key[i%20];
 *     v41 = v40 ^ (~cipher[i] & 0xFF); v42 = Table[v41];
 *     plain[i] = (v42 ^ v40) & 0xFF;
 *     state = ((v41 | (v42 & 0xFFFFFF00)) ^ (state >>> 8)) >>> 0.
 *
 * Stored layout for Algorithm=2 members: XORCRC( zlib(plaintext) ).
 * Verified: decrypt -> zlib.decompress yields Lua bytecode starting 0x1B.
 */

const CRC_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/** s_aiXorKeys from x2.exe.c:37018 (signed int32 values). */
const S_AI_XOR_KEYS: readonly number[] = [
  -868397061, 1497161391, -817744418, -566968968, 1387481717,
];

const XOR_CONST = 0x38d2dfa4;

/** 20-byte keystream Src. */
const SRC: Uint8Array = (() => {
  const out = new Uint8Array(20);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 5; i++) {
    const v = ((S_AI_XOR_KEYS[i] | 0) ^ XOR_CONST) >>> 0;
    view.setUint32(i * 4, v, true);
  }
  return out;
})();

/**
 * Decrypt one Algorithm=2 member's stored bytes in place (returns new buffer).
 * @param data stored (encrypted, zlib-compressed) bytes
 * @param filename member filename as stored in the KOM XML (any case; lowercased internally)
 * @param compressedSize member CompressedSize from the XML
 */
export function xorCrcDecrypt(
  data: Uint8Array,
  filename: string,
  compressedSize: number,
): Uint8Array {
  // Build seed: lowercase filename bytes + compressedSize LE (stop at zero byte).
  const seed: number[] = [];
  for (const ch of filename) {
    const code = ch.toLowerCase().charCodeAt(0);
    seed.push(code & 0xff);
    const hi = (code >> 8) & 0xff;
    if (hi !== 0) seed.push(hi);
    if (seed.length > 260) break;
  }
  seed.length = Math.min(seed.length, 260);
  let v = compressedSize >>> 0;
  for (let i = 0; i < 4; i++) {
    if (v === 0) break;
    seed.push(v & 0xff);
    v >>>= 8;
  }

  // CRC seed over (seed XOR Src).
  let state = 0xffffffff;
  for (let i = 0; i < seed.length; i++) {
    const idx = (state ^ (seed[i] ^ SRC[i % 20])) & 0xff;
    state = (CRC_TABLE[idx] ^ (state >>> 8)) >>> 0;
  }

  // Rotate keystream by seed length.
  const rot = seed.length % 20;
  const rotated = new Uint8Array(20);
  for (let i = 0; i < 20; i++) rotated[i] = SRC[(rot + i) % 20];

  const out = new Uint8Array(data);
  let s = state >>> 0;
  for (let i = 0; i < out.length; i++) {
    const v40 = (s & 0xff) ^ rotated[i % 20];
    const v41 = v40 ^ (~out[i] & 0xff);
    const v42 = CRC_TABLE[v41];
    out[i] = (v42 ^ v40) & 0xff;
    s = ((v41 | (v42 & 0xffffff00)) ^ (s >>> 8)) >>> 0;
  }
  return out;
}
