/**
 * DDS texture loader: DXT1 / DXT3 / DXT5 and uncompressed 32-bit BGRA(X).
 *
 * Original: CKTDXDeviceTexture loads .dds via D3DXCreateTextureFromFileInMemory.
 * Web port: decode the first (largest) mip level to RGBA8 for WebGPU upload.
 *
 * FourCC values (little-endian u32 of the ASCII bytes):
 *   'DXT1' = 0x31545844, 'DXT3' = 0x33545844, 'DXT5' = 0x35545844.
 */

export interface DdsImage {
  width: number;
  height: number;
  /** RGBA8, row-major, top-left origin. */
  rgba: Uint8Array;
}

const DDS_MAGIC = 0x20534444; // "DDS "
const FOURCC_DXT1 = 0x31545844;
const FOURCC_DXT3 = 0x33545844;
const FOURCC_DXT5 = 0x35545844;
const DDPF_FOURCC = 0x4;
const DDPF_RGB = 0x40;
const DDPF_ALPHAPIXELS = 0x1;

export function parseDds(data: Uint8Array): DdsImage {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (view.getUint32(0, true) !== DDS_MAGIC) throw new Error("not a DDS file");
  const height = view.getUint32(12, true);
  const width = view.getUint32(16, true);
  const pfFlags = view.getUint32(80, true);
  const fourCC = view.getUint32(84, true);
  const rgbBitCount = view.getUint32(88, true);
  const rMask = view.getUint32(92, true);
  const gMask = view.getUint32(96, true);
  const bMask = view.getUint32(100, true);
  const aMask = view.getUint32(104, true);
  const dataOffset = 128;
  const rgba = new Uint8Array(width * height * 4);

  if (pfFlags & DDPF_FOURCC) {
    const src = data.subarray(dataOffset);
    if (fourCC === FOURCC_DXT1) decodeDxt(src, width, height, 8, false, rgba);
    else if (fourCC === FOURCC_DXT3) decodeDxt(src, width, height, 16, true, rgba);
    else if (fourCC === FOURCC_DXT5) decodeDxt5(src, width, height, rgba);
    else {
      throw new Error(`unsupported DDS FourCC 0x${fourCC.toString(16)}`);
    }
  } else if ((pfFlags & DDPF_RGB) && (rgbBitCount === 32 || rgbBitCount === 24)) {
    decodeMasked(data.subarray(dataOffset), width, height, rgbBitCount, rMask, gMask, bMask, aMask, rgba);
  } else {
    throw new Error(`unsupported DDS format (flags=0x${pfFlags.toString(16)}, bpp=${rgbBitCount})`);
  }
  return { width, height, rgba };
}

/** Uncompressed 24/32-bit pixels with explicit channel masks. */
function decodeMasked(
  src: Uint8Array,
  width: number,
  height: number,
  bpp: number,
  rMask: number,
  gMask: number,
  bMask: number,
  aMask: number,
  out: Uint8Array,
): void {
  const bytes = bpp / 8;
  const lowBit = (m: number) => (m === 0 ? -1 : 31 - Math.clz32(m & -m));
  const widthOf = (m: number) => {
    let n = 0;
    for (let v = m >>> lowBit(m); v & 1; v >>>= 1) n++;
    return n;
  };
  const chans = [rMask, gMask, bMask, aMask];
  for (let i = 0; i < width * height; i++) {
    let px = 0;
    for (let k = 0; k < bytes; k++) px |= src[i * bytes + k] << (8 * k);
    px >>>= 0;
    const val = (m: number) => {
      if (m === 0) return -1;
      const lb = lowBit(m);
      const w = widthOf(m);
      const v = (px & m) >>> lb;
      return w >= 8 ? v & 0xff : Math.round((v * 255) / ((1 << w) - 1));
    };
    const o = i * 4;
    const r = val(chans[0]), g = val(chans[1]), b = val(chans[2]), a = val(chans[3]);
    out[o] = r < 0 ? 0 : r;
    out[o + 1] = g < 0 ? 0 : g;
    out[o + 2] = b < 0 ? 0 : b;
    out[o + 3] = a < 0 ? 255 : a;
  }
}

/**
 * Decode a block-compressed image.
 * @param blockSize 8 (DXT1) or 16 (DXT3 / DXT5)
 * @param explicitAlpha true for DXT3 (4-bit alpha block precedes colour block)
 */
function decodeDxt(
  src: Uint8Array,
  width: number,
  height: number,
  blockSize: number,
  explicitAlpha: boolean,
  out: Uint8Array,
): void {
  const blocksX = Math.ceil(width / 4);
  const blocksY = Math.ceil(height / 4);
  let pos = 0;
  for (let by = 0; by < blocksY; by++) {
    for (let bx = 0; bx < blocksX; bx++) {
      const block = src.subarray(pos, pos + blockSize);
      pos += blockSize;
      // DXT3: alpha block is bytes 0..7, colour block bytes 8..15.
      // DXT1: colour block only (may carry 1-bit alpha).
      const colorBlock = explicitAlpha ? block.subarray(8, 16) : block;
      decodeColorBlock(colorBlock, bx * 4, by * 4, width, height, out, !explicitAlpha);
      if (explicitAlpha) decodeDxt3Alpha(block.subarray(0, 8), bx * 4, by * 4, width, height, out);
    }
  }
}

/** DXT5: 8-byte interpolated alpha block precedes the colour block. */
function decodeDxt5(src: Uint8Array, width: number, height: number, out: Uint8Array): void {
  const blocksX = Math.ceil(width / 4);
  const blocksY = Math.ceil(height / 4);
  let pos = 0;
  for (let by = 0; by < blocksY; by++) {
    for (let bx = 0; bx < blocksX; bx++) {
      const block = src.subarray(pos, pos + 16);
      pos += 16;
      decodeColorBlock(block.subarray(8, 16), bx * 4, by * 4, width, height, out, false);
      decodeDxt5Alpha(block.subarray(0, 8), bx * 4, by * 4, width, height, out);
    }
  }
}

function rgb565ToRgb(c: number): [number, number, number] {
  const r = (((c >> 11) & 0x1f) * 255) / 31;
  const g = (((c >> 5) & 0x3f) * 255) / 63;
  const b = ((c & 0x1f) * 255) / 31;
  return [Math.round(r), Math.round(g), Math.round(b)];
}

/**
 * Colour block. `oneBitAlpha` enables the DXT1 transparent-black mode when
 * c0 <= c1; otherwise alpha is written as opaque (DXT3/DXT5 alpha is decoded
 * separately afterwards).
 */
function decodeColorBlock(
  block: Uint8Array,
  ox: number,
  oy: number,
  width: number,
  height: number,
  out: Uint8Array,
  oneBitAlpha: boolean,
): void {
  const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
  const c0 = view.getUint16(0, true);
  const c1 = view.getUint16(2, true);
  const bits = view.getUint32(4, true);
  const [r0, g0, b0] = rgb565ToRgb(c0);
  const [r1, g1, b1] = rgb565ToRgb(c1);
  const palette: [number, number, number, number][] = [[r0, g0, b0, 255], [r1, g1, b1, 255]];
  if (c0 > c1 || !oneBitAlpha) {
    palette.push([Math.round((2 * r0 + r1) / 3), Math.round((2 * g0 + g1) / 3), Math.round((2 * b0 + b1) / 3), 255]);
    palette.push([Math.round((r0 + 2 * r1) / 3), Math.round((g0 + 2 * g1) / 3), Math.round((b0 + 2 * b1) / 3), 255]);
  } else {
    palette.push([Math.round((r0 + r1) / 2), Math.round((g0 + g1) / 2), Math.round((b0 + b1) / 2), 255]);
    palette.push([0, 0, 0, 0]);
  }
  for (let y = 0; y < 4; y++) {
    for (let x = 0; x < 4; x++) {
      const px = ox + x;
      const py = oy + y;
      if (px >= width || py >= height) continue;
      const idx = (bits >>> (2 * (y * 4 + x))) & 3;
      const [r, g, b, a] = palette[idx];
      const o = (py * width + px) * 4;
      out[o] = r;
      out[o + 1] = g;
      out[o + 2] = b;
      // DXT3/DXT5 alpha is written by the alpha pass; keep DXT1 alpha here.
      if (oneBitAlpha) out[o + 3] = a;
      else out[o + 3] = 255;
    }
  }
}

/** DXT3 explicit alpha: 4 bits per texel, row-major. */
function decodeDxt3Alpha(
  block: Uint8Array,
  ox: number,
  oy: number,
  width: number,
  height: number,
  out: Uint8Array,
): void {
  for (let y = 0; y < 4; y++) {
    for (let x = 0; x < 4; x++) {
      const px = ox + x;
      const py = oy + y;
      if (px >= width || py >= height) continue;
      const i = y * 4 + x;
      const b = block[i >> 1];
      const a4 = i & 1 ? (b >> 4) & 0x0f : b & 0x0f;
      out[(py * width + px) * 4 + 3] = Math.round((a4 * 255) / 15);
    }
  }
}

/** DXT5 interpolated alpha: two endpoints + 16 x 3-bit indices (48 bits). */
function decodeDxt5Alpha(
  block: Uint8Array,
  ox: number,
  oy: number,
  width: number,
  height: number,
  out: Uint8Array,
): void {
  const a0 = block[0];
  const a1 = block[1];
  const pal = new Array<number>(8);
  pal[0] = a0;
  pal[1] = a1;
  if (a0 > a1) {
    for (let i = 1; i <= 6; i++) pal[i + 1] = Math.round(((7 - i) * a0 + i * a1) / 7);
  } else {
    for (let i = 1; i <= 4; i++) pal[i + 1] = Math.round(((5 - i) * a0 + i * a1) / 5);
    pal[6] = 0;
    pal[7] = 255;
  }
  // 48 bits of indices, little-endian, texel i uses bits [3i, 3i+2].
  let bits = 0n;
  for (let i = 0; i < 6; i++) bits |= BigInt(block[2 + i]) << BigInt(8 * i);
  for (let y = 0; y < 4; y++) {
    for (let x = 0; x < 4; x++) {
      const px = ox + x;
      const py = oy + y;
      if (px >= width || py >= height) continue;
      const i = y * 4 + x;
      const idx = Number((bits >> BigInt(3 * i)) & 7n);
      out[(py * width + px) * 4 + 3] = pal[idx];
    }
  }
}
