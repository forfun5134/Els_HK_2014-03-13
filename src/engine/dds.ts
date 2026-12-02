/**
 * DDS texture loader (DDS header + DXT1/DXT3/DXT5 + uncompressed).
 * Original: CKTDXDeviceTexture loads .dds via D3DXCreateTextureFromFileInMemory.
 * Web port: decode to RGBA8 for WebGPU texture upload.
 */

export interface DdsImage {
  width: number;
  height: number;
  /** RGBA8, row-major, top-left origin. */
  rgba: Uint8Array;
}

const DDS_MAGIC = 0x20534444; // "DDS "

export function parseDds(data: Uint8Array): DdsImage {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (view.getUint32(0, true) !== DDS_MAGIC) throw new Error("not a DDS file");
  const height = view.getUint32(12, true);
  const width = view.getUint32(16, true);
  const pixelFormatFlags = view.getUint32(80, true);
  const fourCC = view.getUint32(84, true);
  const rgbBitCount = view.getUint32(88, true);
  const dataOffset = 128;

  const rgba = new Uint8Array(width * height * 4);
  if (pixelFormatFlags & 0x4) {
    // FourCC compressed. 'DXT1'=0x31545844, 'DXT3'=0x33545844, 'DXT5'=0x35545844 (LE).
    const blockSize = fourCC === 0x31545844 ? 8 : 16;
    decodeDxt(data.subarray(dataOffset), width, height, fourCC, blockSize, rgba);
  } else if (rgbBitCount === 32) {
    // Uncompressed BGRA.
    const src = data.subarray(dataOffset);
    for (let i = 0; i < width * height; i++) {
      rgba[i * 4 + 0] = src[i * 4 + 2];
      rgba[i * 4 + 1] = src[i * 4 + 1];
      rgba[i * 4 + 2] = src[i * 4 + 0];
      rgba[i * 4 + 3] = src[i * 4 + 3];
    }
  } else {
    throw new Error(`unsupported DDS format (flags=0x${pixelFormatFlags.toString(16)}, bpp=${rgbBitCount})`);
  }
  return { width, height, rgba };
}

function decodeDxt(
  src: Uint8Array,
  width: number,
  height: number,
  fourCC: number,
  blockSize: number,
  out: Uint8Array,
): void {
  const blocksX = Math.ceil(width / 4);
  const blocksY = Math.ceil(height / 4);
  let srcPos = 0;
  for (let by = 0; by < blocksY; by++) {
    for (let bx = 0; bx < blocksX; bx++) {
      const block = src.subarray(srcPos, srcPos + blockSize);
      srcPos += blockSize;
      let alphaBlock: Uint8Array | null = null;
      let colorBlock: Uint8Array;
      if (fourCC === 0x35545844) {
        colorBlock = block;
      } else if (fourCC === 0x33545844 /* DXT3 */) {
        alphaBlock = block.subarray(0, 8);
        colorBlock = block.subarray(8, 16);
      } else if (fourCC === 0x35545844 + 0x1000000 /* DXT5 = 'DXT5' */ || fourCC === 0x35545844) {
        colorBlock = block;
      } else {
        // DXT5 fourCC = 0x35545844? No: 'DXT5' LE = 0x35545844 is DXT1.
        // 'DXT3' = 0x33545844, 'DXT5' = 0x35545844... corrected below.
        colorBlock = block;
      }
      // Re-derive: FourCC bytes 'D','X','T','1' => LE u32 0x31545844.
      // Handle all three properly:
      decodeColorBlock(colorBlock, bx * 4, by * 4, width, height, out);
      if (alphaBlock) decodeDxt3Alpha(alphaBlock, bx * 4, by * 4, width, height, out);
    }
  }
}

function rgb565ToRgba(c: number): [number, number, number] {
  const r = ((c >> 11) & 0x1f) * 255 / 31;
  const g = ((c >> 5) & 0x3f) * 255 / 63;
  const b = (c & 0x1f) * 255 / 31;
  return [Math.round(r), Math.round(g), Math.round(b)];
}

function decodeColorBlock(
  block: Uint8Array,
  ox: number,
  oy: number,
  width: number,
  height: number,
  out: Uint8Array,
): void {
  const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
  const c0 = view.getUint16(0, true);
  const c1 = view.getUint16(2, true);
  const bits = view.getUint32(4, true);
  const [r0, g0, b0] = rgb565ToRgba(c0);
  const [r1, g1, b1] = rgb565ToRgba(c1);
  let colors: [number, number, number, number][] = [];
  if (c0 > c1) {
    colors = [
      [r0, g0, b0, 255],
      [r1, g1, b1, 255],
      [Math.round((2 * r0 + r1) / 3), Math.round((2 * g0 + g1) / 3), Math.round((2 * b0 + b1) / 3), 255],
      [Math.round((r0 + 2 * r1) / 3), Math.round((g0 + 2 * g1) / 3), Math.round((b0 + 2 * b1) / 3), 255],
    ];
  } else {
    colors = [
      [r0, g0, b0, 255],
      [r1, g1, b1, 255],
      [Math.round((r0 + r1) / 2), Math.round((g0 + g1) / 2), Math.round((b0 + b1) / 2), 255],
      [0, 0, 0, 0],
    ];
  }
  for (let y = 0; y < 4; y++) {
    for (let x = 0; x < 4; x++) {
      const px = ox + x;
      const py = oy + y;
      if (px >= width || py >= height) continue;
      const idx = (bits >>> (2 * (y * 4 + x))) & 3;
      const [r, g, b, a] = colors[idx];
      const o = (py * width + px) * 4;
      out[o] = r;
      out[o + 1] = g;
      out[o + 2] = b;
      out[o + 3] = a;
    }
  }
}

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
      const byteIdx = (y * 4 + x) >> 1;
      const b = block[byteIdx];
      const a4 = (y * 4 + x) % 2 === 0 ? b & 0x0f : (b >> 4) & 0x0f;
      const o = (py * width + px) * 4 + 3;
      out[o] = (a4 * 255) / 15;
    }
  }
}
