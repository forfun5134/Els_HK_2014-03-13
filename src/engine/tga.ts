/**
 * TGA decoder (uncompressed and RLE; colour-mapped, greyscale, true-colour).
 * Output: RGBA8, top-left origin, matching the DDS loader so both feed the same
 * GPU upload path.
 *
 * Header (18 bytes): idLen, colorMapType, imageType, colorMapFirst(u16),
 * colorMapLength(u16), colorMapEntryBits, xOrigin(u16), yOrigin(u16),
 * width(u16), height(u16), bpp, descriptor (bit 5 = top-left origin).
 */

export interface TgaImage {
  width: number;
  height: number;
  rgba: Uint8Array;
}

export function parseTga(data: Uint8Array): TgaImage {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const idLen = data[0];
  const colorMapType = data[1];
  const imageType = data[2];
  const cmapLen = view.getUint16(5, true);
  const cmapBits = data[7];
  const width = view.getUint16(12, true);
  const height = view.getUint16(14, true);
  const bpp = data[16];
  const descriptor = data[17];
  const topLeft = (descriptor & 0x20) !== 0;
  const rgba = new Uint8Array(width * height * 4);

  const rle = imageType === 10 || imageType === 11 || imageType === 9;
  const mapped = imageType === 1 || imageType === 9;
  const grey = imageType === 3 || imageType === 11;
  if (![1, 2, 3, 9, 10, 11].includes(imageType)) throw new Error(`unsupported TGA type ${imageType}`);

  let pos = 18 + idLen;
  // Colour map: entries are read as BGR(A) and expanded into palette RGBA.
  let palette: Uint8Array | null = null;
  const cmapBytes = (cmapBits + 7) >> 3;
  if (colorMapType === 1) {
    palette = new Uint8Array(cmapLen * 4);
    for (let i = 0; i < cmapLen; i++) {
      const e = decodePixel(data, pos + i * cmapBytes, cmapBits);
      palette.set(e, i * 4);
    }
    pos += cmapLen * cmapBytes;
  }
  if (mapped && !palette) throw new Error("colour-mapped TGA without colour map");

  const pixBytes = (bpp + 7) >> 3;
  const count = width * height;
  // Produce a flat array of pixel values in file order, decoding RLE on the fly.
  const fileRgba = new Uint8Array(count * 4);
  let written = 0;
  let p = pos;
  const emit = (src: Uint8Array | number) => {
    const o = written * 4;
    if (typeof src === "number") {
      const pal = palette!;
      fileRgba.set(pal.subarray(src * 4, src * 4 + 4), o);
    } else {
      fileRgba.set(src, o);
    }
    written++;
  };
  const toRgba = (bytes: Uint8Array, off: number): Uint8Array => {
    const px = decodePixel(bytes, off, bpp);
    if (grey) return new Uint8Array([px[0], px[0], px[0], 255]);
    return px;
  };

  if (!rle) {
    for (let i = 0; i < count; i++) {
      if (mapped) emit(readIndex(data, p + i * pixBytes, bpp));
      else emit(toRgba(data, p + i * pixBytes));
    }
  } else {
    while (written < count) {
      const header = data[p++];
      const n = (header & 0x7f) + 1;
      if (header & 0x80) {
        const src = mapped ? readIndex(data, p, bpp) : toRgba(data, p);
        p += pixBytes;
        for (let k = 0; k < n && written < count; k++) emit(src);
      } else {
        for (let k = 0; k < n && written < count; k++) {
          emit(mapped ? readIndex(data, p, bpp) : toRgba(data, p));
          p += pixBytes;
        }
      }
    }
  }

  // Orient: stored bottom-up unless descriptor says top-left.
  for (let y = 0; y < height; y++) {
    const srcRow = topLeft ? y : height - 1 - y;
    rgba.set(fileRgba.subarray(srcRow * width * 4, (srcRow + 1) * width * 4), y * width * 4);
  }
  return { width, height, rgba };
}

/** Index for colour-mapped images: 1 byte, or 2 bytes for 16-bit indices. */
function readIndex(data: Uint8Array, off: number, bpp: number): number {
  return bpp === 16 ? data[off] | (data[off + 1] << 8) : data[off];
}

/** Decode one true-colour pixel (BGR(A)) into RGBA. */
function decodePixel(data: Uint8Array, off: number, bpp: number): Uint8Array {
  if (bpp === 32) return new Uint8Array([data[off + 2], data[off + 1], data[off], data[off + 3]]);
  if (bpp === 24) return new Uint8Array([data[off + 2], data[off + 1], data[off], 255]);
  if (bpp === 16) {
    const v = data[off] | (data[off + 1] << 8);
    const r = ((v >> 10) & 31) * 255 / 31;
    const g = ((v >> 5) & 31) * 255 / 31;
    const b = (v & 31) * 255 / 31;
    return new Uint8Array([Math.round(r), Math.round(g), Math.round(b), v & 0x8000 ? 255 : 0]);
  }
  if (bpp === 8) return new Uint8Array([data[off], data[off], data[off], 255]);
  throw new Error(`unsupported TGA bpp ${bpp}`);
}
