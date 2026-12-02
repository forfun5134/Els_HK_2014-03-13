/**
 * Pure TypeScript raw-DEFLATE (RFC 1951) decoder with preset-dictionary support.
 *
 * Needed because:
 * - MSZIP blocks in `xof ... bzip` binary X files are compressed against the
 *   previous block's 32 KB output (a preset dictionary). The browser's
 *   DecompressionStream("deflate-raw") cannot take a dictionary.
 * - Using one implementation keeps Bun (tools/tests) and the browser identical.
 *
 * Structure follows the classic "puff" decoder: canonical Huffman tables built
 * from code lengths, decoded bit by bit.
 */

const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

interface Huffman {
  count: Uint16Array; // count[len] = number of codes of that length
  symbol: Uint16Array; // symbols ordered by code
}

function buildHuffman(lengths: Uint8Array, n: number): Huffman {
  const count = new Uint16Array(16);
  for (let i = 0; i < n; i++) count[lengths[i]]++;
  const offs = new Uint16Array(16);
  for (let len = 1; len < 15; len++) offs[len + 1] = offs[len] + count[len];
  const symbol = new Uint16Array(n);
  for (let i = 0; i < n; i++) {
    if (lengths[i] !== 0) symbol[offs[lengths[i]]++] = i;
  }
  return { count, symbol };
}

class Inflater {
  private bitbuf = 0;
  private bitcnt = 0;
  pos = 0;
  /** Output buffer; the first `dictLen` bytes are the preset dictionary. */
  out: Uint8Array;
  olen: number;

  constructor(private readonly data: Uint8Array, dict: Uint8Array | undefined, sizeHint: number) {
    const dictLen = dict ? dict.length : 0;
    this.out = new Uint8Array(Math.max(dictLen + sizeHint, 1024));
    if (dict) this.out.set(dict, 0);
    this.olen = dictLen;
  }

  private bits(n: number): number {
    while (this.bitcnt < n) {
      if (this.pos >= this.data.length) throw new Error("inflate: unexpected end of input");
      this.bitbuf |= this.data[this.pos++] << this.bitcnt;
      this.bitcnt += 8;
    }
    const v = this.bitbuf & ((1 << n) - 1);
    this.bitbuf >>>= n;
    this.bitcnt -= n;
    return v;
  }

  private decodeSym(h: Huffman): number {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= 15; len++) {
      code |= this.bits(1);
      const count = h.count[len];
      if (code - count < first) return h.symbol[index + (code - first)];
      index += count;
      first += count;
      first <<= 1;
      code <<= 1;
    }
    throw new Error("inflate: invalid Huffman code");
  }

  private ensure(extra: number): void {
    if (this.olen + extra <= this.out.length) return;
    let n = this.out.length * 2;
    while (n < this.olen + extra) n *= 2;
    const next = new Uint8Array(n);
    next.set(this.out.subarray(0, this.olen));
    this.out = next;
  }

  private codes(lit: Huffman, dist: Huffman): void {
    while (true) {
      const sym = this.decodeSym(lit);
      if (sym < 256) {
        this.ensure(1);
        this.out[this.olen++] = sym;
      } else if (sym === 256) {
        return;
      } else {
        const li = sym - 257;
        if (li >= 29) throw new Error("inflate: invalid length symbol");
        const len = LEN_BASE[li] + this.bits(LEN_EXTRA[li]);
        const ds = this.decodeSym(dist);
        if (ds >= 30) throw new Error("inflate: invalid distance symbol");
        const d = DIST_BASE[ds] + this.bits(DIST_EXTRA[ds]);
        if (d > this.olen) throw new Error("inflate: distance too far back");
        this.ensure(len);
        let from = this.olen - d;
        for (let i = 0; i < len; i++) this.out[this.olen++] = this.out[from++];
      }
    }
  }

  private stored(): void {
    // Discard remaining bits in the current byte.
    this.bitbuf = 0;
    this.bitcnt = 0;
    if (this.pos + 4 > this.data.length) throw new Error("inflate: truncated stored block");
    const len = this.data[this.pos] | (this.data[this.pos + 1] << 8);
    this.pos += 4; // LEN + NLEN
    if (this.pos + len > this.data.length) throw new Error("inflate: truncated stored data");
    this.ensure(len);
    this.out.set(this.data.subarray(this.pos, this.pos + len), this.olen);
    this.olen += len;
    this.pos += len;
  }

  private fixed(): void {
    const lengths = new Uint8Array(288);
    for (let i = 0; i < 144; i++) lengths[i] = 8;
    for (let i = 144; i < 256; i++) lengths[i] = 9;
    for (let i = 256; i < 280; i++) lengths[i] = 7;
    for (let i = 280; i < 288; i++) lengths[i] = 8;
    const lit = buildHuffman(lengths, 288);
    const dl = new Uint8Array(30).fill(5);
    const dist = buildHuffman(dl, 30);
    this.codes(lit, dist);
  }

  private dynamic(): void {
    const nlen = this.bits(5) + 257;
    const ndist = this.bits(5) + 1;
    const ncode = this.bits(4) + 4;
    const lengths = new Uint8Array(320);
    for (let i = 0; i < ncode; i++) lengths[CL_ORDER[i]] = this.bits(3);
    const lencode = buildHuffman(lengths, 19);

    const all = new Uint8Array(nlen + ndist);
    let idx = 0;
    while (idx < nlen + ndist) {
      const sym = this.decodeSym(lencode);
      if (sym < 16) {
        all[idx++] = sym;
      } else {
        let len = 0;
        let rep: number;
        if (sym === 16) {
          if (idx === 0) throw new Error("inflate: repeat with no previous length");
          len = all[idx - 1];
          rep = 3 + this.bits(2);
        } else if (sym === 17) {
          rep = 3 + this.bits(3);
        } else {
          rep = 11 + this.bits(7);
        }
        if (idx + rep > nlen + ndist) throw new Error("inflate: too many lengths");
        while (rep--) all[idx++] = len;
      }
    }
    const lit = buildHuffman(all.subarray(0, nlen), nlen);
    const dist = buildHuffman(all.subarray(nlen), ndist);
    this.codes(lit, dist);
  }

  run(): void {
    let last = 0;
    do {
      last = this.bits(1);
      const type = this.bits(2);
      if (type === 0) this.stored();
      else if (type === 1) this.fixed();
      else if (type === 2) this.dynamic();
      else throw new Error("inflate: invalid block type");
    } while (!last);
  }
}

/**
 * Inflate a raw DEFLATE stream.
 * @param dict optional preset dictionary (history before the stream).
 * @param sizeHint optional expected output size (avoids reallocations).
 */
export function inflateRaw(data: Uint8Array, dict?: Uint8Array, sizeHint = 0): Uint8Array {
  const inf = new Inflater(data, dict, sizeHint || data.length * 4);
  inf.run();
  const dictLen = dict ? dict.length : 0;
  return inf.out.slice(dictLen, inf.olen);
}

/** Kept for call sites that were written against the async API. */
export async function inflateRawAsync(data: Uint8Array, dict?: Uint8Array, sizeHint = 0): Promise<Uint8Array> {
  return inflateRaw(data, dict, sizeHint);
}
