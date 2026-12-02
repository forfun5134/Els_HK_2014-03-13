/**
 * Binary DirectX .x file support (token-based format).
 *
 * Two layers:
 * 1. `decompressBinaryX` — the `xof 0303bzip0032` container: a u32 total size
 *    (including the 16-byte header) followed by MSZIP-style blocks, each
 *    `u16 uncompressedSize, u16 compressedSize, "CK", raw-deflate data`.
 *    Used by both binary `.x` and `.y` files in the KOMs.
 * 2. `parseBinaryX` — the token-based binary X format (DirectX 3.0+):
 *    templates (TOKEN_TEMPLATE) and data objects as a token stream.
 *
 * Reference: CKTDXDeviceXMesh::XMeshProxy::LoadD3DXMesh calls
 * D3DXLoadMeshFromXInMemory for anything that is not KME magic.
 * Token values per Microsoft Learn "Tokens" / "Token Records".
 */

import { inflateRaw, inflateRawAsync } from "./inflate.ts";

/** Async variant (browser-safe, uses DecompressionStream). */
export async function decompressBinaryXAsync(body: Uint8Array): Promise<Uint8Array> {
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const total = view.getUint32(0, true);
  let pos = 4;
  const chunks: Uint8Array[] = [];
  let outLen = 0;
  while (pos + 6 <= body.length) {
    const uncSize = view.getUint16(pos, true);
    const compSize = view.getUint16(pos + 2, true);
    if (body[pos + 4] !== 0x43 || body[pos + 5] !== 0x4b) {
      throw new Error(`bad MSZIP signature at ${pos}`);
    }
    const chunk = await inflateRawAsync(body.subarray(pos + 6, pos + 6 + compSize));
    if (chunk.length !== uncSize) throw new Error(`MSZIP block size mismatch`);
    chunks.push(chunk);
    outLen += chunk.length;
    pos += 6 + compSize;
  }
  if (outLen !== total - 16) throw new Error(`binary X size mismatch: ${outLen}`);
  const out = new Uint8Array(outLen);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

/** Decompress a `xof 0303bzip0032` body (everything after the 16-byte header). */
export function decompressBinaryX(body: Uint8Array): Uint8Array {
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const total = view.getUint32(0, true);
  let pos = 4;
  const chunks: Uint8Array[] = [];
  let outLen = 0;
  while (pos < body.length) {
    if (pos + 6 > body.length) break;
    const uncSize = view.getUint16(pos, true);
    const compSize = view.getUint16(pos + 2, true);
    if (body[pos + 4] !== 0x43 || body[pos + 5] !== 0x4b) {
      throw new Error(`bad MSZIP signature at ${pos}`);
    }
    const chunk = inflateRaw(body.subarray(pos + 6, pos + 6 + compSize));
    if (chunk.length !== uncSize) {
      throw new Error(`MSZIP block size mismatch: ${chunk.length} != ${uncSize}`);
    }
    chunks.push(chunk);
    outLen += chunk.length;
    pos += 6 + compSize;
  }
  const expected = total - 16; // total includes the 16-byte "xof ..." header
  if (outLen !== expected) {
    throw new Error(`binary X size mismatch: ${outLen} != ${expected}`);
  }
  const out = new Uint8Array(outLen);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

export const enum Tok {
  Name = 1, String = 2, Integer = 3, Guid = 5, IntegerList = 6, FloatList = 7,
  OBrace = 10, CBrace = 11, OParen = 12, CParen = 13, OBracket = 14, CBracket = 15,
  OAngle = 16, CAngle = 17, Dot = 18, Comma = 19, Semicolon = 20,
  Template = 31, Word = 40, Dword = 41, Float = 42, Double = 43, Char = 44,
  Uchar = 45, Sword = 46, Sdword = 47, Void = 48, Lpstr = 49, Unicode = 50,
  CString = 51, Array = 52,
}

// ---------------------------------------------------------------------------
// Token-based binary X format (generic tree; no template interpretation)
// ---------------------------------------------------------------------------
//
// Observed layout (verified on DummyAttackBox_50x50x50.x):
//   TEMPLATE  NAME name  OBRACE  GUID  members...  CBRACE      (template section)
//   NAME TemplateName [NAME InstanceName] OBRACE body CBRACE    (data object)
// Body items: INTEGER (scalar), INTEGER_LIST / FLOAT_LIST (count-prefixed,
// arrays are flattened into one list), STRING, GUID, nested data objects.
// Separator tokens (COMMA 19 / SEMICOLON 20) are ignored.

export type XItem =
  | { kind: "int"; v: number }
  | { kind: "ints"; v: number[] }
  | { kind: "floats"; v: number[] }
  | { kind: "string"; v: string }
  | { kind: "guid"; v: string }
  | { kind: "node"; v: XNode };

export interface XNode {
  /** Template name (e.g. "Mesh", "Frame", "XSkinMeshHeader"). */
  template: string;
  /** Instance name, "" if anonymous. */
  name: string;
  items: XItem[];
}

export interface XFile {
  /** Template names declared in the file's template section. */
  templates: string[];
  /** Top-level data objects. */
  objects: XNode[];
}

class Reader {
  pos = 0;
  private readonly view: DataView;
  constructor(private readonly data: Uint8Array) {
    this.view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  }
  get remaining(): number {
    return this.data.length - this.pos;
  }
  peekU16(): number {
    return this.view.getUint16(this.pos, true);
  }
  u16(): number {
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }
  u32(): number {
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }
  f32(): number {
    const v = this.view.getFloat32(this.pos, true);
    this.pos += 4;
    return v;
  }
  ascii(n: number): string {
    let s = "";
    for (let i = 0; i < n; i++) s += String.fromCharCode(this.data[this.pos++]);
    return s;
  }
  guid(): string {
    const d1 = this.u32();
    const d2 = this.u16();
    const d3 = this.u16();
    const d4 = Array.from(this.data.subarray(this.pos, this.pos + 8));
    this.pos += 8;
    const hex = (v: number, w: number) => v.toString(16).padStart(w, "0");
    const d4s = d4.map((b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex(d1, 8)}-${hex(d2, 4)}-${hex(d3, 4)}-${d4s.slice(0, 4)}-${d4s.slice(4)}`;
  }
  name(): string {
    return this.ascii(this.u32());
  }
}

/** Skip the payload of a token inside a template definition. */
function skipPayload(r: Reader, tok: number): void {
  switch (tok) {
    case Tok.Name:
    case Tok.String:
      r.ascii(r.u32());
      return;
    case Tok.Integer:
      r.u32();
      return;
    case Tok.Guid:
      r.pos += 16;
      return;
    case Tok.IntegerList:
      r.pos += 4 * r.u32();
      return;
    case Tok.FloatList:
      r.pos += 4 * r.u32();
      return;
    default:
      return; // keyword tokens carry no payload
  }
}

function skipTemplate(r: Reader): string {
  if (r.u16() !== Tok.Name) throw new Error("expected TOKEN_NAME after TEMPLATE");
  const name = r.name();
  if (r.u16() !== Tok.OBrace) throw new Error("expected TOKEN_OBRACE in template");
  while (true) {
    const tok = r.u16();
    if (tok === Tok.CBrace) return name;
    skipPayload(r, tok);
  }
}

/** Read a data object whose first token (NAME or GUID) was already consumed. */
function parseNode(r: Reader, first: number): XNode {
  let template: string;
  if (first === Tok.Name) template = r.name();
  else if (first === Tok.Guid) template = r.guid();
  else throw new Error(`bad object start token ${first}`);

  let name = "";
  let tok = r.u16();
  if (tok === Tok.Name) {
    name = r.name();
    tok = r.u16();
  }
  if (tok !== Tok.OBrace) throw new Error(`expected TOKEN_OBRACE in ${template}, got ${tok}`);

  const items: XItem[] = [];
  while (true) {
    tok = r.u16();
    switch (tok) {
      case Tok.CBrace:
        return { template, name, items };
      case Tok.Semicolon:
      case Tok.Comma:
        break;
      case Tok.OBrace: {
        // Reference to a previously defined object: OBRACE NAME CBRACE.
        if (r.u16() !== Tok.Name) throw new Error(`expected NAME in reference inside ${template}`);
        const refName = r.name();
        if (r.u16() !== Tok.CBrace) throw new Error(`expected CBRACE after reference ${refName}`);
        items.push({ kind: "node", v: { template: "@ref", name: refName, items: [] } });
        break;
      }
      case Tok.Name:
      case Tok.Guid:
        items.push({ kind: "node", v: parseNode(r, tok) });
        break;
      case Tok.Integer:
        items.push({ kind: "int", v: r.u32() });
        break;
      case Tok.IntegerList: {
        const n = r.u32();
        const v: number[] = [];
        for (let i = 0; i < n; i++) v.push(r.u32());
        items.push({ kind: "ints", v });
        break;
      }
      case Tok.FloatList: {
        const n = r.u32();
        const v: number[] = [];
        for (let i = 0; i < n; i++) v.push(r.f32());
        items.push({ kind: "floats", v });
        break;
      }
      case Tok.String: {
        const s = r.ascii(r.u32());
        items.push({ kind: "string", v: s });
        break;
      }
      default:
        throw new Error(`unexpected token ${tok} in ${template} body at ${r.pos}`);
    }
  }
}

/** Parse an uncompressed binary X file (token stream). */
export function parseBinaryX(data: Uint8Array): XFile {
  const r = new Reader(data);
  const templates: string[] = [];
  const objects: XNode[] = [];
  while (r.remaining > 0) {
    const tok = r.u16();
    if (tok === Tok.Template) {
      templates.push(skipTemplate(r));
    } else if (tok === Tok.Name || tok === Tok.Guid) {
      objects.push(parseNode(r, tok));
    } else if (tok === Tok.Semicolon || tok === Tok.Comma) {
      continue;
    } else {
      throw new Error(`unexpected token ${tok} at top level, offset ${r.pos - 2}`);
    }
  }
  return { templates, objects };
}

/** Depth-first search for all nodes with a given template name. */
export function findNodes(nodes: XNode[], template: string, out: XNode[] = []): XNode[] {
  for (const n of nodes) {
    if (n.template === template) out.push(n);
    const kids = n.items.filter((i): i is { kind: "node"; v: XNode } => i.kind === "node").map((i) => i.v);
    findNodes(kids, template, out);
  }
  return out;
}
