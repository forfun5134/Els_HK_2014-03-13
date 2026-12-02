/**
 * DirectX .x (text) XSkinMesh parser.
 *
 * Original: CKTDXDeviceXSkinMesh loads .x files (D3DXLoadMeshFromX /
 * ID3DXSkinInfo). Templates used (from arrow.x):
 *   XSkinMeshHeader { WORD nMaxSkinWeightsPerVertex; WORD nMaxSkinWeightsPerFace; WORD nBones; }
 *   VertexDuplicationIndices { DWORD nIndices; DWORD nOriginalVertices; array DWORD indices[]; }
 *   SkinWeights { STRING transformNodeName; DWORD nWeights; array DWORD vertexIndices[];
 *                 array FLOAT weights[]; Matrix4x4 matrixOffset; }
 *   Mesh { DWORD nVertices; array Vector vertices[]; DWORD nFaces;
 *          array { DWORD nFaceVertices; array DWORD faceIndices[]; } faces;
 *          ... materials/textures ... }
 *   Frame { FrameTransformMatrix { Matrix4x4 } ... }
 *
 * This parser handles the text subset produced by the original exporter.
 * Binary .y files use a custom format (see docs/FORMATS.md) — pending.
 */

export interface XMeshVertex {
  pos: [number, number, number];
  normal: [number, number, number];
  uv: [number, number];
}

export interface XMeshFace {
  indices: number[];
}

export interface XMeshBone {
  name: string;
  /** 4x4 row-major offset matrix (DirectX .x order). */
  offset: number[];
  vertexIndices: number[];
  weights: number[];
}

export interface XMesh {
  vertices: XMeshVertex[];
  faces: XMeshFace[];
  bones: XMeshBone[];
  maxSkinWeightsPerVertex: number;
  maxSkinWeightsPerFace: number;
  /** Frame hierarchy: name -> parent, transform. */
  frames: { name: string; parent: string | null; matrix: number[] }[];
  /** Texture filenames referenced by materials (original strings). */
  textures: string[];
  /** VertexDuplicationIndices (if present). */
  vertexDuplication?: number[];
  nOriginalVertices?: number;
}

export function parseXMesh(text: string): XMesh {
  const tokens = tokenize(text);
  const parser = new XParser(tokens);
  return parser.parse();
}

type Tok =
  | { t: "ident"; v: string }
  | { t: "num"; v: number }
  | { t: "str"; v: string }
  | { t: "punct"; v: string };

function tokenize(text: string): Tok[] {
  const toks: Tok[] = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === " " || c === "\t" || c === "\r" || c === "\n") {
      i++;
      continue;
    }
    if (c === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") i++;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      let s = "";
      while (j < n && text[j] !== '"') {
        s += text[j];
        j++;
      }
      toks.push({ t: "str", v: s });
      i = j + 1;
      continue;
    }
    if (c === "<") {
      // GUID '<...>' as a single token.
      let j = i + 1;
      while (j < n && text[j] !== ">") j++;
      toks.push({ t: "punct", v: text.slice(i, j + 1) });
      i = j + 1;
      continue;
    }
    if ("{}[];,>".includes(c)) {
      toks.push({ t: "punct", v: c });
      i++;
      continue;
    }
    // Number (incl. negative, float, exponent).
    if (/[0-9.\-]/.test(c)) {
      let j = i;
      while (j < n && /[0-9.\-eE+]/.test(text[j])) j++;
      const num = Number(text.slice(i, j));
      if (!Number.isNaN(num)) {
        toks.push({ t: "num", v: num });
        i = j;
        continue;
      }
    }
    // Identifier / keyword.
    let j = i;
    while (j < n && /[A-Za-z0-9_.$]/.test(text[j])) j++;
    if (j > i) {
      toks.push({ t: "ident", v: text.slice(i, j) });
      i = j;
      continue;
    }
    i++;
  }
  return toks;
}

class XParser {
  private pos = 0;
  constructor(private toks: Tok[]) {}

  private peek(): Tok | undefined {
    return this.toks[this.pos];
  }
  private next(): Tok {
    const t = this.toks[this.pos++];
    if (!t) throw new Error("unexpected EOF in .x file");
    return t;
  }
  private expectPunct(v: string): void {
    const t = this.next();
    if (t.t !== "punct" || t.v !== v) throw new Error(`expected '${v}'`);
  }
  private expectIdent(v?: string): string {
    const t = this.next();
    if (t.t !== "ident") throw new Error("expected identifier");
    if (v !== undefined && t.v !== v) throw new Error(`expected '${v}', got '${t.v}'`);
    return t.v;
  }
  private expectNum(): number {
    const t = this.next();
    if (t.t !== "num") throw new Error("expected number");
    return t.v;
  }

  parse(): XMesh {
    // Header: xof 0303txt 0032
    this.expectIdent("xof");
    this.next(); // version
    this.next(); // format
    this.next(); // revision

    const mesh: XMesh = {
      vertices: [],
      faces: [],
      bones: [],
      maxSkinWeightsPerVertex: 0,
      maxSkinWeightsPerFace: 0,
      frames: [],
      textures: [],
    };

    while (this.pos < this.toks.length) {
      const t = this.peek();
      if (!t) break;
      if (t.t === "ident") {
        if (t.v === "template") {
          this.skipTemplate();
          continue;
        }
        if (t.v === "Frame") {
          this.parseFrame(mesh, null);
          continue;
        }
        if (t.v === "Mesh") {
          this.parseMesh(mesh);
          continue;
        }
        if (t.v === "XSkinMeshHeader") {
          this.parseSkinHeader(mesh);
          continue;
        }
        if (t.v === "SkinWeights") {
          this.parseSkinWeights(mesh);
          continue;
        }
        if (t.v === "VertexDuplicationIndices") {
          this.skipBlock();
          continue;
        }
        if (t.v === "TextureFilename") {
          this.parseTexture(mesh);
          continue;
        }
        if (t.v === "Material") {
          this.skipBlock();
          continue;
        }
      }
      this.next();
    }
    return mesh;
  }

  private skipTemplate(): void {
    this.expectIdent("template");
    this.next(); // name
    this.expectPunct("{");
    // GUID token '<...>'.
    this.next();
    // Skip remaining template body until matching '}'.
    let depth = 1;
    while (depth > 0) {
      const t = this.next();
      if (t.t === "punct" && t.v === "{") depth++;
      else if (t.t === "punct" && t.v === "}") depth--;
    }
  }

  private skipBlock(): void {
    this.expectPunct("{");
    let depth = 1;
    while (depth > 0) {
      const t = this.next();
      if (t.t === "punct" && t.v === "{") depth++;
      else if (t.t === "punct" && t.v === "}") depth--;
    }
  }

  private parseFrame(mesh: XMesh, parent: string | null): void {
    this.expectIdent("Frame");
    // Frame name is optional (anonymous frames exist in the exporter output).
    let name = "";
    const p = this.peek();
    if (p && p.t === "ident") name = this.expectIdent();
    this.expectPunct("{");
    let matrix = identity4();
    // Frame body: FrameTransformMatrix + nested frames/meshes.
    while (true) {
      const t = this.peek();
      if (!t) break;
      if (t.t === "punct" && t.v === "}") {
        this.next();
        break;
      }
      if (t.t === "ident" && t.v === "FrameTransformMatrix") {
        this.next();
        this.expectPunct("{");
        matrix = [];
        for (let i = 0; i < 16; i++) {
          matrix.push(this.expectNum());
          if (i < 15) this.expectPunct(",");
        }
        // Matrix data ends with ';;' in the exporter output.
        this.expectPunct(";");
        const p2 = this.peek();
        if (p2 && p2.t === "punct" && p2.v === ";") this.next();
        this.expectPunct("}");
        continue;
      }
      if (t.t === "ident" && t.v === "Frame") {
        this.parseFrame(mesh, name);
        continue;
      }
      if (t.t === "ident" && t.v === "Mesh") {
        this.parseMesh(mesh);
        continue;
      }
      if (t.t === "ident" && t.v === "XSkinMeshHeader") {
        this.parseSkinHeader(mesh);
        continue;
      }
      if (t.t === "ident" && t.v === "SkinWeights") {
        this.parseSkinWeights(mesh);
        continue;
      }
      if (t.t === "ident" && t.v === "VertexDuplicationIndices") {
        this.skipBlock();
        continue;
      }
      this.next();
    }
    mesh.frames.push({ name, parent, matrix });
  }

  /** Skip any run of ',' / ';' separators (exporter mixes them). */
  private skipSeps(): void {
    while (true) {
      const t = this.peek();
      if (t && t.t === "punct" && (t.v === "," || t.v === ";")) this.next();
      else break;
    }
  }

  private parseMesh(mesh: XMesh): void {
    this.expectIdent("Mesh");
    // Optional name.
    const p = this.peek();
    if (p && p.t === "ident") this.next();
    this.expectPunct("{");
    const nVerts = Math.round(this.expectNum());
    this.skipSeps();
    const verts: XMeshVertex[] = [];
    for (let i = 0; i < nVerts; i++) {
      const x = this.expectNum();
      this.skipSeps();
      const y = this.expectNum();
      this.skipSeps();
      const z = this.expectNum();
      this.skipSeps();
      verts.push({ pos: [x, y, z], normal: [0, 1, 0], uv: [0, 0] });
    }
    const nFaces = Math.round(this.expectNum());
    this.skipSeps();
    const faces: XMeshFace[] = [];
    for (let i = 0; i < nFaces; i++) {
      const n = Math.round(this.expectNum());
      this.skipSeps();
      const idx: number[] = [];
      for (let j = 0; j < n; j++) {
        idx.push(Math.round(this.expectNum()));
        this.skipSeps();
      }
      faces.push({ indices: idx });
    }
    // Optional texture coords block: nTexCoords; u,v;...
    const q = this.peek();
    if (q && q.t === "num") {
      const nTex = Math.round(this.expectNum());
      this.skipSeps();
      for (let i = 0; i < nTex; i++) {
        const u = this.expectNum();
        this.skipSeps();
        const v = this.expectNum();
        this.skipSeps();
        if (verts[i]) verts[i].uv = [u, v];
      }
    }
    // Consume remaining mesh children (XSkinMeshHeader, SkinWeights,
    // VertexDuplicationIndices, materials) until matching '}'.
    while (true) {
      const t = this.peek();
      if (!t) break;
      if (t.t === "punct" && t.v === "}") {
        this.next();
        break;
      }
      if (t.t === "ident" && t.v === "XSkinMeshHeader") {
        this.parseSkinHeader(mesh);
        continue;
      }
      if (t.t === "ident" && t.v === "SkinWeights") {
        this.parseSkinWeights(mesh);
        continue;
      }
      if (t.t === "ident" && t.v === "VertexDuplicationIndices") {
        this.parseVertexDuplication(mesh);
        continue;
      }
      // Unknown child (Material etc.): skip its block.
      this.next();
      const q = this.peek();
      if (q && q.t === "punct" && q.v === "{") this.skipBlock();
    }
    mesh.vertices.push(...verts);
    mesh.faces.push(...faces);
  }

  private parseSkinHeader(mesh: XMesh): void {
    this.expectIdent("XSkinMeshHeader");
    this.expectPunct("{");
    mesh.maxSkinWeightsPerVertex = Math.round(this.expectNum());
    this.expectPunct(";");
    mesh.maxSkinWeightsPerFace = Math.round(this.expectNum());
    this.expectPunct(";");
    this.expectNum(); // nBones
    this.expectPunct(";");
    this.expectPunct("}");
  }

  private parseSkinWeights(mesh: XMesh): void {
    this.expectIdent("SkinWeights");
    this.expectPunct("{");
    const nameTok = this.next();
    const boneName = nameTok.t === "str" ? nameTok.v : "";
    this.expectPunct(";");
    const n = Math.round(this.expectNum());
    this.expectPunct(";");
    const vertexIndices: number[] = [];
    for (let i = 0; i < n; i++) {
      vertexIndices.push(Math.round(this.expectNum()));
      if (i < n - 1) this.expectPunct(",");
    }
    this.expectPunct(";");
    const weights: number[] = [];
    for (let i = 0; i < n; i++) {
      weights.push(this.expectNum());
      if (i < n - 1) this.expectPunct(",");
    }
    this.expectPunct(";");
    const offset: number[] = [];
    for (let i = 0; i < 16; i++) {
      offset.push(this.expectNum());
      if (i < 15) this.expectPunct(",");
    }
    this.expectPunct(";");
    this.expectPunct("}");
    mesh.bones.push({ name: boneName, offset, vertexIndices, weights });
  }

  private parseVertexDuplication(mesh: XMesh): void {
    this.expectIdent("VertexDuplicationIndices");
    this.expectPunct("{");
    // Two counts: nIndices; nOriginalVertices; then the index list.
    const n = Math.round(this.expectNum());
    this.skipSeps();
    const nOrig = Math.round(this.expectNum());
    this.skipSeps();
    const indices: number[] = [];
    for (let i = 0; i < n; i++) {
      indices.push(Math.round(this.expectNum()));
      this.skipSeps();
    }
    this.expectPunct("}");
    mesh.vertexDuplication = indices;
    mesh.nOriginalVertices = nOrig;
  }

  private parseTexture(mesh: XMesh): void {
    this.expectIdent("TextureFilename");
    this.expectPunct("{");
    const t = this.next();
    if (t.t === "str") mesh.textures.push(t.v);
    this.expectPunct(";");
    this.expectPunct("}");
  }
}

function identity4(): number[] {
  return [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];
}
