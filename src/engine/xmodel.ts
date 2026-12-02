/**
 * Converts a parsed binary X tree (xbinary.ts) into renderable model data.
 *
 * Output mirrors what the skinning renderer needs:
 * - one entry per Mesh, with its frame world matrix,
 * - triangle-expanded vertices (position, normal, uv, 4 joints/weights),
 * - per-material submeshes (texture filename + diffuse colour),
 * - bones from SkinWeights (name, offset matrix, per-original-vertex weights).
 *
 * Binary X lists: each `int`/`ints`/`floats` item in a node body is one token
 * record. Scalar DWORD members appear as a one-element INTEGER_LIST, so the
 * helpers below read records positionally per template layout.
 */

import { XNode, findNodes, parseBinaryX } from "./xbinary.ts";
import { IDENTITY4 as IDENTITY, mul4, transformPoint, type Mat4 } from "./math.ts";

export interface ModelVertex {
  pos: [number, number, number];
  normal: [number, number, number];
  uv: [number, number];
  /** Joint indices into `bones` (0 when unskinned). */
  joints: [number, number, number, number];
  /** Skin weights matching `joints` (sum to 1 when skinned). */
  weights: [number, number, number, number];
}

export interface ModelSubmesh {
  /** Index into MeshMaterialList; -1 when the mesh has no material list. */
  materialIndex: number;
  texture: string;
  /** Diffuse RGBA from the Material node (defaults to white). */
  diffuse: [number, number, number, number];
  firstVertex: number;
  vertexCount: number;
}

export interface ModelBone {
  name: string;
  /** Row-major 4x4 offset matrix (DirectX row-vector convention). */
  offset: number[];
  /** Rest-pose skin matrix = offset * boneFrameWorld (absolute model space). */
  skin: Mat4;
  /** Per original vertex: (vertexIndex, weight) pairs. */
  influences: { vertex: number; weight: number }[];
}

export interface ModelMesh {
  frame: string;
  /** Row-major 4x4 world transform of the owning frame. */
  world: number[];
  /** Bones referenced by this mesh's SkinWeights (joint index = array index). */
  bones: ModelBone[];
  vertices: ModelVertex[];
  submeshes: ModelSubmesh[];
}

export interface Model {
  meshes: ModelMesh[];
  /** Animation set names. */
  animationSets: string[];
}

// ---------------------------------------------------------------------------
// Node readers
// ---------------------------------------------------------------------------

/** All integer records of a node, in order (scalar and list tokens). */
function intLists(n: XNode): number[][] {
  const out: number[][] = [];
  for (const it of n.items) {
    if (it.kind === "int") out.push([it.v]);
    else if (it.kind === "ints") out.push(it.v);
  }
  return out;
}

/** All float records of a node, in order. */
function floatLists(n: XNode): number[][] {
  const out: number[][] = [];
  for (const it of n.items) if (it.kind === "floats") out.push(it.v);
  return out;
}

function childNodes(n: XNode, template?: string): XNode[] {
  const out: XNode[] = [];
  for (const it of n.items) {
    if (it.kind === "node" && (template === undefined || it.v.template === template)) {
      out.push(it.v);
    }
  }
  return out;
}

function firstString(n: XNode): string {
  for (const it of n.items) if (it.kind === "string") return it.v;
  return "";
}

// ---------------------------------------------------------------------------
// Conversion
// ---------------------------------------------------------------------------

export function binaryXToModel(data: Uint8Array): Model {
  const file = parseBinaryX(data);

  // Pass 1: frame world matrices (rest pose). Bones may reference frames that
  // appear after their mesh in the tree, so all worlds are known before conversion.
  const frameWorld = new Map<string, Mat4>();
  const pending: { mesh: XNode; frame: string; world: Mat4 }[] = [];
  const walk = (frames: XNode[], parentWorld: Mat4): void => {
    for (const fr of frames) {
      const local = childNodes(fr, "FrameTransformMatrix")[0];
      const localM = local ? floatLists(local)[0] ?? IDENTITY : IDENTITY;
      const world = mul4(localM, parentWorld);
      if (fr.name && !frameWorld.has(fr.name)) frameWorld.set(fr.name, world);
      for (const mesh of childNodes(fr, "Mesh")) pending.push({ mesh, frame: fr.name, world });
      walk(childNodes(fr, "Frame"), world);
    }
  };
  walk(file.objects.filter((o) => o.template === "Frame"), IDENTITY);

  // Pass 2: convert meshes with bone skin matrices resolved against frameWorld.
  const meshes = pending.map((p) => convertMesh(p.mesh, p.frame, p.world, frameWorld));

  const animationSets = file.objects
    .filter((o) => o.template === "AnimationSet")
    .map((o) => o.name);

  return { meshes, animationSets };
}

function convertMesh(mesh: XNode, frame: string, world: Mat4, frameWorld: Map<string, Mat4>): ModelMesh {
  const lists = intLists(mesh);
  const floats = floatLists(mesh);

  // Mesh: nVertices, vertices[3n], nFaces + faces (count, indices...)
  const positions = floats[0] ?? [];
  const faceList = lists[1] ?? [];

  // Child sub-records.
  const normalsNode = childNodes(mesh, "MeshNormals")[0];
  const uvNode = childNodes(mesh, "MeshTextureCoords")[0];
  const matNode = childNodes(mesh, "MeshMaterialList")[0];
  const dupNode = childNodes(mesh, "VertexDuplicationIndices")[0];
  const skinNodes = childNodes(mesh, "SkinWeights");

  // Normals: nNormals, normals[3m], faceNormals (count, indices...)
  let normals: number[] = [];
  let faceNormals: number[] = [];
  if (normalsNode) {
    normals = floatLists(normalsNode)[0] ?? [];
    faceNormals = intLists(normalsNode)[1] ?? [];
  }
  const normalCount = normals.length / 3;

  // UVs: nUV, uv[2n]
  const uv = uvNode ? floatLists(uvNode)[0] ?? [] : [];

  // Material list: nMaterials, nFaceGroups, faceIndexes[nFaceGroups]
  let faceMaterial: number[] = [];
  let materials: { texture: string; diffuse: [number, number, number, number] }[] = [];
  if (matNode) {
    const ml = intLists(matNode)[0] ?? [];
    const nFaceGroups = ml[1] ?? 0;
    faceMaterial = ml.slice(2, 2 + nFaceGroups);
    materials = childNodes(matNode, "Material").map((m) => {
      const mf = floatLists(m)[0] ?? [];
      const tex = childNodes(m, "TextureFilename")[0];
      return {
        texture: tex ? firstString(tex) : "",
        diffuse: [mf[0] ?? 1, mf[1] ?? 1, mf[2] ?? 1, mf[3] ?? 1],
      };
    });
  }

  // Duplication map: mesh vertex -> original vertex (for skinning).
  let dupMap: number[] | null = null;
  if (dupNode) {
    const dl = intLists(dupNode)[0] ?? [];
    dupMap = dl.slice(2, 2 + (dl[0] ?? 0));
  }

  // SkinWeights for this mesh. Merged records: ints = [nWeights, vertexIndices...],
  // floats = [weights..., matrix(16)].
  const bones: ModelBone[] = [];
  const perVertex = new Map<number, { joint: number; weight: number }[]>();
  for (const sn of skinNodes) {
    const name = firstString(sn);
    const il = intLists(sn).flat();
    const fl = floatLists(sn).flat();
    const n = il[0] ?? 0;
    const vIdx = il.slice(1, 1 + n);
    const w = fl.slice(0, n);
    const offset = fl.length >= n + 16 ? fl.slice(n, n + 16) : IDENTITY;
    const joint = bones.length;
    const influences: ModelBone["influences"] = [];
    for (let i = 0; i < n; i++) {
      influences.push({ vertex: vIdx[i], weight: w[i] });
      if (!perVertex.has(vIdx[i])) perVertex.set(vIdx[i], []);
      perVertex.get(vIdx[i])!.push({ joint, weight: w[i] });
    }
    const boneWorld = frameWorld.get(name) ?? IDENTITY;
    bones.push({ name, offset, skin: mul4(offset, boneWorld), influences });
  }
  const jointsFor = (meshVertex: number): { j: [number, number, number, number]; w: [number, number, number, number] } => {
    const orig = dupMap ? dupMap[meshVertex] ?? meshVertex : meshVertex;
    const list = (perVertex.get(orig) ?? []).slice().sort((a, b) => b.weight - a.weight).slice(0, 4);
    const j: [number, number, number, number] = [0, 0, 0, 0];
    const w: [number, number, number, number] = [0, 0, 0, 0];
    let sum = 0;
    list.forEach((e, k) => {
      j[k] = e.joint;
      w[k] = e.weight;
      sum += e.weight;
    });
    if (sum > 0) for (let k = 0; k < 4; k++) w[k] /= sum;
    return { j, w };
  };

  // Expand polygons into triangles (fan), one ModelVertex per face corner.
  const vertices: ModelVertex[] = [];
  const submeshes: ModelSubmesh[] = [];
  const nFaces = faceList[0] ?? 0;
  let cursor = 1;
  const groupStart = new Map<number, number>();
  const groupCount = new Map<number, number>();
  for (let f = 0; f < nFaces; f++) {
    const n = faceList[cursor++];
    const corners: number[] = faceList.slice(cursor, cursor + n);
    cursor += n;
    const mat = faceMaterial[f] ?? -1;
    if (!groupStart.has(mat)) groupStart.set(mat, vertices.length);
    const emit = (vi: number, ni: number) => {
      const p = positions.slice(vi * 3, vi * 3 + 3);
      const nrm = normalCount > 0 ? normals.slice(ni * 3, ni * 3 + 3) : [0, 1, 0];
      const t = uv.length ? [uv[vi * 2], uv[vi * 2 + 1]] : [0, 0];
      const { j, w } = jointsFor(vi);
      vertices.push({
        pos: [p[0] ?? 0, p[1] ?? 0, p[2] ?? 0],
        normal: [nrm[0] ?? 0, nrm[1] ?? 1, nrm[2] ?? 0],
        uv: [t[0] ?? 0, t[1] ?? 0],
        joints: j,
        weights: w,
      });
    };
    // Normal index per corner: faceNormals record for this face (count, idx...).
    const fnStart = faceNormalsStart(faceNormals, f);
    for (let c = 1; c + 1 < corners.length; c++) {
      const triCorners = [0, c, c + 1];
      for (const k of triCorners) {
        const ni = fnStart >= 0 ? faceNormals[fnStart + 1 + k] : corners[k];
        emit(corners[k], ni ?? corners[k]);
      }
    }
    groupCount.set(mat, vertices.length - (groupStart.get(mat) ?? 0));
  }
  for (const [mat, first] of groupStart) {
    const m = materials[mat];
    submeshes.push({
      materialIndex: mat,
      texture: m?.texture ?? "",
      diffuse: m?.diffuse ?? [1, 1, 1, 1],
      firstVertex: first,
      vertexCount: groupCount.get(mat) ?? 0,
    });
  }
  return { frame, world, bones, vertices, submeshes };
}

/**
 * Walk the faceNormals record: [nFaces, (count, idx...)*]. Returns the offset of
 * face `f`'s record, or -1 if absent.
 */
function faceNormalsStart(fn: number[], f: number): number {
  if (fn.length === 0) return -1;
  let p = 1;
  for (let i = 0; i < f; i++) p += 1 + fn[p];
  return p < fn.length ? p : -1;
}

/**
 * Axis-aligned bounds of the model at rest, in model space (skinned meshes use
 * their skin matrices, unskinned meshes their frame world matrix).
 */
export function modelBounds(model: Model): { lo: number[]; hi: number[] } {
  const lo = [Infinity, Infinity, Infinity];
  const hi = [-Infinity, -Infinity, -Infinity];
  for (const mesh of model.meshes) {
    for (const v of mesh.vertices) {
      let p = [0, 0, 0];
      if (mesh.bones.length === 0) {
        p = transformPoint(mesh.world, v.pos);
      } else {
        for (let k = 0; k < 4; k++) {
          const w = v.weights[k];
          if (!w) continue;
          const q = transformPoint(mesh.bones[v.joints[k]].skin, v.pos);
          p = [p[0] + w * q[0], p[1] + w * q[1], p[2] + w * q[2]];
        }
      }
      for (let a = 0; a < 3; a++) {
        lo[a] = Math.min(lo[a], p[a]);
        hi[a] = Math.max(hi[a], p[a]);
      }
    }
  }
  return { lo, hi };
}
