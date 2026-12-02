/**
 * Converts a parsed binary X tree (xbinary.ts) into renderable model data.
 *
 * - `frames`: the Frame hierarchy in DFS order (parents precede children), with
 *   rest-pose local matrices.
 * - `meshes`: each Mesh with the index of its owning frame, triangle-expanded
 *   vertices (position, normal, uv, 4 joints/weights) and per-material submeshes.
 * - `bones`: per mesh, from SkinWeights; each bone refers to a frame index.
 * - `animations`: AnimationSet channels, keyed by frame index (see anim.ts).
 *
 * Rest-pose world matrices are stored on each mesh (`world`) and bone (`skin`)
 * for static drawing and bounds; anim.ts recomputes them for a given time.
 */

import { XNode, findNodes, parseBinaryX } from "./xbinary.ts";
import { IDENTITY4 as IDENTITY, hierarchyWorlds, mul4, transformPoint, type Mat4 } from "./math.ts";

export interface ModelFrame {
  name: string;
  parent: number;
  /** Rest-pose local matrix (FrameTransformMatrix). */
  rest: Mat4;
}

export interface ModelVertex {
  pos: [number, number, number];
  normal: [number, number, number];
  uv: [number, number];
  /** Joint indices into the owning mesh's `bones`. */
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
  /** Frame index of the bone, or -1 when the name is not in the hierarchy. */
  frame: number;
  /** Row-major offset matrix from SkinWeights. */
  offset: Mat4;
  /** Rest-pose skin matrix = offset * restWorld(frame). */
  skin: Mat4;
  influences: { vertex: number; weight: number }[];
}

export interface ModelMesh {
  /** Owning frame index. */
  frame: number;
  /** Rest-pose world matrix of the owning frame (used when unskinned). */
  world: Mat4;
  /** Bones referenced by this mesh's SkinWeights (joint index = array index). */
  bones: ModelBone[];
  vertices: ModelVertex[];
  submeshes: ModelSubmesh[];
}

/** One AnimationKey record: values are quaternion (w,x,y,z), scale or position (3), or matrix (16). */
export interface AnimKey {
  time: number;
  values: number[];
}

export interface AnimChannel {
  frame: number;
  /** Keys by keyType: 0 rotation, 1 scale, 2 position, 4 matrix. */
  keys: Partial<Record<0 | 1 | 2 | 4, AnimKey[]>>;
}

export interface ModelAnimation {
  name: string;
  channels: AnimChannel[];
}

export interface Model {
  frames: ModelFrame[];
  meshes: ModelMesh[];
  /** Animations of the first AnimationSet (empty when none). */
  animations: ModelAnimation[];
  /** Animation name of the first AnimationSet. */
  animationSetName: string;
  ticksPerSecond: number;
  /** Largest key time across all channels, in ticks. */
  durationTicks: number;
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

  // Frames in DFS order. Meshes keep their owning frame index.
  const frames: ModelFrame[] = [];
  const pendingMeshes: { mesh: XNode; frame: number }[] = [];
  const walk = (nodes: XNode[], parent: number): void => {
    for (const fr of nodes) {
      const idx = frames.length;
      const local = childNodes(fr, "FrameTransformMatrix")[0];
      const rest = local ? floatLists(local)[0] ?? IDENTITY : IDENTITY;
      frames.push({ name: fr.name, parent, rest });
      for (const mesh of childNodes(fr, "Mesh")) pendingMeshes.push({ mesh, frame: idx });
      walk(childNodes(fr, "Frame"), idx);
    }
  };
  walk(file.objects.filter((o) => o.template === "Frame"), -1);

  const restWorlds = hierarchyWorlds(frames.map((f) => f.parent), frames.map((f) => f.rest));
  const frameByName = new Map<string, number>();
  frames.forEach((f, i) => {
    if (f.name && !frameByName.has(f.name)) frameByName.set(f.name, i);
  });

  const meshes = pendingMeshes.map((p) =>
    convertMesh(p.mesh, p.frame, restWorlds[p.frame], frameByName, restWorlds),
  );

  // Animations: first AnimationSet.
  // One clip: every Animation of the set is a channel, played together.
  const set = file.objects.find((o) => o.template === "AnimationSet");
  const channels: AnimChannel[] = [];
  if (set) {
    for (const anim of childNodes(set, "Animation")) {
      const target = childNodes(anim, "@ref")[0]?.name ?? "";
      const frame = frameByName.get(target);
      if (frame === undefined) continue; // channel for an unknown frame
      const channel: AnimChannel = { frame, keys: {} };
      for (const key of childNodes(anim, "AnimationKey")) {
        const parsed = parseAnimationKey(key);
        if (parsed) channel.keys[parsed.type] = parsed.keys;
      }
      channels.push(channel);
    }
  }
  const animations: ModelAnimation[] = channels.length
    ? [{ name: set?.name ?? "", channels }]
    : [];
  const ticksNode = file.objects.find((o) => o.template === "AnimTicksPerSecond");
  const ticksPerSecond = ticksNode ? intLists(ticksNode)[0]?.[0] ?? 4800 : 4800;
  let durationTicks = 0;
  for (const ch of channels) {
    for (const list of Object.values(ch.keys)) {
      if (!list || list.length === 0) continue;
      durationTicks = Math.max(durationTicks, list[list.length - 1].time);
    }
  }

  return {
    frames,
    meshes,
    animations,
    animationSetName: set?.name ?? "",
    ticksPerSecond,
    durationTicks,
  };
}

/**
 * AnimationKey: the merged int stream is [keyType, nKeys, (time, count)*],
 * the merged float stream is the values in key order.
 */
function parseAnimationKey(node: XNode): { type: 0 | 1 | 2 | 4; keys: AnimKey[] } | null {
  const ints = intLists(node).flat();
  const floats = floatLists(node).flat();
  if (ints.length < 2) return null;
  const type = ints[0] as 0 | 1 | 2 | 4;
  const nKeys = ints[1];
  const keys: AnimKey[] = [];
  let ip = 2;
  let fp = 0;
  for (let k = 0; k < nKeys; k++) {
    const time = ints[ip];
    const count = ints[ip + 1];
    ip += 2;
    keys.push({ time, values: floats.slice(fp, fp + count) });
    fp += count;
  }
  return { type, keys };
}

function convertMesh(
  mesh: XNode,
  frame: number,
  world: Mat4,
  frameByName: Map<string, number>,
  restWorlds: Mat4[],
): ModelMesh {
  const lists = intLists(mesh);
  const floats = floatLists(mesh);

  // Mesh: nVertices, vertices[3n], nFaces + faces (count, indices...)
  const positions = floats[0] ?? [];
  const faceList = lists[1] ?? [];

  const normalsNode = childNodes(mesh, "MeshNormals")[0];
  const uvNode = childNodes(mesh, "MeshTextureCoords")[0];
  const matNode = childNodes(mesh, "MeshMaterialList")[0];
  const dupNode = childNodes(mesh, "VertexDuplicationIndices")[0];
  const skinNodes = childNodes(mesh, "SkinWeights");

  // MeshNormals: nNormals, normals[3m], faceNormals (count, indices...)
  let normals: number[] = [];
  let faceNormals: number[] = [];
  if (normalsNode) {
    normals = floatLists(normalsNode)[0] ?? [];
    faceNormals = intLists(normalsNode)[1] ?? [];
  }
  const normalCount = normals.length / 3;

  const uv = uvNode ? floatLists(uvNode)[0] ?? [] : [];

  // MeshMaterialList: nMaterials, nFaceGroups, faceIndexes[nFaceGroups]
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

  // VertexDuplicationIndices: nIndices, nOriginal, indices[nIndices]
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
    const boneFrame = frameByName.get(name) ?? -1;
    const joint = bones.length;
    const influences: ModelBone["influences"] = [];
    for (let i = 0; i < n; i++) {
      influences.push({ vertex: vIdx[i], weight: w[i] });
      if (!perVertex.has(vIdx[i])) perVertex.set(vIdx[i], []);
      perVertex.get(vIdx[i])!.push({ joint, weight: w[i] });
    }
    const skin = boneFrame >= 0 ? mul4(offset, restWorlds[boneFrame]) : IDENTITY;
    bones.push({ name, frame: boneFrame, offset, skin, influences });
  }

  const jointsFor = (meshVertex: number) => {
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
    const fnStart = faceNormalsStart(faceNormals, f);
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
    for (let c = 1; c + 1 < corners.length; c++) {
      for (const k of [0, c, c + 1]) {
        const ni = fnStart >= 0 ? faceNormals[fnStart + 1 + k] : corners[k];
        emit(corners[k], ni ?? corners[k]);
      }
    }
    groupCount.set(mat, vertices.length - (groupStart.get(mat) ?? 0));
  }

  const submeshes: ModelSubmesh[] = [];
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
 * Axis-aligned bounds at rest, in model space (skinned meshes use their skin
 * matrices, unskinned meshes their frame world matrix).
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
