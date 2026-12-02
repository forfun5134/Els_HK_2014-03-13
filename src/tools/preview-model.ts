/**
 * CPU preview of a binary X model: rasterizes with the same transform chain as
 * the WebGPU skinning shader (skin -> world -> view*proj) and writes a PNG.
 * Used to verify model/texture decoding without a GPU.
 *
 * Usage: bun run src/tools/preview-model.ts <member name> <out.png> [size]
 */
import { writeFileSync } from "node:fs";
import { binaryXToModel, type ModelMesh } from "../engine/xmodel.ts";
import { poseWorlds } from "../engine/anim.ts";
import { decompressBinaryX } from "../engine/xbinary.ts";
import { loadTexture, type Rgba } from "../engine/texture.ts";
import { mul4, perspectiveFovLH, lookAtLH, normalize, sub, type Mat4 } from "../engine/math.ts";
import { buildAssetIndex, readAsset } from "../server/assets.ts";
import { encodePng } from "./png.ts";

const [name, outPath, sizeArg, timeArg] = process.argv.slice(2);
if (!name || !outPath) {
  console.error("usage: bun run src/tools/preview-model.ts <member> <out.png> [size] [timeSec]");
  process.exit(1);
}
const timeSec = timeArg !== undefined ? Number(timeArg) : null;
const W = Number(sizeArg ?? 640), H = Math.round(W * 0.75);

const index = await buildAssetIndex("data");
const raw = await readAsset(index, name);
if (!raw) throw new Error(`member not found: ${name}`);
const model = binaryXToModel(decompressBinaryX(raw.subarray(16)));
// Posed frame worlds at timeSec (rest pose when no time is given).
const frameWorld = timeSec !== null ? poseWorlds(model, timeSec) : null;

/** Transform row-vector point by 4x4 (DX convention) returning homogeneous [x,y,z,w]. */
function xf(m: Mat4, p: number[]): number[] {
  return [
    p[0] * m[0] + p[1] * m[4] + p[2] * m[8] + m[12],
    p[0] * m[1] + p[1] * m[5] + p[2] * m[9] + m[13],
    p[0] * m[2] + p[1] * m[6] + p[2] * m[10] + m[14],
    p[0] * m[3] + p[1] * m[7] + p[2] * m[11] + m[15],
  ];
}
function xf3(m: Mat4, n: number[]): number[] {
  return [
    n[0] * m[0] + n[1] * m[4] + n[2] * m[8],
    n[0] * m[1] + n[1] * m[5] + n[2] * m[9],
    n[0] * m[2] + n[1] * m[6] + n[2] * m[10],
  ];
}

/** Model-space position and normal after skinning (or world transform if unskinned). */
function skinned(mesh: ModelMesh, v: ModelMesh["vertices"][number]): { p: number[]; n: number[] } {
  if (mesh.bones.length === 0) {
    const world = frameWorld ? frameWorld[mesh.frame] : mesh.world;
    const p = xf(world, [...v.pos, 1]);
    const n = xf3(world, v.normal);
    return { p: p.slice(0, 3), n: normalize(n) };
  }
  let p = [0, 0, 0], n = [0, 0, 0];
  for (let k = 0; k < 4; k++) {
    const w = v.weights[k];
    if (!w) continue;
    const bone = mesh.bones[v.joints[k]];
    const m = frameWorld
      ? (bone.frame >= 0 ? mul4(bone.offset, frameWorld[bone.frame]) : bone.offset)
      : bone.skin;
    const q = xf(m, [...v.pos, 1]);
    const nn = xf3(m, v.normal);
    p = [p[0] + w * q[0], p[1] + w * q[1], p[2] + w * q[2]];
    n = [n[0] + w * nn[0], n[1] + w * nn[1], n[2] + w * nn[2]];
  }
  return { p, n: normalize(n) };
}

// Gather transformed geometry and bounds.
type Tri = { p: number[][]; n: number[][]; uv: number[][]; tex: string; diffuse: number[] };
const tris: Tri[] = [];
const lo = [Infinity, Infinity, Infinity], hi = [-Infinity, -Infinity, -Infinity];
let front = 0, back = 0;
for (const mesh of model.meshes) {
  for (const sm of mesh.submeshes) {
    for (let t = sm.firstVertex; t + 2 < sm.firstVertex + sm.vertexCount; t += 3) {
      const vs = [0, 1, 2].map((k) => mesh.vertices[t + k]);
      const sk = vs.map((v) => skinned(mesh, v));
      for (const s of sk) for (let a = 0; a < 3; a++) { lo[a] = Math.min(lo[a], s.p[a]); hi[a] = Math.max(hi[a], s.p[a]); }
      // Winding vs stored normal (for choosing the GPU front face).
      const e1 = sub(sk[1].p, sk[0].p), e2 = sub(sk[2].p, sk[0].p);
      const c = [e1[1] * e2[2] - e1[2] * e2[1], e1[2] * e2[0] - e1[0] * e2[2], e1[0] * e2[1] - e1[1] * e2[0]];
      const avgN = [0, 1, 2].map((a) => sk[0].n[a] + sk[1].n[a] + sk[2].n[a]);
      if (c[0] * avgN[0] + c[1] * avgN[1] + c[2] * avgN[2] > 0) front++; else back++;
      tris.push({ p: sk.map((s) => s.p), n: sk.map((s) => s.n), uv: vs.map((v) => v.uv), tex: sm.texture, diffuse: sm.diffuse });
    }
  }
}

// Camera: look at the bounds centre from the front (-Z side in LH world).
const centre = [0, 1, 2].map((a) => (lo[a] + hi[a]) / 2);
const radius = Math.max(1e-3, Math.hypot(hi[0] - lo[0], hi[1] - lo[1], hi[2] - lo[2]) / 2);
const eye = [centre[0], centre[1] + radius * 1.4, centre[2] - radius * 1.1];
const view = lookAtLH(eye, centre, [0, 1, 0]);
const proj = perspectiveFovLH(Math.PI / 4, W / H, radius * 0.05, radius * 10);
const viewProj = mul4(view, proj);

// Textures.
const texCache = new Map<string, Rgba | null>();
for (const t of tris) {
  if (!t.tex || texCache.has(t.tex)) continue;
  texCache.set(t.tex, await loadTexture(t.tex, (x) => readAsset(index, x)));
}
const missing = [...texCache].filter(([, v]) => !v).map(([k]) => k);

// Rasterize (no culling; depth test; nearest texture sampling; half-lambert).
const color = new Uint8Array(W * H * 4);
const depth = new Float32Array(W * H).fill(Infinity);
for (let i = 0; i < W * H; i++) { color[i * 4] = 30; color[i * 4 + 1] = 30; color[i * 4 + 2] = 38; color[i * 4 + 3] = 255; }
const light = normalize([0.4, 0.8, -0.3]);

type V = { x: number; y: number; z: number; u: number; v: number; shade: number };
const toScreen = (t: Tri, k: number): V | null => {
  const c = xf(viewProj, [...t.p[k], 1]);
  if (c[3] <= 1e-6) return null;
  const nd = [c[0] / c[3], c[1] / c[3], c[2] / c[3]];
  const d = Math.max(0, dotN(t.n[k], light));
  return {
    x: (nd[0] * 0.5 + 0.5) * W,
    y: (1 - (nd[1] * 0.5 + 0.5)) * H,
    z: nd[2],
    u: t.uv[k][0],
    v: t.uv[k][1],
    shade: 0.35 + 0.65 * d,
  };
};
function dotN(a: number[], b: number[]) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }

let drawn = 0;
for (const t of tris) {
  const a = toScreen(t, 0), b = toScreen(t, 1), c = toScreen(t, 2);
  if (!a || !b || !c) continue;
  const tex = t.tex ? texCache.get(t.tex) ?? null : null;
  const minX = Math.max(0, Math.floor(Math.min(a.x, b.x, c.x)));
  const maxX = Math.min(W - 1, Math.ceil(Math.max(a.x, b.x, c.x)));
  const minY = Math.max(0, Math.floor(Math.min(a.y, b.y, c.y)));
  const maxY = Math.min(H - 1, Math.ceil(Math.max(a.y, b.y, c.y)));
  const den = (b.y - c.y) * (a.x - c.x) + (c.x - b.x) * (a.y - c.y);
  if (Math.abs(den) < 1e-9) continue;
  drawn++;
  for (let y = minY; y <= maxY; y++) {
    for (let x = minX; x <= maxX; x++) {
      const px = x + 0.5, py = y + 0.5;
      const l1 = ((b.y - c.y) * (px - c.x) + (c.x - b.x) * (py - c.y)) / den;
      const l2 = ((c.y - a.y) * (px - c.x) + (a.x - c.x) * (py - c.y)) / den;
      const l3 = 1 - l1 - l2;
      if (l1 < -1e-4 || l2 < -1e-4 || l3 < -1e-4) continue;
      const z = l1 * a.z + l2 * b.z + l3 * c.z;
      const idx = y * W + x;
      if (z >= depth[idx] || z < 0 || z > 1) continue;
      depth[idx] = z;
      const u = l1 * a.u + l2 * b.u + l3 * c.u;
      const v = l1 * a.v + l2 * b.v + l3 * c.v;
      const shade = l1 * a.shade + l2 * b.shade + l3 * c.shade;
      let r = t.diffuse[0] * 255, g = t.diffuse[1] * 255, bl = t.diffuse[2] * 255, al = 255;
      if (tex) {
        const tx = ((Math.floor(((u % 1) + 1) % 1 * tex.width)) % tex.width);
        const ty = ((Math.floor(((v % 1) + 1) % 1 * tex.height)) % tex.height);
        const o = (ty * tex.width + tx) * 4;
        r = tex.rgba[o] * (t.diffuse[0] || 1); g = tex.rgba[o + 1] * (t.diffuse[1] || 1); bl = tex.rgba[o + 2] * (t.diffuse[2] || 1); al = tex.rgba[o + 3];
        if (al < 128) continue; // alpha cut-out for the preview
      }
      const o = idx * 4;
      color[o] = Math.min(255, r * shade);
      color[o + 1] = Math.min(255, g * shade);
      color[o + 2] = Math.min(255, bl * shade);
      color[o + 3] = 255;
    }
  }
}

writeFileSync(outPath, encodePng(W, H, color));
console.log(JSON.stringify({
  member: name,
  meshes: model.meshes.length,
  triangles: tris.length,
  drawn,
  windingFrontVsBack: [front, back],
  textures: [...texCache.keys()].length,
  missingTextures: missing,
  bounds: { lo: lo.map((x) => +x.toFixed(1)), hi: hi.map((x) => +x.toFixed(1)) },
  out: outPath,
}));
