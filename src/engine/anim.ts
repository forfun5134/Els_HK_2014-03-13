/**
 * Animation playback for binary X models (AnimationSet / AnimationKey).
 *
 * A channel gives a frame's local matrix over time, by key type:
 *   0 rotation (quaternion w,x,y,z, slerp), 1 scale (3, lerp),
 *   2 position (3, lerp), 4 matrix (16, element-wise lerp).
 * Matrix keys take precedence over the S/R/T keys of the same frame.
 * Frames without channels keep their rest-pose local matrix.
 *
 * Composition follows D3DX row-vector order: M = S * R * T.
 */

import { hierarchyWorlds, IDENTITY4, mul4, type Mat4 } from "./math.ts";
import type { AnimChannel, AnimKey, Model, ModelAnimation } from "./xmodel.ts";

/** Frame world matrices at `timeSec` (seconds) for the model's first animation. */
export function poseWorlds(model: Model, timeSec: number): Mat4[] {
  const locals = model.frames.map((f) => f.rest.slice());
  const anim: ModelAnimation | undefined = model.animations[0];
  if (anim) {
    const ticks = model.durationTicks > 0 ? wrap(timeSec * model.ticksPerSecond, model.durationTicks) : 0;
    for (const ch of anim.channels) {
      const local = sampleChannel(ch, ticks);
      if (local) locals[ch.frame] = local;
    }
  }
  return hierarchyWorlds(model.frames.map((f) => f.parent), locals);
}

function wrap(t: number, duration: number): number {
  const m = t % duration;
  return m < 0 ? m + duration : m;
}

function sampleChannel(ch: AnimChannel, t: number): Mat4 | null {
  const matrix = ch.keys[4];
  if (matrix && matrix.length) return sample(matrix, t, "linear");
  const scale = ch.keys[1]?.length ? sample(ch.keys[1]!, t, "linear") : null;
  const rot = ch.keys[0]?.length ? quatToMat(sample(ch.keys[0]!, t, "slerp")) : null;
  const pos = ch.keys[2]?.length ? sample(ch.keys[2]!, t, "linear") : null;
  if (!scale && !rot && !pos) return null;
  const S = scale ? [scale[0], 0, 0, 0, 0, scale[1], 0, 0, 0, 0, scale[2], 0, 0, 0, 0, 1] : IDENTITY4;
  const R = rot ?? IDENTITY4;
  const T = pos ? [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, pos[0], pos[1], pos[2], 1] : IDENTITY4;
  return mul4(mul4(S, R), T);
}

/** Sample keys at tick `t`. `mode` selects slerp for quaternions. */
function sample(keys: AnimKey[], t: number, mode: "linear" | "slerp"): number[] {
  if (keys.length === 1 || t <= keys[0].time) return keys[0].values;
  const last = keys[keys.length - 1];
  if (t >= last.time) return last.values;
  let i = 0;
  while (i + 1 < keys.length && keys[i + 1].time < t) i++;
  const a = keys[i];
  const b = keys[i + 1];
  const span = b.time - a.time;
  const u = span > 0 ? (t - a.time) / span : 0;
  if (mode === "slerp") return slerp(a.values, b.values, u);
  return a.values.map((v, k) => v + (b.values[k] - v) * u);
}

/** Quaternion slerp; inputs and output are (w, x, y, z). */
function slerp(a: number[], b: number[], u: number): number[] {
  let d = a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3];
  const bb = d < 0 ? b.map((v) => -v) : b;
  d = Math.abs(d);
  if (d > 0.9995) {
    const r = a.map((v, k) => v + (bb[k] - v) * u);
    const l = Math.hypot(...r) || 1;
    return r.map((v) => v / l);
  }
  const theta = Math.acos(Math.min(1, d));
  const s = Math.sin(theta);
  const wa = Math.sin((1 - u) * theta) / s;
  const wb = Math.sin(u * theta) / s;
  return a.map((v, k) => wa * v + wb * bb[k]);
}

/** Rotation matrix from quaternion (w,x,y,z), DirectX row-vector layout. */
function quatToMat(q: number[]): Mat4 {
  const [w, x, y, z] = q;
  return [
    1 - 2 * (y * y + z * z), 2 * (x * y + w * z), 2 * (x * z - w * y), 0,
    2 * (x * y - w * z), 1 - 2 * (x * x + z * z), 2 * (y * z + w * x), 0,
    2 * (x * z + w * y), 2 * (y * z - w * x), 1 - 2 * (x * x + y * y), 0,
    0, 0, 0, 1,
  ];
}
