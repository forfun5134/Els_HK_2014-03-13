/**
 * 4x4 matrix helpers in DirectX conventions.
 *
 * Arrays are row-major and vectors are rows (v' = v * M), as in D3DX.
 * Passing a row-major DirectX matrix straight into a WGSL `mat4x4` yields the
 * transpose, which is exactly the column-vector form the shader multiplies with,
 * so no transposition is needed on upload: clip = viewProj * world * pos.
 */

export type Mat4 = number[];

export const IDENTITY4: Mat4 = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];

/** a * b (apply a first, then b). */
export function mul4(a: Mat4, b: Mat4): Mat4 {
  const r = new Array<number>(16);
  for (let i = 0; i < 4; i++) {
    for (let j = 0; j < 4; j++) {
      r[i * 4 + j] =
        a[i * 4] * b[j] + a[i * 4 + 1] * b[4 + j] + a[i * 4 + 2] * b[8 + j] + a[i * 4 + 3] * b[12 + j];
    }
  }
  return r;
}

/** Left-handed perspective with depth in [0, 1] (D3DXMatrixPerspectiveFovLH). */
export function perspectiveFovLH(fovY: number, aspect: number, near: number, far: number): Mat4 {
  const yScale = 1 / Math.tan(fovY / 2);
  const xScale = yScale / aspect;
  const q = far / (far - near);
  return [xScale, 0, 0, 0, 0, yScale, 0, 0, 0, 0, q, 1, 0, 0, -q * near, 0];
}

/** Left-handed look-at view matrix (D3DXMatrixLookAtLH). */
export function lookAtLH(eye: number[], target: number[], up: number[]): Mat4 {
  const z = normalize(sub(target, eye));
  const x = normalize(cross(up, z));
  const y = cross(z, x);
  return [
    x[0], y[0], z[0], 0,
    x[1], y[1], z[1], 0,
    x[2], y[2], z[2], 0,
    -dot(x, eye), -dot(y, eye), -dot(z, eye), 1,
  ];
}

/** Transform a point (w = 1) by a row-vector matrix, returning xyz after divide. */
export function transformPoint(m: Mat4, p: number[]): number[] {
  const x = p[0] * m[0] + p[1] * m[4] + p[2] * m[8] + m[12];
  const y = p[0] * m[1] + p[1] * m[5] + p[2] * m[9] + m[13];
  const z = p[0] * m[2] + p[1] * m[6] + p[2] * m[10] + m[14];
  const w = p[0] * m[3] + p[1] * m[7] + p[2] * m[11] + m[15];
  return [x / w, y / w, z / w];
}

export function sub(a: number[], b: number[]): number[] {
  return [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
}
export function dot(a: number[], b: number[]): number {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}
export function cross(a: number[], b: number[]): number[] {
  return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
}
export function normalize(a: number[]): number[] {
  const l = Math.hypot(a[0], a[1], a[2]) || 1;
  return [a[0] / l, a[1] / l, a[2] / l];
}

/**
 * Frame world matrices from local matrices and parent indices. `parents[i]`
 * must be -1 or less than `i` (parents precede children, as in DFS order).
 */
export function hierarchyWorlds(parents: number[], locals: Mat4[]): Mat4[] {
  const out: Mat4[] = new Array(locals.length);
  for (let i = 0; i < locals.length; i++) {
    out[i] = parents[i] >= 0 ? mul4(locals[i], out[parents[i]]) : locals[i];
  }
  return out;
}
