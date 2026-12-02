/**
 * CKTDGXRenderer port (WebGPU/WGSL).
 *
 * Original responsibilities (x2.exe.h CKTDGXRenderer + RenderParam):
 *  - XSkinMesh drawing via CKTDGXSkinAnim (bone matrices).
 *  - Particle systems, slash traces, sky dome, plan shadows, glow, motion
 *    blur, lens flare (post passes stubbed for later).
 *
 * This module: the skinned textured mesh pipeline used by XSkinMesh models,
 * with GPU upload of xmodel.ts output and texture upload of dds/tga data.
 *
 * Matrix convention: DirectX row-vector matrices (math.ts) are uploaded as-is;
 * WGSL then computes clip = viewProj * world * skinned, which equals the D3D
 * row-vector product v * skin * world * view * proj.
 */

import type { GpuContext } from "./device.ts";
import { IDENTITY4, mul4, type Mat4 } from "./math.ts";
import type { Model, ModelMesh } from "./xmodel.ts";
import type { Rgba } from "./texture.ts";

const MAX_BONES = 64;
/** Uniform layout (floats): viewProj[16], world[16], bones[64*16]. */
const UNIFORM_FLOATS = 16 + 16 + MAX_BONES * 16;
const VERTEX_STRIDE = 64;

const MESH_WGSL = /* wgsl */ `
struct Uniforms {
  viewProj : mat4x4<f32>,
  world    : mat4x4<f32>,
  bones    : array<mat4x4<f32>, ${MAX_BONES}>,
};
@group(0) @binding(0) var<uniform> u : Uniforms;
@group(0) @binding(1) var tex : texture_2d<f32>;
@group(0) @binding(2) var samp : sampler;

struct VSIn {
  @location(0) pos : vec3<f32>,
  @location(1) normal : vec3<f32>,
  @location(2) uv : vec2<f32>,
  @location(3) boneIdx : vec4<u32>,
  @location(4) boneW : vec4<f32>,
};

struct VSOut {
  @builtin(position) clip : vec4<f32>,
  @location(0) uv : vec2<f32>,
  @location(1) normal : vec3<f32>,
};

@vertex fn vs(in : VSIn) -> VSOut {
  var skinPos = vec4<f32>(0.0);
  var skinNrm = vec4<f32>(0.0);
  for (var i = 0u; i < 4u; i++) {
    let w = in.boneW[i];
    let b = u.bones[in.boneIdx[i]];
    skinPos += w * (b * vec4<f32>(in.pos, 1.0));
    skinNrm += w * (b * vec4<f32>(in.normal, 0.0));
  }
  var out : VSOut;
  out.clip = u.viewProj * u.world * skinPos;
  out.uv = in.uv;
  out.normal = normalize((u.world * skinNrm).xyz);
  return out;
}

@fragment fn fs(in : VSOut) -> @location(0) vec4<f32> {
  let texCol = textureSample(tex, samp, in.uv);
  // Half-lambert, matching the D3D9 fixed-function look used by the preview.
  let n = normalize(in.normal);
  let l = normalize(vec3<f32>(0.4, 0.8, -0.3));
  let diff = 0.35 + 0.65 * max(dot(n, l), 0.0);
  return vec4<f32>(texCol.rgb * diff, texCol.a);
}
`;

/** One submesh draw: vertex range + texture bind group. */
interface GpuSubmesh {
  bindGroup: GPUBindGroup;
  first: number;
  count: number;
}

/** GPU resources for one mesh of a model. */
export interface GpuMesh {
  vbo: GPUBuffer;
  ubo: GPUBuffer;
  /** Uniform scratch: viewProj, world, bones. */
  uniform: Float32Array;
  /** Owning frame index (unskinned meshes draw with this frame's world). */
  frame: number;
  /** Per bone: frame index (-1 = identity) and offset matrix. */
  boneFrames: number[];
  boneOffsets: Mat4[];
  skinned: boolean;
  subs: GpuSubmesh[];
}

export interface GpuModel {
  meshes: GpuMesh[];
}

/** A model to draw this frame with its posed frame world matrices (see anim.ts). */
export interface ScenePart {
  gpu: GpuModel;
  frameWorld: Mat4[];
}

export class Renderer {
  readonly ctx: GpuContext;
  private pipeline!: GPURenderPipeline;
  private bindGroupLayout!: GPUBindGroupLayout;
  private sampler!: GPUSampler;
  private whiteTex!: GPUTexture;
  private depthTex: GPUTexture | null = null;
  private depthSize = [0, 0];
  private texCache = new Map<string, GPUTexture>();

  constructor(ctx: GpuContext) {
    this.ctx = ctx;
    this.buildPipeline();
  }

  private buildPipeline(): void {
    const { device, format } = this.ctx;
    const module = device.createShaderModule({ code: MESH_WGSL });
    this.bindGroupLayout = device.createBindGroupLayout({
      entries: [
        { binding: 0, visibility: GPUShaderStage.VERTEX, buffer: { type: "uniform" } },
        { binding: 1, visibility: GPUShaderStage.FRAGMENT, texture: {} },
        { binding: 2, visibility: GPUShaderStage.FRAGMENT, sampler: {} },
      ],
    });
    this.pipeline = device.createRenderPipeline({
      layout: device.createPipelineLayout({ bindGroupLayouts: [this.bindGroupLayout] }),
      vertex: {
        module,
        entryPoint: "vs",
        buffers: [
          {
            arrayStride: VERTEX_STRIDE,
            attributes: [
              { format: "float32x3", offset: 0, shaderLocation: 0 },
              { format: "float32x3", offset: 12, shaderLocation: 1 },
              { format: "float32x2", offset: 24, shaderLocation: 2 },
              { format: "uint32x4", offset: 32, shaderLocation: 3 },
              { format: "float32x4", offset: 48, shaderLocation: 4 },
            ],
          },
        ],
      },
      fragment: { module, entryPoint: "fs", targets: [{ format }] },
      // Effect and character meshes are authored two-sided; no culling for now.
      primitive: { topology: "triangle-list", cullMode: "none" },
      depthStencil: { format: "depth24plus-stencil8", depthWriteEnabled: true, depthCompare: "less" },
    });
    this.sampler = device.createSampler({
      addressModeU: "repeat",
      addressModeV: "repeat",
      magFilter: "linear",
      minFilter: "linear",
    });
    this.whiteTex = this.uploadTexture({ width: 1, height: 1, rgba: new Uint8Array([255, 255, 255, 255]) });
  }

  uploadTexture(img: Rgba): GPUTexture {
    const { device } = this.ctx;
    const tex = device.createTexture({
      size: [img.width, img.height],
      format: "rgba8unorm",
      usage: GPUTextureUsage.TEXTURE_BINDING | GPUTextureUsage.COPY_DST,
    });
    device.queue.writeTexture(
      { texture: tex },
      img.rgba as BufferSource,
      { bytesPerRow: img.width * 4, rowsPerImage: img.height },
      [img.width, img.height],
    );
    return tex;
  }

  /**
   * Upload a model. `textures` maps texture names (as referenced by submeshes)
   * to decoded images; missing entries fall back to white.
   */
  uploadModel(model: Model, textures: Map<string, Rgba | null>): GpuModel {
    return { meshes: model.meshes.map((mesh) => this.uploadMesh(mesh, textures)) };
  }

  private uploadMesh(mesh: ModelMesh, textures: Map<string, Rgba | null>): GpuMesh {
    const { device } = this.ctx;
    const skinned = mesh.bones.length > 0;
    if (mesh.bones.length > MAX_BONES) {
      throw new Error(`mesh ${mesh.frame} uses ${mesh.bones.length} bones (max ${MAX_BONES})`);
    }
    const data = new ArrayBuffer(mesh.vertices.length * VERTEX_STRIDE);
    const dv = new DataView(data);
    mesh.vertices.forEach((v, i) => {
      const o = i * VERTEX_STRIDE;
      dv.setFloat32(o, v.pos[0], true);
      dv.setFloat32(o + 4, v.pos[1], true);
      dv.setFloat32(o + 8, v.pos[2], true);
      dv.setFloat32(o + 12, v.normal[0], true);
      dv.setFloat32(o + 16, v.normal[1], true);
      dv.setFloat32(o + 20, v.normal[2], true);
      dv.setFloat32(o + 24, v.uv[0], true);
      dv.setFloat32(o + 28, v.uv[1], true);
      // Unskinned meshes: everything goes through bone 0 (identity; the mesh
      // world matrix is applied in the uniform instead).
      const joints = skinned ? v.joints : [0, 0, 0, 0];
      const weights = skinned ? v.weights : [1, 0, 0, 0];
      for (let k = 0; k < 4; k++) {
        dv.setUint32(o + 32 + k * 4, joints[k], true);
        dv.setFloat32(o + 48 + k * 4, weights[k], true);
      }
    });
    const vbo = device.createBuffer({
      size: Math.max(data.byteLength, VERTEX_STRIDE),
      usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST,
    });
    device.queue.writeBuffer(vbo, 0, data);

    const ubo = device.createBuffer({
      size: UNIFORM_FLOATS * 4,
      usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
    });
    const uniform = new Float32Array(UNIFORM_FLOATS);
    for (let b = 0; b < MAX_BONES; b++) uniform.set(IDENTITY4, 32 + b * 16);
    const subs: GpuSubmesh[] = mesh.submeshes.map((sm) => {
      const img = textures.get(sm.texture) ?? null;
      let tex = this.whiteTex;
      if (img) {
        const key = `${sm.texture}:${img.width}x${img.height}`;
        let cached = this.texCache.get(key);
        if (!cached) {
          cached = this.uploadTexture(img);
          this.texCache.set(key, cached);
        }
        tex = cached;
      }
      const bindGroup = device.createBindGroup({
        layout: this.bindGroupLayout,
        entries: [
          { binding: 0, resource: { buffer: ubo } },
          { binding: 1, resource: tex.createView() },
          { binding: 2, resource: this.sampler },
        ],
      });
      return { bindGroup, first: sm.firstVertex, count: sm.vertexCount };
    });
    return {
      vbo,
      ubo,
      uniform,
      frame: mesh.frame,
      boneFrames: mesh.bones.map((b) => b.frame),
      boneOffsets: mesh.bones.map((b) => b.offset),
      skinned,
      subs,
    };
  }

  private depthView(width: number, height: number): GPUTextureView {
    if (!this.depthTex || this.depthSize[0] !== width || this.depthSize[1] !== height) {
      this.depthTex?.destroy();
      this.depthTex = this.ctx.device.createTexture({
        size: [width, height],
        format: "depth24plus-stencil8",
        usage: GPUTextureUsage.RENDER_ATTACHMENT,
      });
      this.depthSize = [width, height];
    }
    return this.depthTex.createView();
  }

  /**
   * Draw the scene for one frame. `viewProj` is DirectX row-major (view * proj).
   * Skinned meshes: bone = offset * posed frame world, world = identity.
   * Unskinned meshes: world = posed world of their frame.
   */
  render(
    scene: ScenePart[] = [],
    viewProj: Mat4 = IDENTITY4,
    clearColor: [number, number, number, number] = [0.12, 0.12, 0.15, 1],
  ): void {
    const { device, canvas, format } = this.ctx;
    const ctx = canvas.getContext("webgpu")!;
    const view = ctx.getCurrentTexture().createView();
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginRenderPass({
      colorAttachments: [
        { view, clearValue: { r: clearColor[0], g: clearColor[1], b: clearColor[2], a: clearColor[3] }, loadOp: "clear", storeOp: "store" },
      ],
      depthStencilAttachment: {
        view: this.depthView(canvas.width, canvas.height),
        depthClearValue: 1,
        depthLoadOp: "clear",
        depthStoreOp: "store",
      },
    });
    pass.setPipeline(this.pipeline);
    for (const { gpu, frameWorld } of scene) {
      for (const mesh of gpu.meshes) {
        const u = mesh.uniform;
        u.set(viewProj, 0);
        if (mesh.skinned) {
          u.set(IDENTITY4, 16);
          for (let b = 0; b < mesh.boneFrames.length; b++) {
            const f = mesh.boneFrames[b];
            const m = f >= 0 ? mul4(mesh.boneOffsets[b], frameWorld[f]) : mesh.boneOffsets[b];
            u.set(m, 32 + b * 16);
          }
        } else {
          u.set(frameWorld[mesh.frame] ?? IDENTITY4, 16);
        }
        device.queue.writeBuffer(mesh.ubo, 0, u);
        pass.setVertexBuffer(0, mesh.vbo);
        for (const s of mesh.subs) {
          pass.setBindGroup(0, s.bindGroup);
          pass.draw(s.count, 1, s.first, 0);
        }
      }
    }
    pass.end();
    device.queue.submit([encoder.finish()]);
  }
}
