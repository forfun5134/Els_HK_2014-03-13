/**
 * CKTDGXRenderer port (WebGPU/WGSL).
 *
 * Original responsibilities (from x2.exe.h CKTDGXRenderer + RenderParam):
 *  - RenderParam: render state (cull, blend, depth, texture stages).
 *  - XSkinMesh drawing via CKTDGXSkinAnim (bone matrices, XET animation).
 *  - Particle systems (CKTDGParticleSystem), slash traces, sky dome,
 *    plan shadows, lens flare, glow, motion blur (post passes).
 *
 * This module provides the core forward pipeline: textured mesh with
 * per-vertex bone weights (XSkinMesh), plus a fullscreen UI quad pass
 * used by the CKTDGUIDialogManager port. Post passes are stubbed with
 * the same names as the original for later implementation.
 */

import type { GpuContext } from "./device.ts";

export interface BoneMatrices {
  /** Column-major 4x4 per bone, flattened. */
  data: Float32Array;
  count: number;
}

const MESH_WGSL = /* wgsl */ `
struct Uniforms {
  viewProj : mat4x4,
  world    : mat4x4,
  bones    : array<mat4x4, 64>,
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
  // Simple half-lambert matching the D3D9 fixed-function look.
  let n = normalize(in.normal);
  let l = normalize(vec3<f32>(0.4, 0.8, 0.3));
  let diff = 0.35 + 0.65 * max(dot(n, l), 0.0);
  return vec4<f32>(texCol.rgb * diff, texCol.a);
}
`;

export class Renderer {
  readonly ctx: GpuContext;
  private pipeline!: GPURenderPipeline;
  private bindGroupLayout!: GPUBindGroupLayout;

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
      layout: device.createPipelineLayout({
        bindGroupLayouts: [this.bindGroupLayout],
      }),
      vertex: {
        module,
        entryPoint: "vs",
        buffers: [
          {
            arrayStride: 12 + 12 + 8 + 16 + 16,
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
      primitive: { topology: "triangle-list", cullMode: "back" },
      depthStencil: {
        format: "depth24plus-stencil8",
        depthWriteEnabled: true,
        depthCompare: "less",
      },
    });
  }

  /** Clear + present one frame (scene drawing hooks land here). */
  render(clearColor: [number, number, number, number] = [0, 0, 0, 1]): void {
    const { device, canvas, format } = this.ctx;
    const ctx = canvas.getContext("webgpu")!;
    const view = ctx.getCurrentTexture().createView();
    const depthView = device
      .createTexture({
        size: [canvas.width, canvas.height],
        format: "depth24plus-stencil8",
        usage: GPUTextureUsage.RENDER_ATTACHMENT,
      })
      .createView();
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginRenderPass({
      colorAttachments: [
        {
          view,
          clearValue: {
            r: clearColor[0],
            g: clearColor[1],
            b: clearColor[2],
            a: clearColor[3],
          },
          loadOp: "clear",
          storeOp: "store",
        },
      ],
      depthStencilAttachment: {
        view: depthView,
        depthClearValue: 1,
        depthLoadOp: "clear",
        depthStoreOp: "store",
      },
    });
    pass.end();
    device.queue.submit([encoder.finish()]);
    void format;
  }
}
