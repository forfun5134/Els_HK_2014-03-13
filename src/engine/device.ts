/**
 * WebGPU device bootstrap (WebGPU-only per user decision).
 *
 * Original: CKTDXDevice (D3D9, d3dx9_43.dll) + CKTDGXRenderer.
 * Port: navigator.gpu.requestAdapter/requestDevice, canvas configured
 * with an sRGB canvas texture, depth24plus stencil8 depth attachment.
 */

export interface GpuContext {
  adapter: GPUAdapter;
  device: GPUDevice;
  canvas: HTMLCanvasElement;
  format: GPUTextureFormat;
}

export async function createGpuContext(canvas: HTMLCanvasElement): Promise<GpuContext> {
  if (!("gpu" in navigator)) {
    throw new Error("WebGPU is not available in this browser");
  }
  const adapter = await navigator.gpu.requestAdapter({
    powerPreference: "high-performance",
  });
  if (!adapter) throw new Error("No WebGPU adapter found");
  const device = await adapter.requestDevice();
  const format = navigator.gpu.getPreferredCanvasFormat();
  const ctx = canvas.getContext("webgpu");
  if (!ctx) throw new Error("Failed to get webgpu canvas context");
  ctx.configure({
    device,
    format,
    alphaMode: "premultiplied",
  });
  return { adapter, device, canvas, format };
}
