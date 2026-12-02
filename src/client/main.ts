/**
 * Elsword Web — client entry (CX2Main port).
 *
 * Original boot (CX2Main::CX2Main / CX2StateStartUp):
 *   WinMain -> CX2Main ctor -> CKTDXApp init -> state chain push
 *   XS_START_UP -> XS_LOGIN -> XS_SERVER_SELECT -> XS_CREATE_UNIT / XS_VILLAGE_MAP
 *
 * Web port: canvas + WebGPU, WebSocket to the game server on the same origin
 * (/ws), and model viewing from the original archives (/asset/<name>).
 *
 *   ?model=<member name>   model to show (default AirSlash01.X)
 */

import { createGpuContext } from "../engine/device.ts";
import { Renderer, type GpuModel, type ScenePart } from "../engine/renderer.ts";
import { poseWorlds } from "../engine/anim.ts";
import { decompressBinaryX } from "../engine/xbinary.ts";
import { binaryXToModel, modelBounds, type Model } from "../engine/xmodel.ts";
import { loadTexture, type Rgba } from "../engine/texture.ts";
import { lookAtLH, mul4, perspectiveFovLH } from "../engine/math.ts";
import { SERVER_EVENT_ID } from "../protocol/events.ts";
import { decodePacket, encodePacket } from "../protocol/packet.ts";
import { X2_STATE, type X2State } from "./states.ts";

const canvas = document.getElementById("game") as HTMLCanvasElement;
const statusEl = document.getElementById("status") as HTMLElement;

let state: X2State = X2_STATE.XS_START_UP;
let ws: WebSocket | null = null;

function setStatus(text: string): void {
  statusEl.textContent = text;
}

function setState(next: X2State): void {
  const prev = state;
  state = next;
  if (prev !== next) console.debug(`state ${prev} -> ${next}`);
  const name = Object.keys(X2_STATE).find((k) => (X2_STATE as Record<string, number>)[k] === next);
  setStatus(`State: ${name}`);
}

/** Game WebSocket on the same origin as the page (dev server proxies /ws). */
function connect(): void {
  const scheme = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${scheme}://${location.host}/ws`);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => {
    ws!.send(encodePacket(SERVER_EVENT_ID.EGS_CONNECT_REQ, new Uint8Array()) as BufferSource);
  };
  ws.onmessage = (ev) => {
    const pkt = decodePacket(new Uint8Array(ev.data as ArrayBuffer));
    if (pkt.eventId === SERVER_EVENT_ID.EGS_CONNECT_ACK) setState(X2_STATE.XS_LOGIN);
  };
}

/** Fetch one decoded archive member; null when the server reports it missing. */
async function fetchAsset(name: string): Promise<Uint8Array | null> {
  const res = await fetch(`/asset/${encodeURIComponent(name)}`);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`asset ${name}: HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

async function loadModel(name: string): Promise<Model> {
  const bytes = await fetchAsset(name);
  if (!bytes) throw new Error(`model not found: ${name}`);
  const head = new TextDecoder().decode(bytes.subarray(0, 16));
  if (!head.startsWith("xof ") || !head.includes("bzip")) {
    throw new Error(`${name}: only binary (bzip) X models are supported here (${head})`);
  }
  return binaryXToModel(decompressBinaryX(bytes.subarray(16)));
}

/** Simple orbit camera around the model centre. */
class OrbitCamera {
  yaw = 0.6;
  pitch = 0.35;
  distance = 1;
  center: number[] = [0, 0, 0];
  fit(lo: number[], hi: number[]): void {
    this.center = [0, 1, 2].map((a) => (lo[a] + hi[a]) / 2);
    const r = Math.max(1e-3, Math.hypot(hi[0] - lo[0], hi[1] - lo[1], hi[2] - lo[2]) / 2);
    this.distance = r * 2.6;
  }
  viewProj(aspect: number): number[] {
    const cp = Math.cos(this.pitch);
    const eye = [
      this.center[0] + this.distance * Math.sin(this.yaw) * cp,
      this.center[1] + this.distance * Math.sin(this.pitch),
      this.center[2] + this.distance * Math.cos(this.yaw) * cp,
    ];
    const view = lookAtLH(eye, this.center, [0, 1, 0]);
    const proj = perspectiveFovLH(Math.PI / 4, aspect, this.distance * 0.01, this.distance * 20);
    return mul4(view, proj);
  }
}

async function boot(): Promise<void> {
  const resize = () => {
    canvas.width = window.innerWidth * devicePixelRatio;
    canvas.height = window.innerHeight * devicePixelRatio;
  };
  resize();
  window.addEventListener("resize", resize);

  const gpu = await createGpuContext(canvas);
  const renderer = new Renderer(gpu);
  setState(X2_STATE.XS_START_UP);
  connect();

  const modelName = new URLSearchParams(location.search).get("model") ?? "AirSlash01.X";
  const camera = new OrbitCamera();
  let scene: { model: Model; gpu: GpuModel }[] = [];
  try {
    const model = await loadModel(modelName);
    const textures = new Map<string, Rgba | null>();
    for (const mesh of model.meshes) {
      for (const sm of mesh.submeshes) {
        if (!sm.texture || textures.has(sm.texture)) continue;
        textures.set(sm.texture, await loadTexture(sm.texture, fetchAsset));
      }
    }
    scene = [{ model, gpu: renderer.uploadModel(model, textures) }];
    const b = modelBounds(model);
    camera.fit(b.lo, b.hi);
    const clip = model.animations[0];
    const animInfo = clip
      ? ` · animated (${(model.durationTicks / model.ticksPerSecond).toFixed(2)} s)`
      : " · no animation";
    const missing = [...textures].filter(([, v]) => !v).map(([k]) => k);
    setStatus(
      `${modelName} · ${model.meshes.length} meshes · ${model.meshes.reduce((s, m) => s + m.vertices.length / 3, 0)} tris` +
        (missing.length ? ` · missing textures: ${missing.join(", ")}` : "") +
        animInfo + " · drag to orbit, wheel to zoom",
    );
  } catch (e) {
    setStatus(`model error: ${(e as Error).message}`);
  }

  let dragging = false;
  let lastX = 0;
  let lastY = 0;
  canvas.addEventListener("pointerdown", (e) => {
    dragging = true;
    lastX = e.clientX;
    lastY = e.clientY;
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointerup", () => (dragging = false));
  canvas.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    camera.yaw += (e.clientX - lastX) * 0.01;
    camera.pitch = Math.max(-1.5, Math.min(1.5, camera.pitch + (e.clientY - lastY) * 0.01));
    lastX = e.clientX;
    lastY = e.clientY;
  });
  canvas.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      camera.distance *= Math.exp(e.deltaY * 0.001);
    },
    { passive: false },
  );

  const start = performance.now();
  const frame = () => {
    const t = (performance.now() - start) / 1000;
    const parts: ScenePart[] = scene.map((s) => ({ gpu: s.gpu, frameWorld: poseWorlds(s.model, t) }));
    renderer.render(parts, camera.viewProj(canvas.width / canvas.height));
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

void boot();
