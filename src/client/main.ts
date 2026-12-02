/**
 * Elsword Web — client entry (CX2Main port).
 *
 * Original boot (CX2Main::CX2Main / CX2StateStartUp):
 *   WinMain -> CX2Main ctor -> CKTDXApp init -> state chain push
 *   XS_START_UP -> XS_LOGIN -> XS_SERVER_SELECT -> XS_CREATE_UNIT / XS_VILLAGE_MAP
 *
 * Web port: canvas + WebGPU, WebSocket to the Bun server, X2_STATE machine.
 * UI text comes from the original data (general.ess string table, .tet
 * layouts, Lua bytecode constants) — nothing is invented here.
 */

import { createGpuContext } from "../engine/device.ts";
import { Renderer } from "../engine/renderer.ts";
import { SERVER_EVENT_ID } from "../protocol/events.ts";
import { decodePacket, encodePacket } from "../protocol/packet.ts";
import { X2_STATE, type X2State } from "./states.ts";

const canvas = document.getElementById("game") as HTMLCanvasElement;
const statusEl = document.getElementById("status") as HTMLElement;

let state: X2State = X2_STATE.XS_START_UP;
let renderer: Renderer | null = null;
let ws: WebSocket | null = null;

function setState(next: X2State): void {
  state = next;
  statusEl.textContent = `State: ${Object.keys(X2_STATE).find(
    (k) => (X2_STATE as Record<string, number>)[k] === next,
  )}`;
}

function connect(url: string): void {
  ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => {
    ws!.send(encodePacket(SERVER_EVENT_ID.EGS_CONNECT_REQ, new Uint8Array()) as BufferSource);
  };
  ws.onmessage = (ev) => {
    const pkt = decodePacket(new Uint8Array(ev.data as ArrayBuffer));
    if (pkt.eventId === SERVER_EVENT_ID.EGS_CONNECT_ACK) {
      setState(X2_STATE.XS_LOGIN);
    }
  };
}

async function boot(): Promise<void> {
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;
  const gpu = await createGpuContext(canvas);
  renderer = new Renderer(gpu);
  setState(X2_STATE.XS_START_UP);
  connect("ws://localhost:8080");

  const frame = () => {
    renderer?.render();
    requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

void boot();
