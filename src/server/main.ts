/**
 * Elsword Web — game server (Bun + WebSocket).
 *
 * User decision: self-created server, Bun WebSocket, keep KEGS event IDs.
 * The original client speaks KSession (TCP) + CKTDNUDP (UDP P2P) with
 * encrypted KSerBuffer streams. Browsers cannot open raw sockets, so this
 * server speaks the same event protocol over WebSocket binary frames:
 *   [u16 eventId LE][KEGS payload]
 *
 * This is a fresh implementation (no original server code exists in the
 * client dump). It implements the login -> unit-select -> field flow with
 * in-memory accounts so the Web client can be exercised end-to-end.
 * Payload layouts follow the KEGS_* structs in x2.exe.h.
 */

import type { WebSocketHandler } from "bun";
import { SERVER_EVENT_ID } from "../protocol/events.ts";
import { decodePacket, encodeOk, encodePacket } from "../protocol/packet.ts";

interface Account {
  id: string;
  password: string;
  units: UnitInfo[];
}

interface UnitInfo {
  uid: number;
  name: string;
  unitClass: number;
  level: number;
}

const accounts = new Map<string, Account>();
let nextUid = 1000;

function getOrCreateAccount(id: string, password: string): Account {
  let acc = accounts.get(id);
  if (!acc) {
    acc = { id, password, units: [] };
    accounts.set(id, acc);
  }
  return acc;
}

/** WebSocket handlers for the game protocol (mounted by serve.ts at /ws). */
export const gameWebSocket: WebSocketHandler<unknown> = {
    open(ws) {
      (ws.data as unknown as { account?: Account }).account = undefined;
      console.log(`[server] client connected`);
    },
    message(ws, message) {
      const data = ws.data as unknown as { account?: Account };
      const frame = new Uint8Array(message as unknown as ArrayBuffer);
      let pkt;
      try {
        pkt = decodePacket(frame);
      } catch {
        return;
      }
      const { eventId, payload } = pkt;
      const reply = (id: number, body: Uint8Array) =>
        ws.send(encodePacket(id, body));

      switch (eventId) {
        case SERVER_EVENT_ID.EGS_CONNECT_REQ: {
          reply(SERVER_EVENT_ID.EGS_CONNECT_ACK, encodeOk(true));
          break;
        }
        case SERVER_EVENT_ID.EGS_VERIFY_ACCOUNT_REQ: {
          // Payload: fixed char[32] id + char[32] password (KEGS_VERIFY_ACCOUNT_REQ).
          const id = readFixedString(payload, 0, 32);
          const pw = readFixedString(payload, 32, 32);
          const acc = getOrCreateAccount(id, pw);
          data.account = acc;
          reply(SERVER_EVENT_ID.EGS_VERIFY_ACCOUNT_ACK, encodeOk(true));
          break;
        }
        case SERVER_EVENT_ID.EGS_MY_UNIT_AND_INVENTORY_INFO_LIST_REQ: {
          const acc = data.account;
          const units = acc?.units ?? [];
          const body = encodeUnitList(units);
          reply(SERVER_EVENT_ID.EGS_MY_UNIT_AND_INVENTORY_INFO_LIST_ACK, body);
          break;
        }
        case SERVER_EVENT_ID.EGS_CREATE_UNIT_REQ: {
          const acc = data.account;
          // Payload: char[32] name + u8 unitClass (KEGS_CREATE_UNIT_REQ).
          const name = readFixedString(payload, 0, 32);
          const unitClass = payload[32] ?? 0;
          if (acc && name) {
            acc.units.push({
              uid: nextUid++,
              name,
              unitClass,
              level: 1,
            });
          }
          reply(SERVER_EVENT_ID.EGS_CREATE_UNIT_ACK, encodeOk(true));
          break;
        }
        case SERVER_EVENT_ID.EGS_SELECT_UNIT_REQ: {
          reply(SERVER_EVENT_ID.EGS_SELECT_UNIT_ACK, encodeOk(true));
          break;
        }
        case SERVER_EVENT_ID.EGS_STATE_CHANGE_SERVER_SELECT_REQ: {
          reply(SERVER_EVENT_ID.EGS_STATE_CHANGE_SERVER_SELECT_ACK, encodeOk(true));
          break;
        }
        case SERVER_EVENT_ID.EGS_GET_SERVER_SET_DATA_REQ: {
          reply(SERVER_EVENT_ID.EGS_GET_SERVER_SET_DATA_ACK, encodeOk(true));
          break;
        }
        case SERVER_EVENT_ID.EGS_CLIENT_QUIT_REQ: {
          reply(SERVER_EVENT_ID.EGS_CLIENT_QUIT_ACK, encodeOk(true));
          ws.close();
          break;
        }
        default: {
          // Generic OK for unimplemented events so the client can proceed.
          const name =
            Object.keys(SERVER_EVENT_ID).find(
              (k) => (SERVER_EVENT_ID as Record<string, number>)[k] === eventId,
            ) ?? String(eventId);
          console.log(`[server] unhandled event ${name} (0x${eventId.toString(16)})`);
          break;
        }
      }
    },
    close() {
      console.log(`[server] client disconnected`);
    },
};

/** Standalone mode: game WebSocket only, on its own port. */
if (import.meta.main) {
  const port = Number(process.env.PORT ?? 8080);
  Bun.serve({
    port,
    websocket: gameWebSocket,
    fetch(req, srv) {
      if (srv.upgrade(req, { data: {} })) return;
      return new Response("Elsword Web server — WebSocket only", { status: 426 });
    },
  });
  console.log(`[server] listening on :${port}`);
}

function readFixedString(buf: Uint8Array, offset: number, len: number): string {
  const slice = buf.subarray(offset, offset + len);
  const nul = slice.indexOf(0);
  const end = nul === -1 ? slice.length : nul;
  return new TextDecoder("utf-8").decode(slice.subarray(0, end));
}

function encodeUnitList(units: UnitInfo[]): Uint8Array {
  // KEGS_MY_UNIT_AND_INVENTORY_INFO_LIST_ACK: u8 count + per-unit entries.
  const out = new Uint8Array(1 + units.length * 40);
  const view = new DataView(out.buffer);
  view.setUint8(0, units.length);
  units.forEach((u, i) => {
    const base = 1 + i * 40;
    view.setBigUint64(base, BigInt(u.uid), true);
    const nameBytes = new TextEncoder().encode(u.name).subarray(0, 24);
    out.set(nameBytes, base + 8);
    view.setUint8(base + 32, u.unitClass);
    view.setUint8(base + 33, u.level);
  });
  return out;
}
