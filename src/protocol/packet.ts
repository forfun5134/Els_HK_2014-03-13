/**
 * Packet framing for the Web port.
 *
 * Original (x2.exe): KSession::SendPacket<T>(destPI, to, trace, usEventID, data,
 * logging, compress) over TCP (KSession) + UDP (CKTDNUDP for P2P).
 * Wire format is a length-prefixed, encrypted KSerBuffer stream.
 *
 * Web port (user decision: Bun WebSocket, keep KEGS event IDs):
 *  - Transport: WebSocket binary frames (browser cannot open raw TCP/UDP).
 *  - Framing preserved: [u16 eventId LE][payload...] per frame.
 *  - Payloads are the packed KEGS_* struct bytes (see packets.ts codegen).
 *  - Encryption/compression of the original TCP stream is NOT reproduced;
 *    WebSocket is TLS-capable and the event semantics are unchanged.
 */

export interface Packet {
  eventId: number;
  payload: Uint8Array;
}

export function encodePacket(eventId: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(2 + payload.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, eventId & 0xffff, true);
  out.set(payload, 2);
  return out;
}

export function decodePacket(frame: Uint8Array): Packet {
  if (frame.length < 2) throw new Error("packet too short");
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const eventId = view.getUint16(0, true);
  return { eventId, payload: frame.subarray(2) };
}

/** KPacketOK — the standard ACK payload (single u8 ok flag). */
export function encodeOk(ok: boolean): Uint8Array {
  return new Uint8Array([ok ? 1 : 0]);
}

export function decodeOk(payload: Uint8Array): boolean {
  return payload.length > 0 && payload[0] !== 0;
}
