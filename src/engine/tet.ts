/**
 * .tet (UI layout) parser.
 * Format (verified on DLG_UI_Arbor_Day_Event01.TET, 72 bytes):
 *   "TET " magic, u32 version?, u32 count?, then per entry:
 *   f32 x, f32 y, f32 w, f32 h (UI rect), then UTF-16LE name + null.
 * The client (CKTDGUIDialogManager) positions controls from these rects.
 */

export interface TetEntry {
  /** 10 floats as stored (rect + UV data; semantics per CKTDGUIDialogManager). */
  floats: number[];
  name: string;
}

export function parseTet(data: Uint8Array): TetEntry[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (view.getUint32(0, true) !== 0x20544554 /* "TET " LE */) {
    throw new Error("not a .tet file");
  }
  // Header: magic(4) + u32 version + u32 count + u32 (16 bytes total).
  // Each entry: 10 floats (40 bytes) + u16 nameLen + UTF-16LE name + u16 null.
  const entries: TetEntry[] = [];
  let pos = 16;
  while (pos + 40 + 2 <= data.length) {
    const floats: number[] = [];
    for (let i = 0; i < 10; i++) floats.push(view.getFloat32(pos + i * 4, true));
    pos += 40;
    const nameLen = view.getUint16(pos, true);
    pos += 2;
    let name = "";
    for (let i = 0; i < nameLen; i++) {
      name += String.fromCharCode(view.getUint16(pos, true));
      pos += 2;
    }
    pos += 2; // null terminator
    entries.push({ floats, name });
  }
  return entries;
}
