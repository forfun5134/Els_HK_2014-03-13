/**
 * .xet — effect texture list.
 *
 * Observed layout (HELLPUTT_DARK_BOSS_Shell.xet, 126 bytes):
 *   0  "XET " magic
 *   4  u32 version (256)
 *   8  u32 count (1)
 *   12 24 bytes zero padding (to offset 36)
 *   36 repeated `count` times, each entry:
 *        u32 len1 (byte length of first name incl. NUL)
 *        u32 len2 (byte length of second name incl. NUL)
 *        u16 nameLen (chars of first name)
 *        UTF-16LE name1 + NUL
 *        u16 nameLen2 (chars of second name)
 *        UTF-16LE name2 + NUL
 *
 * Each entry pairs two texture filenames (e.g. diffuse + effect variant).
 */

export function parseXet(data: Uint8Array): string[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (view.getUint32(0, true) !== 0x20544558 /* "XET " LE */) {
    throw new Error("not a .xet file");
  }
  const count = view.getUint32(8, true);
  const names: string[] = [];
  let pos = 36;
  const readName = (): string => {
    const nameLen = view.getUint16(pos, true);
    pos += 2;
    let name = "";
    for (let j = 0; j < nameLen; j++) {
      name += String.fromCharCode(view.getUint16(pos, true));
      pos += 2;
    }
    pos += 2; // NUL terminator
    return name;
  };
  for (let i = 0; i < count; i++) {
    pos += 8; // len1, len2
    names.push(readName());
    names.push(readName());
  }
  return names;
}
