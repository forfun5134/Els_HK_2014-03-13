/**
 * general.ess string table parser.
 * Format (verified): UTF-16LE with BOM (FF FE), then entries:
 *   [u16 idChar1][u16 idChar2][u16 0x19][UTF-16 text][u16 0x0D][u16 0x0A]
 * The two prefix chars encode the STR_ID (see CX2TextManager).
 * UI text must come from here (user rule: no invented strings).
 */

export interface EssEntry {
  /** Raw 2-char prefix as stored. */
  prefix: string;
  text: string;
}

export function parseEss(data: Uint8Array): EssEntry[] {
  let offset = 0;
  if (data.length >= 2 && data[0] === 0xff && data[1] === 0xfe) offset = 2;
  const text = new TextDecoder("utf-16le").decode(data.subarray(offset));
  const entries: EssEntry[] = [];
  for (const line of text.split("\r\n")) {
    if (line.length < 3) continue;
    const sep = line.indexOf("\u0019");
    if (sep === -1) continue;
    entries.push({ prefix: line.slice(0, sep), text: line.slice(sep + 1) });
  }
  return entries;
}
