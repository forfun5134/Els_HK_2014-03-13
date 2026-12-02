/**
 * Texture loading shared by the browser client and the CLI preview tool.
 *
 * Models reference textures by name with an extension that is not always the
 * one stored in the archives (446 .tga references point at .dds members, and
 * vice versa), so lookup tries the referenced name first, then the other
 * extension.
 */
import { parseDds, type DdsImage } from "./dds.ts";
import { parseTga } from "./tga.ts";

export type Rgba = { width: number; height: number; rgba: Uint8Array };

/** Decode by content: "DDS " magic -> DDS, otherwise TGA. */
export function decodeTexture(bytes: Uint8Array): DdsImage | Rgba {
  if (bytes.length >= 4 && bytes[0] === 0x44 && bytes[1] === 0x44 && bytes[2] === 0x53 && bytes[3] === 0x20) {
    return parseDds(bytes);
  }
  return parseTga(bytes);
}

/** Candidate member names for a texture reference, in lookup order. */
export function textureCandidates(name: string): string[] {
  const dot = name.lastIndexOf(".");
  if (dot < 0) return [name, `${name}.dds`, `${name}.tga`];
  const base = name.slice(0, dot);
  const ext = name.slice(dot + 1).toLowerCase();
  const alt = ext === "dds" ? "tga" : "dds";
  return [name, `${base}.${alt}`];
}

/** Load a texture by name via `fetchBytes` (returns null when absent). */
export async function loadTexture(
  name: string,
  fetchBytes: (name: string) => Promise<Uint8Array | null>,
): Promise<Rgba | null> {
  for (const candidate of textureCandidates(name)) {
    const bytes = await fetchBytes(candidate);
    if (bytes) return decodeTexture(bytes);
  }
  return null;
}
