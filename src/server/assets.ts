/**
 * Asset service for the dev server: serves decoded members of the original
 * data*.kom archives by name, without loading the 2.9 GB dataset into memory.
 *
 * Index: reads only each archive's 72-byte header and XML manifest. Member
 * bytes are read on demand with Bun.file().slice(), so each request touches
 * only that member's stored bytes.
 *
 * Names are matched case-insensitively. When the same name appears in more
 * than one archive, the first archive in sorted file order wins.
 */
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { decodeStored, parseMemberXml, type KomMemberMeta } from "../kom/kom.ts";

export interface AssetEntry {
  komPath: string;
  meta: KomMemberMeta;
}

export async function buildAssetIndex(dataDir: string): Promise<Map<string, AssetEntry>> {
  const index = new Map<string, AssetEntry>();
  const files = (await readdir(dataDir)).filter((f) => /^data.*\.kom$/i.test(f)).sort();
  for (const f of files) {
    const path = join(dataDir, f);
    const file = Bun.file(path);
    const head = new DataView(await file.slice(0, 72).arrayBuffer());
    const xmlLen = head.getUint32(68, true);
    const xml = new TextDecoder("utf-8").decode(await file.slice(72, 72 + xmlLen).arrayBuffer());
    for (const meta of parseMemberXml(xml, 72 + xmlLen)) {
      const key = meta.name.toLowerCase();
      if (!index.has(key)) index.set(key, { komPath: path, meta });
    }
  }
  return index;
}

/** Decode one member by name, or null when absent. */
export async function readAsset(index: Map<string, AssetEntry>, name: string): Promise<Uint8Array | null> {
  const entry = index.get(name.toLowerCase());
  if (!entry) return null;
  const { meta, komPath } = entry;
  const stored = new Uint8Array(
    await Bun.file(komPath).slice(meta.offset, meta.offset + meta.compressedSize).arrayBuffer(),
  );
  return decodeStored(stored, meta);
}
