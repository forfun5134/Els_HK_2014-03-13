/**
 * KOM scanner: inventory every data*.kom without extracting.
 * Usage: bun run src/tools/kom-scan.ts [dataDir]
 */
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { parseKomHeader } from "../kom/kom.ts";

const dir = process.argv[2] ?? "data";
const files = (await readdir(dir))
  .filter((f) => /^data.*\.kom$/i.test(f))
  .sort();

let totalMembers = 0;
let totalSize = 0;
let totalComp = 0;
const extCount = new Map<string, number>();
const algoCount = new Map<number, number>();

for (const f of files) {
  const path = join(dir, f);
  const data = new Uint8Array(await Bun.file(path).arrayBuffer());
  const archive = parseKomHeader(data, path);
  totalMembers += archive.members.length;
  for (const m of archive.members) {
    totalSize += m.size;
    totalComp += m.compressedSize;
    const ext = m.name.includes(".")
      ? m.name.split(".").pop()!.toLowerCase()
      : "(none)";
    extCount.set(ext, (extCount.get(ext) ?? 0) + 1);
    algoCount.set(m.algorithm, (algoCount.get(m.algorithm) ?? 0) + 1);
  }
  console.log(
    `${f}: ${archive.members.length} files, ${(archive.members.reduce((a, m) => a + m.size, 0) / 1e6).toFixed(1)}MB -> ${(archive.members.reduce((a, m) => a + m.compressedSize, 0) / 1e6).toFixed(1)}MB`,
  );
}

console.log(`\nTotal: ${files.length} KOMs, ${totalMembers} members`);
console.log(`Uncompressed: ${(totalSize / 1e9).toFixed(2)} GB, compressed: ${(totalComp / 1e9).toFixed(2)} GB`);
console.log("Extensions:", [...extCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20));
console.log("Algorithms:", [...algoCount.entries()]);
