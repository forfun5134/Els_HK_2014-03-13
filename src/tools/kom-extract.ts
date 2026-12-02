/**
 * KOM extractor: decrypt + inflate members of data*.kom to a folder.
 *
 * Usage:
 *   bun run src/tools/kom-extract.ts <outDir> [--kom data002.kom] [--filter <regex>] [--limit N]
 *
 * Output: <outDir>/<kom-name>/<member name>. Members are decoded with
 * extractMember (XOR-CRC for Algorithm 2, zlib for Algorithm 0, decrypted
 * Lua bytecode is left as-is).
 */
import { mkdir, readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { extractMember, parseKomHeader } from "../kom/kom.ts";

const args = process.argv.slice(2);
const outDir = args[0];
if (!outDir) {
  console.error("usage: bun run src/tools/kom-extract.ts <outDir> [--kom X.kom] [--filter re] [--limit N]");
  process.exit(1);
}
const opt = (name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const onlyKom = opt("--kom");
const filter = opt("--filter") ? new RegExp(opt("--filter")!, "i") : undefined;
const limit = opt("--limit") ? Number(opt("--limit")) : Infinity;

const dataDir = "data";
const komFiles = onlyKom
  ? [onlyKom]
  : (await readdir(dataDir)).filter((f) => /^data.*\.kom$/i.test(f)).sort();

let written = 0;
let failed = 0;
outer: for (const kom of komFiles) {
  const archive = parseKomHeader(new Uint8Array(await Bun.file(join(dataDir, kom)).arrayBuffer()), kom);
  for (const m of archive.members) {
    if (filter && !filter.test(m.name)) continue;
    if (written >= limit) break outer;
    const dest = join(outDir, kom.replace(/\.kom$/i, ""), m.name);
    try {
      const bytes = await extractMember(archive, m);
      await mkdir(dirname(dest), { recursive: true });
      await Bun.write(dest, bytes);
      written++;
    } catch (e) {
      failed++;
      console.error(`FAIL ${kom}:${m.name}: ${(e as Error).message}`);
    }
  }
}
console.log(`extracted ${written} files, ${failed} failed -> ${outDir}`);
