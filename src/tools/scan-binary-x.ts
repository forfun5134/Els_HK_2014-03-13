/**
 * Coverage check for binary X (`xof 0303bzip0032`) members across all KOMs.
 * Reports how many decode and parse, and how many contain skinned meshes.
 *
 * Usage: bun run src/tools/scan-binary-x.ts [dataDir]
 */
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { decompressBinaryX, findNodes, parseBinaryX } from "../engine/xbinary.ts";
import { binaryXToModel } from "../engine/xmodel.ts";
import { extractMember, parseKomHeader } from "../kom/kom.ts";

const dir = process.argv[2] ?? "data";
const files = (await readdir(dir)).filter((f) => /^data.*\.kom$/i.test(f)).sort();
const dec = new TextDecoder();

let total = 0, parsed = 0, skinned = 0, meshes = 0;
const errors = new Map<string, number>();
const failures: string[] = [];

for (const kom of files) {
  const archive = parseKomHeader(new Uint8Array(await Bun.file(join(dir, kom)).arrayBuffer()), kom);
  for (const m of archive.members) {
    if (!/\.(x|y)$/i.test(m.name)) continue;
    const bytes = await extractMember(archive, m);
    if (dec.decode(bytes.subarray(0, 4)) !== "xof " || dec.decode(bytes.subarray(8, 12)) !== "bzip") continue;
    total++;
    try {
      const raw = decompressBinaryX(bytes.subarray(16));
      const file = parseBinaryX(raw);
      parsed++;
      const model = binaryXToModel(raw);
      meshes += model.meshes.length;
      if (findNodes(file.objects, "SkinWeights").length) skinned++;
    } catch (e) {
      const msg = (e as Error).message.replace(/\d+/g, "#").slice(0, 80);
      errors.set(msg, (errors.get(msg) ?? 0) + 1);
      if (failures.length < 20) failures.push(`${kom}:${m.name}`);
    }
  }
}
console.log({ binaryMembers: total, parsed, failed: total - parsed, skinnedModels: skinned, meshes });
for (const [msg, n] of [...errors].sort((a, b) => b[1] - a[1])) console.log(`  ${n} x ${msg}`);
if (failures.length) console.log("first failures:", failures.join(", "));
