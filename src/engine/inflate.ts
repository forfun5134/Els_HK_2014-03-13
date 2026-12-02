/**
 * Raw DEFLATE decompression (no zlib wrapper).
 *
 * Uses the standard `DecompressionStream("deflate-raw")` in browsers and
 * Bun/Node. Falls back to a synchronous implementation where available.
 */

export function inflateRaw(data: Uint8Array): Uint8Array {
  // Synchronous path (Bun / Node).
  const g = globalThis as unknown as {
    Bun?: { inflateSync?: (d: Uint8Array) => Uint8Array };
  };
  if (g.Bun?.inflateSync) {
    return g.Bun.inflateSync(data);
  }
  // Browser path is async; this sync wrapper is only used in tests/tools.
  // For the client, use inflateRawAsync.
  throw new Error("inflateRaw: synchronous inflate unavailable; use inflateRawAsync");
}

export async function inflateRawAsync(data: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate-raw");
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(ds);
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}
