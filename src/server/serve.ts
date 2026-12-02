/**
 * Dev server: one origin for the Web client, the game WebSocket and assets.
 *
 *   GET  /                 index.html
 *   GET  /main.js          client bundle (built on the fly)
 *   WS   /ws               game protocol (see server/main.ts)
 *   GET  /asset/<name>     decoded member of the original data*.kom archives
 *
 * Usage: bun run src/server/serve.ts   (PORT env overrides 5173)
 */
import { buildAssetIndex, readAsset } from "./assets.ts";
import { gameWebSocket } from "./main.ts";

const DATA_DIR = process.env.DATA_DIR ?? "data";
console.log(`[serve] indexing ${DATA_DIR}/data*.kom ...`);
const t0 = performance.now();
const assets = await buildAssetIndex(DATA_DIR);
console.log(`[serve] indexed ${assets.size} members in ${(performance.now() - t0).toFixed(0)} ms`);

const server = Bun.serve({
  port: Number(process.env.PORT ?? 5173),
  websocket: gameWebSocket,
  async fetch(req, srv) {
    const url = new URL(req.url);
    if (url.pathname === "/ws") {
      if (srv.upgrade(req, { data: {} })) return;
      return new Response("expected WebSocket", { status: 426 });
    }
    if (url.pathname.startsWith("/asset/")) {
      const name = decodeURIComponent(url.pathname.slice("/asset/".length));
      try {
        const bytes = await readAsset(assets, name);
        if (!bytes) return new Response(`not found: ${name}`, { status: 404 });
        return new Response(bytes as BodyInit, {
          headers: { "Content-Type": "application/octet-stream", "Cache-Control": "no-cache" },
        });
      } catch (e) {
        return new Response(`asset error: ${(e as Error).message}`, { status: 500 });
      }
    }
    const path = url.pathname === "/" ? "/index.html" : url.pathname;
    if (path === "/main.js") {
      const result = await Bun.build({
        entrypoints: ["src/client/main.ts"],
        target: "browser",
        format: "esm",
      });
      if (!result.success) {
        return new Response(result.logs.map(String).join("\n"), { status: 500 });
      }
      return new Response(result.outputs[0], { headers: { "Content-Type": "text/javascript" } });
    }
    const file = Bun.file(`src/client${path}`);
    if (await file.exists()) return new Response(file);
    return new Response("not found", { status: 404 });
  },
});

console.log(`[serve] http://localhost:${server.port}/  (game WS at /ws, assets at /asset/<name>)`);
