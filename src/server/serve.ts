/**
 * Combined dev server: serves the Web client (bundled) + game WebSocket.
 * Usage: bun run src/server/serve.ts  (client on :5173, game WS on :8080)
 */
import { gameServer } from "./main.ts";

const client = Bun.serve({
  port: Number(process.env.CLIENT_PORT ?? 5173),
  async fetch(req) {
    const url = new URL(req.url);
    const path = url.pathname === "/" ? "/index.html" : url.pathname;
    if (path === "/main.js") {
      const result = await Bun.build({
        entrypoints: ["src/client/main.ts"],
        target: "browser",
        format: "esm",
      });
      const output = result.outputs[0];
      return new Response(output, {
        headers: { "Content-Type": "text/javascript" },
      });
    }
    const file = Bun.file(`src/client${path}`);
    if (await file.exists()) return new Response(file);
    return new Response("not found", { status: 404 });
  },
});

console.log(`[serve] client http://localhost:${client.port}/`);
console.log(`[serve] game ws://localhost:${gameServer.port}/`);
