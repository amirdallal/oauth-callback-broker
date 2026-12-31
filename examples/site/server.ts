import { createServer } from "node:http";
import { handle, site, type SiteEnv } from "./site.ts";

/* Runs the example site on http://localhost:3001 (PORT to change it). Node 22.18+ runs TypeScript directly:
     node examples/site/server.ts
   With BROKER_URL, BROKER_SITE_ID and BROKER_KEY set, open /connect/stripe or /connect/square.

   This is a local demo: anyone browsing from this machine counts as the owner. A real site replaces `authorize` with
   its own admin session check. */

const MAX_BODY = 1024 * 1024;
const env = process.env as unknown as SiteEnv;
for (const k of ["BROKER_URL", "BROKER_SITE_ID", "BROKER_KEY"] as const) {
  if (!env[k]) console.error(`[site] ${k} is not set`);
}
const port = Number(process.env.PORT ?? 3001);
const LOCAL = "x-example-from-localhost"; // set below by this server, never taken from the client
const s = site(env, {
  authorize: (req) => req.headers.get(LOCAL) === "1",
  onEvent: (provider, e) => console.log(`[site] ${provider} event`, (e as { id?: string; event_id?: string }).id ?? (e as { event_id?: string }).event_id),
});

createServer(async (req, res) => {
  try {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > MAX_BODY) throw new Error("body too large");
      chunks.push(c as Buffer);
    }
    const method = req.method ?? "GET";
    const body = method === "GET" || method === "HEAD" || !chunks.length ? undefined : Buffer.concat(chunks).toString("utf8");
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") headers.set(k, v);
    headers.set(LOCAL, ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(req.socket.remoteAddress ?? "") ? "1" : "0");
    const answer = await handle(s, new Request(`http://localhost:${port}${req.url}`, { method, headers, body }));
    res.writeHead(answer.status, Object.fromEntries(answer.headers));
    res.end(await answer.text());
  } catch {
    if (!res.headersSent) res.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
    res.end("bad request");
  }
}).listen(port, () => console.log(`[site] example site on http://localhost:${port}`));
