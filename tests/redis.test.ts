import { connect, type Socket } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { redisStore, type Store } from "@/lib/core/store";

/* The account map's Lua scripts on a real Redis. Skipped unless REDIS_URL is set (redis://[:password@]host:port, a
   disposable server: the test only writes keys under a random prefix and deletes them). The unit tests use a fake
   that re-implements the scripts, so only this test proves the scripts themselves, e.g.:
     docker run --rm -p 6379:6379 redis:7 &  REDIS_URL=redis://localhost:6379 npx vitest run tests/redis.test.ts
   A minimal RESP client keeps the broker free of a Redis SDK. */

const url = process.env.REDIS_URL;

function resp(sock: Socket) {
  let buf = Buffer.alloc(0);
  const waiting: ((v: unknown) => void)[] = [];
  // Parses one reply at `i`; returns [value, next index] or null when more bytes are needed.
  const parse = (i: number): [unknown, number] | null => {
    const eol = buf.indexOf("\r\n", i);
    if (eol < 0) return null;
    const line = buf.subarray(i + 1, eol).toString();
    const kind = String.fromCharCode(buf[i]);
    if (kind === "+") return [line, eol + 2];
    if (kind === "-") return [new Error(line), eol + 2];
    if (kind === ":") return [Number(line), eol + 2];
    if (kind === "$") {
      const n = Number(line);
      if (n < 0) return [null, eol + 2];
      if (buf.length < eol + 2 + n + 2) return null;
      return [buf.subarray(eol + 2, eol + 2 + n).toString(), eol + 2 + n + 2];
    }
    if (kind === "*") {
      const n = Number(line);
      const out: unknown[] = [];
      let at = eol + 2;
      for (let k = 0; k < n; k++) {
        const r = parse(at);
        if (!r) return null;
        out.push(r[0]);
        at = r[1];
      }
      return [n < 0 ? null : out, at];
    }
    throw new Error(`RESP ${kind}`);
  };
  sock.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    for (let r = parse(0); r && waiting.length; r = buf.length ? parse(0) : null) {
      buf = buf.subarray(r[1]);
      waiting.shift()!(r[0]);
    }
  });
  return (...args: string[]) =>
    new Promise<unknown>((resolve, reject) => {
      waiting.push((v) => (v instanceof Error ? reject(v) : resolve(v)));
      sock.write(`*${args.length}\r\n${args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join("")}`);
    });
}

describe.skipIf(!url)("the account map's scripts on a real Redis (REDIS_URL)", () => {
  let sock: Socket;
  let cmd: (...a: string[]) => Promise<unknown>;
  let store: Store;
  const p = `test${Date.now().toString(36)}`; // a provider name no real key uses

  beforeAll(async () => {
    const u = new URL(url!);
    sock = connect(Number(u.port || 6379), u.hostname);
    await new Promise<void>((ok, fail) => sock.once("connect", ok).once("error", fail));
    cmd = resp(sock);
    if (u.password) await cmd("AUTH", ...(u.username ? [decodeURIComponent(u.username)] : []), decodeURIComponent(u.password));
    store = redisStore(cmd);
  });

  afterAll(async () => {
    const keys = (await cmd("KEYS", `broker:${p}:*`)) as string[];
    if (keys.length) await cmd("DEL", ...keys);
    sock.end();
  });

  it("claim keeps the first holder, and a re-claim by the holder moves its time; release needs the holder and, with a time, an older registration", async () => {
    const claims = await Promise.all(["site-a", "site-b", "site-c"].map((s, i) => store.claim(p, "live", "M1", s, 100 + i)));
    const first = claims[0];
    expect(new Set(claims)).toEqual(new Set([first])); // simultaneous claims: one winner, everyone told the same
    expect(await store.holder(p, "live", "M1")).toEqual({ site: first, at: 100 + ["site-a", "site-b", "site-c"].indexOf(first) });
    expect(await store.holder(p, "test", "M1")).toBeNull();
    const other = first === "site-a" ? "site-b" : "site-a";
    expect(await store.release(p, "live", "M1", other)).toBe(false);
    expect(await store.release(p, "live", "M1", first, 99)).toBe(false);
    expect(await store.holder(p, "live", "M1")).not.toBeNull();
    expect(await store.release(p, "live", "M1", first, 200)).toBe(true);
    expect(await store.release(p, "live", "M1", first)).toBe(false);
    expect(await store.holder(p, "live", "M1")).toBeNull();
    expect(await store.claim(p, "live", "M1", "site-b", 300)).toBe("site-b");
    expect(await store.claim(p, "live", "M1", "site-a", 350)).toBe("site-b"); // another site: nothing changes
    expect(await store.claim(p, "live", "M1", "site-b", 400)).toBe("site-b"); // the holder again: a fresh time
    expect(await store.holder(p, "live", "M1")).toEqual({ site: "site-b", at: 400 });
    expect(await store.release(p, "live", "M1", "site-b", 350)).toBe(false); // a revoke made before the re-registration
    expect(await store.release(p, "live", "M1", "site-b")).toBe(true);
  });

  it("remembers a revoke with an expiry", async () => {
    expect(await store.revokeApplied(p, "live", "evt-1")).toBe(false);
    await store.markRevokeApplied(p, "live", "evt-1");
    expect(await store.revokeApplied(p, "live", "evt-1")).toBe(true);
    expect(Number(await cmd("TTL", `broker:${p}:live:revoke:evt-1`))).toBeGreaterThan(399 * 24 * 3600);
  });
});
