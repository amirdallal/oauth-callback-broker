import { afterEach, describe, expect, it, vi } from "vitest";
import { webhook } from "@/lib/core/broker";
import { CLAIM, redisEnv, redisStore, RELEASE, upstashStore } from "@/lib/core/store";
import { STRIPE_SIGNATURE_HEADER } from "@/lib/providers/stripe";
import { post, stripeEvent, testBroker } from "./helpers";

/* The account map: the Redis store through a fake that runs each script's logic in JavaScript (tests/redis.test.ts
   runs the real scripts on a real Redis when REDIS_URL is set), the Upstash client failing closed, and the env pair. */

describe("the account map on Redis", () => {
  function fakeRedis() {
    const m = new Map<string, string>();
    const cmd = async (...a: string[]) => {
      if (a[0] === "GET") return m.get(a[1]) ?? null;
      if (a[0] === "EXISTS") return m.has(a[1]) ? 1 : 0;
      if (a[0] === "SET") { m.set(a[1], a[2]); return "OK"; }
      // The two scripts, as Redis runs them: each one step, so nothing else runs between their GET and their write.
      if (a[0] === "EVAL" && a[1] === CLAIM) { if (!m.has(a[3]) || m.get(a[3])!.split(" ")[0] === a[4]) m.set(a[3], `${a[4]} ${a[5]}`); return m.get(a[3]); }
      if (a[0] === "EVAL" && a[1] === RELEASE) {
        const [site, at] = (m.get(a[3]) ?? "").split(" ");
        return site === a[4] && (a[5] === "" || Number(at) <= Number(a[5])) ? Number(m.delete(a[3])) : 0;
      }
      throw new Error(a[0]);
    };
    return { m, store: redisStore(cmd) };
  }

  it("claims once per provider account and mode, keeps the first holder, and releases only for the holder", async () => {
    const { m, store } = fakeRedis();
    expect(await store.claim("square", "live", "M1", "site-a", 50)).toBe("site-a");
    expect(await store.claim("square", "live", "M1", "site-b", 200)).toBe("site-a");
    expect(await store.holder("square", "live", "M1")).toEqual({ site: "site-a", at: 50 }); // another site's claim changes nothing
    expect(await store.claim("square", "live", "M1", "site-a", 100)).toBe("site-a"); // the holder again: a fresh time
    expect(m.get("broker:square:live:account:M1")).toBe("site-a 100");
    expect(await store.holder("square", "live", "M1")).toEqual({ site: "site-a", at: 100 });
    expect(await store.holder("square", "test", "M1")).toBeNull();
    expect(await store.holder("demo", "live", "M1")).toBeNull();
    expect(await store.release("square", "live", "M1", "site-b")).toBe(false);
    expect(await store.release("square", "live", "M1", "site-a", 99)).toBe(false); // registered after that time
    expect(await store.release("square", "live", "M1", "site-a", 100)).toBe(true);
    expect(await store.holder("square", "live", "M1")).toBeNull();
  });

  it("remembers an applied revoke by event id, for a limited time", async () => {
    const { m, store } = fakeRedis();
    expect(await store.revokeApplied("square", "live", "evt-1")).toBe(false);
    await store.markRevokeApplied("square", "live", "evt-1");
    expect(await store.revokeApplied("square", "live", "evt-1")).toBe(true);
    expect(await store.revokeApplied("square", "test", "evt-1")).toBe(false);
    expect(m.has("broker:square:live:revoke:evt-1")).toBe(true);
  });
});

describe("the Upstash client fails closed", () => {
  afterEach(() => vi.unstubAllGlobals());
  const answer = (body: string, status = 200) => vi.stubGlobal("fetch", async () => new Response(body, { status }));
  const st = () => upstashStore({ url: "https://redis.invalid", token: "made-up" });

  it("an explicit null result is the only miss; any other malformed answer is an error", async () => {
    answer('{"result":null}');
    expect(await st().holder("stripe", "live", "acct_1")).toBeNull();
    answer('{"result":"site-a 100"}');
    expect(await st().holder("stripe", "live", "acct_1")).toEqual({ site: "site-a", at: 100 });
    for (const [body, status] of [["{}", 200], ["not json", 200], ['{"result":42}', 200], ['{"result":"site-a"}', 200], ["[]", 200], ['{"result":null,"error":"x"}', 200], ['{"result":null}', 500]] as const) {
      answer(body, status);
      await expect(st().holder("stripe", "live", "acct_1"), body).rejects.toThrow();
    }
    for (const body of ['{"result":"1"}', '{"result":2}', "{}"]) {
      answer(body);
      await expect(st().release("stripe", "live", "acct_1", "site-a"), body).rejects.toThrow();
      await expect(st().revokeApplied("stripe", "live", "evt"), body).rejects.toThrow();
    }
    answer('{"result":null}');
    await expect(st().markRevokeApplied("stripe", "live", "evt")).rejects.toThrow();
  });

  it("so the broker answers 503 and the provider delivers the event again, instead of acknowledging a drop", async () => {
    const { b } = testBroker({ store: st() });
    const e = stripeEvent("acct_1");
    for (const body of ["{}", "not json", '{"result":42}']) {
      answer(body);
      const res = await webhook(post("https://broker.test/stripe/webhook", e.body, { [STRIPE_SIGNATURE_HEADER]: e.signature }), b, "stripe");
      expect(res.status, body).toBe(503);
    }
    answer('{"result":null}');
    const res = await webhook(post("https://broker.test/stripe/webhook", e.body, { [STRIPE_SIGNATURE_HEADER]: e.signature }), b, "stripe");
    expect(await res.json()).toEqual({ ok: true, dropped: true });
  });
});

describe("the Redis settings", () => {
  it("take a URL and a token only as a complete pair from the same family", () => {
    expect(redisEnv({ UPSTASH_REDIS_REST_URL: "https://primary.invalid", KV_REST_API_URL: "https://secondary.invalid", KV_REST_API_TOKEN: "secondary" })).toEqual({ url: "https://secondary.invalid", token: "secondary" });
    expect(redisEnv({ UPSTASH_REDIS_REST_TOKEN: "primary", KV_REST_API_URL: "https://secondary.invalid" })).toBeNull();
    expect(redisEnv({ UPSTASH_REDIS_REST_URL: "https://primary.invalid/", UPSTASH_REDIS_REST_TOKEN: "primary", KV_REST_API_URL: "https://secondary.invalid", KV_REST_API_TOKEN: "secondary" })).toEqual({ url: "https://primary.invalid", token: "primary" });
    expect(redisEnv({})).toBeNull();
  });
});
