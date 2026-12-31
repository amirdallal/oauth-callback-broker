import { describe, expect, it } from "vitest";
import { account, callback, webhook } from "@/lib/core/broker";
import { SIGNATURE_HEADER, signRequest, signState, verifyRequest } from "@/lib/core/protocol";
import { STRIPE_SIGNATURE_HEADER, stripe, stripeSignature, validStripeSignature } from "@/lib/providers/stripe";
import { NOW, post, SITE_A, SITE_B, STRIPE_SECRET, stripeEvent, testBroker } from "./helpers";

/* The Stripe Connect module through the same core as Square (tests/broker.test.ts): callback, webhook, account. */

const cb = (q: Record<string, string>) => new Request(`https://broker.test/stripe/callback?${new URLSearchParams(q)}`);
const hook = (body: string, sig: string | null) => post("https://broker.test/stripe/webhook", body, sig ? { [STRIPE_SIGNATURE_HEADER]: sig } : {});

describe("Stripe's webhook signature", () => {
  const body = '{"id":"evt_1","object":"event"}';
  const t = Math.floor(NOW / 1000);

  it("is hex HMAC-SHA256 of timestamp + '.' + raw body, as Stripe documents it", () => {
    // docs.stripe.com/webhooks: signed_payload = timestamp + "." + payload; HMAC with SHA-256; hex in the example.
    expect(stripeSignature("k", t, body)).toMatch(/^[0-9a-f]{64}$/);
    expect(validStripeSignature(["k"], body, `t=${t},v1=${stripeSignature("k", t, body)}`, NOW)).toBe(true);
  });

  it("matches a known-answer vector computed outside this code", async () => {
    // printf '%s' '1700000000.{"id":"evt_1","object":"event"}' | openssl dgst -sha256 -hmac vector-secret -hex
    const known = "7cf0576149d0ef065ffe66395f497b01b1df365b493850fb8ae50399499f2453";
    expect(stripeSignature("vector-secret", 1700000000, body)).toBe(known);
    // And again with WebCrypto, a second implementation in the same run.
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("vector-secret"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`1700000000.${body}`));
    expect(Buffer.from(mac).toString("hex")).toBe(known);
    expect(validStripeSignature(["vector-secret"], body, `t=1700000000,v1=${known}`, 1700000000_000)).toBe(true);
  });

  it("accepts any v1 in the header (secret rolling) and any configured secret", () => {
    const header = `t=${t},v1=${"0".repeat(64)},v1=${stripeSignature("new", t, body)},v0=ignored`;
    expect(validStripeSignature(["new"], body, header, NOW)).toBe(true);
    expect(validStripeSignature(["live", "new"], body, header, NOW)).toBe(true);
    expect(validStripeSignature(["live"], body, header, NOW)).toBe(false);
  });

  it("is refused for another body, a changed timestamp, no v1, or no header", () => {
    const v1 = stripeSignature("k", t, body);
    expect(validStripeSignature(["k"], body + " ", `t=${t},v1=${v1}`, NOW)).toBe(false);
    expect(validStripeSignature(["k"], body, `t=${t + 1},v1=${v1}`, NOW)).toBe(false);
    expect(validStripeSignature(["k"], body, `t=${t}`, NOW)).toBe(false);
    expect(validStripeSignature(["k"], body, `v1=${v1}`, NOW)).toBe(false);
    expect(validStripeSignature(["k"], body, `t=1e9,v1=${v1}`, NOW)).toBe(false);
    expect(validStripeSignature(["k"], body, null, NOW)).toBe(false);
  });

  it("is refused more than 5 minutes from its timestamp, so a captured delivery cannot be replayed later", () => {
    const header = `t=${t},v1=${stripeSignature("k", t, body)}`;
    expect(validStripeSignature(["k"], body, header, NOW + 300_000)).toBe(true);
    expect(validStripeSignature(["k"], body, header, NOW + 301_000)).toBe(false);
    expect(validStripeSignature(["k"], body, header, NOW - 301_000)).toBe(false);
  });
});

describe("GET /stripe/callback", () => {
  it("sends the browser on to the site named in a valid state, with code, scope and state untouched", async () => {
    const { b } = testBroker();
    const state = signState("stripe", "site-a", SITE_A.key, 600, NOW);
    const res = await callback(cb({ code: "ac_123", scope: "read_write", state, stripe_user: "dropped" }), b, "stripe");
    expect(res.status).toBe(302);
    const to = new URL(res.headers.get("location")!);
    expect(to.origin + to.pathname).toBe("https://site-a.test/api/stripe/callback");
    expect(Object.fromEntries(to.searchParams)).toEqual({ state, code: "ac_123", scope: "read_write" });
  });

  it("passes Stripe's access_denied on too", async () => {
    const { b } = testBroker();
    const res = await callback(cb({ error: "access_denied", error_description: "The user denied your request", state: signState("stripe", "site-b", SITE_B.key, 600, NOW) }), b, "stripe");
    const to = new URL(res.headers.get("location")!);
    expect(to.origin).toBe("https://site-b.test");
    expect(to.searchParams.get("error")).toBe("access_denied");
  });

  it("shows a plain error page and redirects nowhere for a bad, forged, expired, unknown-site or other-provider state", async () => {
    const { b } = testBroker();
    for (const state of [
      "",
      "nonsense",
      signState("stripe", "site-a", SITE_B.key, 600, NOW),
      signState("stripe", "site-a", SITE_A.key, 600, NOW - 601_000),
      signState("stripe", "nobody", SITE_A.key, 600, NOW),
      signState("square", "site-a", SITE_A.key, 600, NOW),
    ]) {
      const res = await callback(cb({ code: "ac_1", state }), b, "stripe");
      expect(res.status).toBe(400);
      expect(res.headers.get("location")).toBeNull();
    }
  });
});

describe("POST /stripe/webhook", () => {
  it("forwards the raw body, re-signed with that site's key, to the one site registered for the connected account", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    const e = stripeEvent("acct_1");
    const res = await webhook(hook(e.body, e.signature), b, "stripe");
    expect(await res.json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(sent).toHaveLength(1);
    expect(sent[0].url).toBe("https://site-a.test/api/stripe/webhook");
    expect(sent[0].init.body).toBe(e.body);
    const sig = (sent[0].init.headers as Record<string, string>)[SIGNATURE_HEADER];
    expect(verifyRequest("stripe:webhook:test", SITE_A.key, e.body, sig, NOW)).toBe(true);
    expect(verifyRequest("stripe:webhook:live", SITE_A.key, e.body, sig, NOW)).toBe(false);
    expect(verifyRequest("square:webhook:test", SITE_A.key, e.body, sig, NOW)).toBe(false);
  });

  it("refuses a forged, unsigned, tampered or stale event and forwards nothing", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    const e = stripeEvent("acct_1");
    expect((await webhook(hook(e.body, `t=${NOW / 1000},v1=${"a".repeat(64)}`), b, "stripe")).status).toBe(401);
    expect((await webhook(hook(e.body, null), b, "stripe")).status).toBe(401);
    expect((await webhook(hook(e.body.replace("acct_1", "acct_2"), e.signature), b, "stripe")).status).toBe(401);
    const old = stripeEvent("acct_1", "charge.succeeded", "evt_old", 301);
    expect((await webhook(hook(old.body, old.signature), b, "stripe")).status).toBe(401);
    expect(sent).toHaveLength(0);
  });

  it("drops and logs an event for an account no site registered, and the platform's own events", async () => {
    const { b, store, sent, lines } = testBroker();
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    for (const e of [stripeEvent("acct_9"), stripeEvent(null)]) {
      expect(await (await webhook(hook(e.body, e.signature), b, "stripe")).json()).toEqual({ ok: true, dropped: true });
    }
    expect(sent).toHaveLength(0);
    expect(lines.join("\n")).toContain("stripe webhook evt_acct_9 (charge.succeeded) dropped: no test site for account acct_9");
    expect(lines.join("\n")).toContain("stripe webhook evt_platform (charge.succeeded) dropped: no test site for account (none)");
  });

  it("answers 502 when the site does not take it, so Stripe delivers it again", async () => {
    const { b, store } = testBroker({ fetch: (async () => new Response("", { status: 500 })) as unknown as typeof fetch });
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    const e = stripeEvent("acct_1");
    expect((await webhook(hook(e.body, e.signature), b, "stripe")).status).toBe(502);
    expect(await store.siteFor("stripe", "test", "acct_1")).toBe("site-a");
  });

  it("forgets the account once account.application.deauthorized has reached the site", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    const e = stripeEvent("acct_1", "account.application.deauthorized");
    expect((await webhook(hook(e.body, e.signature), b, "stripe")).status).toBe(200);
    expect(sent).toHaveLength(1);
    expect(await store.siteFor("stripe", "test", "acct_1")).toBeNull();
  });

  it("refuses a body that is not a Stripe event (400) and is off until a secret is set (503)", async () => {
    const { b } = testBroker();
    const body = JSON.stringify({ id: "x", type: "charge.succeeded", account: "acct_1", livemode: false });
    const t = Math.floor(NOW / 1000);
    expect((await webhook(hook(body, `t=${t},v1=${stripeSignature(STRIPE_SECRET, t, body)}`), b, "stripe")).status).toBe(400);
    b.providers.set("stripe", stripe({ liveSecrets: [], testSecrets: [], now: () => NOW }));
    const e = stripeEvent("acct_1");
    expect((await webhook(hook(e.body, e.signature), b, "stripe")).status).toBe(503);
  });

  it("routes an event only when its livemode matches the kind of secret that signed it", async () => {
    const { b, store, sent } = testBroker();
    b.providers.set("stripe", stripe({ liveSecrets: ["live-secret"], testSecrets: [STRIPE_SECRET], now: () => NOW }));
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    await store.claim("stripe", "live", "acct_1", "site-a", 0);
    const t = Math.floor(NOW / 1000);
    const send = (livemode: boolean, secret: string) => {
      const body = JSON.stringify({ id: `evt_${livemode}_${secret}`, object: "event", type: "charge.succeeded", account: "acct_1", livemode });
      return webhook(hook(body, `t=${t},v1=${stripeSignature(secret, t, body)}`), b, "stripe");
    };
    expect((await send(true, "live-secret")).status).toBe(200);
    expect((await send(false, STRIPE_SECRET)).status).toBe(200);
    expect((await send(true, STRIPE_SECRET)).status).toBe(401); // a test-mode secret signing a live event
    // A live Connect endpoint also receives test-mode events, signed with its live secret: acknowledged, never routed.
    expect(await (await send(false, "live-secret")).json()).toEqual({ ok: true, dropped: true });
    expect(sent).toHaveLength(2);
  });

  it("answers 503 when a revoke reached the site but could not be recorded, so Stripe sends it again", async () => {
    const { b, store } = testBroker();
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    b.store = { ...b.store, release: () => Promise.reject(new Error("down")) };
    const e = stripeEvent("acct_1", "account.application.deauthorized");
    expect((await webhook(hook(e.body, e.signature), b, "stripe")).status).toBe(503);
    expect(await store.siteFor("stripe", "test", "acct_1")).toBe("site-a");
  });
});

describe("POST and DELETE /sites/stripe/account", () => {
  const send = (method: "POST" | "DELETE", site: string, acct: string, key: string, purpose = `stripe:account:${method}`) => {
    const body = JSON.stringify({ site, account: acct, mode: "test" });
    return post("https://broker.test/sites/stripe/account", body, { [SIGNATURE_HEADER]: signRequest(purpose as "stripe:webhook", key, body, NOW) }, method);
  };

  it("registers a connected account for the site that signed; a second site gets 409; only the holder removes it", async () => {
    const { b, store } = testBroker();
    expect((await account(send("POST", "site-a", "acct_1", SITE_A.key), b, "stripe")).status).toBe(200);
    expect((await account(send("POST", "site-b", "acct_1", SITE_B.key), b, "stripe")).status).toBe(409);
    expect(await (await account(send("DELETE", "site-b", "acct_1", SITE_B.key), b, "stripe")).json()).toEqual({ ok: true, removed: false });
    expect(await store.siteFor("stripe", "test", "acct_1")).toBe("site-a");
    expect(await (await account(send("DELETE", "site-a", "acct_1", SITE_A.key), b, "stripe")).json()).toEqual({ ok: true, removed: true });
  });

  it("refuses a Square-signed registration, another site's key, and an id that is not a Stripe account", async () => {
    const { b } = testBroker();
    expect((await account(send("POST", "site-a", "acct_1", SITE_A.key, "square:account:POST"), b, "stripe")).status).toBe(401);
    expect((await account(send("POST", "site-a", "acct_1", SITE_B.key), b, "stripe")).status).toBe(401);
    expect((await account(send("POST", "site-a", "M1", SITE_A.key), b, "stripe")).status).toBe(400);
  });
});
