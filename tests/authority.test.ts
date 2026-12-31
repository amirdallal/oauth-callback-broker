import { describe, expect, it } from "vitest";
import { account, webhook } from "@/lib/core/broker";
import { SIGNATURE_HEADER, signRequest } from "@/lib/core/protocol";
import { square, SQUARE_SIGNATURE_HEADER } from "@/lib/providers/square";
import { STRIPE_SIGNATURE_HEADER, stripe, stripeSignature, topLevelKeys } from "@/lib/providers/stripe";
import { HOOK_KEY, HOOK_URL, NOW, post, SITE_A, SITE_B, STRIPE_SECRET, squareEvent, stripeEvent, testBroker } from "./helpers";

/* Who may move which registration: live and test keys never share authority, and a revoke is applied once, never to a
   registration made after it. Regressions for the outside reviews of 2026-12-15 (README "How AI was used"). */

const sq = (body: string, sig: string) => post("https://broker.test/square/webhook", body, { [SQUARE_SIGNATURE_HEADER]: sig });
const st = (body: string, sig: string) => post("https://broker.test/stripe/webhook", body, { [STRIPE_SIGNATURE_HEADER]: sig });
const LIVE_SECRET = "live".repeat(8);
const SANDBOX_KEY = "sandbox".repeat(5);

function bothModes() {
  const t = testBroker();
  t.b.providers.set("stripe", stripe({ liveSecrets: [LIVE_SECRET], testSecrets: [STRIPE_SECRET], now: () => NOW }));
  t.b.providers.set("square", square({ webhookUrl: HOOK_URL, liveKeys: [HOOK_KEY], sandboxKeys: [SANDBOX_KEY] }));
  return t;
}

describe("Stripe live and test mode never share authority", () => {
  it("a test-mode secret cannot reach or deauthorize a live registration", async () => {
    const { b, store, sent } = bothModes();
    await store.claim("stripe", "live", "acct_Live123", "site-a", 0);
    for (const type of ["account.application.deauthorized", "payment_intent.succeeded"]) {
      const e = stripeEvent("acct_Live123", type, `evt_test_${type}`);
      expect(await (await webhook(st(e.body, e.signature), b, "stripe")).json()).toEqual({ ok: true, dropped: true });
    }
    expect(sent).toHaveLength(0);
    expect(await store.siteFor("stripe", "live", "acct_Live123")).toBe("site-a");
    const live = stripeEvent("acct_Live123", "payment_intent.succeeded", "evt_live", 0, LIVE_SECRET, true);
    expect(await (await webhook(st(live.body, live.signature), b, "stripe")).json()).toEqual({ ok: true, forwarded: "site-a" });
  });

  it("refuses a body whose top-level livemode appears more than once, even when the last one matches the secret", async () => {
    const { b, store, sent } = bothModes();
    await store.claim("stripe", "test", "acct_1", "site-a", 0);
    const t = Math.floor(NOW / 1000);
    for (const body of [
      '{"id":"evt_d","object":"event","type":"charge.succeeded","account":"acct_1","livemode":true,"livemode":false}',
      '{"id":"evt_e","object":"event","type":"charge.succeeded","account":"acct_1","livemode":true,"live\\u006dode":false}',
      '{"id":"evt_f","object":"event","type":"charge.succeeded","account":"acct_1"}',
    ]) {
      expect((await webhook(st(body, `t=${t},v1=${stripeSignature(STRIPE_SECRET, t, body)}`), b, "stripe")).status).toBe(401);
    }
    expect(sent).toHaveLength(0);
    // A nested livemode (Stripe's data.object carries one) is not a repeat.
    const e = stripeEvent("acct_1");
    expect(e.body).toContain('"data":{"object":{"livemode":false}}');
    expect((await webhook(st(e.body, e.signature), b, "stripe")).status).toBe(200);
  });

  /* docs.stripe.com/connect/webhooks: a production Connect endpoint receives both live and test events, all signed
     with its one (live) secret. Such a test event must get a 2xx, or Stripe retries it for three days; it is dropped
     without touching the account map, so it can neither reach nor release any registration. */
  it("acknowledges and drops a test-mode event signed with the live secret, touching no registration", async () => {
    const { b, store, sent, lines } = bothModes();
    await store.claim("stripe", "live", "acct_1", "site-a", 0);
    await store.claim("stripe", "test", "acct_1", "site-b", 0);
    for (const type of ["charge.succeeded", "account.application.deauthorized"]) {
      const e = stripeEvent("acct_1", type, `evt_lt_${type}`, 0, LIVE_SECRET, false);
      const res = await webhook(st(e.body, e.signature), b, "stripe");
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true, dropped: true });
    }
    expect(sent).toHaveLength(0);
    expect(await store.siteFor("stripe", "live", "acct_1")).toBe("site-a");
    expect(await store.siteFor("stripe", "test", "acct_1")).toBe("site-b");
    expect(await store.revokeApplied("stripe", "live", "evt_lt_account.application.deauthorized")).toBe(false);
    expect(await store.revokeApplied("stripe", "test", "evt_lt_account.application.deauthorized")).toBe(false);
    expect(lines.filter((l) => l.includes("webhook ignored"))).toHaveLength(2);
    expect(lines.join("\n")).not.toContain("acct_1"); // the log line carries nothing from the body
  });

  it("drops a live-signed test-mode event without asking the account map, so a store outage does not make Stripe retry", async () => {
    const down = () => Promise.reject(new Error("store down"));
    const { b } = bothModes();
    b.store = { holder: down, claim: down, release: down, revokeApplied: down, markRevokeApplied: down };
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_lt_down", 0, LIVE_SECRET, false);
    expect((await webhook(st(e.body, e.signature), b, "stripe")).status).toBe(200);
  });

  it("still refuses a live-signed body whose livemode is missing, repeated, not a boolean, or stale", async () => {
    const { b, store, sent } = bothModes();
    await store.claim("stripe", "live", "acct_1", "site-a", 0);
    await store.claim("stripe", "test", "acct_1", "site-b", 0);
    const t = Math.floor(NOW / 1000);
    for (const body of [
      '{"id":"evt_g","object":"event","type":"charge.succeeded","account":"acct_1"}',
      '{"id":"evt_h","object":"event","type":"charge.succeeded","account":"acct_1","livemode":false,"livemode":true}',
      '{"id":"evt_i","object":"event","type":"charge.succeeded","account":"acct_1","livemode":true,"livemode":false}',
      '{"id":"evt_j","object":"event","type":"charge.succeeded","account":"acct_1","livemode":"false"}',
    ]) {
      expect((await webhook(st(body, `t=${t},v1=${stripeSignature(LIVE_SECRET, t, body)}`), b, "stripe")).status).toBe(401);
    }
    const stale = stripeEvent("acct_1", "charge.succeeded", "evt_lt_stale", 301, LIVE_SECRET, false);
    expect((await webhook(st(stale.body, stale.signature), b, "stripe")).status).toBe(401);
    expect(sent).toHaveLength(0);
  });

  it("reads only top-level keys, decoded, with repeats", () => {
    expect(topLevelKeys('{"a":{"livemode":1},"b":["livemode",{"c":"\\"livemode\\":"}],"live\\u006dode":2, "livemode" :3}')).toEqual(["a", "b", "livemode", "livemode"]);
    expect(topLevelKeys("[1]")).toBeNull();
    expect(topLevelKeys("not json")).toBeNull();
  });
});

describe("Square production and sandbox never share authority", () => {
  it("the sandbox key cannot reach or revoke a production merchant; it reaches only sandbox registrations", async () => {
    const { b, store, sent } = bothModes();
    await store.claim("square", "live", "MERCHANT_LIVE", "site-a", 0);
    const revoke = squareEvent("MERCHANT_LIVE", "oauth.authorization.revoked", "sq-revoke-1", undefined, SANDBOX_KEY);
    expect(await (await webhook(sq(revoke.body, revoke.signature), b, "square")).json()).toEqual({ ok: true, dropped: true });
    const pay = squareEvent("MERCHANT_LIVE", "payment.updated", "sq-pay-1", undefined, SANDBOX_KEY);
    expect(await (await webhook(sq(pay.body, pay.signature), b, "square")).json()).toEqual({ ok: true, dropped: true });
    expect(sent).toHaveLength(0);
    expect(await store.siteFor("square", "live", "MERCHANT_LIVE")).toBe("site-a");

    // The same merchant id registered in sandbox, by another site, gets the sandbox key's events.
    await store.claim("square", "test", "MERCHANT_LIVE", "site-b", 0);
    expect(await (await webhook(sq(pay.body, pay.signature), b, "square")).json()).toEqual({ ok: true, forwarded: "site-b" });
    const live = squareEvent("MERCHANT_LIVE", "payment.updated", "sq-pay-2");
    expect(await (await webhook(sq(live.body, live.signature), b, "square")).json()).toEqual({ ok: true, forwarded: "site-a" });
  });
});

describe("a site registers an account in one mode", () => {
  const send = (method: "POST" | "DELETE", site: string, acct: string, key: string, mode: unknown) => {
    const body = JSON.stringify({ site, account: acct, mode });
    return post("https://broker.test/sites/square/account", body, { [SIGNATURE_HEADER]: signRequest(`square:account:${method}`, key, body, NOW) }, method);
  };

  it("keeps a sandbox registration apart from a production one, and refuses one with no valid mode", async () => {
    const { b, store } = testBroker();
    expect((await account(send("POST", "site-a", "M1", SITE_A.key, "live"), b, "square")).status).toBe(200);
    expect((await account(send("POST", "site-b", "M1", SITE_B.key, "test"), b, "square")).status).toBe(200);
    expect(await store.siteFor("square", "live", "M1")).toBe("site-a");
    expect(await store.siteFor("square", "test", "M1")).toBe("site-b");
    expect(await (await account(send("DELETE", "site-a", "M1", SITE_A.key, "test"), b, "square")).json()).toEqual({ ok: true, removed: false });
    expect(await store.siteFor("square", "live", "M1")).toBe("site-a");
    for (const mode of [undefined, "sandbox", "LIVE", true]) {
      expect(await (await account(send("POST", "site-a", "M7", SITE_A.key, mode), b, "square")).json()).toEqual({ ok: false, error: "mode" });
    }
  });
});

describe("a revoke is applied once, and never to a newer registration", () => {
  it("a replayed Square revoke (its signature never expires) does not remove the merchant's new registration", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("square", "live", "M_RE", "site-a", NOW / 1000 - 3600);
    const revoke = squareEvent("M_RE", "oauth.authorization.revoked", "evt-replay");
    expect(await (await webhook(sq(revoke.body, revoke.signature), b, "square")).json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(await store.siteFor("square", "live", "M_RE")).toBeNull();

    // The merchant reconnects a day later; then the captured revoke is posted again.
    b.now = () => NOW + 86_400_000;
    await store.claim("square", "live", "M_RE", "site-a", NOW / 1000 + 86_400);
    expect(await (await webhook(sq(revoke.body, revoke.signature), b, "square")).json()).toEqual({ ok: true, ignored: "revoke already applied" });
    expect(await store.siteFor("square", "live", "M_RE")).toBe("site-a");
    const pay = squareEvent("M_RE", "payment.updated", "evt-pay", new Date(NOW + 86_400_000).toISOString());
    expect(await (await webhook(sq(pay.body, pay.signature), b, "square")).json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(sent).toHaveLength(2); // the first revoke and the payment; the replay reached no site
  });

  it("a revoke older than the registration is neither forwarded nor applied, even when its id was never seen", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("square", "live", "M2", "site-a", NOW / 1000 + 60); // registered a minute after the revoke was made
    const revoke = squareEvent("M2", "oauth.authorization.revoked", "evt-old");
    expect(await (await webhook(sq(revoke.body, revoke.signature), b, "square")).json()).toEqual({ ok: true, ignored: "revoke older than the registration" });
    expect(await store.siteFor("square", "live", "M2")).toBe("site-a");
    expect(sent).toHaveLength(0);
  });

  it("a revoke never applied (the site was down) cannot release the merchant's later re-authorisation on the same site", async () => {
    const { b, store, sent } = testBroker({ fetch: (async () => new Response("", { status: 500 })) as unknown as typeof fetch });
    const register = () => {
      const body = JSON.stringify({ site: "site-a", account: "M_SAME", mode: "live" });
      return account(post("https://broker.test/sites/square/account", body, { [SIGNATURE_HEADER]: signRequest("square:account:POST", SITE_A.key, body, b.now!()) }), b, "square");
    };
    b.now = () => NOW - 3600_000;
    expect((await register()).status).toBe(200); // registered an hour before the revoke
    const revoke = squareEvent("M_SAME", "oauth.authorization.revoked", "evt-unapplied");
    b.now = () => NOW;
    expect((await webhook(sq(revoke.body, revoke.signature), b, "square")).status).toBe(502); // site down: not applied
    // The merchant authorises again on the same site a day later; the same site registers it again.
    b.now = () => NOW + 86_400_000;
    expect((await register()).status).toBe(200);
    b.fetch = (async (url: string) => { sent.push({ url, init: {} }); return new Response("{}", { status: 200 }); }) as typeof fetch;
    expect(await (await webhook(sq(revoke.body, revoke.signature), b, "square")).json()).toEqual({ ok: true, ignored: "revoke older than the registration" });
    expect(await store.siteFor("square", "live", "M_SAME")).toBe("site-a");
    expect(sent).toHaveLength(0);
  });

  it("a Stripe deauthorize replayed within its 5 minutes does not remove a registration made after it", async () => {
    const { b, store } = testBroker();
    await store.claim("stripe", "test", "acct_1", "site-a", NOW / 1000 - 600);
    const e = stripeEvent("acct_1", "account.application.deauthorized", "evt_deauth", 10);
    expect((await webhook(st(e.body, e.signature), b, "stripe")).status).toBe(200);
    expect(await store.siteFor("stripe", "test", "acct_1")).toBeNull();
    await store.claim("stripe", "test", "acct_1", "site-a", NOW / 1000);
    b.now = () => NOW + 240_000;
    b.providers.set("stripe", stripe({ liveSecrets: [], testSecrets: [STRIPE_SECRET], now: () => NOW + 240_000 }));
    expect(await (await webhook(st(e.body, e.signature), b, "stripe")).json()).toEqual({ ok: true, ignored: "revoke already applied" });
    expect(await store.siteFor("stripe", "test", "acct_1")).toBe("site-a");
  });

  it("answers 503 when it cannot tell whether a revoke was applied, or cannot remember it, so the provider retries", async () => {
    for (const broken of ["revokeApplied", "markRevokeApplied"] as const) {
      const { b, store } = testBroker();
      await store.claim("square", "live", "M3", "site-a", 0);
      b.store = { ...b.store, [broken]: () => Promise.reject(new Error("down")) };
      const revoke = squareEvent("M3", "oauth.authorization.revoked", "evt-3");
      expect((await webhook(sq(revoke.body, revoke.signature), b, "square")).status).toBe(503);
    }
  });
});
