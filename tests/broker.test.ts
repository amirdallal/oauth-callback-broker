import { describe, expect, it } from "vitest";
import { account, callback, webhook } from "@/lib/core/broker";
import { SIGNATURE_HEADER, signRequest, signState, verifyRequest } from "@/lib/core/protocol";
import { SQUARE_SIGNATURE_HEADER } from "@/lib/providers/square";
import { DEMO_SECRET, SITE_A, NOW, SITE_B, post, squareEvent, testBroker } from "./helpers";

const cb = (q: Record<string, string>, provider = "square") => new Request(`https://broker.test/${provider}/callback?${new URLSearchParams(q)}`);

describe("GET /square/callback", () => {
  it("sends the browser on to the site named in a valid state, with code and state untouched", async () => {
    const { b } = testBroker();
    const state = signState("square", "site-a", SITE_A.key, 600, NOW);
    const res = await callback(cb({ code: "sq-code+/=", state }), b, "square");
    expect(res.status).toBe(302);
    const to = new URL(res.headers.get("location")!);
    expect(to.origin + to.pathname).toBe("https://site-a.test/api/square/callback");
    expect(to.searchParams.get("code")).toBe("sq-code+/=");
    expect(to.searchParams.get("state")).toBe(state);
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
  });

  it("passes Square's refusal on too (the merchant pressed Deny)", async () => {
    const { b } = testBroker();
    const res = await callback(cb({ error: "access_denied", error_description: "user denied", state: signState("square", "site-b", SITE_B.key, 600, NOW) }), b, "square");
    const to = new URL(res.headers.get("location")!);
    expect(to.origin).toBe("https://site-b.test");
    expect(to.searchParams.get("error")).toBe("access_denied");
    expect(to.searchParams.has("code")).toBe(false);
  });

  it("shows a plain error page and redirects nowhere for a bad, forged, expired, unknown-site or other-provider state", async () => {
    const { b, lines } = testBroker();
    const cases: Record<string, string>[] = [
      {},
      { code: "c", state: "nonsense" },
      { code: "c", state: signState("square", "site-a", SITE_B.key, 600, NOW) }, // signed with another site's key
      { code: "c", state: signState("square", "site-a", SITE_A.key, 600, NOW - 601_000) }, // expired
      { code: "c", state: signState("square", "nobody", SITE_A.key, 600, NOW) }, // not a registered site
      { code: "c", state: signState("demo", "site-a", SITE_A.key, 600, NOW) }, // made for another provider
    ];
    for (const q of cases) {
      const res = await callback(cb(q), b, "square");
      expect(res.status).toBe(400);
      expect(res.headers.get("location")).toBeNull();
      expect(res.headers.get("content-type")).toContain("text/html");
      expect(await res.text()).toContain("press Connect again");
    }
    expect(lines).toHaveLength(cases.length);
    expect(lines.join("\n")).not.toContain(SITE_A.key);
  });
});

describe("POST /square/webhook", () => {
  const hook = (body: string, sig: string | null) => post("https://broker.test/square/webhook", body, sig ? { [SQUARE_SIGNATURE_HEADER]: sig } : {});

  it("forwards the raw body, re-signed with that site's key, to the one site registered for the merchant", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("square", "live", "M1", "site-a", 0);
    const e = squareEvent("M1");
    const res = await webhook(hook(e.body, e.signature), b, "square");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(sent).toHaveLength(1);
    expect(sent[0].url).toBe("https://site-a.test/api/square/webhook");
    expect(sent[0].init.body).toBe(e.body);
    expect(sent[0].init.redirect).toBe("manual");
    const sig = (sent[0].init.headers as Record<string, string>)[SIGNATURE_HEADER];
    expect(verifyRequest("square:webhook:live", SITE_A.key, e.body, sig, NOW)).toBe(true);
    expect(verifyRequest("square:webhook:test", SITE_A.key, e.body, sig, NOW)).toBe(false); // the mode is signed too
    expect(verifyRequest("square:webhook:live", SITE_B.key, e.body, sig, NOW)).toBe(false);
    expect(verifyRequest("demo:webhook:live", SITE_A.key, e.body, sig, NOW)).toBe(false);
  });

  it("refuses a forged or unsigned event and forwards nothing", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("square", "live", "M1", "site-a", 0);
    const e = squareEvent("M1");
    expect((await webhook(hook(e.body, "forged"), b, "square")).status).toBe(401);
    expect((await webhook(hook(e.body, null), b, "square")).status).toBe(401);
    expect((await webhook(hook(e.body.replace("catalog", "inventory"), e.signature), b, "square")).status).toBe(401);
    expect(sent).toHaveLength(0);
  });

  it("drops and logs an event for a merchant no site registered: never fanned out", async () => {
    const { b, store, sent, lines } = testBroker();
    await store.claim("square", "live", "M1", "site-a", 0);
    const e = squareEvent("M9");
    const res = await webhook(hook(e.body, e.signature), b, "square");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, dropped: true });
    expect(sent).toHaveLength(0);
    expect(lines.join("\n")).toContain("square webhook evt-M9 (catalog.version.updated) dropped: no live site for account M9");
  });

  it("drops an event whose site was registered but is no longer configured", async () => {
    const { b, store, sent } = testBroker();
    await store.claim("square", "live", "M1", "gone", 0);
    const e = squareEvent("M1");
    expect(await (await webhook(hook(e.body, e.signature), b, "square")).json()).toEqual({ ok: true, dropped: true });
    expect(sent).toHaveLength(0);
  });

  it("answers Square with an error when the site does not take it, so Square delivers it again, and logs it", async () => {
    for (const fail of [() => new Response("", { status: 500 }), () => new Response("", { status: 308, headers: { location: "https://elsewhere.test" } }), () => { throw new Error("offline"); }]) {
      const { b, store, lines } = testBroker({ fetch: (async () => fail()) as unknown as typeof fetch });
      await store.claim("square", "live", "M1", "site-a", 0);
      const e = squareEvent("M1");
      expect((await webhook(hook(e.body, e.signature), b, "square")).status).toBe(502);
      expect(lines.at(-1)).toMatch(/evt-M1 \(catalog.version.updated\) to site-a failed .*the provider will retry/);
    }
  });

  it("answers 503 (Square retries) when the account map cannot be read", async () => {
    const { b } = testBroker();
    b.store = { ...b.store, holder: () => Promise.reject(new Error("down")) };
    const e = squareEvent("M1");
    expect((await webhook(hook(e.body, e.signature), b, "square")).status).toBe(503);
  });

  it("forgets the merchant once its revoke has reached the site", async () => {
    const { b, store } = testBroker();
    await store.claim("square", "live", "M1", "site-a", 0);
    const e = squareEvent("M1", "oauth.authorization.revoked");
    expect((await webhook(hook(e.body, e.signature), b, "square")).status).toBe(200);
    expect(await store.siteFor("square", "live", "M1")).toBeNull();
  });

  it("is off until its URL and key are set", async () => {
    const { square } = await import("@/lib/providers/square");
    const { b } = testBroker();
    b.providers.set("square", square({ webhookUrl: null, liveKeys: ["k"], sandboxKeys: [] }));
    const e = squareEvent("M1");
    expect((await webhook(hook(e.body, e.signature), b, "square")).status).toBe(503);
  });
});

describe("POST and DELETE /sites/square/account", () => {
  const send = (method: "POST" | "DELETE", body: string, key: string, at = NOW, as: string = `square:account:${method}`) =>
    post("https://broker.test/sites/square/account", body, { [SIGNATURE_HEADER]: signRequest(as as "square:webhook", key, body, at) }, method);
  const reg = (site: string, m: string, mode: unknown = "live") => JSON.stringify({ site, account: m, mode });

  it("registers a merchant for the site that signed, and removes it again", async () => {
    const { b, store } = testBroker();
    expect((await account(send("POST", reg("site-a", "M1"), SITE_A.key), b, "square")).status).toBe(200);
    expect(await store.siteFor("square", "live", "M1")).toBe("site-a");
    expect(store.map.get("broker:square:live:account:M1")).toEqual({ site: "site-a", at: NOW / 1000 });
    expect((await account(send("POST", reg("site-a", "M1"), SITE_A.key), b, "square")).status).toBe(200); // again: fine
    expect(await (await account(send("DELETE", reg("site-a", "M1"), SITE_A.key), b, "square")).json()).toEqual({ ok: true, removed: true });
    expect(await store.siteFor("square", "live", "M1")).toBeNull();
  });

  it("refuses a request signed with another site's key, an old one, one for the other method or for another provider", async () => {
    const { b, store } = testBroker();
    expect((await account(send("POST", reg("site-a", "M1"), SITE_B.key), b, "square")).status).toBe(401);
    expect((await account(send("POST", reg("site-a", "M1"), SITE_A.key, NOW - 600_000), b, "square")).status).toBe(401);
    expect((await account(send("POST", reg("nobody", "M1"), SITE_A.key), b, "square")).status).toBe(401);
    expect((await account(send("POST", reg("site-a", "M1"), SITE_A.key, NOW, "demo:account:POST"), b, "square")).status).toBe(401);
    await store.claim("square", "live", "M1", "site-a", 0);
    expect((await account(send("DELETE", reg("site-a", "M1"), SITE_A.key, NOW, "square:account:POST"), b, "square")).status).toBe(401);
    expect(await store.siteFor("square", "live", "M1")).toBe("site-a");
  });

  it("gives a merchant to one site: a second site gets 409, and cannot remove it", async () => {
    const { b, store } = testBroker();
    await account(send("POST", reg("site-a", "M1"), SITE_A.key), b, "square");
    expect((await account(send("POST", reg("site-b", "M1"), SITE_B.key), b, "square")).status).toBe(409);
    expect(await (await account(send("DELETE", reg("site-b", "M1"), SITE_B.key), b, "square")).json()).toEqual({ ok: true, removed: false });
    expect(await store.siteFor("square", "live", "M1")).toBe("site-a");
  });

  it("refuses a malformed account id and any other method", async () => {
    const { b } = testBroker();
    expect((await account(send("POST", reg("site-a", "M1:*"), SITE_A.key), b, "square")).status).toBe(400);
    expect((await account(new Request("https://broker.test/sites/square/account"), b, "square")).status).toBe(405);
    for (const body of ["null", "1", '"x"', "not json"]) {
      expect((await account(post("https://broker.test/sites/square/account", body), b, "square")).status).toBe(400);
    }
  });
});

describe("the core with any provider", () => {
  it("answers 404 for a provider it does not have, on every route", async () => {
    const { b } = testBroker();
    expect((await callback(cb({ state: signState("google", "site-a", SITE_A.key, 600, NOW) }, "google"), b, "google")).status).toBe(404);
    expect((await webhook(post("https://broker.test/google/webhook", "{}"), b, "google")).status).toBe(404);
    expect((await account(post("https://broker.test/sites/google/account", "{}"), b, "google")).status).toBe(404);
  });

  it("runs a second provider module through the same core, with its own paths, signature and account namespace", async () => {
    const { b, store, sent } = testBroker();
    const state = signState("demo", "site-b", SITE_B.key, 600, NOW);
    const to = new URL((await callback(cb({ code: "d1", state, error: "dropped-param" }, "demo"), b, "demo")).headers.get("location")!);
    expect(to.origin + to.pathname).toBe("https://site-b.test/api/demo/return");
    expect([...to.searchParams.keys()].sort()).toEqual(["code", "state"]); // only the module's own parameters

    // The same account id under two providers belongs to different sites, independently.
    await store.claim("square", "live", "acct_1", "site-a", 0);
    const body = JSON.stringify({ site: "site-b", account: "acct_1", mode: "live" });
    expect((await account(post("https://broker.test/sites/demo/account", body, { [SIGNATURE_HEADER]: signRequest("demo:account:POST", SITE_B.key, body, NOW) }), b, "demo")).status).toBe(200);
    expect(await store.siteFor("demo", "live", "acct_1")).toBe("site-b");
    expect(await store.siteFor("square", "live", "acct_1")).toBe("site-a");

    const event = JSON.stringify({ id: "d-evt", kind: "charge", account: "acct_1" });
    const res = await webhook(post("https://broker.test/demo/webhook", event, { "x-demo-signature": signRequest("demo:webhook", DEMO_SECRET, event, NOW) }), b, "demo");
    expect(await res.json()).toEqual({ ok: true, forwarded: "site-b" });
    expect(sent[0].url).toBe("https://site-b.test/api/demo/events");
    expect(verifyRequest("demo:webhook:live", SITE_B.key, event, (sent[0].init.headers as Record<string, string>)[SIGNATURE_HEADER], NOW)).toBe(true);
  });
});
