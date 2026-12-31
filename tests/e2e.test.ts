import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { callback, webhook } from "@/lib/core/broker";
import { SIGNATURE_HEADER } from "@/lib/core/protocol";
import { STRIPE_SIGNATURE_HEADER } from "@/lib/providers/stripe";
import { SQUARE_SIGNATURE_HEADER, squareSignature } from "@/lib/providers/square";
import { handle, site } from "@/examples/site/site";
import { HOOK_KEY, HOOK_URL, NOW, SITE_A, SITE_B, stripeEvent } from "./helpers";
import { BROKER, world } from "./world";

/* The broker and the example site (examples/site/) end to end, in one process (tests/world.ts). */

const stripeHook = (body: string, signature: string) =>
  new Request(`${BROKER}/stripe/webhook`, { method: "POST", body, headers: { [STRIPE_SIGNATURE_HEADER]: signature } });

describe("a site connects Stripe through the broker, then receives its events", () => {
  it("connects: the site's state passes the broker, the site swaps the code itself and registers the account", async () => {
    const w = world();
    const { authorize, atBroker, atSite } = await w.connectFlow("site-a", "stripe", { code: "good-acct_1", scope: "read_write" });
    expect(authorize.origin + authorize.pathname).toBe("https://connect.stripe.com/oauth/authorize");
    expect(authorize.searchParams.get("redirect_uri")).toBe(`${BROKER}/stripe/callback`);
    expect(atBroker.status).toBe(302);
    expect(atSite!.status).toBe(200);
    expect(await atSite!.text()).toBe("Connected stripe account acct_1.");
    expect(await w.store.siteFor("stripe", "test", "acct_1")).toBe("site-a");
    // The code went from the site to the provider; the broker never made a provider call.
    expect(w.swaps).toHaveLength(1);
    expect(w.swaps[0].url).toBe("https://connect.stripe.com/oauth/token");
  });

  it("delivers at least once: when Stripe delivers an event again the broker forwards it again, and the site handles it once", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_1");
    expect(await (await webhook(stripeHook(e.body, e.signature), w.b, "stripe")).json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(await (await webhook(stripeHook(e.body, e.signature), w.b, "stripe")).json()).toEqual({ ok: true, forwarded: "site-a" }); // a retry within 5 minutes
    expect(w.forwards).toHaveLength(2); // two HTTP forwards
    expect(w.events).toEqual([{ site: "site-a", id: "evt_1" }]); // one completed handling
  });

  it("refuses a captured Stripe delivery after 5 minutes", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_2");
    expect((await webhook(stripeHook(e.body, e.signature), w.b, "stripe")).status).toBe(200);
    w.clock.now = NOW + 301_000;
    expect((await webhook(stripeHook(e.body, e.signature), w.b, "stripe")).status).toBe(401);
    expect(w.events.map((x) => x.id)).toEqual(["evt_2"]);
  });

  it("refuses a captured forward replayed at the site with a changed body, while it is still fresh", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_2");
    // Capture what the broker sends the site, as an attacker on the path would.
    const captured: { url: string; init: RequestInit }[] = [];
    const real = w.b.fetch!;
    w.b.fetch = (async (url: string, init: RequestInit) => { captured.push({ url, init }); return real(url, init); }) as typeof fetch;
    await webhook(stripeHook(e.body, e.signature), w.b, "stripe");
    const headers = captured[0].init.headers as Record<string, string>;
    // Same moment, so only the body can explain the refusal; the unchanged body is still accepted (already handled).
    const changed = await handle(w.sites["site-a"], new Request(captured[0].url, { method: "POST", body: e.body.replace("evt_2", "evt_3"), headers }));
    expect(changed.status).toBe(401);
    const same = await handle(w.sites["site-a"], new Request(captured[0].url, { method: "POST", body: e.body, headers }));
    expect(await same.text()).toBe("already handled");
    expect(w.events.map((x) => x.id)).toEqual(["evt_2"]);
  });

  it("refuses a captured forward replayed at the site, unchanged, more than 5 minutes later", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const captured: { url: string; init: RequestInit }[] = [];
    const real = w.b.fetch!;
    w.b.fetch = (async (url: string, init: RequestInit) => { captured.push({ url, init }); return real(url, init); }) as typeof fetch;
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_4");
    await webhook(stripeHook(e.body, e.signature), w.b, "stripe");
    w.sites["site-a"].seen.clear(); // so a 401 can only come from the expired signature
    w.clock.now = NOW + 301_000;
    expect((await handle(w.sites["site-a"], new Request(captured[0].url, captured[0].init))).status).toBe(401);
  });

  it("keeps an account on its first site: a second site connecting the same account is told so", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const { atSite } = await w.connectFlow("site-b", "stripe", { code: "good-acct_1" });
    expect(atSite!.status).toBe(409);
    expect(await w.store.siteFor("stripe", "test", "acct_1")).toBe("site-a");
  });

  it("forgets the account when Stripe says it disconnected", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const e = stripeEvent("acct_1", "account.application.deauthorized", "evt_d");
    await webhook(stripeHook(e.body, e.signature), w.b, "stripe");
    expect(w.events).toEqual([{ site: "site-a", id: "evt_d" }]);
    expect(await w.store.siteFor("stripe", "test", "acct_1")).toBeNull();
  });
});

describe("the broker is never an open redirect", () => {
  it("the broker sends nobody anywhere for a state the named site did not sign", async () => {
    const w = world();
    // A state for site-a's id, but signed with site-b's key: refused at the broker, no Location.
    const start = await handle(w.sites["site-b"], new Request(`${SITE_B.origin}/connect/stripe`));
    const forged = new URL(start.headers.get("location")!).searchParams.get("state")!;
    const [v, payload, sig] = forged.split(".");
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
    const retargeted = `${v}.${Buffer.from(JSON.stringify({ ...claims, site: "site-a" })).toString("base64url")}.${sig}`;
    const res = await callback(new Request(`${BROKER}/stripe/callback?code=x&state=${encodeURIComponent(retargeted)}`), w.b, "stripe");
    expect(res.status).toBe(400);
    expect(res.headers.get("location")).toBeNull();
  });

  it("the site, not the broker, refuses a browser that did not start the connection (no nonce cookie)", async () => {
    const w = world();
    // A real state for site-a: the broker checks only its signature and sends the browser on to site-a's callback.
    const a = await handle(w.sites["site-a"], new Request(`${SITE_A.origin}/connect/stripe`));
    const st = new URL(a.headers.get("location")!).searchParams.get("state")!;
    const at = await callback(new Request(`${BROKER}/stripe/callback?code=good-acct_7&state=${encodeURIComponent(st)}`), w.b, "stripe");
    expect(at.status).toBe(302);
    expect(new URL(at.headers.get("location")!).origin).toBe(SITE_A.origin);
    // The browser arriving there lacks the nonce cookie: the site refuses the code and swaps nothing.
    const atSite = await handle(w.sites["site-a"], new Request(at.headers.get("location")!));
    expect(atSite.status).toBe(400);
    expect(w.swaps).toHaveLength(0);
  });
});

describe("the example site's own guards", () => {
  it("lets only the owner connect, and refuses everyone when no authorize check is given", async () => {
    const w = world();
    expect((await handle(w.sites["site-a"], new Request(`${SITE_A.origin}/connect/stripe`, { headers: { "x-test-owner": "no" } }))).status).toBe(403);
    const bare = site({ BROKER_URL: BROKER, BROKER_SITE_ID: "site-a", BROKER_KEY: SITE_A.key });
    expect((await handle(bare, new Request(`${SITE_A.origin}/connect/stripe`))).status).toBe(403);
    expect((await handle(bare, new Request(`${SITE_A.origin}/api/stripe/callback?code=x&state=y`))).status).toBe(403);
  });

  it("refuses a planted nonce cookie: the state carries only a hash of the cookie's secret", async () => {
    const w = world();
    const start = await handle(w.sites["site-a"], new Request(`${SITE_A.origin}/connect/stripe`));
    const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
    const nonce = JSON.parse(Buffer.from(state.split(".")[1], "base64url").toString()).nonce;
    const at = await callback(new Request(`${BROKER}/stripe/callback?code=good-acct_evil&state=${encodeURIComponent(state)}`), w.b, "stripe");
    // An attacker who read the nonce from the state and planted it as the victim's cookie gets nowhere.
    const res = await handle(w.sites["site-a"], new Request(at.headers.get("location")!, { headers: { cookie: `__Host-broker_nonce_stripe=${nonce}` } }));
    expect(res.status).toBe(400);
    expect(w.swaps).toHaveLength(0);
  });

  it("ignores a forwarded event for an account it does not hold", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    await w.store.claim("stripe", "test", "acct_2", "site-a", 0); // registered by someone holding site-a's key, not by site-a
    const e = stripeEvent("acct_2", "charge.succeeded", "evt_squat");
    const res = await webhook(stripeHook(e.body, e.signature), w.b, "stripe");
    expect(res.status).toBe(200);
    expect(w.events).toEqual([]);
  });
});

describe("moving a site is one setting change", () => {
  it("after its origin changes in BROKER_SITES, its registered accounts' events go to the new origin", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const moved = { ...SITE_A, origin: "https://www.site-a-new.test" };
    w.b.sites.set("site-a", moved);
    w.origins["site-a"] = moved.origin;
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_m");
    const res = await webhook(stripeHook(e.body, e.signature), w.b, "stripe");
    expect(await res.json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(w.events).toEqual([{ site: "site-a", id: "evt_m" }]);
  });
});

describe("Square through the same broker and site", () => {
  it("connects with the broker's dashboard Redirect URL, then receives Square's events", async () => {
    const w = world();
    const { authorize, atSite } = await w.connectFlow("site-b", "square", { code: "good-MERCHANT1" });
    expect(authorize.searchParams.has("redirect_uri")).toBe(false); // Square uses the dashboard's one Redirect URL
    expect(await atSite!.text()).toBe("Connected square account MERCHANT1.");
    expect(JSON.parse(w.swaps[0].body).redirect_uri).toBe(`${BROKER}/square/callback`);
    const body = JSON.stringify({ merchant_id: "MERCHANT1", type: "catalog.version.updated", event_id: "sq-1" });
    const res = await webhook(new Request(HOOK_URL, { method: "POST", body, headers: { [SQUARE_SIGNATURE_HEADER]: squareSignature(HOOK_KEY, HOOK_URL, body) } }), w.b, "square");
    expect(await res.json()).toEqual({ ok: true, forwarded: "site-b" });
    expect(w.events).toEqual([{ site: "site-b", id: "sq-1" }]);
  });
});

describe("the example site's protocol.ts", () => {
  it("is lib/core/protocol.ts byte for byte, so a site can copy it as it is", () => {
    const here = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url));
    expect(here("examples/site/protocol.ts").equals(here("lib/core/protocol.ts"))).toBe(true);
  });

  it("uses the same signature header name as the broker", () => {
    expect(SIGNATURE_HEADER).toBe("x-broker-signature");
  });
});
