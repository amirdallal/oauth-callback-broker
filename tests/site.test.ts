import { describe, expect, it } from "vitest";
import { webhook } from "@/lib/core/broker";
import { SIGNATURE_HEADER, signRequest } from "@/lib/core/protocol";
import { STRIPE_SIGNATURE_HEADER } from "@/lib/providers/stripe";
import { handle, site } from "@/examples/site/site";
import { NOW, SITE_A, stripeEvent } from "./helpers";
import { BROKER, world } from "./world";

/* The example site (examples/site/site.ts) as a site author copies it: events are handled at least once and marked
   done only after the handler succeeds, an account can be replaced, and only its own account's events are handled. */

const deliver = (w: ReturnType<typeof world>, e: { body: string; signature: string }) =>
  webhook(new Request(`${BROKER}/stripe/webhook`, { method: "POST", body: e.body, headers: { [STRIPE_SIGNATURE_HEADER]: e.signature } }), w.b, "stripe");

describe("the example site handles each event until it succeeds once", () => {
  it("a handler that fails is not marked done: the provider is told to retry, and the retry is handled", async () => {
    let calls = 0;
    const w = world({ onEvent: () => { calls++; if (calls === 1) throw new Error("database down"); } });
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_f");
    expect((await deliver(w, e)).status).toBe(502); // the site answered 500, so the broker tells Stripe to retry
    expect(w.events).toEqual([]);
    expect(await (await deliver(w, e)).json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(w.events).toEqual([{ site: "site-a", id: "evt_f" }]);
    expect(calls).toBe(2);
  });

  it("awaits an async handler before answering, and asks for a retry of a delivery that arrives meanwhile", async () => {
    let finish!: () => void;
    const w = world({ onEvent: () => new Promise<void>((ok) => { finish = ok; }) });
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const e = stripeEvent("acct_1", "charge.succeeded", "evt_slow");
    const first = deliver(w, e);
    await new Promise((r) => setTimeout(r, 0));
    let answered = false;
    void first.then(() => { answered = true; });
    await new Promise((r) => setTimeout(r, 0));
    expect(answered).toBe(false); // still waiting on the handler
    expect((await deliver(w, e)).status).toBe(502); // the site said 503: being handled
    finish();
    expect(await (await first).json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(w.events).toEqual([{ site: "site-a", id: "evt_slow" }]);
  });
});

describe("the example site replaces an account", () => {
  it("releases the previous account at the broker, so another site can connect it", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const { atSite } = await w.connectFlow("site-a", "stripe", { code: "good-acct_2" });
    expect(atSite!.status).toBe(200);
    expect(await w.store.siteFor("stripe", "test", "acct_1")).toBeNull();
    expect(await w.store.siteFor("stripe", "test", "acct_2")).toBe("site-a");
    expect((await w.connectFlow("site-b", "stripe", { code: "good-acct_1" })).atSite!.status).toBe(200);
    expect(await w.store.siteFor("stripe", "test", "acct_1")).toBe("site-b");
  });

  it("keeps using the previous account when the broker cannot release it, so pressing Connect again retries", async () => {
    const w = world();
    await w.connectFlow("site-a", "stripe", { code: "good-acct_1" });
    const release = w.store.release;
    w.store.release = () => Promise.reject(new Error("down"));
    const { atSite } = await w.connectFlow("site-a", "stripe", { code: "good-acct_2" });
    expect(atSite!.status).toBe(502);
    expect(w.sites["site-a"].accounts.get("stripe")).toBe("acct_1");
    w.store.release = release;
    expect((await w.connectFlow("site-a", "stripe", { code: "good-acct_2" })).atSite!.status).toBe(200);
    expect(w.sites["site-a"].accounts.get("stripe")).toBe("acct_2");
    expect(await w.store.siteFor("stripe", "test", "acct_1")).toBeNull();
  });
});

describe("the example site handles only its own account's events", () => {
  const sendTo = (s: ReturnType<typeof site>, event: object, mode: "live" | "test" = "live") => {
    const body = JSON.stringify(event);
    return handle(s, new Request(`${SITE_A.origin}/api/stripe/webhook`, { method: "POST", body, headers: { [SIGNATURE_HEADER]: signRequest(`stripe:webhook:${mode}`, SITE_A.key, body, NOW) } }));
  };

  it("ignores a forward of the other mode: a live site never handles an event a test key signed", async () => {
    // E.g. the site connected acct_1 in test mode, then switched BROKER_MODE to live and connected the same id:
    // its stale test registration still routes test-mode events here, and the forward says so.
    const handled: unknown[] = [];
    const s = site({ BROKER_URL: BROKER, BROKER_SITE_ID: "site-a", BROKER_KEY: SITE_A.key }, { now: () => NOW, onEvent: (_p, e) => { handled.push(e); } });
    s.accounts.set("stripe", "acct_1");
    const res = await sendTo(s, { id: "evt_t", account: "acct_1", livemode: false }, "test");
    expect([res.status, await res.text()]).toEqual([200, "a test-mode event: ignored"]);
    expect(handled).toEqual([]);
    expect(await (await sendTo(s, { id: "evt_l", account: "acct_1", livemode: true }, "live")).text()).toBe("ok");
    expect(handled).toHaveLength(1);
  });

  it("ignores an event that names no account, or not as a string, whether or not it holds one", async () => {
    const handled: unknown[] = [];
    const s = site({ BROKER_URL: BROKER, BROKER_SITE_ID: "site-a", BROKER_KEY: SITE_A.key }, { now: () => NOW, onEvent: (_p, e) => { handled.push(e); } });
    for (const event of [{ id: "evt_none", type: "payment_intent.succeeded" }, { id: "evt_null", account: null }]) {
      expect(await (await sendTo(s, event)).text()).toBe("not this site's account: ignored");
    }
    s.accounts.set("stripe", "acct_1");
    for (const event of [{ id: "evt_none2" }, { id: "evt_arr", account: ["acct_1"] }, { id: "evt_other", account: "acct_2" }]) {
      expect(await (await sendTo(s, event)).text()).toBe("not this site's account: ignored");
    }
    expect(await (await sendTo(s, { id: "evt_mine", account: "acct_1" })).text()).toBe("ok");
    expect(handled).toEqual([{ id: "evt_mine", account: "acct_1" }]);
  });
});

describe("the example site's BROKER_KEY", () => {
  it("works with a pasted key that ends in a line break, as the broker's key without it", async () => {
    const w = world({ keys: { "site-a": `${SITE_A.key}\n` } });
    expect((await w.connectFlow("site-a", "stripe", { code: "good-acct_1" })).atSite!.status).toBe(200);
    expect(await (await deliver(w, stripeEvent("acct_1", "charge.succeeded", "evt_k"))).json()).toEqual({ ok: true, forwarded: "site-a" });
    expect(w.events).toEqual([{ site: "site-a", id: "evt_k" }]);
  });
});
