import { describe, expect, it } from "vitest";
import { keyName, registry } from "@/lib/core/sites";
import { broker, brokerUrl, startupProblems } from "@/lib/env";

const KEY = "k".repeat(32);

describe("the site registry from env", () => {
  it("reads id=origin pairs with one key per site", () => {
    const r = registry({ BROKER_SITES: "site-a=https://site-a.example/, my-shop=https://shop.example", BROKER_SITE_KEY_SITE_A: KEY, BROKER_SITE_KEY_MY_SHOP: KEY + "2" });
    expect([...r.sites.values()]).toEqual([
      { id: "site-a", origin: "https://site-a.example", key: KEY },
      { id: "my-shop", origin: "https://shop.example", key: KEY + "2" },
    ]);
    expect(r.problems).toEqual([]);
    expect(keyName("my-shop")).toBe("BROKER_SITE_KEY_MY_SHOP");
  });

  it("leaves out a site with no key, a short key, plain http, a path, a bad id or a repeat, and says which by id", () => {
    const r = registry({
      BROKER_SITES: "a=https://a.example,b=https://b.example,c=http://c.example,d=https://d.example/shop,Bad_Id=https://e.example,a=https://a2.example,local=http://localhost:3000",
      BROKER_SITE_KEY_B: "short", BROKER_SITE_KEY_A: KEY, BROKER_SITE_KEY_C: KEY, BROKER_SITE_KEY_D: KEY, BROKER_SITE_KEY_LOCAL: KEY,
    });
    expect([...r.sites.keys()]).toEqual(["a", "local"]);
    expect(r.problems).toHaveLength(5);
    expect(r.problems.join("\n")).not.toContain(KEY);
  });

  it("refuses a key with spaces or a line break at either end, rather than trimming it, and says so by id", () => {
    for (const padded of [`${KEY}\n`, ` ${KEY}`, `${KEY}\r\n`]) {
      const r = registry({ BROKER_SITES: "site-a=https://site-a.example", BROKER_SITE_KEY_SITE_A: padded });
      expect(r.sites.size).toBe(0);
      expect(r.problems).toEqual(["site-a: BROKER_SITE_KEY_SITE_A has spaces or a line break at either end"]);
    }
    // A short key padded to 32 with spaces is still short.
    expect(registry({ BROKER_SITES: "a=https://a.example", BROKER_SITE_KEY_A: `  ${"k".repeat(30)}  ` }).problems).toEqual(["a: BROKER_SITE_KEY_A missing or shorter than 32 characters"]);
  });
});

describe("the deployed broker from env", () => {
  const env = { BROKER_URL: "https://broker.example.com/", BROKER_SITES: "site-a=https://site-a.example", BROKER_SITE_KEY_SITE_A: KEY, SQUARE_WEBHOOK_SIGNATURE_KEY: "sig", SQUARE_APPLICATION_SECRET: "never-read", STRIPE_SECRET_KEY: "never-read-either", STRIPE_CLIENT_SECRET: "never-read-either" };

  it("serves the Square module with its webhook URL built from BROKER_URL", async () => {
    const b = broker(env);
    expect([...b.providers.keys()]).toEqual(["square", "stripe"]);
    const { squareSignature } = await import("@/lib/providers/square");
    const body = '{"merchant_id":"M1"}';
    const req = new Request("https://whatever/", { method: "POST", headers: { "x-square-hmacsha256-signature": squareSignature("sig", "https://broker.example.com/square/webhook", body) } });
    expect(b.providers.get("square")!.verifyWebhook(req, body)).toBe("live");
    const sandbox = broker({ ...env, SQUARE_SANDBOX_WEBHOOK_SIGNATURE_KEY: "sandbox-sig" }).providers.get("square")!;
    const sreq = new Request("https://whatever/", { method: "POST", headers: { "x-square-hmacsha256-signature": squareSignature("sandbox-sig", "https://broker.example.com/square/webhook", body) } });
    expect(sandbox.verifyWebhook(sreq, body)).toBe("test");
  });

  it("has no app secret anywhere in it", () => {
    const b = broker(env);
    expect(JSON.stringify({ ...b, sites: [...b.sites.values()], providers: [...b.providers.keys()] })).not.toContain("never-read");
  });

  it("leaves Stripe's webhook off (503) until its signing secret is set, and reads the live and test secrets", async () => {
    const { stripeSignature } = await import("@/lib/providers/stripe");
    const live = '{"object":"event","livemode":true}';
    const test = '{"object":"event","livemode":false}';
    const t = Math.floor(Date.now() / 1000);
    const req = (secret: string, body: string) => new Request("https://whatever/", { method: "POST", headers: { "stripe-signature": `t=${t},v1=${stripeSignature(secret, t, body)}` } });
    expect(broker(env).providers.get("stripe")!.verifyWebhook(req("x", live), live)).toBeNull();
    const withStripe = broker({ ...env, STRIPE_WEBHOOK_SECRET: "live-endpoint", STRIPE_TEST_WEBHOOK_SECRET: "test-endpoint" }).providers.get("stripe")!;
    expect(withStripe.verifyWebhook(req("live-endpoint", live), live)).toBe("live");
    expect(withStripe.verifyWebhook(req("test-endpoint", test), test)).toBe("test");
    expect(withStripe.verifyWebhook(req("test-endpoint", live), live)).toBe(false);
    expect(withStripe.verifyWebhook(req("other", live), live)).toBe(false);
    expect(withStripe.verifyWebhook(req("live-endpoint", test), test)).toBe("ignore");
  });

  it("takes BROKER_URL only as a bare origin", () => {
    expect(brokerUrl({ BROKER_URL: "https://broker.example.com" })).toBe("https://broker.example.com");
    expect(brokerUrl({ BROKER_URL: "https://broker.example.com/square" })).toBeNull();
    expect(brokerUrl({ BROKER_URL: "broker.example.com" })).toBeNull();
    expect(brokerUrl({})).toBeNull();
  });

  it("warns at start-up, by name only, that a missing BROKER_URL turns off Square's webhooks (Stripe's do not need it)", () => {
    const { BROKER_URL: _, ...noUrl } = env;
    const lines = startupProblems({ ...noUrl, KV_REST_API_URL: "https://redis.invalid", KV_REST_API_TOKEN: "t", STRIPE_WEBHOOK_SECRET: "live-endpoint" });
    expect(lines).toEqual(["BROKER_URL not set (an origin like https://broker.example.com): Square webhooks are off, because Square signs the webhook URL"]);
    expect(broker({ ...noUrl, STRIPE_WEBHOOK_SECRET: "live-endpoint" }).providers.get("square")!.verifyWebhook(new Request("https://x/"), "{}")).toBeNull();
    expect(startupProblems(env)).toEqual(["no complete Redis pair (KV_REST_API_URL + KV_REST_API_TOKEN, or UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN)"]);
  });
});
