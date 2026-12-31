import type { Broker, Provider } from "@/lib/core/broker";
import { verifyRequest } from "@/lib/core/protocol";
import type { Site } from "@/lib/core/sites";
import { memoryStore } from "@/lib/core/store";
import { square, squareSignature } from "@/lib/providers/square";
import { stripe, stripeSignature } from "@/lib/providers/stripe";

/* Test values only: made up here, never a real key. */
export const SITE_A: Site = { id: "site-a", origin: "https://site-a.test", key: "test-key-site-a-" + "0123456789abcdef0123456789" };
export const SITE_B: Site = { id: "site-b", origin: "https://site-b.test", key: "test-key-site-b-" + "0123456789abcdef012345678" };
export const HOOK_URL = "https://broker.test/square/webhook";
export const HOOK_KEY = "test".repeat(8); // a made-up Square subscription signature key
export const NOW = Date.parse("2026-10-22T12:00:00Z");

/* A made-up second provider, for tests only: proves the core takes a module without changing. Its webhooks are
   signed with a shared test secret in its own header, and its account is the event's `account` field. */
export const DEMO_SECRET = "test-demo-provider-secret";
export const demo: Provider = {
  id: "demo",
  sitePaths: { callback: "/api/demo/return", webhook: "/api/demo/events" },
  callbackParams: ["code"],
  accountPattern: /^acct_[a-z0-9]+$/,
  verifyWebhook: (req, body) => (verifyRequest("demo:webhook", DEMO_SECRET, body, req.headers.get("x-demo-signature"), NOW) ? "live" : false),
  readEvent: (body) => {
    const e = JSON.parse(body) as { id: string; kind: string; account?: string; at?: number };
    return { id: e.id, type: e.kind, account: e.account ?? null, revoked: e.kind === "deauthorized", created: e.at ?? null };
  },
};

export function testBroker(over: Partial<Broker> = {}) {
  const lines: string[] = [];
  const store = memoryStore();
  const sent: { url: string; init: RequestInit }[] = [];
  const b: Broker = {
    sites: new Map([[SITE_A.id, SITE_A], [SITE_B.id, SITE_B]]),
    providers: new Map([
      ["square", square({ webhookUrl: HOOK_URL, liveKeys: [HOOK_KEY], sandboxKeys: [] })],
      ["stripe", stripe({ liveSecrets: [], testSecrets: [STRIPE_SECRET], now: () => NOW })],
      ["demo", demo],
    ]),
    store,
    log: (l) => lines.push(l),
    now: () => NOW,
    fetch: (async (url: string, init: RequestInit) => { sent.push({ url, init }); return new Response("{}", { status: 200 }); }) as typeof fetch,
    ...over,
  };
  return { b, store, lines, sent };
}

/* A Square event signed with the production key (or `key`, e.g. a sandbox key), made `createdAt` (ISO, default NOW). */
export function squareEvent(merchant: string, type = "catalog.version.updated", id = `evt-${merchant}`, createdAt = new Date(NOW).toISOString(), key = HOOK_KEY) {
  const body = JSON.stringify({ merchant_id: merchant, type, event_id: id, created_at: createdAt, data: {} });
  return { body, signature: squareSignature(key, HOOK_URL, body) };
}

/* A made-up test-mode Stripe Connect endpoint signing secret (real ones start "whsec_"; the module treats it as
   opaque). Events made by stripeEvent() are test-mode (livemode false), as such a secret signs them. */
export const STRIPE_SECRET = "test".repeat(8);

/* A Connect event for `account` (null = the platform's own event), signed as Stripe signs it, `ageSeconds` old. With
   `secret` and `livemode` it is a live event signed with a live secret. */
export function stripeEvent(account: string | null, type = "charge.succeeded", id = `evt_${account ?? "platform"}`, ageSeconds = 0, secret = STRIPE_SECRET, livemode = false) {
  const body = JSON.stringify({ id, object: "event", type, ...(account ? { account } : {}), created: NOW / 1000 - ageSeconds, livemode, data: { object: { livemode } } });
  const t = Math.floor(NOW / 1000) - ageSeconds;
  return { body, signature: `t=${t},v1=${stripeSignature(secret, t, body)}` };
}

export const post =(url: string, body: string, headers: Record<string, string> = {}, method = "POST") =>
  new Request(url, { method, body, headers: { "content-type": "application/json", ...headers } });
