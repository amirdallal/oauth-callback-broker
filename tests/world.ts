import { account, type Broker, callback } from "@/lib/core/broker";
import { memoryStore } from "@/lib/core/store";
import { stripe } from "@/lib/providers/stripe";
import { square } from "@/lib/providers/square";
import { handle, site, type Site } from "@/examples/site/site";
import { HOOK_KEY, HOOK_URL, NOW, SITE_A, SITE_B, STRIPE_SECRET } from "./helpers";

/* The broker and the example site (examples/site/) run in one process: each one's outgoing fetch is the other's
   handler, and the provider's token endpoint is faked. Nothing here talks to a real provider. Everything runs in test
   mode: Stripe test-mode events, the Square sandbox key, and sites with BROKER_MODE=test. */

export const BROKER = "https://broker.example.com";

export function world(opts: { onEvent?: (siteId: string, e: { id?: string; event_id?: string }) => void | Promise<void>; keys?: Record<string, string> } = {}) {
  const store = memoryStore();
  const logs: string[] = [];
  const events: { site: string; id: string }[] = [];
  const sites: Record<string, Site> = {};
  const swaps: { url: string; body: string }[] = [];
  const forwards: string[] = [];

  // The provider's token endpoints: the code "good-<account>" swaps to that account.
  const provider = async (url: string, init: RequestInit) => {
    swaps.push({ url, body: String(init.body) });
    const code = url.includes("stripe") ? new URLSearchParams(String(init.body)).get("code") : JSON.parse(String(init.body)).code;
    const acct = /^good-(.+)$/.exec(code ?? "")?.[1];
    if (!acct) return new Response("{}", { status: 400 });
    return new Response(JSON.stringify(url.includes("stripe") ? { stripe_user_id: acct } : { merchant_id: acct }), { status: 200 });
  };

  const clock = { now: NOW };
  const origins: Record<string, string> = { "site-a": SITE_A.origin, "site-b": SITE_B.origin };
  const b: Broker = {
    sites: new Map([[SITE_A.id, SITE_A], [SITE_B.id, SITE_B]]),
    providers: new Map([
      ["stripe", stripe({ liveSecrets: [], testSecrets: [STRIPE_SECRET], now: () => clock.now })],
      ["square", square({ webhookUrl: HOOK_URL, liveKeys: [], sandboxKeys: [HOOK_KEY] })],
    ]),
    store,
    log: (l) => logs.push(l),
    now: () => clock.now,
    // The broker's forwards land on whichever example site owns that origin.
    fetch: (async (url: string, init: RequestInit) => {
      forwards.push(url);
      const target = Object.values(sites).find((s) => url.startsWith(origins[s.env.BROKER_SITE_ID]));
      if (!target) return new Response("", { status: 404 });
      return handle(target, new Request(url, init as RequestInit));
    }) as typeof fetch,
  };

  for (const keySite of [SITE_A, SITE_B]) {
    sites[keySite.id] = site(
      { BROKER_URL: BROKER, BROKER_SITE_ID: keySite.id, BROKER_KEY: opts.keys?.[keySite.id] ?? keySite.key, BROKER_MODE: "test", STRIPE_CLIENT_ID: "ca_test", STRIPE_SECRET_KEY: "platform-test-key", SQUARE_APPLICATION_ID: "sandbox-sq-app", SQUARE_APPLICATION_SECRET: "sq-test-secret" },
      {
        authorize: (req) => req.headers.get("x-test-owner") !== "no", // the owner, unless a test says otherwise
        now: () => clock.now,
        onEvent: async (_p, e) => {
          const ev = e as { id?: string; event_id?: string };
          await opts.onEvent?.(keySite.id, ev);
          events.push({ site: keySite.id, id: String(ev.id ?? ev.event_id) });
        },
        // The site's outgoing calls: its account registration reaches the broker, its code swap the fake provider.
        fetch: (async (url: string, init: RequestInit) => {
          if (url.startsWith(`${BROKER}/sites/`)) {
            const p = new URL(url).pathname.split("/")[2];
            return account(new Request(url, init as RequestInit), b, p);
          }
          return provider(url, init);
        }) as typeof fetch,
      },
    );
  }

  /* A browser: press Connect on `siteId`, let the provider answer with `answer`, follow the broker's redirect. */
  async function connectFlow(siteId: string, p: "stripe" | "square", answer: Record<string, string>) {
    const start = await handle(sites[siteId], new Request(`${origins[siteId]}/connect/${p}`));
    const authorize = new URL(start.headers.get("location")!);
    const cookie = start.headers.get("set-cookie")!.split(";")[0];
    const state = authorize.searchParams.get("state")!;
    const cb = new URL(`${BROKER}/${p}/callback`);
    for (const [k, v] of Object.entries({ ...answer, state })) cb.searchParams.set(k, v);
    const atBroker = await callback(new Request(cb), b, p);
    if (atBroker.status !== 302) return { authorize, atBroker, atSite: null };
    const atSite = await handle(sites[siteId], new Request(atBroker.headers.get("location")!, { headers: { cookie } }));
    return { authorize, atBroker, atSite };
  }

  return { b, store, logs, events, sites, swaps, forwards, clock, origins, connectFlow };
}
