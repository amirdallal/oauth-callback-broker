import { isMode, type Mode, peekState, SIGNATURE_HEADER, signRequest, verifyRequest, verifyState } from "./protocol";
import type { Site } from "./sites";
import type { Holder, Store } from "./store";

/* The broker's core (docs/PROTOCOL.md): the same three jobs for every provider, as plain Request -> Response
   functions, so the routes in app/ are one line each and tests run them in-process. A provider module (lib/providers/)
   says only what differs: its own webhook signature, how to read an event's account, which callback parameters to
   pass on, and where on a site its callback and webhook live. The core holds no provider secret beyond a webhook
   signing key and no account token: it never calls a provider, it only checks signatures and passes things on. */

/* `created` is when the provider made the event, in unix seconds (null = not readable). */
export type ProviderEvent = { id: string; type: string; account: string | null; revoked: boolean; created: number | null };

export type Provider = {
  id: string; // the path prefix and signature namespace, e.g. "square"
  sitePaths: { callback: string; webhook: string }; // on each site, e.g. /api/square/callback
  callbackParams: string[]; // the OAuth answer's query parameters, passed on untouched
  accountPattern: RegExp; // what an account id looks like (Square: a merchant id)
  /* The provider's own webhook signature on the raw body: the mode of the key that signed it ("live", or "test" for
     a test-mode or sandbox key), false = not signed by any of them, null = this provider's webhooks are not set up,
     "ignore" = genuine but not to be routed (acknowledged and dropped without looking up any account). */
  verifyWebhook(req: Request, body: string): Mode | "ignore" | false | null;
  /* The event's id, type, account and whether it says the account revoked access; null = not an event. */
  readEvent(body: string): ProviderEvent | null;
};

export type Broker = {
  sites: Map<string, Site>;
  providers: Map<string, Provider>;
  store: Store;
  fetch?: typeof fetch;
  log?: (line: string) => void;
  now?: () => number;
};

export const FORWARD_TIMEOUT_MS = 7000; // Square waits 10 s for an answer; other providers are no stricter

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

const page = (status: number, text: string) =>
  new Response(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Connection</title><body style="font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem"><h1 style="font-size:1.25rem">Connection</h1><p>${text}</p></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" } },
  );

const say = (b: Broker, line: string) => (b.log ?? ((l: string) => console.log(l)))(`[broker] ${line}`);
const now = (b: Broker) => (b.now ?? Date.now)();
const unknown = () => json({ ok: false, error: "provider" }, 404);

/* GET /<provider>/callback - the provider's only OAuth redirect URL. The state must be signed by a registered site,
   for this provider, and not expired; then the browser goes on to that site's own callback with the provider's
   answer untouched. A code is useless here: swapping it needs the app secret, which only the sites hold. */
export async function callback(req: Request, b: Broker, providerId: string): Promise<Response> {
  const p = b.providers.get(providerId);
  if (!p) return unknown();
  const q = new URL(req.url).searchParams;
  const state = q.get("state") ?? "";
  const claims = peekState(state);
  const site = claims ? b.sites.get(claims.site) : undefined;
  const checked = site ? verifyState(state, site.key, p.id, now(b)) : "unknown site";
  if (!site || typeof checked === "string") {
    say(b, `${p.id} callback refused: ${claims ? checked : "no valid state"}`);
    return page(400, "This connection link is not valid or has expired, so nothing was connected. Go back to the website and press Connect again.");
  }
  const to = new URL(p.sitePaths.callback, site.origin);
  for (const k of ["state", ...p.callbackParams]) {
    const v = q.get(k);
    if (v !== null) to.searchParams.set(k, v);
  }
  return new Response(null, { status: 302, headers: { location: to.toString(), "cache-control": "no-store", "referrer-policy": "no-referrer" } });
}

/* POST /<provider>/webhook - the provider's only webhook URL. Its own signature first, which also says the mode (a
   live key, or a test-mode or sandbox key); then the event goes, re-signed, to the one site registered for its account
   in that mode, and nowhere else. An unknown account is dropped and logged. A site that does not take it gets a
   non-2xx back to the provider, so the provider delivers it again later: delivery is at least once, and sites ignore
   repeats by event id. A revoke is applied once: one already applied, or one older than the registration it would
   remove, is acknowledged and neither forwarded nor applied. A genuine event the provider module marks "ignore" (a
   Stripe test-mode event on the live endpoint) is acknowledged before any account is looked up. */
export async function webhook(req: Request, b: Broker, providerId: string): Promise<Response> {
  const p = b.providers.get(providerId);
  if (!p) return unknown();
  const body = await req.text();
  const mode = p.verifyWebhook(req, body);
  if (mode === null) return json({ ok: false, error: "setup" }, 503);
  if (!mode) {
    say(b, `${p.id} webhook refused: bad signature`);
    return json({ ok: false }, 401);
  }
  if (mode === "ignore") {
    say(b, `${p.id} webhook ignored: genuine but not routed in any mode (Stripe: a test-mode event on the live endpoint)`);
    return json({ ok: true, dropped: true });
  }
  const e = p.readEvent(body);
  if (!e) return json({ ok: false }, 400);
  const storeDown = () => {
    say(b, `${p.id} webhook ${e.id}: store unavailable, the provider will retry`);
    return json({ ok: false, error: "store" }, 503);
  };

  let held: Holder | null = null;
  try {
    held = e.account ? await b.store.holder(p.id, mode, e.account) : null;
  } catch {
    return storeDown();
  }
  const site = held ? b.sites.get(held.site) : undefined;
  if (!e.account || !held || !site) {
    say(b, `${p.id} webhook ${e.id} (${e.type}) dropped: no ${mode} site for account ${e.account ?? "(none)"}${held ? ` (site ${held.site} not configured)` : ""}`);
    return json({ ok: true, dropped: true });
  }

  const eventId = e.id !== "?" ? e.id : null;
  if (e.revoked) {
    try {
      if (eventId && (await b.store.revokeApplied(p.id, mode, eventId))) {
        say(b, `${p.id} webhook ${e.id} (${e.type}) ignored: this revoke was already applied`);
        return json({ ok: true, ignored: "revoke already applied" });
      }
    } catch {
      return storeDown();
    }
    if (e.created === null || held.at > e.created) {
      say(b, `${p.id} webhook ${e.id} (${e.type}) ignored: account ${e.account} was registered to ${site.id} after this revoke`);
      return json({ ok: true, ignored: "revoke older than the registration" });
    }
  }

  let status = 0;
  try {
    const res = await (b.fetch ?? fetch)(new URL(p.sitePaths.webhook, site.origin).toString(), {
      method: "POST",
      headers: { "content-type": "application/json", [SIGNATURE_HEADER]: signRequest(`${p.id}:webhook:${mode}`, site.key, body, now(b)) },
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(FORWARD_TIMEOUT_MS),
    });
    status = res.status;
    await res.body?.cancel().catch(() => undefined); // the site's answer body is never read
  } catch {
    status = 0;
  }
  if (status < 200 || status > 299) {
    say(b, `${p.id} webhook ${e.id} (${e.type}) to ${site.id} failed (${status || "no answer"}); the provider will retry`);
    return json({ ok: false, error: "forward" }, 502);
  }
  if (e.revoked) {
    // A revoke that could not be recorded is answered 503, so the provider delivers it again (sites dedupe by id).
    // The release is conditional on the registration time again, in the same step, in case it changed meanwhile.
    try {
      await b.store.release(p.id, mode, e.account, site.id, e.created ?? 0);
      if (eventId) await b.store.markRevokeApplied(p.id, mode, eventId);
    } catch {
      say(b, `${p.id} webhook ${e.id}: could not release account ${e.account}; the provider will retry`);
      return json({ ok: false, error: "store" }, 503);
    }
  }
  return json({ ok: true, forwarded: site.id });
}

/* POST and DELETE /sites/<provider>/account - a site registers the provider account it just connected (for Square,
   the merchant id), or removes it on disconnect. Body {"site", "account", "mode"}, signed with that site's key for
   that provider and method; mode is "live" or "test" and picks the map the account goes in. An account belongs to one
   site per mode: a second site claiming it gets 409 until the first removes it (or the provider tells the broker the
   account revoked access). */
export async function account(req: Request, b: Broker, providerId: string): Promise<Response> {
  const p = b.providers.get(providerId);
  if (!p) return unknown();
  const method = req.method === "DELETE" ? "DELETE" : req.method === "POST" ? "POST" : null;
  if (!method) return json({ ok: false }, 405);
  const body = await req.text();
  let m: { site?: unknown; account?: unknown; mode?: unknown };
  try { m = JSON.parse(body); } catch { return json({ ok: false }, 400); }
  if (!m || typeof m !== "object") return json({ ok: false }, 400);
  const site = typeof m.site === "string" ? b.sites.get(m.site) : undefined;
  if (!site || !verifyRequest(`${p.id}:account:${method}`, site.key, body, req.headers.get(SIGNATURE_HEADER), now(b))) {
    say(b, `${p.id} account ${method} refused: bad signature`);
    return json({ ok: false }, 401);
  }
  if (typeof m.account !== "string" || !p.accountPattern.test(m.account)) return json({ ok: false, error: "account" }, 400);
  if (!isMode(m.mode)) return json({ ok: false, error: "mode" }, 400);
  const mode = m.mode;
  try {
    if (method === "DELETE") {
      const removed = await b.store.release(p.id, mode, m.account, site.id);
      say(b, `${p.id} ${mode} account ${m.account} ${removed ? "removed from" : "was not held by"} ${site.id}`);
      return json({ ok: true, removed });
    }
    const holder = await b.store.claim(p.id, mode, m.account, site.id, Math.floor(now(b) / 1000));
    if (holder !== site.id) {
      say(b, `${p.id} ${mode} account ${m.account} claimed by ${site.id} but held by ${holder}`);
      return json({ ok: false, error: "taken" }, 409);
    }
    say(b, `${p.id} ${mode} account ${m.account} registered to ${site.id}`);
    return json({ ok: true });
  } catch {
    return json({ ok: false, error: "store" }, 503);
  }
}
