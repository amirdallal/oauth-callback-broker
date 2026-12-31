import { randomBytes } from "node:crypto";
import { nonceFor, SIGNATURE_HEADER, signRequest, signState, verifyRequest, verifyState } from "./protocol.ts";

/* The smallest site side of the broker: plain Request -> Response handlers, no framework, no dependencies.
   protocol.ts beside this file is lib/core/protocol.ts copied byte for byte (a test checks it).

   The site keeps its own provider app secret and swaps the OAuth code itself: the broker never sees either. Flow:
   1. GET  /connect/<provider>          (admins only) sign a state, set a nonce cookie, send the browser to the provider
   2. GET  /api/<provider>/callback     (via the broker; admins only) check state + nonce, swap the code, register it
   3. POST /api/<provider>/webhook      (via the broker) check the broker's signature, handle each event id once

   READ BEFORE COPYING: connecting decides which provider account this site is paid into. Steps 1 and 2 must be
   reachable only by the site's owner: pass `authorize` (your admin session check). It defaults to refusing everyone.
   `accounts` and `seen` here are in memory; a real site keeps them in its database, because delivery is at least
   once: providers (Square in particular) can deliver the same event again at any time, and the broker forwards every
   delivery. An event id is marked done only after the handler succeeds; a failed handler answers 500, so the
   provider delivers it again. Make your handler idempotent. */

export type SiteEnv = {
  BROKER_URL: string; // https://broker.example.com
  BROKER_SITE_ID: string; // this site's id in the broker's BROKER_SITES
  BROKER_KEY: string; // the same value as the broker's BROKER_SITE_KEY_<ID> (trimmed, as the broker requires)
  BROKER_MODE?: string; // "live" (default) or "test": Stripe test mode / Square sandbox, as the site's own app keys
  STRIPE_CLIENT_ID?: string; // ca_...
  STRIPE_SECRET_KEY?: string; // the platform's secret key: used only here, to swap the code
  SQUARE_APPLICATION_ID?: string;
  SQUARE_APPLICATION_SECRET?: string;
};

type Provider = "stripe" | "square";

export type Site = {
  env: SiteEnv;
  /* True only for the site's owner (an admin session). Default: nobody may connect. */
  authorize: (req: Request) => boolean;
  fetch?: typeof fetch;
  now?: () => number;
  /* Called for each event of this site's own account until it succeeds once per event id; stand-in for real work.
     Awaited: throwing (or rejecting) answers 500, so the provider delivers the event again. */
  onEvent?: (provider: string, event: unknown) => void | Promise<void>;
  /* The account this site holds per provider, event ids already handled, and ids being handled right now. Use a
     real store in production. */
  accounts: Map<string, string>;
  seen: Set<string>;
  inFlight: Set<string>;
};

const cookieName = (provider: string) => `__Host-broker_nonce_${provider}`;
const clearCookie = (provider: string) => ({ "set-cookie": `${cookieName(provider)}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
const text = (status: number, body: string, headers: Record<string, string> = {}) =>
  new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8", "x-content-type-options": "nosniff", "cache-control": "no-store", ...headers } });

export function site(env: SiteEnv, over: Partial<Site> = {}): Site {
  return { env, authorize: () => false, accounts: new Map(), seen: new Set(), inFlight: new Set(), ...over };
}

const now = (s: Site) => (s.now ?? Date.now)();
/* The broker refuses a key with spaces or a line break at either end; a pasted value often ends in one. */
const key = (s: Site) => s.env.BROKER_KEY.trim();
const mode = (s: Site) => (s.env.BROKER_MODE?.trim() === "test" ? "test" : "live");
const redirectUri = (s: Site, provider: string) => `${s.env.BROKER_URL}/${provider}/callback`;
/* Square's sandbox is a separate host with its own application ID and secret. Square documents sandbox IDs as
   starting with "sandbox-", so a mode that does not match the ID is refused: a secret never goes to the other host.
   developer.squareup.com/docs/oauth-api/overview and /docs/oauth-api/walkthrough */
const squareOrigin = (s: Site) => (mode(s) === "test" ? "https://connect.squareupsandbox.com" : "https://connect.squareup.com");
const squareAppMatchesMode = (s: Site) => (s.env.SQUARE_APPLICATION_ID ?? "").trim().startsWith("sandbox-") === (mode(s) === "test");
const SQUARE_MISMATCH = 'BROKER_MODE and SQUARE_APPLICATION_ID disagree: a sandbox ID ("sandbox-...") goes with test, a production ID with live.';

/* 1. Where Connect sends the browser. The same redirect_uri for every site: the broker's. The cookie keeps a secret;
   the state, which anyone can read, carries only its hash, so a planted cookie cannot be made to match. */
export function connect(s: Site, provider: Provider, req: Request): Response {
  if (!s.authorize(req)) return text(403, "Only the site's owner can connect an account.");
  if (provider === "square" && !squareAppMatchesMode(s)) return text(500, SQUARE_MISMATCH);
  const secret = randomBytes(24).toString("base64url");
  const state = signState(provider, s.env.BROKER_SITE_ID, key(s), 600, now(s), nonceFor(secret));
  const to =
    provider === "stripe"
      ? new URL("https://connect.stripe.com/oauth/authorize")
      : new URL(`${squareOrigin(s)}/oauth2/authorize`);
  if (provider === "stripe") {
    to.search = new URLSearchParams({ response_type: "code", client_id: s.env.STRIPE_CLIENT_ID ?? "", scope: "read_write", redirect_uri: redirectUri(s, provider), state }).toString();
  } else {
    // Square sends the browser to the one Redirect URL set in its dashboard: set it to the broker's /square/callback.
    // session=false is required in production; the sandbox does not support it, so it is left out there.
    // developer.squareup.com/docs/oauth-api/create-urls-for-square-authorization
    const session = mode(s) === "live" ? { session: "false" } : undefined;
    to.search = new URLSearchParams({ client_id: s.env.SQUARE_APPLICATION_ID ?? "", scope: "MERCHANT_PROFILE_READ", ...session, state }).toString();
  }
  return new Response(null, {
    status: 302,
    headers: { location: to.toString(), "set-cookie": `${cookieName(provider)}=${secret}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600` },
  });
}

/* Swap the code for the account id. The provider app secret stays on the site. */
async function swapCode(s: Site, provider: string, code: string): Promise<string | null> {
  const f = s.fetch ?? fetch;
  if (provider === "stripe") {
    // docs.stripe.com/connect/oauth-reference: POST /oauth/token; the account id is stripe_user_id.
    const res = await f("https://connect.stripe.com/oauth/token", {
      method: "POST",
      headers: { authorization: `Bearer ${s.env.STRIPE_SECRET_KEY ?? ""}`, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code }).toString(),
    });
    const data = (await res.json().catch(() => ({}))) as { stripe_user_id?: unknown };
    return res.ok && typeof data.stripe_user_id === "string" ? data.stripe_user_id : null;
  }
  // Square: POST /oauth2/token, with the broker's redirect_uri (the dashboard's Redirect URL); the account id is
  // merchant_id. The application secret is read from env here and sent only to Square.
  if (!squareAppMatchesMode(s)) return null;
  const appSecret = s.env.SQUARE_APPLICATION_SECRET;
  const res = await f(`${squareOrigin(s)}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_id: s.env.SQUARE_APPLICATION_ID, client_secret: appSecret, code, grant_type: "authorization_code", redirect_uri: redirectUri(s, provider) }),
  });
  const data = (await res.json().catch(() => ({}))) as { merchant_id?: unknown };
  return res.ok && typeof data.merchant_id === "string" ? data.merchant_id : null;
}

/* Tell the broker which account this site now holds (or no longer holds), and in which mode, signed with the site's
   key. */
export async function registerAccount(s: Site, provider: string, account: string, method: "POST" | "DELETE" = "POST"): Promise<number> {
  const body = JSON.stringify({ site: s.env.BROKER_SITE_ID, account, mode: mode(s) });
  const res = await (s.fetch ?? fetch)(`${s.env.BROKER_URL}/sites/${provider}/account`, {
    method,
    headers: { "content-type": "application/json", [SIGNATURE_HEADER]: signRequest(`${provider}:account:${method}`, key(s), body, now(s)) },
    body,
  });
  return res.status;
}

/* 2. The broker sends the browser here. Check the state ourselves too, and that this browser, signed in as the owner,
   started it. The nonce cookie is cleared whatever happens, so a state is used at most once. */
export async function callback(s: Site, provider: Provider, req: Request): Promise<Response> {
  const clear = clearCookie(provider);
  if (!s.authorize(req)) return text(403, "Only the site's owner can connect an account.", clear);
  const q = new URL(req.url).searchParams;
  const claims = verifyState(q.get("state") ?? "", key(s), provider, now(s));
  const secret = new RegExp(`(?:^|;\\s*)${cookieName(provider)}=([^;]+)`).exec(req.headers.get("cookie") ?? "")?.[1];
  if (typeof claims === "string" || claims.site !== s.env.BROKER_SITE_ID || !secret || nonceFor(secret) !== claims.nonce) {
    return text(400, "This connection was not started here, or it expired. Press Connect again.", clear);
  }
  if (q.get("error")) return text(200, "Not connected: the provider reported an error.", clear);
  const account = await swapCode(s, provider, q.get("code") ?? "");
  if (!account) return text(502, "The provider did not accept the code. Press Connect again.", clear);
  const status = await registerAccount(s, provider, account);
  if (status === 409) return text(409, "That account is already connected to another site.", clear);
  if (status !== 200) return text(502, "Connected, but the broker could not record it yet. Try again shortly.", clear);
  // Replacing an account: release the previous one, or it stays registered to this site and no other site can take
  // it. Until that succeeds this site keeps using the previous account, so pressing Connect again retries it.
  const previous = s.accounts.get(provider);
  if (previous !== undefined && previous !== account && (await registerAccount(s, provider, previous, "DELETE")) !== 200) {
    return text(502, "Connected, but the broker could not release the previous account yet, so this site still uses it. Press Connect again.", clear);
  }
  s.accounts.set(provider, account);
  return text(200, `Connected ${provider} account ${account}.`, clear);
}

/* 3. The broker forwards each provider event here, signed with this site's key. Delivery is at least once: a repeat of
   a handled id is answered 200 without handling it again. An event of the other mode than this site's BROKER_MODE,
   or one that does not name, as a string, the account this site holds, is acknowledged and ignored. */
export async function webhook(s: Site, provider: Provider, req: Request): Promise<Response> {
  const body = await req.text();
  const sig = req.headers.get(SIGNATURE_HEADER);
  if (!verifyRequest(`${provider}:webhook:${mode(s)}`, key(s), body, sig, now(s))) {
    // Signed by the broker, but for the other mode (a stale registration made before the site switched modes).
    const other = mode(s) === "live" ? "test" : "live";
    if (verifyRequest(`${provider}:webhook:${other}`, key(s), body, sig, now(s))) return text(200, `a ${other}-mode event: ignored`);
    return text(401, "bad signature");
  }
  let event: { id?: unknown; event_id?: unknown; account?: unknown; merchant_id?: unknown };
  try { event = JSON.parse(body); } catch { return text(400, "not json"); }
  if (!event || typeof event !== "object") return text(400, "not an event");
  const id = String(event.id ?? event.event_id ?? "");
  if (!id) return text(400, "no event id");
  const account = provider === "stripe" ? event.account : event.merchant_id;
  const held = s.accounts.get(provider);
  if (typeof account !== "string" || held === undefined || account !== held) return text(200, "not this site's account: ignored");
  const done = `${provider}:${id}`;
  if (s.seen.has(done)) return text(200, "already handled");
  if (s.inFlight.has(done)) return text(503, "being handled: deliver it again later");
  s.inFlight.add(done);
  try {
    await s.onEvent?.(provider, event);
    s.seen.add(done);
    return text(200, "ok");
  } catch {
    return text(500, "handling failed: deliver it again");
  } finally {
    s.inFlight.delete(done);
  }
}

/* One entry point for a server: routes by path. */
export async function handle(s: Site, req: Request): Promise<Response> {
  const path = new URL(req.url).pathname;
  const m = /^\/(?:connect\/(stripe|square)|api\/(stripe|square)\/(callback|webhook))$/.exec(path);
  if (!m) return text(404, "not found");
  if (m[1] && req.method === "GET") return connect(s, m[1] as Provider, req);
  if (m[3] === "callback" && req.method === "GET") return callback(s, m[2] as Provider, req);
  if (m[3] === "webhook" && req.method === "POST") return webhook(s, m[2] as Provider, req);
  return text(405, "method not allowed");
}
