import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/* The broker protocol (docs/PROTOCOL.md), for every provider. Every message between the broker and a site is signed
   with that site's own broker key (HMAC-SHA256), and every signature names the provider and what it is for, so a
   value signed for one job, or for one provider, is never accepted for another. This file has no dependencies beyond
   node:crypto: a site copies it as it is.

   - state     The OAuth `state` a site sends to a provider: "v1.<payload>.<sig>", payload = base64url(JSON {provider,
               site, nonce, exp}), sig = base64url(HMAC(key, "state\n" + payload)). The broker reads `site` to find
               the key, and refuses a state made for another provider.
   - requests  A site registering or removing its account, and the broker forwarding a webhook, sign the raw body:
               header x-broker-signature: "t=<unix seconds>,v1=<base64url(HMAC(key, purpose\nt\nbody))>".
               Purposes: "<provider>:account:POST", "<provider>:account:DELETE", and for a forwarded webhook
               "<provider>:webhook:<mode>" (for example "square:webhook:live"). Older than 5 minutes = refused.
   - accounts  The body a site signs to register or remove an account: JSON {site, account, mode}. `mode` is "live"
               (Stripe live mode, Square production) or "test" (Stripe test mode, Square sandbox). The broker keeps
               the two modes apart: an event reaches a site only when it was signed with a key of the mode the site
               registered, so a test or sandbox key never routes or releases a live account. The forward names the
               mode too, so a site handles only events of its own mode. */

export const SIGNATURE_HEADER = "x-broker-signature";
export const MODES = ["live", "test"] as const;
export type Mode = (typeof MODES)[number];
export const STATE_MAX_SECONDS = 15 * 60;
export const REQUEST_MAX_SKEW_SECONDS = 5 * 60;

export type Purpose = `${string}:webhook:${Mode}` | `${string}:webhook` | `${string}:account:POST` | `${string}:account:DELETE`;
export type StateClaims = { provider: string; site: string; nonce: string; exp: number };

const b64url = (b: Buffer | string) => Buffer.from(b).toString("base64url");
const mac = (key: string, text: string) => createHmac("sha256", key).update(text).digest();

export function same(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

const nowSeconds = (now: number) => Math.floor(now / 1000);

export const isMode = (v: unknown): v is Mode => v === "live" || v === "test";

/* A site makes its state. `ttlSeconds` is capped by STATE_MAX_SECONDS on the broker side. The state is readable by
   anyone, so a site that ties it to a browser passes `nonce` = a hash of a secret it keeps in that browser's cookie
   (nonceFor), never the secret itself. */
export function signState(provider: string, site: string, key: string, ttlSeconds = 600, now = Date.now(), nonce = randomBytes(18).toString("base64url")): string {
  const payload = b64url(JSON.stringify({ provider, site, nonce, exp: nowSeconds(now) + ttlSeconds }));
  return `v1.${payload}.${b64url(mac(key, `state\n${payload}`))}`;
}

/* The nonce to put in a state for a browser secret: base64url(SHA-256(secret)). */
export const nonceFor = (secret: string) => b64url(createHash("sha256").update(secret).digest());

/* Reads the claims without trusting them: only to find which site's key to check with. */
export function peekState(state: string): StateClaims | null {
  const parts = state.split(".");
  const [v, payload, sig] = parts;
  if (parts.length !== 3 || v !== "v1" || !payload || !sig) return null;
  try {
    const c = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Partial<StateClaims>;
    return typeof c.provider === "string" && typeof c.site === "string" && typeof c.nonce === "string" && typeof c.exp === "number"
      ? { provider: c.provider, site: c.site, nonce: c.nonce, exp: c.exp }
      : null;
  } catch {
    return null;
  }
}

/* The claims when the signature is the site's, the state is for `provider`, and it has not expired (nor claims to
   live longer than STATE_MAX_SECONDS); else the reason it is refused. */
export function verifyState(state: string, key: string, provider: string, now = Date.now()): StateClaims | "malformed" | "signature" | "provider" | "expired" {
  const claims = peekState(state);
  if (!claims) return "malformed";
  const [, payload, sig] = state.split(".");
  if (!same(sig, b64url(mac(key, `state\n${payload}`)))) return "signature";
  if (claims.provider !== provider) return "provider";
  const t = nowSeconds(now);
  if (claims.exp <= t || claims.exp > t + STATE_MAX_SECONDS) return "expired";
  return claims;
}

export function signRequest(purpose: Purpose, key: string, body: string, now = Date.now()): string {
  const t = nowSeconds(now);
  return `t=${t},v1=${b64url(mac(key, `${purpose}\n${t}\n${body}`))}`;
}

export function verifyRequest(purpose: Purpose, key: string, body: string, header: string | null, now = Date.now()): boolean {
  if (!header) return false;
  const parts = Object.fromEntries(header.split(",").map((p) => p.trim().split("=", 2) as [string, string]));
  const t = Number(parts.t);
  if (!Number.isInteger(t) || !parts.v1) return false;
  if (Math.abs(nowSeconds(now) - t) > REQUEST_MAX_SKEW_SECONDS) return false;
  return same(parts.v1, b64url(mac(key, `${purpose}\n${t}\n${body}`)));
}
