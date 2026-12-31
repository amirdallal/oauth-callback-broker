import { createHmac } from "node:crypto";
import type { Provider } from "../core/broker";
import { same } from "../core/protocol";

/* The Stripe Connect module: OAuth for Standard accounts, and a Connect webhook endpoint ("Connected accounts").

   Unlike Square, Stripe lets a platform register several OAuth redirect URIs (docs.stripe.com/connect/oauth-reference),
   so the broker is not needed to get around a one-URL limit here. What it still gives: one redirect URI and one Connect
   webhook endpoint for every site, so adding or moving a site never touches the Stripe Dashboard. Stripe also says OAuth
   is not recommended for new Connect platforms (docs.stripe.com/connect/oauth-standard-accounts): use this module when
   you already connect Standard accounts with OAuth, or build an extension.

   Webhook signature (docs.stripe.com/webhooks): header Stripe-Signature "t=<unix seconds>,v1=<hex>[,v1=<hex>...]",
   v1 = hex(HMAC-SHA256(endpoint signing secret, t + "." + raw body)). Several v1 values appear while a secret is being
   rolled; one match is enough. A timestamp more than 5 minutes from now is refused (Stripe's libraries' default), so a
   captured delivery cannot be replayed later. The connected account is the event's top-level `account`; an event
   without one is the platform's own and is dropped. The account disconnecting is `account.application.deauthorized`. */

export const STRIPE_SIGNATURE_HEADER = "stripe-signature";
export const STRIPE_TOLERANCE_SECONDS = 5 * 60;

export function stripeSignature(secret: string, t: number, body: string): string {
  return createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");
}

/* True when the header carries a fresh timestamp and a v1 made with one of `secrets` over that timestamp and body. */
export function validStripeSignature(secrets: string[], body: string, header: string | null, now = Date.now()): boolean {
  if (!header) return false;
  let t = NaN;
  const v1: string[] = [];
  for (const part of header.split(",")) {
    const at = part.indexOf("=");
    if (at < 0) continue;
    const k = part.slice(0, at).trim();
    const v = part.slice(at + 1).trim();
    if (k === "t") t = /^\d+$/.test(v) ? Number(v) : NaN;
    else if (k === "v1" && v) v1.push(v);
  }
  if (!Number.isSafeInteger(t) || v1.length === 0) return false;
  if (Math.abs(Math.floor(now / 1000) - t) > STRIPE_TOLERANCE_SECONDS) return false;
  return secrets.some((s) => {
    const want = stripeSignature(s, t, body);
    return v1.some((given) => same(given, want));
  });
}

/* Live and test-mode endpoint secrets are kept apart: an event is accepted only when its `livemode` matches the kind
   of secret that signed it, and the core routes it only to a registration of that mode ("live" or "test"), so a
   test-mode secret (often handled loosely) can never sign a live event, nor reach or release a live registration. A
   body with `livemode` more than once at the top level is refused: JSON.parse keeps the last one, another parser on
   a site may keep the first. One exception: a live Connect endpoint also receives test-mode events, signed with its
   live secret (docs.stripe.com/connect/webhooks). Those (exactly one top-level `livemode`, false) are acknowledged
   and dropped, so Stripe does not retry them; they never reach or release a registration of either mode. */
export type StripeConfig = { liveSecrets: string[]; testSecrets: string[]; now?: () => number };

const JSON_SPACE = new Set([" ", "\t", "\n", "\r"]);

/* The keys of a JSON object's top level, decoded, in order and with repeats; null = not a JSON object. */
export function topLevelKeys(body: string): string[] | null {
  try {
    const v = JSON.parse(body);
    if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  } catch {
    return null;
  }
  const keys: string[] = [];
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '"') {
      let j = i + 1;
      while (body[j] !== '"') j += body[j] === "\\" ? 2 : 1;
      if (depth === 1) {
        let k = j + 1;
        while (JSON_SPACE.has(body[k])) k++;
        if (body[k] === ":") keys.push(JSON.parse(body.slice(i, j + 1)) as string);
      }
      i = j;
    } else if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") depth--;
  }
  return keys;
}

function livemode(body: string): boolean | null {
  const keys = topLevelKeys(body);
  if (!keys || keys.filter((k) => k === "livemode").length !== 1) return null;
  const v = (JSON.parse(body) as { livemode?: unknown }).livemode;
  return typeof v === "boolean" ? v : null;
}

export function stripe(cfg: StripeConfig): Provider {
  return {
    id: "stripe",
    sitePaths: { callback: "/api/stripe/callback", webhook: "/api/stripe/webhook" },
    callbackParams: ["code", "scope", "error", "error_description"],
    accountPattern: /^acct_[A-Za-z0-9]{1,64}$/,
    verifyWebhook(req, body) {
      if (cfg.liveSecrets.length === 0 && cfg.testSecrets.length === 0) return null;
      const header = req.headers.get(STRIPE_SIGNATURE_HEADER);
      const at = (cfg.now ?? Date.now)();
      const live = validStripeSignature(cfg.liveSecrets, body, header, at);
      const test = !live && validStripeSignature(cfg.testSecrets, body, header, at);
      if (!live && !test) return false;
      const lm = livemode(body);
      if (live && lm === false) return "ignore";
      if (lm !== live) return false;
      return live ? "live" : "test";
    },
    readEvent(body) {
      let e: { id?: unknown; type?: unknown; account?: unknown; object?: unknown; created?: unknown };
      try { e = JSON.parse(body); } catch { return null; }
      if (!e || typeof e !== "object" || e.object !== "event") return null;
      const type = typeof e.type === "string" ? e.type : "?";
      return {
        created: typeof e.created === "number" && Number.isFinite(e.created) ? Math.floor(e.created) : null,
        id: typeof e.id === "string" ? e.id : "?",
        type,
        account: typeof e.account === "string" ? e.account : null,
        revoked: type === "account.application.deauthorized",
      };
    },
  };
}
