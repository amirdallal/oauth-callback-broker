import { createHmac } from "node:crypto";
import type { Provider } from "../core/broker";
import { same } from "../core/protocol";

/* The Square module. Square allows one OAuth redirect URL per environment, so this is it:
   https://<broker>/square/callback, and the application's webhook URL https://<broker>/square/webhook.

   Square signs each webhook: base64(HMAC-SHA256(subscription signature key, notification URL + raw body)) in
   x-square-hmacsha256-signature (developer.squareup.com/docs/webhooks/step3validate). The URL is the exact one on the
   subscription, from config, never from the request. A production and a sandbox subscription may point at the same
   URL: the production key's events are mode "live", the sandbox key's are mode "test", and the core keeps the two
   apart, so the sandbox key can never route or release a production merchant. The account is the event's
   merchant_id; its time is created_at. */

export const SQUARE_SIGNATURE_HEADER = "x-square-hmacsha256-signature";

export function squareSignature(key: string, url: string, body: string): string {
  return createHmac("sha256", key).update(url + body).digest("base64");
}

export function validSquareSignature(keys: string[], url: string, body: string, given: string | null): boolean {
  if (!given) return false;
  return keys.some((k) => same(given, squareSignature(k, url, body)));
}

export type SquareConfig = { webhookUrl: string | null; liveKeys: string[]; sandboxKeys: string[] };

export function square(cfg: SquareConfig): Provider {
  return {
    id: "square",
    sitePaths: { callback: "/api/square/callback", webhook: "/api/square/webhook" },
    callbackParams: ["code", "error", "error_description"],
    accountPattern: /^[A-Za-z0-9_-]{1,64}$/,
    verifyWebhook(req, body) {
      if (!cfg.webhookUrl || cfg.liveKeys.length + cfg.sandboxKeys.length === 0) return null;
      const given = req.headers.get(SQUARE_SIGNATURE_HEADER);
      if (validSquareSignature(cfg.liveKeys, cfg.webhookUrl, body, given)) return "live";
      if (validSquareSignature(cfg.sandboxKeys, cfg.webhookUrl, body, given)) return "test";
      return false;
    },
    readEvent(body) {
      let e: { event_id?: unknown; merchant_id?: unknown; type?: unknown; created_at?: unknown };
      try { e = JSON.parse(body); } catch { return null; }
      if (!e || typeof e !== "object") return null;
      const type = typeof e.type === "string" ? e.type : "?";
      const created = typeof e.created_at === "string" ? Date.parse(e.created_at) : NaN;
      return {
        created: Number.isFinite(created) ? Math.floor(created / 1000) : null,
        id: typeof e.event_id === "string" ? e.event_id : "?",
        type,
        account: typeof e.merchant_id === "string" ? e.merchant_id : null,
        revoked: type === "oauth.authorization.revoked",
      };
    },
  };
}
