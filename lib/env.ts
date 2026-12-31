import type { Broker } from "./core/broker";
import { registry } from "./core/sites";
import { redisEnv, upstashStore, type Store } from "./core/store";
import { providers } from "./providers";

/* The deployed broker, from its environment (README "Environment"; names only there, values only in Vercel):

   BROKER_URL                             This deployment's own origin, e.g. https://broker.example.com. Square's webhook
                                          signature covers the exact URL, so its webhook URL is built from it.
   BROKER_SITES, BROKER_SITE_KEY_<ID>     The sites (lib/core/sites.ts).
   KV_REST_API_URL, KV_REST_API_TOKEN     The account map (lib/core/store.ts), or the UPSTASH_REDIS_REST_ pair.
   SQUARE_WEBHOOK_SIGNATURE_KEY           Square module: the production subscription's signature key (mode "live").
   SQUARE_SANDBOX_WEBHOOK_SIGNATURE_KEY   Square module, optional: a sandbox subscription to the same URL (mode "test").
   STRIPE_WEBHOOK_SECRET                  Stripe module: the live Connect webhook endpoint's signing secret.
   STRIPE_TEST_WEBHOOK_SECRET             Stripe module, optional: a test-mode Connect endpoint at the same URL.

   No provider application secret and no account token: the broker never needs one. */

const down = () => Promise.reject(new Error("store not set up"));
const unset: Store = { holder: down, claim: down, release: down, revokeApplied: down, markRevokeApplied: down };

let warned = false;

/* What is missing or left out, one line each, by name and site id only (never a value). Logged once at start. */
export function startupProblems(env: Record<string, string | undefined>): string[] {
  const lines = registry(env).problems.map((p) => `site left out: ${p}`);
  if (!redisEnv(env)) lines.push("no complete Redis pair (KV_REST_API_URL + KV_REST_API_TOKEN, or UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN)");
  if (!brokerUrl(env)) lines.push("BROKER_URL not set (an origin like https://broker.example.com): Square webhooks are off, because Square signs the webhook URL");
  return lines;
}

export function brokerUrl(env: Record<string, string | undefined>): string | null {
  const raw = env.BROKER_URL?.trim().replace(/\/$/, "");
  try {
    return raw && new URL(raw).origin === raw ? raw : null;
  } catch {
    return null;
  }
}

export function broker(env: Record<string, string | undefined> = process.env): Broker {
  const { sites } = registry(env);
  const cfg = redisEnv(env);
  const url = brokerUrl(env);
  if (!warned) {
    warned = true;
    for (const line of startupProblems(env)) console.error(`[broker] ${line}`);
  }
  return { sites, providers: providers(env, url), store: cfg ? upstashStore(cfg) : unset };
}
