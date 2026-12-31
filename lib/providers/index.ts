import type { Provider } from "../core/broker";
import { square } from "./square";
import { stripe } from "./stripe";

const present = (...values: (string | undefined)[]) => values.map((v) => v?.trim()).filter((v): v is string => Boolean(v));

/* Every provider the broker serves, each under its own path prefix. Adding one (Google, ...) is a module next to
   square.ts and stripe.ts and one entry here; the core and the routes stay as they are. A provider whose webhook
   settings are missing still routes callbacks; its webhook answers 503 until they are set. */
export function providers(env: Record<string, string | undefined>, brokerUrl: string | null): Map<string, Provider> {
  const list = [
    square({
      webhookUrl: brokerUrl ? `${brokerUrl}/square/webhook` : null,
      liveKeys: present(env.SQUARE_WEBHOOK_SIGNATURE_KEY),
      sandboxKeys: present(env.SQUARE_SANDBOX_WEBHOOK_SIGNATURE_KEY),
    }),
    stripe({ liveSecrets: present(env.STRIPE_WEBHOOK_SECRET), testSecrets: present(env.STRIPE_TEST_WEBHOOK_SECRET) }),
  ];
  return new Map(list.map((p) => [p.id, p]));
}
