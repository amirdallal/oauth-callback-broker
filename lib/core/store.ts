import type { Mode } from "./protocol";

/* The account to site map, one key per provider account and mode: "broker:<provider>:<mode>:account:<account id>" =
   "<site id> <registered at, unix seconds>" (for Square the account is the merchant id; mode is "live" or "test").
   Live and test registrations never share a key, so a test or sandbox signing key cannot reach a live one. Applied
   revoke events are remembered as "broker:<provider>:<mode>:revoke:<event id>" for REVOKE_MEMORY_SECONDS.

   Upstash Redis over its REST API (POST <url> with the command as a JSON array, "Authorization: Bearer <token>"), the
   same small client the sites use, so there is no SDK. Env, as the Vercel Marketplace integration names them:
   KV_REST_API_URL and KV_REST_API_TOKEN, or UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN. A URL and a token are
   taken only as a pair from the same family; the UPSTASH pair wins when both pairs are complete. Nothing here logs a
   value.

   Fails closed: any answer that is not a well-formed result for its command throws, so the broker answers 503 and the
   provider delivers again. Only an explicit null is "no such account".

   The store holds only account ids, site ids, registration times and revoke event ids: no token, no key, no event
   body. */

export type Holder = { site: string; at: number };

export type Store = {
  /* The site holding the account in this mode, and when it registered it; null = none. */
  holder(provider: string, mode: Mode, account: string): Promise<Holder | null>;
  /* Sets the owner, registered at `at` (unix seconds), unless another site holds it. Answers the site that holds it
     afterwards. A repeat registration by the holder moves its time to `at`. */
  claim(provider: string, mode: Mode, account: string, siteId: string, at: number): Promise<string>;
  /* Deletes the entry only when `siteId` holds it and, when `notAfter` is given, registered it at or before that
     time (a revoke never releases a registration made after the revoke). */
  release(provider: string, mode: Mode, account: string, siteId: string, notAfter?: number): Promise<boolean>;
  /* Whether a revoke event with this id was already applied (within REVOKE_MEMORY_SECONDS). */
  revokeApplied(provider: string, mode: Mode, eventId: string): Promise<boolean>;
  markRevokeApplied(provider: string, mode: Mode, eventId: string): Promise<void>;
};

/* How long an applied revoke's event id is remembered: 400 days. Square's webhook signature has no timestamp, so a
   captured Square revoke verifies forever; within this window its id stops it, and after it the registration-time
   check still does (release never removes a registration newer than the revoke). Stripe's signatures expire after
   5 minutes, so this is far longer than Stripe needs. */
export const REVOKE_MEMORY_SECONDS = 400 * 24 * 3600;

export const storeKey = (provider: string, mode: Mode, account: string) => `broker:${provider}:${mode}:account:${account}`;
export const revokeKey = (provider: string, mode: Mode, eventId: string) => `broker:${provider}:${mode}:revoke:${eventId}`;

type Cmd = (...args: string[]) => Promise<unknown>;

export function redisEnv(env: Record<string, string | undefined> = process.env): { url: string; token: string } | null {
  for (const [u, t] of [["UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN"], ["KV_REST_API_URL", "KV_REST_API_TOKEN"]]) {
    const url = env[u]?.trim();
    const token = env[t]?.trim();
    if (url && token) return { url: url.replace(/\/$/, ""), token };
  }
  return null;
}

function upstashCmd(cfg: { url: string; token: string }): Cmd {
  return async (...args) => {
    const res = await fetch(cfg.url, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.token}`, "Content-Type": "application/json" },
      body: JSON.stringify(args),
      signal: AbortSignal.timeout(5000),
    });
    let data: unknown;
    try {
      data = JSON.parse(await res.text());
    } catch {
      throw new Error(`redis ${args[0]}: answer is not JSON (${res.status})`);
    }
    if (!res.ok || !data || typeof data !== "object" || Array.isArray(data) || "error" in data || !("result" in data)) {
      throw new Error(`redis ${args[0]} failed (${res.status})`);
    }
    return (data as { result: unknown }).result;
  };
}

const HOLDER = /^([a-z0-9][a-z0-9-]{0,31}) (\d{1,12})$/;

function parseHolder(v: unknown, what: string): Holder {
  const m = typeof v === "string" ? HOLDER.exec(v) : null;
  if (!m) throw new Error(`redis ${what}: unexpected answer`);
  return { site: m[1], at: Number(m[2]) };
}

function zeroOrOne(v: unknown, what: string): boolean {
  if (v === 0 || v === 1) return v === 1;
  throw new Error(`redis ${what}: unexpected answer`);
}

/* Claim in one step: answer the holder. When there is none, or it is the same site, set the site and the time (a
   repeat registration is a fresh authorisation, so an older revoke must not release it). */
export const CLAIM =
  "local v = redis.call('GET', KEYS[1]) if v and string.match(v, '^(%S+) ') ~= ARGV[1] then return v end local n = ARGV[1] .. ' ' .. ARGV[2] redis.call('SET', KEYS[1], n) return n";
/* Release only when the value is still ours and, when ARGV[2] is not empty, registered no later than ARGV[2]:
   compare-and-delete in one step. */
export const RELEASE =
  "local v = redis.call('GET', KEYS[1]) if not v then return 0 end local s, at = string.match(v, '^(%S+) (%d+)$') if s ~= ARGV[1] then return 0 end if ARGV[2] ~= '' and tonumber(at) > tonumber(ARGV[2]) then return 0 end return redis.call('DEL', KEYS[1])";

export function redisStore(cmd: Cmd): Store {
  return {
    async holder(p, m, a) {
      const v = await cmd("GET", storeKey(p, m, a));
      return v === null ? null : parseHolder(v, "GET");
    },
    async claim(p, m, a, site, at) {
      return parseHolder(await cmd("EVAL", CLAIM, "1", storeKey(p, m, a), site, String(Math.floor(at))), "claim").site;
    },
    async release(p, m, a, site, notAfter) {
      const limit = notAfter === undefined ? "" : String(Math.floor(notAfter));
      return zeroOrOne(await cmd("EVAL", RELEASE, "1", storeKey(p, m, a), site, limit), "release");
    },
    async revokeApplied(p, m, id) {
      return zeroOrOne(await cmd("EXISTS", revokeKey(p, m, id)), "EXISTS");
    },
    async markRevokeApplied(p, m, id) {
      const v = await cmd("SET", revokeKey(p, m, id), "1", "EX", String(REVOKE_MEMORY_SECONDS));
      if (v !== "OK") throw new Error("redis SET: unexpected answer");
    },
  };
}

export const upstashStore = (cfg: { url: string; token: string }) => redisStore(upstashCmd(cfg));

export type MemoryStore = Store & {
  map: Map<string, Holder>;
  revokes: Set<string>;
  /* A shortcut for tests: the holder's site id, or null. */
  siteFor(provider: string, mode: Mode, account: string): Promise<string | null>;
};

/* For tests and local runs. */
export function memoryStore(): MemoryStore {
  const map = new Map<string, Holder>();
  const revokes = new Set<string>();
  return {
    map,
    revokes,
    async siteFor(p, m, a) { return map.get(storeKey(p, m, a))?.site ?? null; },
    async holder(p, m, a) { return map.get(storeKey(p, m, a)) ?? null; },
    async claim(p, m, a, site, at) {
      const k = storeKey(p, m, a);
      const h = map.get(k);
      if (!h || h.site === site) map.set(k, { site, at: Math.floor(at) });
      return map.get(k)!.site;
    },
    async release(p, m, a, site, notAfter) {
      const k = storeKey(p, m, a);
      const h = map.get(k);
      if (!h || h.site !== site || (notAfter !== undefined && h.at > notAfter)) return false;
      return map.delete(k);
    },
    async revokeApplied(p, m, id) { return revokes.has(revokeKey(p, m, id)); },
    async markRevokeApplied(p, m, id) { revokes.add(revokeKey(p, m, id)); },
  };
}
