/* The registry of client sites, from the environment (README "Environment"):

   BROKER_SITES            Not secret. "id=https://origin" pairs, comma separated, e.g.
                           "site-a=https://site-a.example,site-b=https://www.site-b.example". Moving a site to its own
                           domain is a change here only; its account registrations stay.
   BROKER_SITE_KEY_<ID>    Secret, one per site (ID upper-cased, "-" as "_"), for every provider: each signature also
                           names its provider. The same value is that site's BROKER_KEY. Each key signs only
                           its own site's messages, so one leaked key never speaks for another site.

   A site with no key, a key with spaces or a line break at either end (a pasted secret often ends in a newline; the
   site would sign with it and the broker would not, so it is refused rather than trimmed), an id outside [a-z0-9-],
   or an origin that is not https (http only for localhost) is left out, and `problems` says which, by id only. */

export type Site = { id: string; origin: string; key: string };
export type Registry = { sites: Map<string, Site>; problems: string[] };

const ID = /^[a-z0-9][a-z0-9-]{0,31}$/;

export const keyName = (id: string) => `BROKER_SITE_KEY_${id.toUpperCase().replace(/-/g, "_")}`;

function origin(raw: string): string | null {
  try {
    const u = new URL(raw);
    const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
    if (u.protocol !== "https:" && !(local && u.protocol === "http:")) return null;
    if (u.pathname !== "/" || u.search || u.hash || u.username || u.password) return null;
    return u.origin;
  } catch {
    return null;
  }
}

export function registry(env: Record<string, string | undefined> = process.env): Registry {
  const sites = new Map<string, Site>();
  const problems: string[] = [];
  for (const pair of (env.BROKER_SITES ?? "").split(",").map((s) => s.trim()).filter(Boolean)) {
    const at = pair.indexOf("=");
    const id = (at > 0 ? pair.slice(0, at) : pair).trim().toLowerCase();
    const o = at > 0 ? origin(pair.slice(at + 1).trim()) : null;
    const raw = ID.test(id) ? env[keyName(id)] : undefined;
    const key = raw?.trim();
    if (!ID.test(id)) problems.push(`bad site id: ${id.slice(0, 32)}`);
    else if (!o) problems.push(`${id}: origin must be https://host with no path`);
    else if (!key || key.length < 32) problems.push(`${id}: ${keyName(id)} missing or shorter than 32 characters`);
    else if (raw !== key) problems.push(`${id}: ${keyName(id)} has spaces or a line break at either end`);
    else if (sites.has(id)) problems.push(`${id}: listed twice`);
    else sites.set(id, { id, origin: o, key });
  }
  return { sites, problems };
}
