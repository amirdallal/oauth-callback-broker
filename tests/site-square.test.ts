import { describe, expect, it } from "vitest";
import { handle, site } from "@/examples/site/site";
import { NOW, SITE_A } from "./helpers";
import { BROKER } from "./world";

/* The example site talks to Square's sandbox host in test mode and to the production host otherwise. */

const LIVE = "https://connect.squareup.com";
const SANDBOX = "https://connect.squareupsandbox.com";

function squareSite(mode: string | undefined, appId: string) {
  const calls: { url: string; body: Record<string, string> }[] = [];
  const s = site(
    { BROKER_URL: BROKER, BROKER_SITE_ID: SITE_A.id, BROKER_KEY: SITE_A.key, BROKER_MODE: mode, SQUARE_APPLICATION_ID: appId, SQUARE_APPLICATION_SECRET: "the-app-secret" },
    {
      authorize: () => true,
      now: () => NOW,
      fetch: (async (url: string, init: RequestInit) => {
        calls.push({ url, body: JSON.parse(String(init.body)) });
        return new Response(JSON.stringify({ merchant_id: "M1" }), { status: 200 });
      }) as typeof fetch,
    },
  );
  const connect = () => handle(s, new Request(`${SITE_A.origin}/connect/square`));
  /* The browser coming back with a code, with the state and nonce cookie of a real Connect. */
  const comeBack = async (start: Response) => {
    const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
    const cb = new URL(`${SITE_A.origin}/api/square/callback`);
    cb.search = new URLSearchParams({ code: "the-code", state }).toString();
    return handle(s, new Request(cb, { headers: { cookie: start.headers.get("set-cookie")!.split(";")[0] } }));
  };
  return { s, calls, connect, comeBack };
}

const cases = [
  { name: "test", mode: "test", appId: "sandbox-sq0idb-app", host: SANDBOX, session: {} },
  { name: "live", mode: "live", appId: "sq0idp-app", host: LIVE, session: { session: "false" } },
  { name: "unset (live)", mode: undefined, appId: "sq0idp-app", host: LIVE, session: { session: "false" } },
];

describe.each(cases)("the example site and Square, BROKER_MODE $name", ({ mode, appId, host, session }) => {
  it(`sends the browser to ${host}`, async () => {
    const to = new URL((await squareSite(mode, appId).connect()).headers.get("location")!);
    expect(`${to.origin}${to.pathname}`).toBe(`${host}/oauth2/authorize`);
    const { state, ...query } = Object.fromEntries(to.searchParams);
    expect(state).toBeTruthy();
    expect(query).toEqual({ client_id: appId, scope: "MERCHANT_PROFILE_READ", ...session });
  });

  it(`swaps the code at ${host}`, async () => {
    const w = squareSite(mode, appId);
    expect((await w.comeBack(await w.connect())).status).toBe(200);
    expect(w.calls[0]).toEqual({
      url: `${host}/oauth2/token`,
      body: { client_id: appId, client_secret: "the-app-secret", code: "the-code", grant_type: "authorization_code", redirect_uri: `${BROKER}/square/callback` },
    });
    expect(w.calls.filter((c) => c.url.includes("squareup"))).toHaveLength(1);
  });
});

describe.each([
  { mode: "test", appId: "sq0idp-app", other: "sandbox-sq0idb-app" },
  { mode: "live", appId: "sandbox-sq0idb-app", other: "sq0idp-app" },
  { mode: "live", appId: " sandbox-sq0idb-app", other: "sq0idp-app" }, // as pasted, with a leading space
])("a $mode site holding the other environment's Square app", ({ mode, appId, other }) => {
  it("does not start a connection", async () => {
    const res = await squareSite(mode, appId).connect();
    expect(res.status).toBe(500);
    expect(await res.text()).toContain("BROKER_MODE and SQUARE_APPLICATION_ID disagree");
  });

  it("never sends the secret, even for a connection started before the setting changed", async () => {
    const w = squareSite(mode, other);
    const start = await w.connect();
    w.s.env.SQUARE_APPLICATION_ID = appId;
    expect((await w.comeBack(start)).status).toBe(502);
    expect(w.calls).toEqual([]);
  });
});
