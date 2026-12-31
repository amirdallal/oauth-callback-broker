import { describe, expect, it } from "vitest";
import { nonceFor, peekState, signRequest, signState, verifyRequest, verifyState } from "@/lib/core/protocol";
import { squareSignature, validSquareSignature } from "@/lib/providers/square";
import { SITE_A, NOW, SITE_B } from "./helpers";

/* The signatures both ways: the state a site signs for the broker, the requests between them, and Square's own. */

describe("the OAuth state", () => {
  it("names the provider and the site, and verifies with that site's key", () => {
    const s = signState("square", "site-a", SITE_A.key, 600, NOW);
    expect(peekState(s)).toMatchObject({ provider: "square", site: "site-a" });
    expect(verifyState(s, SITE_A.key, "square", NOW)).toMatchObject({ provider: "square", site: "site-a" });
  });

  it("is refused with another site's key", () => {
    expect(verifyState(signState("square", "site-a", SITE_A.key, 600, NOW), SITE_B.key, "square", NOW)).toBe("signature");
  });

  it("is refused for another provider than the one it was made for", () => {
    expect(verifyState(signState("demo", "site-a", SITE_A.key, 600, NOW), SITE_A.key, "square", NOW)).toBe("provider");
  });

  it("is refused when the payload is changed (another site or provider named, or a later expiry)", () => {
    const [v, payload, sig] = signState("square", "site-a", SITE_A.key, 600, NOW).split(".");
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
    for (const change of [{ site: "site-b" }, { provider: "demo" }, { exp: claims.exp + 3600 }]) {
      const forged = Buffer.from(JSON.stringify({ ...claims, ...change })).toString("base64url");
      expect(verifyState(`${v}.${forged}.${sig}`, SITE_A.key, "square", NOW)).toBe("signature");
    }
  });

  it("is refused once expired, and when it claims to live longer than 15 minutes", () => {
    const s = signState("square", "site-a", SITE_A.key, 600, NOW);
    expect(verifyState(s, SITE_A.key, "square", NOW + 599_000)).toMatchObject({ site: "site-a" });
    expect(verifyState(s, SITE_A.key, "square", NOW + 600_000)).toBe("expired");
    expect(verifyState(signState("square", "site-a", SITE_A.key, 24 * 3600, NOW), SITE_A.key, "square", NOW)).toBe("expired");
  });

  it("is refused when it is not a state at all", () => {
    for (const s of ["", "abc", "v1.x.y", "v2.a.b", "v1..sig"]) expect(typeof verifyState(s, SITE_A.key, "square", NOW)).toBe("string");
    expect(verifyState(`${signState("square", "site-a", SITE_A.key, 600, NOW)}.extra`, SITE_A.key, "square", NOW)).toBe("malformed");
  });

  it("carries the nonce a site passes in, so the site can keep only its hash in the state", () => {
    const s = signState("square", "site-a", SITE_A.key, 600, NOW, nonceFor("browser-secret"));
    expect(peekState(s)!.nonce).toBe(nonceFor("browser-secret"));
    expect(peekState(s)!.nonce).not.toContain("browser-secret");
  });

  it("is new every time", () => {
    expect(signState("square", "site-a", SITE_A.key, 600, NOW)).not.toBe(signState("square", "site-a", SITE_A.key, 600, NOW));
  });
});

describe("signed requests", () => {
  const body = JSON.stringify({ site: "site-a", account: "M1" });
  const h = signRequest("square:account:POST", SITE_A.key, body, NOW);

  it("verify with the same key, purpose and body", () => {
    expect(verifyRequest("square:account:POST", SITE_A.key, body, h, NOW)).toBe(true);
  });

  it("are refused for another purpose or provider, another key, another body, or no header", () => {
    expect(verifyRequest("square:account:DELETE", SITE_A.key, body, h, NOW)).toBe(false);
    expect(verifyRequest("demo:account:POST", SITE_A.key, body, h, NOW)).toBe(false);
    expect(verifyRequest("square:webhook", SITE_A.key, body, h, NOW)).toBe(false);
    expect(verifyRequest("square:account:POST", SITE_B.key, body, h, NOW)).toBe(false);
    expect(verifyRequest("square:account:POST", SITE_A.key, body.replace("M1", "M2"), h, NOW)).toBe(false);
    expect(verifyRequest("square:account:POST", SITE_A.key, body, null, NOW)).toBe(false);
    expect(verifyRequest("square:account:POST", SITE_A.key, body, "t=1,v1=", NOW)).toBe(false);
  });

  it("are refused more than 5 minutes from their time", () => {
    expect(verifyRequest("square:account:POST", SITE_A.key, body, h, NOW + 299_000)).toBe(true);
    expect(verifyRequest("square:account:POST", SITE_A.key, body, h, NOW + 301_000)).toBe(false);
    expect(verifyRequest("square:account:POST", SITE_A.key, body, h, NOW - 301_000)).toBe(false);
  });
});

describe("Square's webhook signature (the Square module)", () => {
  const url = "https://broker.test/square/webhook";
  const body = '{"merchant_id":"M1"}';

  it("matches Square's documented scheme: base64 HMAC-SHA256 of URL + body", () => {
    // From developer.squareup.com/docs/webhooks/step3validate: the URL and body are concatenated, then signed.
    expect(squareSignature("k", url, body)).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(validSquareSignature(["k"], url, body, squareSignature("k", url, body))).toBe(true);
  });

  it("matches Square's published known-answer vector", () => {
    // Square's own example (developer.squareup.com/docs/webhooks/step3validate): key asdf1234, this URL and body.
    // Also reproduced outside this code: printf '%s' 'https://example.com/webhook{"hello":"world"}' |
    //   openssl dgst -sha256 -hmac asdf1234 -binary | base64
    const known = "2kRE5qRU2tR+tBGlDwMEw2avJ7QM4ikPYD/PJ3bd9Og=";
    expect(squareSignature("asdf1234", "https://example.com/webhook", '{"hello":"world"}')).toBe(known);
    expect(validSquareSignature(["asdf1234"], "https://example.com/webhook", '{"hello":"world"}', known)).toBe(true);
  });

  it("accepts any configured subscription key, and nothing else", () => {
    const sig = squareSignature("sandbox-subscription", url, body);
    expect(validSquareSignature(["production-subscription", "sandbox-subscription"], url, body, sig)).toBe(true);
    expect(validSquareSignature(["production-subscription"], url, body, sig)).toBe(false);
    expect(validSquareSignature(["sandbox-subscription"], "https://elsewhere.test/square/webhook", body, sig)).toBe(false);
    expect(validSquareSignature(["sandbox-subscription"], url, body + " ", sig)).toBe(false);
    expect(validSquareSignature(["sandbox-subscription"], url, body, null)).toBe(false);
  });
});
