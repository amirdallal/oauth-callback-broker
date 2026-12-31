# The protocol

Every message between the broker and a site is signed with **that site's key** (HMAC-SHA256), and every signature
names the provider and what it is for, so a value signed for one job or provider is refused for another.

- **State:** `v1.<payload>.<sig>`; payload = base64url(JSON `{"provider", "site", "nonce", "exp"}`), sig =
  base64url(HMAC(key, `"state\n" + payload`)). At most 15 minutes ahead.
- **Requests:** header `x-broker-signature: t=<unix seconds>,v1=<base64url(HMAC(key, purpose + "\n" + t + "\n" +
  body))>`, purpose `<provider>:account:POST`, `<provider>:account:DELETE` or `<provider>:webhook:<mode>`. Refused more
  than 5 minutes from `t`. A site checks a forward against its own mode, so a test-mode event never passes as live.
- **Accounts:** the body is JSON `{"site", "account", "mode"}`, mode `"live"` (Stripe live mode, Square production) or
  `"test"` (Stripe test mode, Square sandbox). Live and test registrations are separate maps: an event signed with a
  test-mode or sandbox key reaches, and can release, only a `test` registration. In each mode the first site to
  register an account holds it; another site gets 409 until it is released, or until the provider says access was
  revoked (after that event reached the site). The broker cannot check that a site really connected an account it
  registers (that needs the app secret it does not hold), so it trusts each site's key for that.
- **Webhooks:** bad provider signature 401; no site for the account in that mode: 200, dropped and logged; a Stripe
  test-mode event signed with the live secret (Stripe sends those to a live Connect endpoint): 200, dropped; site not
  answering 2xx: 502, so the provider delivers again; account map down or answering malformed data: 503. Delivery is
  **at least once**: every delivery the provider makes is forwarded, so a site must handle each event id once and
  mark it done only after its work succeeds (`examples/site/site.ts` does).
- **Revokes:** a revoke releases the account once. One whose event id was already applied (remembered 400 days), or
  that is older than the registration it would remove, is answered 200 and neither forwarded nor applied. So is one
  without a creation time. A repeat registration by the holder moves the registration time forward, so a site
  sends its account POST only after a completed connection, never as a routine re-sync: a re-sync would make a
  revoke still being retried look older than the registration, and it would be dropped.
- **Upgrading:** this version keys the account map by mode and signs forwards with the mode. After deploying it,
  each site connects its accounts again (or sends its account POST again with a `mode`); the old keys are not read.

The [threat model](docs/THREAT-MODEL.md) covers what each part trusts, what a stolen site key allows, the replay
windows and outage behaviour.

