# Threat model

What oauth-callback-broker protects, what it trusts, and what an attacker can and cannot do. Every "cannot" below
names the test that proves it. File and line references are to this repository.

## The parts

| Part | Holds | Trusts |
|---|---|---|
| Provider (Square, Stripe) | The app's OAuth settings and its webhook signing secret | Its registered redirect URL and webhook URL |
| Broker (this repo) | One key per site (`BROKER_SITE_KEY_<ID>`), each provider's webhook signing secret, the account map | A message only when a site's key or the provider's secret signed it |
| Account map (Redis) | `broker:<provider>:<mode>:account:<account id>` = site id and registration time; applied revoke event ids. No token, no key, no event body | Nothing: it is data, and a malformed answer is treated as an outage |
| Site (your app, `examples/site/`) | Its own broker key, its provider app secret, its account tokens | The broker only when its own key signed the message |

## What the broker never holds

- **No provider app secret.** The Square application secret and the Stripe secret key stay on each site; the broker
  never swaps an OAuth code and never calls a provider. `tests/registry.test.ts` ("has no app secret anywhere in it")
  builds the broker from an environment that contains `SQUARE_APPLICATION_SECRET`, `STRIPE_SECRET_KEY` and
  `STRIPE_CLIENT_SECRET` and checks none of them is in it. `tests/e2e.test.ts` ("connects") checks the code swap is
  made by the site, not the broker.
- **No account token and no event.** The store keeps only, per mode, account id to site id and
  registration time, and the ids of applied revokes (`lib/core/store.ts`).

It does hold secrets of its own: the site keys and the provider webhook signing secrets. Treat its environment as
secret.

## Never an open redirect

The broker's only redirect is in `callback()` (`lib/core/broker.ts`). Its target is always
`new URL(provider.sitePaths.callback, site.origin)`: a fixed path from the provider module, on the origin of a site
from `BROKER_SITES`. The site is taken from the `state`, and the redirect happens only when:

1. the state parses as `v1.<payload>.<sig>` with all four claims (`provider`, `site`, `nonce`, `exp`);
2. the named site is configured;
3. the signature is that site's key over `"state\n" + payload` (constant-time compare);
4. the state was made for this provider;
5. it has not expired and does not claim to live more than 15 minutes.

Anything else gets a plain 400 page and **no `Location` header**. Only the provider's own answer parameters
(`code`, `error`, ...) are copied onto the target, as query values; nothing from the request picks the host or path.

Proof:

- `tests/broker.test.ts`, "shows a plain error page and redirects nowhere for a bad, forged, expired, unknown-site or
  other-provider state", and the same test in `tests/stripe.test.ts`.
- `tests/e2e.test.ts`, "the broker sends nobody anywhere for a state the named site did not sign": a real state
  re-targeted at another site is refused.

The broker does not check which browser arrives: a valid state from any browser is sent on to the named site's
callback. Binding the connection to the browser that pressed Connect is the **site's** job (its nonce cookie):
`tests/e2e.test.ts`, "the site, not the broker, refuses a browser that did not start the connection".
- `tests/protocol.test.ts`: a changed payload (another site, provider or later expiry) fails the signature.
- Mutation: removing the provider check in `verifyState()` (`lib/core/protocol.ts`) turns three of these tests red.

`BROKER_SITES` itself is trusted: whoever can set the broker's environment can send logins anywhere. Origins must be
`https://` with no path (`http://` only for `localhost`); anything else is left out at start-up
(`tests/registry.test.ts`).

## Someone steals one site's key

With site A's key an attacker **can**:

- make valid states for site A, so the broker will send a browser to **site A's** callback. Site A's own checks stop
  this becoming a login-CSRF: `examples/site/site.ts` accepts a callback only from its signed-in owner, and only when
  the state's nonce is the hash of the secret in the cookie it set when that browser pressed Connect
  (`tests/e2e.test.ts`: the missing-nonce, planted-cookie and not-the-owner cases).
- register or remove accounts **for site A**: claim any provider account no site holds yet, so that account's events
  go to site A's configured origin (not to the attacker), and the rightful site gets 409 until it is released. **The
  broker trusts a site's key to say which accounts it connected**: it cannot check this without the provider app
  secret, which it deliberately does not hold. There is no limit on how many accounts one site may claim. The example
  site ignores forwarded events for accounts it does not hold (`tests/e2e.test.ts`, "ignores a forwarded event for an
  account it does not hold").
- send site A messages that look like they came from the broker (forged webhooks, such as fake payment events, if the
  attacker can reach site A). The key is shared by broker and site, so it signs both ways. A site should confirm
  anything that moves money with the provider's API before acting on it.

The attacker **cannot**:

- redirect a browser to any origin other than site A's configured one, or to any other path;
- sign for site B, or make the broker forward site B's events anywhere (`tests/protocol.test.ts`, "is refused with
  another site's key"; `tests/broker.test.ts`, account requests signed with another site's key get 401);
- remove an account another site holds (`tests/broker.test.ts`, "a second site gets 409, and cannot remove it");
- read events: the broker only pushes them to the site's origin.

Response: put a new key in both places (`BROKER_SITE_KEY_<ID>` on the broker and `BROKER_KEY` on the site) and
redeploy both. Check the account map for accounts registered to that site that it should not hold.

## Replay windows

| Message | Window | What a replay inside the window gets |
|---|---|---|
| OAuth `state` | Its `exp`, at most 15 minutes | A redirect to the same site's callback, which then needs the browser's nonce cookie and an unused provider code |
| Site to broker, account POST / DELETE | 5 minutes either side of `t` | The same registration again: both are idempotent |
| Broker to site, forwarded webhook | 5 minutes either side of `t` | The same event again: sites handle each event id once (`examples/site/site.ts`) |
| Stripe to broker | 5 minutes either side of `t` (Stripe's default tolerance) | The same event forwarded again, handled once by the site; a revoke is not applied twice |
| Square to broker | **None**: Square's signature has no timestamp | The same event forwarded again at any time, handled once by the site; a revoke is not applied twice |

Proof: `tests/protocol.test.ts` ("are refused more than 5 minutes from their time"), `tests/stripe.test.ts` ("is
refused more than 5 minutes from its timestamp"), and `tests/e2e.test.ts` ("refuses a captured Stripe delivery after
5 minutes", "refuses a captured forward replayed at the site with a changed body, while it is still fresh", and the
same forward unchanged 5 minutes later).

Delivery is **at least once**, so **a site must ignore repeats by event id**, and mark an id done only after its work
succeeded (a failed handler answers non-2xx, so the provider delivers again: `tests/site.test.ts`). The example does
this in memory; a real site keeps the ids in its database. The broker re-signs each delivery with a fresh time, so
the site's own replay window does not help against a replayed provider delivery; the event-id check does.

A replayed "access revoked" event cannot remove a newer registration. The broker remembers each applied revoke's
event id for 400 days (`REVOKE_MEMORY_SECONDS` in `lib/core/store.ts`) and does not forward or apply it again; and it
never releases a registration made after the revoke was created (the map keeps each registration's time; a repeat
registration by the same site moves it to the new time). So a merchant who disconnects and reconnects keeps receiving
events when the old revoke is replayed, including a revoke that was never applied because the site was down at the
time (`tests/authority.test.ts`, "a revoke is applied once, and never to a newer registration"). A side effect: a
genuine revoke that arrives after the same site registered the account again is ignored, which is what the site
wants. The broker cannot tell a re-authorisation from a routine re-sync, so a site registers an account only
after a completed connection: a re-sync while a genuine revoke is still being retried would make that revoke look
older and drop it, leaving the site holding a dead account until it disconnects it. A revoke event that carries no creation time is ignored too, never forwarded or applied: the broker cannot
tell it apart from a replay; the site keeps the account until it disconnects it itself. The broker's clock sets the registration time and the provider's the event
time; a broker clock running ahead can make a genuine revoke look older than the registration, which keeps the
account mapped (its events still go to the site that holds it) rather than dropping it.

Signed requests name the provider and purpose but not the broker. Use a different key for each broker a site talks to.

## Test and live secrets

Test and live never share authority. Each registration names its mode (`"live"` or `"test"`) in the signed body, and
live and test registrations are kept under different keys in the account map. The mode of an event is the mode of the
key that signed it, and the broker looks the account up, forwards and releases only in that mode.

Stripe: the broker also routes an event only when its `livemode` matches the kind of secret that signed it, and
refuses a body that has `livemode` more than once at its top level (`JSON.parse` keeps the last value, a site's
parser may keep the first). So the test-mode secret can never sign a live event, and an event it signs can neither
reach nor deauthorize a live registration (`tests/authority.test.ts`, "a test-mode secret cannot reach or deauthorize
a live registration", "refuses a body whose top-level livemode appears more than once").

A live Connect endpoint also receives test-mode events, signed with its live secret ("your production webhook URLs
receive both live and test webhooks", docs.stripe.com/connect/webhooks). The broker answers such an event (exactly
one top-level `livemode`, `false`) 200 and drops it before it looks up any account, so Stripe does not retry it for
days and it can neither reach nor release a registration of either mode (`tests/authority.test.ts`, "acknowledges and
drops a test-mode event signed with the live secret, touching no registration"). A live-signed body whose `livemode`
is missing, repeated or not a boolean is still refused with 401.

Square: the sandbox signature key signs mode `test` events. Anyone holding it can sign events for any merchant id, but
they reach only merchants registered in sandbox, never a production one (`tests/authority.test.ts`, "the sandbox key
cannot reach or revoke a production merchant"). Keep it secret all the same: it can still forge sandbox events for
your sites' sandbox registrations.

## When something is down

| Down | Callbacks | Webhooks | Account registration |
|---|---|---|---|
| Account map (Redis), or it answers malformed data | Work: they do not use it | 503, so the provider delivers again later | 503 |
| A site | The browser reaches the site's error | 502 to the provider, so it delivers again later; logged | Not affected |
| Provider webhook secret not set | Work | 503 | Work |

A revoke event that reached the site but could not be recorded in the account map is answered 503, so the provider
delivers it again (`tests/stripe.test.ts`, "answers 503 when a revoke ... could not be recorded").

The store fails closed: only an explicit `null` from Redis means "no site for this account". Any other answer that is
not well formed for its command (not JSON, no `result`, a number where a site was expected) is an error, so the
webhook answers 503 and the provider retries, instead of acknowledging and dropping the event (`tests/store.test.ts`,
"the Upstash client fails closed"). The Redis URL and token are taken only as a complete pair from one family of
variables, so a URL from one database is never sent another database's token.

Providers retry on their own schedule (Stripe: up to three days in live mode). An event for an account **no site has
registered** is answered 200 and dropped, with a log line: it is not retried. Register a site's account before you
point the provider's webhooks at the broker, or the events in between are lost. The same happens when an account is
registered to a site that is **no longer configured** (for example a typo in `BROKER_SITES` or a missing key after a
deploy): its events are acknowledged and dropped. Check the `[broker] site left out` lines after every deploy.

The broker can take up to about 17 seconds on one webhook in the worst case (store 5 s, forward 7 s, release 5 s).
Square waits 10 seconds; a slow answer counts as a failure and Square delivers again.

## Logs

Every refusal, drop and failure is one `[broker]` line. Lines carry provider, site id, account id, event id and event
type. They never carry a key, a signature, a state's signature or an OAuth code (`tests/broker.test.ts` checks a key
never appears). Your host's request logs may still record callback URLs, which include the one-time OAuth code; the
code is useless without the provider app secret, which only the site has, and it expires within minutes.

## Out of scope

- Rate limiting and denial of service: use your host's firewall.
- The provider's own security, and the site's handling of tokens after the code swap.
- Anyone who can change the broker's environment: they control routing by design.

## Not yet proven

No real Square or Stripe account has been run through this code. The provider signature schemes are implemented from
their public documentation and tested against known-answer vectors (Square's published example, and a Stripe vector
computed with `openssl` outside this code), not against a live delivery. The account map's Lua scripts run on a real
Redis only in `tests/redis.test.ts`, which is skipped unless `REDIS_URL` is set (CI sets it, with a Redis
service); Upstash's REST API itself is not
exercised by the tests.
