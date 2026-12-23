# Design notes

These notes explain why Gatehouse is built the way it is: each decision, what it costs, and what
was got wrong along the way. They are written so the project can be explained without the code open.

## 1. The shape

Three servers, each in its own Maven module, plus a shared library.

| Module | What it is | Talks to |
|---|---|---|
| `core` | Token signing and verification, PKCE, DPoP, key fetching. Plain Java, no Spring. | nothing |
| `auth-server` | The authorization server. The only part that sees passwords. | its database |
| `gateway` | The single public entry. Verifies, authorizes, limits, forwards. Serves the website. | auth server, services |
| `demo-api` | A notes service that exists to be protected. | auth server (for keys) |
| `stack` | Starts all three in one process for local use, and holds the end-to-end tests. | all |

The gateway is the only address the public sees, so the authorization server's *issuer* is the
gateway's address. The sign-in pages, token endpoint and key list are reached through the gateway
like everything else. This is how real deployments are laid out, and it means one origin, one TLS
certificate and one place to rate-limit sign-in attempts.

**Why three and not one.** Separating them is the point of the pattern. The authorization server
holds the signing key and the password hashes; if the gateway or a service is compromised, neither
of those is in its memory. The gateway holds only public keys.

## 2. Why the protocol is written by hand

Spring Security and Spring Authorization Server would do most of this from configuration. This
project does not use them, on purpose: the goal is to understand and show the protocol, and a
project that is mostly configuration shows neither.

That choice has a cost, and it should be said plainly. Hand-written security code is how
vulnerabilities are made. A real deployment should use a maintained server such as Keycloak or
Spring Authorization Server. What this project does to earn some trust is narrow its choices
(one algorithm, one curve, one flow per kind of client), check itself against the examples
printed in the specifications, and test the attacks, not only the happy path.

`core` uses only the JDK for cryptography. The JDK can produce ECDSA signatures in the raw
`R || S` form that JWS needs (`SHA256withECDSAinP1363Format`), so no signature-format conversion is
written by hand.

## 3. Tokens

- **One algorithm: ES256.** The verifier never takes the algorithm from the token as an
  instruction. It checks that the header says ES256 and refuses anything else. That one rule is
  what defeats both `alg: none` tokens and key-confusion attacks, where a token signed with HMAC
  using the public key as the secret is accepted by a verifier that lets the token choose.
- **The token type is checked.** Access tokens carry `typ: at+jwt` (RFC 9068). An ID token is
  signed by the same key and would otherwise pass verification, so without this check an ID token
  could be used to call an API.
- **Duplicate JSON keys are an error.** If two parsers disagree on which duplicate wins, a token
  can pass one check and be read differently by the next.
- **A key's id is its thumbprint** (RFC 7638). An id can then never be reused for a different key.
- **JWK points are checked against the curve equation.** A public key that is not on the curve
  can be used to attack code that skips this check. It matters here because DPoP proofs carry a
  key chosen by the caller.
- **Five-minute access tokens.** Short enough that a leaked one expires quickly, long enough
  that refreshes are rare.

## 4. Signing in

- **PKCE is required, S256 only.** The `plain` method is refused. A browser or phone app cannot
  keep a client secret, so PKCE is what proves that the party redeeming a code is the party that
  started the sign-in.
- **Redirect addresses are matched as exact strings.** No prefixes, no patterns, no
  case-folding. Loose matching is the classic way a code ends up at an attacker's address.
- **Two kinds of error.** Until the client and the redirect address are both proven valid, an
  error is shown on a page here and nothing is sent anywhere. After that, errors go back to the
  client's address. Getting this backwards turns the server into an open redirector.
- **No implicit flow and no password grant.** Both are removed in OAuth 2.1.
- **Repeated parameters are refused**, at the authorization endpoint and the token endpoint.
- **The sign-in pages contain no script.** Their content policy has no `script-src` at all, so
  even a successful HTML injection could not run code where the password is typed.
- **Sessions.** A random id in an `HttpOnly`, `SameSite=Lax` cookie; only its hash is stored. A
  new id is issued at every sign-in, so an id planted before login is never promoted.
- **CSRF.** The two forms use a double-submit token: the same random value in a
  `SameSite=Strict` cookie and a hidden field, compared in constant time.
- **Throttling.** Five wrong passwords lock a username for a minute. The trade-off is real:
  an attacker can lock someone out on purpose. The lock is short for that reason, and the gateway
  separately limits attempts per address. An unknown username costs the same hashing time as a
  known one and gets the same message, so the page does not reveal which accounts exist.
- **Passwords** are hashed with PBKDF2-HMAC-SHA256 at 600,000 iterations. The stored text
  records the algorithm and count, so the count can be raised later and old hashes still verify.

## 5. Codes and refresh tokens

Both are long random values. Only a SHA-256 hash is stored, so a leaked database does not hand
out working credentials. A fast hash is correct here because the inputs have 256 bits of entropy;
slow hashing is for passwords, which do not.

**Single use is enforced by one SQL statement**, not by read-then-write:

```sql
UPDATE auth_codes SET used = TRUE WHERE code_hash = ? AND used = FALSE
```

The row count says whether this request was the one that claimed it. Two requests racing with the
same code cannot both win, and a test fires twelve at once to prove it.

**A code used twice revokes what the first use issued.** If a code is seen twice, someone other
than the real client may have it.

**Refresh tokens rotate.** Each works once and returns a new one from the same *family*. If a
used token is presented again, two parties hold copies and the server cannot know which is the
thief, so the whole family is revoked: the stale copy fails and so does the newest token. The cost
is that a legitimate client that retries a refresh after a network failure will be signed out.
That is the accepted trade-off of rotation.

**Access tokens carry the family id** (`sid`). Revoking a sign-in therefore also marks every
access token descended from it, which introspection reports as inactive.

## 6. DPoP: tokens tied to a key

A bearer token works for whoever holds it. With DPoP (RFC 9449) the client generates a key pair,
and each request carries a small signed proof. The access token names the key's thumbprint in
`cnf.jkt`. A proof is checked for:

1. its type and algorithm;
2. a signature that matches the public key it carries;
3. the HTTP method and URL of this request;
4. an age of at most 60 seconds either way;
5. a hash of the access token it accompanies;
6. an id that has not been seen before;
7. a key whose thumbprint matches the token's.

Details that matter:

- **A bound token cannot be downgraded.** Sent with the `Bearer` scheme and no proof, it is
  refused. Without this, stealing the token would still be enough.
- **The replay cache fails closed.** It has a hard size limit. When full it refuses new proofs
  instead of forgetting old ones, because forgetting would silently reopen the replay window.
  Entries are kept for twice the acceptance window, so a proof stays remembered for as long as
  it could be accepted.
- **Refresh tokens are bound too.** A stolen refresh token is refused without the key, and the
  failed attempt does not lock out the owner.
- **In the browser the private key is non-extractable.** The lab page's own code cannot read
  it; it can only ask the browser to sign.

What DPoP does not solve: malicious script running in the page can still ask the browser to sign
while the page is open. DPoP stops a token being used *elsewhere*. It does not replace a strict
content policy, which the site also has.

Not implemented: server-provided nonces (RFC 9449 section 8), which would tighten the time window
further.

## 7. Revocation, and the trade-off it forces

A signed token can be verified with no network call. That is why gateways scale. It also means
the token stays valid until it expires, even if it was revoked a second ago.

Gatehouse does not pretend otherwise. Each route chooses:

- **Ordinary routes** verify the signature only. A revoked token works until expiry, at most
  five minutes.
- **Routes marked `introspect: true`** also ask the authorization server on every request. They
  stop a revoked token at once and pay one extra call per request.

If the authorization server cannot be reached, an introspecting route answers 503. It fails
closed: when revocation cannot be checked, a sensitive route does not guess. One test shows both
halves of this trade-off with the same token.

## 8. Signing keys

One key signs. The key that will sign next is already published as a **standby**. Rotating
retires the signing key, promotes the standby and creates a new standby. The retired public key
stays published until every token it signed has expired.

The standby exists because of a mistake in the first version; see section 12.

Private keys are stored in the database. That is acceptable for a demonstration and wrong for
production, where they belong in a key management service or hardware module that signs without
releasing the key.

## 9. The gateway

Every routed request passes these steps in order and stops at the first refusal:

1. The path must be unambiguous and match a route.
2. The caller's address must be within a coarse rate limit.
3. The token and its proof must verify.
4. The token must carry the route's scopes and roles.
5. On a sensitive route, the token must not be revoked.
6. The caller must be within the route's rate limit.
7. The route's circuit must not be open.
8. The request is forwarded.

**Why this order.** The cheap address limit comes first so that a flood of bad tokens cannot
buy unlimited signature checks. The per-caller limit comes after authentication because only
then is the caller known. The circuit check comes last so that a refused request never counts
against the service.

**Paths that can be read two ways are refused.** Dot segments, doubled or encoded slashes,
backslashes, path parameters and double encoding all get a 400. If the gateway chose the rule from
one reading of a path and the service acted on another, the rule could be bypassed, which is a
well-known class of gateway bug. Refusing is simpler and safer than normalising.

**Headers.** Hop-by-hop headers are dropped. Any `X-Auth-*`, `X-Forwarded-*` or `X-Request-Id`
header sent by the caller is discarded, and the gateway sets its own from verified facts. Cookies
are not forwarded to API routes. Request bodies are capped at 1 MiB.

**Rate limiting** is a token bucket per caller and route: a burst size and a refill rate. Bursts
pass, floods get 429 with `Retry-After`, and one caller running dry does not affect another.

**Circuit breaker.** Five consecutive failures open the circuit for eight seconds; requests in
that time are answered at once with 503 and the service is not called. Then exactly one trial
request is let through. Success closes the circuit, failure reopens it.

**The rule table is one YAML list**, first match wins, and a rule with a mistake stops the
gateway from starting.

**The service checks again.** The notes service verifies each token itself and takes the owner
of a note from the token's subject, never from a header or a parameter. A test sends forged
identity headers and shows they change nothing.

Spring Cloud Gateway was not used, for the same reason as section 2. The proxy is a servlet
filter and the JDK's HTTP client on virtual threads, which keeps blocking code simple.

## 10. What is kept in memory

The replay cache, the rate-limit buckets, the circuit states and the login throttle live in each
process's memory. That is correct for one instance and wrong for several: two gateways would each
allow the full rate and would not see each other's proofs. Running more than one instance needs
that state in a shared store such as Redis. The interfaces are small enough to swap.

The database is H2 in a file, chosen so the project runs with no setup. The SQL is plain, apart
from `MERGE`, and would move to PostgreSQL with small changes.

## 11. How it is tested

206 tests, in four groups:

- **`core` (83):** the cryptography and verification rules, including the published examples
  from RFC 7636 (PKCE) and RFC 9449 (key thumbprint), and concurrency tests on the replay cache.
- **`gateway` (23):** the rate limiter, circuit breaker and route rules, each alone, with a clock
  the test controls.
- **`auth-server` (19):** everything that depends on time (code, token, session and key
  lifetimes) using a clock the test moves by hand, plus a check that the database holds no
  usable secret.
- **`stack` (81):** end-to-end. The three real servers start on free ports and the tests talk to
  them over real HTTP, through the gateway, following the sign-in pages by hand. Nothing is mocked.

**Do the tests catch broken code?** To check, five security checks were disabled one at a time
and the suite was run against each:

| Check disabled | Tests that failed |
|---|---|
| The proof's key must match the token's | 2 |
| The token's audience must match | 2 |
| Ambiguous paths are refused | 2 |
| A refresh token works once | 2 |
| The PKCE verifier must match | 1 |

Every break was caught. This is a spot check of five checks, not a measure of the whole suite.

## 12. Mistakes found while building it

- **Key rotation broke new tokens.** The gateway caches the key list and refetches at most once
  every ten seconds, so that made-up key ids cannot force a fetch per request. In the first
  version, rotating created a new key and signed with it immediately, so for up to ten seconds
  the gateway refused every new token. The fix is the standby key: the next key is published
  before it is ever used.
- **A circuit could stay half-open forever.** The first forwarding code reported the result to
  the breaker in several places. A request that failed before it was sent, such as an oversized
  body, would take the trial slot and never give it back. The result is now reported in one
  `finally` block, and the body is read before the breaker is asked.
- **Shared rate limits made tests interfere.** Tests sign in as the same sample users, so one
  test's requests drained another's bucket. The limits became configuration, set high for tests,
  with one route keeping a small fixed limit for the flood test.
- **The lab shortened sentences.** The code that abbreviates long tokens for display also cut
  error messages in half. It now shortens only strings with no spaces.

## 13. What is not here

Dynamic client registration, the device flow, pushed authorization requests, DPoP nonces, mutual
TLS, user registration, password reset, multi-factor sign-in, encrypted tokens, and shared state
for more than one instance. TLS is expected to be terminated in front of the gateway. In demo
mode the sample accounts have a published password, and the lab publishes the gateway's rule
table and decision feed; both are switched off with one setting.

## 14. Questions worth being able to answer

**Why can't a stolen access token be used?** It names the thumbprint of the client's key.
Every request needs a fresh proof signed by that key for that exact method and URL, and the
private key never left the client.

**What stops an intercepted authorization code?** PKCE. The code is useless without the verifier,
whose hash was fixed when the sign-in started, and here it is also useless without the DPoP key.

**How does the server notice a stolen refresh token?** Each works once. Whichever party uses its
copy second presents a used token, and the server revokes the whole family.

**Why does the gateway verify tokens locally, and when is that not enough?** Local verification
needs no network call. It cannot see revocation, so sensitive routes also introspect.

**401 or 403?** 401: the caller is not authenticated, or the token is bad. 403: the token is
fine and the answer is still no.

**Why is the algorithm fixed?** A verifier that lets the token choose its algorithm can be told to
use none, or to use the public key as an HMAC secret.

**Why does the gateway refuse odd paths instead of cleaning them?** Because the service behind it
may clean them differently, and the difference is the vulnerability.

**What changes for two gateway instances?** The replay cache, rate-limit buckets and circuit
state must move to a shared store.
