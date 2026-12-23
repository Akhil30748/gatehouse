# Gatehouse

[![tests](https://github.com/Akhil30748/gatehouse/actions/workflows/tests.yml/badge.svg)](https://github.com/Akhil30748/gatehouse/actions/workflows/tests.yml)

An OAuth 2.1 authorization server and an API gateway, written in Java 21 from the published
specifications, with a website that explains them and a lab where you attack the running system.

![The Gatehouse home page: a headline and an animated checkpoint that inspects requests](docs/landing.png)

## What it is

Every request to a protected system is asked two questions: who are you, and what are you allowed
to do? Two pieces of software ask them.

- The **authorization server** signs people and services in, asks what an app may do on their
  behalf, and issues signed tokens that say so. It is the only part that sees a password.
- The **API gateway** is the single public door in front of your services. It checks the token
  and the rule for the route on every request, limits how fast each caller may go, and stops
  calling a service that keeps failing.

The website served by the gateway explains both in plain words: why systems need them, where they
are used, and what each term means. This README covers the code.

| How a sign-in works, step by step | The lab: a forged proof is refused |
|---|---|
| ![An animated diagram of the sign-in flow across five parts](docs/how.png) | ![The lab showing a request, the gateway's 401 answer and the reason](docs/attack.png) |

| The sign-in page, served with no scripts | Your token, opened and explained |
|---|---|
| ![The authorization server's sign-in page](docs/signin.png) | ![The access token shown as a ticket with each claim explained](docs/pass.png) |

## What is implemented

**Authorization server**

- Authorization code flow with PKCE (S256 required), refresh tokens and client credentials
- Access tokens as signed JWTs (ES256, RFC 9068), valid for five minutes
- Tokens bound to the client's key with DPoP (RFC 9449), with replay detection
- Refresh token rotation: each token works once, and reuse ends the whole sign-in
- Sign-in and consent pages that run no scripts, with CSRF protection and login throttling
- Token revocation (RFC 7009) and introspection (RFC 7662)
- Server metadata (RFC 8414), a public key list, and key rotation that breaks no live token
- An OpenID Connect subset: ID token with nonce, and the userinfo endpoint

**API gateway**

- Verifies signature, issuer, audience, expiry and the DPoP proof without a network call
- A rule table in YAML: path, methods, required scopes and roles, upstream
- Live revocation checks on routes marked sensitive
- A token-bucket rate limiter for each caller and route
- A circuit breaker for each route
- Refuses paths that two servers could read differently
- Strips identity headers sent by callers and sets its own from verified facts

Token signing, PKCE, DPoP, the reverse proxy, the rate limiter and the circuit breaker are written
by hand. Spring Boot provides the web server and configuration; no security framework is used.
[DESIGN.md](DESIGN.md) explains each decision and its cost.

## Run it

You need JDK 21 or newer and Maven 3.9 or newer.

```bash
mvn -q -DskipTests install
java -jar stack/target/gatehouse-stack-1.0.0-exec.jar
```

Then open <http://localhost:9000>. Use `localhost`, not `127.0.0.1`: the server's name is part of
what tokens and proofs are checked against.

This starts all three servers in one process. The gateway listens on port 9000. The authorization
server (9001) and the notes service (9002) listen on the local machine only and are reached
through the gateway.

Demo mode is on by default. It creates three sample accounts and shows them on the sign-in page,
so the lab works with one click. **Turn it off for any real use**; see Configuration.

### A service signing in as itself

```bash
curl -s -u reports-service:dev-only-reports-secret \
     -d grant_type=client_credentials -d scope=notes:read \
     http://localhost:9000/oauth2/token
```

Send the `access_token` from the answer as `Authorization: Bearer <token>` to
`http://localhost:9000/api/notes`. Then try it without the token, or against `/api/admin/stats`.

## Tests

```bash
mvn test
```

206 tests in four groups:

| Module | Tests | What they cover |
|---|---|---|
| `core` | 83 | Signing, verification, PKCE and DPoP rules, with the examples from RFC 7636 and RFC 9449 |
| `gateway` | 23 | Rate limiter, circuit breaker and route rules, with a clock the test controls |
| `auth-server` | 19 | Code, token, session and key lifetimes, and what the database stores |
| `stack` | 81 | End to end: three real servers over real HTTP, including every attack in the lab |

To check that the tests catch broken code, five security checks were disabled one at a time and
the suite was run against each. The results are in [DESIGN.md](DESIGN.md#11-how-it-is-tested).

## Layout

```
core/         token signing and verification, PKCE, DPoP (plain Java)
auth-server/  the authorization server
gateway/      the gateway, its rule table, and the website (src/main/resources/static)
demo-api/     a notes service to protect
stack/        starts all three in one process; holds the end-to-end tests
```

## Configuration

Settings are read from environment variables. The defaults suit a local demo.

| Variable | Default | Meaning |
|---|---|---|
| `GATEHOUSE_ISSUER` | `http://localhost:9000` | The public address. Tokens and proofs are checked against it. |
| `GATEHOUSE_PUBLIC_URL` | `http://localhost:9000` | The gateway's public address. Normally the same as the issuer. |
| `GATEHOUSE_DEMO` | `true` | Sample accounts, sample clients, and the lab's live feed. Set to `false` for real use. |
| `GATEHOUSE_DEMO_PASSWORD` | `gatehouse-demo` | Password of the sample accounts in demo mode. |
| `GATEHOUSE_GATEWAY_SECRET` | a development value | The gateway's own secret for revocation checks. Change it. |
| `GATEHOUSE_REPORTS_SECRET` | a development value | Secret of the sample service client. Change it. |
| `GATEHOUSE_DATA` | `./data` | Where the authorization server keeps its database. |
| `GATEHOUSE_BIND` | `127.0.0.1` | The network address the servers listen on. |
| `GATEHOUSE_AUTH_URL`, `GATEHOUSE_API_URL` | local ports | Where the gateway finds the other two servers. |

The rule table is in [`gateway/src/main/resources/gateway.yml`](gateway/src/main/resources/gateway.yml).

Each server also builds as its own jar (`auth-server/target/*-exec.jar` and so on) for running
them separately. Put TLS in front of the gateway; the servers themselves speak plain HTTP.

## Limits

This is a complete, tested implementation built to understand these standards and to show how
they work. It is not a replacement for a maintained product, and a real deployment should use one,
such as Keycloak or Spring Authorization Server.

- Signing keys are stored in the database. Production keys belong in a key management service.
- Replay, rate-limit and circuit state is held in memory, so it suits one instance of each server.
- There is no user registration, password reset or multi-factor sign-in.
- The notes service keeps its data in memory. It exists to be protected, not to store notes.

[DESIGN.md](DESIGN.md#13-what-is-not-here) has the full list.

## Credits

Built by Sai Akhil Boddepalli (Hyderabad, India), who designed, directed and tested it.
The accounts shown on the sign-in page are sample accounts. The project was built with the help
of AI coding tools. Fonts: Instrument Serif and IBM Plex, under the SIL Open Font Licence.

Licence: MIT.
