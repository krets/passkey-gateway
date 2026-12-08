# Passkey Auth Gateway: Design Spec

Nov 20, 2026 · @Jesse Kretschmer · revised Dec 4, 2026 (production hardening)

## Purpose

A single passkey-based gate in front of a Traefik Docker host. Private services require a valid session obtained with an approved passkey. Public services pass through without a session check. The gateway is deployment-agnostic: every domain and identity value comes from the environment, and site-specific services live in a gitignored Compose override.

**Goals**

- No SSO provider, no passwords for users, no user directory. A passkey credential is the identity.
- Access survives browser storage purges: a lost session costs one passkey prompt, not a new invite.
- Every passkey comes from a single-use invite: issued by an admin, or by the person themselves after a fresh passkey confirmation, never beyond their passkey limit. Admin approval by pairing code is available as an option.
- Adding a service is a Compose override plus a scope assignment; no proxy config to edit.
- Unknown hosts reveal nothing. Backends never see gateway cookies.

**Non-goals**

- Multi-tenant user management, self-service account recovery, OIDC/OAuth for downstream apps.
- Authenticating non-browser clients in v1. API clients and MCP connectors cannot use passkey sessions; until phase 2 they go on the public list or bypass the gateway. See *MCP clients (phase 2)*.

## Architecture

Traefik routes every request. The `passkey-auth` forwardAuth middleware (defined by the gateway itself, see *Onboarding*) sits on the `websecure` entrypoint, so every router on :443 sends its requests to the gateway's `/verify`. The gateway process runs three listeners:

| Port | Served on | What |
| --- | --- | --- |
| 8080 | `GATEWAY_AUTH_HOST` via Traefik, `/verify` on the Docker network | forwardAuth endpoint, passkey login and enrollment pages |
| 8082 | `GATEWAY_ADMIN_HOST` via Traefik | admin UI over 443 (passkey step-up) |
| 8571 | LAN address, published directly | optional break-glass admin UI (password) |

A background task polls the Traefik API (internal entrypoint only) to discover routers for the admin UI and lint. `gatewayctl`, run with `docker compose exec`, administers the same SQLite database from a shell. The gateway process is the only long-running writer; the CLI writes through its own short-lived connection.

## Configuration

The **identity settings** are `GATEWAY_RP_ID`, `GATEWAY_RP_NAME`, `GATEWAY_AUTH_HOST`, `GATEWAY_ADMIN_HOST` and `GATEWAY_COOKIE_DOMAIN`. Each comes from the environment if set there, otherwise from the database, where the setup wizard stores them (see *Onboarding*). A value in the environment always wins and is shown locked in the wizard. Everything else comes from the environment only: `GATEWAY_COOKIE_NAME` (default `pkg_session`), `GATEWAY_ADMIN_COOKIE_NAME` (default `pkg_admin`), `GATEWAY_FORWARDAUTH_MIDDLEWARE`, and the rest. The identity settings must satisfy:

- the RP ID equals, or is a parent of, the auth and admin hosts;
- the cookie domain covers the auth host. If it does not cover the admin host, the admin host gets its normal session by handoff, like any host outside the zone;
- redirect domains lie inside the cookie domain, and the two cookie names are valid and different.

When the identity is incomplete or inconsistent, the gateway starts in **setup mode** (below), unless the environment alone sets the RP ID, auth host and cookie domain. That is a deployment configured by hand, and it refuses to start, listing the problems, as before. Settings that are not identity settings (cookie names, rate limits, …) always refuse to start when they are invalid.

### No shared zone (host-only cookie)

Setting the cookie domain to the auth host itself (`GATEWAY_COOKIE_DOMAIN=auth.example.com`, the wizard's "sign-in host only") means there is no shared zone. It is for a domain that also holds sites with their own logins (`www.example.com`, a Nextcloud) next to the services to protect, where a shared zone would either send them the session cookie or need a two-label subdomain that an existing `*.example.com` certificate (or Cloudflare's Universal SSL) does not cover.

- The session cookie is host-only on the auth host (no `Domain` attribute). No other host ever receives it.
- The RP ID stays the parent (`example.com`), so passkeys work on the auth and admin hosts.
- Every protected host is outside the zone: it signs in by handoff and needs a scope pattern; `*` does not reach an unscoped host. The admin host takes part in the handoff without a scope (see *Hosts outside the zone*).
- Lint in `router` mode requires the middleware only on routers whose host has a scope, so the domain's other sites raise nothing. `TRAEFIK_CERT_DOMAIN` defaults to the RP ID, and DNS hints refer to it.

## Onboarding

The goal is that `docker compose up -d` with no `.env` is enough to start, and everything else happens in a browser.

**Setup mode.** The gateway starts unconfigured. Nothing is gated, because nothing can be: `/verify` answers 503 to every request, so forwardAuth fails closed, and the auth host serves a "being set up" page. `/healthz` stays healthy. Discovery and the admin host do not run. The LAN listener (:8571, bound to `ADMIN_LAN_BIND`, `127.0.0.1` by default) serves only the setup wizard, whatever `ADMIN_LAN_ENABLED` says.

**Setup token.** Each start in setup mode generates a random token, logs a URL `http://localhost:8571/setup?token=…` (`docker compose logs gateway`) and writes it to `setup-token` next to the database (mode 600). The token is kept in memory only, so a restart replaces it. Opening the URL exchanges the token for a setup cookie (host-only, `HttpOnly`, `SameSite=Strict`) and redirects to a URL without the token. The token is not a password: once setup finishes it is useless and the file is deleted. On a headless server, `ssh -L 8571:localhost:8571 server` reaches the wizard; the listener is deliberately not bound to every interface by default, because Docker-published ports bypass host firewalls.

**The wizard** asks for one thing, the **protected zone**: the domain whose subdomains the gateway protects, e.g. `h.example.com`. From it, it derives RP ID and cookie domain (the zone), the auth host (`auth.<zone>`), the admin host (`admin.<zone>`) and the site name. Each can be overridden under *Advanced*. The session cookie never reaches hosts outside the zone (`www.example.com`, other services on the same Traefik). With an existing Traefik they are left alone unless their router carries the middleware; on the bundled stack every router does, so each needs a scope (it then signs in by handoff, see *Hosts outside the zone*) or a place on the public list. A choice under the zone keeps the session cookie on the sign-in host instead of sharing it across the zone (see *No shared zone*); the cookie domain is then the auth host. The wizard also asks for:

- the first admin's name; the wizard creates an admin account with `*` and shows its invite link once, unless an admin account already exists;
- an optional break-glass password for the LAN admin. It is stored as an scrypt hash. `ADMIN_PASSWORD` in the environment still takes precedence. With neither, the LAN admin does not start after setup.

Saving validates the identity with the same rules as startup and shows problems next to the form. On success it stores the settings, shows the invite link and what Traefik still needs, then restarts the gateway in-process into normal mode. Changing the RP ID later invalidates every passkey, so the wizard does not reopen once setup is done; `gatewayctl settings` shows the stored values and can clear them, which returns the next start to setup mode.

**Traefik without editing** (bundled stack). At every start the gateway writes `passkey-gateway.yml` into `TRAEFIK_DYNAMIC_DIR`, a volume shared with Traefik's file provider directory, which Traefik reloads without a restart (verified against Traefik 3.7.19). The file always holds the `passkey-auth` forwardAuth middleware (`trustForwardHeader: false`, a 1 MiB response body cap), so the entrypoint middleware `passkey-auth@file` exists from the very first start, in setup mode too. Once set up, it also holds the routers `passkey-gateway-auth` and `passkey-gateway-admin` and their services (`http://GATEWAY_INTERNAL_HOST:<port>`), so no label needs the domain. Writes are atomic (a dot-file renamed into place) and skipped when nothing changed. The file is JSON under a YAML comment line.

Certificates come from two resolvers that Traefik always defines. `le` uses the TLS-ALPN challenge: no credentials, a certificate per host, port 443 reachable from the internet. `le-dns` uses the DNS challenge with `TRAEFIK_DNS_PROVIDER`; setting that variable switches the entrypoint's resolver to `le-dns` and has the gateway request `TRAEFIK_CERT_DOMAIN` + `*.TRAEFIK_CERT_DOMAIN` (default: the cookie domain) on its routers and as Traefik's default certificate. Other routers one label below share that wildcard. A wildcard that does not cover the auth or admin host is an identity problem. Traefik starts with an empty ACME email and an empty DNS provider, so neither needs a value. Changing the DNS provider is a Traefik static setting, so it needs `.env` and `docker compose up -d`.

**Existing Traefik** (`docker-compose.external.yml`, `detect.py`). Joining that Traefik's Docker network has to happen before the gateway starts and cannot be automated without the Docker socket, which the gateway never takes: even mounted read-only it gives full control of Docker. So `.env` needs `COMPOSE_FILE` and `TRAEFIK_NETWORK`; everything else is found. On the network, the wizard reads Traefik's API at `TRAEFIK_API_URL`, the address typed in the wizard, or `http://traefik:8080`: the version, the HTTPS entrypoint (the one on :443, else one with TLS, else one named `websecure` or `https`), the certificate resolver (the entrypoint's, else the one most routers on it use), the providers (Docker labels are required) and the entrypoint's middlewares. It stores the API address as a setting (`TRAEFIK_API_URL` joins the identity settings; the environment still wins), so discovery and lint work after the restart. After saving it prints the `.env` lines the gateway's labels need (`GATEWAY_AUTH_HOST`, `GATEWAY_ADMIN_HOST`, `TRAEFIK_ENTRYPOINT` and `TRAEFIK_CERT_RESOLVER` when they differ from the defaults, `PROTECT_MODE=entrypoint` when the middleware is already on the entrypoint) and lints the detected routers against the new zone, listing the ungated, bypass and outside-zone routers with the label to add or remove. Docker labels are fixed when a container is created, so these lines need one more `docker compose up -d`; an empty `TRAEFIK_CERT_RESOLVER` label counts as unset (verified against Traefik 3.7.19). `configure.py`, the interactive script this replaces, is gone.

**Checks** (`checks.py`; advisory, never consulted by authorization). The gateway runs them in the background every `GATEWAY_CHECK_SECONDS` (default 900; 0 turns them off), every minute while any check fails, and logs whenever the outcome changes. The admin panel shows the last result under the lint findings; `gatewayctl check` runs them at once (exit 1 on errors). The wizard runs the DNS checks when saving; reachability has to wait for the restart, so the log reports it.

- *Reachability* (error). For the auth and admin hosts, the gateway stores a random secret as a single-use `probe` challenge (2 minutes) and requests `https://<host>/.well-known/passkey-gateway/probe/<key>`. Both listeners answer that path with the secret, without authentication; forwardAuth passes it because the gateway's own hosts always pass. A matching answer proves DNS, the certificate and Traefik's routing from this server at once, behind NAT, CDN proxies and tunnels, where comparing IP addresses would not. Failures are told apart: no DNS record; no answer on 443 (with a hint that networks without hairpin NAT cannot reach their own public address, so the check cannot confirm what works from outside); an untrusted certificate (Traefik still getting it, or the staging CA); an answer from something other than this gateway. `GATEWAY_CHECK_CA_FILE` adds a CA bundle, as the dev stack does.
- *DNS*, by plain lookups through the system resolver, no provider API: the auth and admin hosts resolve (error); a random name under the zone resolves, i.e. a wildcard record exists (info otherwise: every service then needs its own record); discovered gated routers inside the zone resolve (warning; at most 50 hosts); hosts resolving into Cloudflare's published ranges while `TRUSTED_PROXIES` does not cover them (warning: rate limits would see Cloudflare instead of visitors); with a certificate resolver, the nearest CAA record set allows `letsencrypt.org` (`issuewild` for the wildcard when present) (error). DNS as this server sees it can differ from what visitors see (split horizon), so missing names are warnings, not errors.
- *Zone.* The RP ID and cookie domain need at least two labels; browsers refuse passkeys and cookies for a public suffix, and multi-label suffixes (the two-label country registries) are left to the browser, which refuses them at enrollment. The lint finding **outside-zone** (error) flags a gated router whose exact host lies outside the cookie domain, matches no scope pattern and is not public: no handoff can reach it, so nobody can sign in.

The gateway does not create or change DNS records. A token that can edit records cannot be limited to a subdomain at the common providers, so storing one would let a compromise of the gateway rewrite the whole domain. The wizard shows the records to create instead.

**Order of work** (done): 1: setup mode, setup token, identity settings in the database, wizard, first invite. 2: the dynamic configuration file and a bundled stack that needs no domain. 3: reachability and DNS checks. 4: existing-Traefik detection and snippets; `configure.py` retired.

The tracked repository contains no real domain; a test greps every tracked file and fails on any domain outside `example.com/.net/.org`, `localhost` and named third-party infrastructure.

## Public vs private services

**Default-closed with a public list.** Every router on :443 passes through the gateway. Public services are listed on the gateway's public list, so `/verify` returns 200 without a session check; gated services need a session whose account holds a matching scope.

Scopes and the public list live in the database:

| Pattern | Matches |
| --- | --- |
| `app.example.com` | that host |
| `*.media.example.com` | exactly one label below the suffix |
| `**.media.example.com` | one or more labels below the suffix |
| `^…$` | anchored regex on the whole host, case-insensitive; unanchored or invalid regex is rejected on save |
| `app.example.com/healthz`, `app.example.com/api/*`, `n8n.example.com/webhook*` | **public list only**: an exact path, a segment prefix (`/api` and `/api/…`), or a string prefix (`/webhook…`) on an exact or wildcard host; requests with `.` / `..` segments, backslashes or encoded slashes fail closed |

A host can match several scopes; a person is allowed if their account holds any of them, or `*` (all-access, no patterns). A gated host matching no pattern is default-deny for everyone but `*`, so a new container is unscoped (reachable only with `*`) until it is given a scope. The host map cannot be spoofed by a misconfigured container, unlike a per-service scope header.

Patterns are compiled into an in-memory policy (exact-host dict, wildcard suffix dicts, regex list) and cached. The cache is invalidated by local writes immediately and by writes from other processes (the CLI) through SQLite's `data_version` plus a `policy_rev` counter that every policy write bumps; the hot path costs one `PRAGMA data_version` per request.

`config.toml` is an optional bootstrap seed (`[hosts]` host = scope, `[scopes]` scope = [patterns], `[public] hosts`), validated as a whole and applied once on the first start of an empty database. After that the database is authoritative and the file is ignored.

## Request flow on a protected host

Traefik answers unknown hosts itself (404; with a wildcard certificate, that is also the default certificate). Everything else goes through forwardAuth:

1. The gateway's own hosts (auth, admin) pass with their cookies intact; they authorize in-app.
2. Public hosts pass without a session check.
3. Otherwise the session cookie is validated (re-checking credential and account status every time); on a host outside the cookie domain, the host session cookie instead (see *Hosts outside the zone*). With no valid session, a top-level page load (`GET` with `Sec-Fetch-Mode: navigate` or `Accept: text/html`) gets a 302 to `<auth host>/?rd=<url>` (outside the zone: plus a state, or a 403 page if the host matches no scope pattern); any other request gets a plain 401.
4. The scope check against the forwarded host. A wrong scope returns a 403 page whose link, `<auth host>/?switch=1&rd=https://<host>/`, offers the passkey prompt even to someone signed in. Signing in there with a different passkey ends the old session in this browser, and with it its host sessions, so a host outside the zone hands off afresh.

Every allow response (public or gated) carries:

- `Cookie`: the original request's cookies minus every gateway cookie (`GATEWAY_COOKIE_NAME`, `GATEWAY_ADMIN_COOKIE_NAME` and the host session and state cookies below), other pairs byte-for-byte. Omitted entirely when nothing is left.
- `X-Gateway-User` (account name) and `X-Gateway-Scopes` on gated allows; never on public ones.

The middleware lists `Cookie,X-Gateway-User,X-Gateway-Scopes` in `authResponseHeaders`. Traefik deletes every listed header from the upstream request and copies in the auth response's values, so the backend gets the filtered cookies and client-supplied identity headers are always replaced or removed. Behaviour verified against Traefik 3.7.19: an absent header is removed; an empty `Cookie:` value would be forwarded as an empty header, which is why the gateway omits it instead. A headers middleware cannot do this; it can only remove the whole `Cookie` header. The gateway reads all `Cookie` headers on a request, not only the first.


## Hosts outside the zone

The session cookie is scoped to the cookie domain, so a host outside it (`shop.example.org` for a zone `h.example.com`) never receives it, and passkeys only work on the auth host (the RP ID is the zone). Such a host gets a session of its own by **handoff**, the way multi-domain forward-auth proxies do it, without moving the host into the zone or touching its DNS:

1. `/verify` sees no host session on a top-level page load. It sets a state cookie on that host (random, `HttpOnly`, `Secure`, `SameSite=Lax`, 10 minutes, reused while it exists so several tabs can sign in at once) and answers 302 to `<auth host>/?rd=<url>&state=<SHA-256 of the state>`.
2. The person signs in on the auth host as usual (or already is). Instead of redirecting to `rd`, the auth host stores a single-use code (2 minutes) bound to their session, the host and the state hash, and redirects to `https://<host>/.well-known/passkey-gateway/session?code=<code>`.
3. That request reaches `/verify` through forwardAuth like any other; the backend never sees it. `/verify` consumes the code (any attempt does, right or wrong), checks host and state cookie, creates a host session bound to the parent session, and answers 302 to `rd` with the host session cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, until the parent session's absolute expiry). The state cookie is left to expire, since other tabs may still redeem codes against it. Traefik returns a non-2xx auth answer to the browser as it is, `Set-Cookie` included (verified against Traefik 3.7).

From then on `/verify` validates the host cookie: valid only on its own host, and only while the parent session is (the check slides the parent's idle timer and re-checks credential and account like any session). Signing out on the auth host, revoking sessions, a passkey or an account ends every host session with its parent. The scope check is unchanged; a person without the host's scope gets the usual 403 page on the host.

The admin host takes part when it lies outside the cookie domain, without a scope pattern (it is one of the gateway's own hosts and authorizes in-app). Its requests pass `/verify` untouched, so the admin app runs steps 1 and 3 itself: with no host session it sets the state cookie and redirects to the auth host, and it serves the handoff path to redeem the code. Its admin session is bound to the parent session behind that host session, so signing out on the auth host ends it too.

Security:

- **Only hosts with a scope.** The auth host issues a code only for a host that matches a scope pattern, and `/verify` starts a handoff only for one. The host comes from the request, and on a router that matches any `Host` (a `PathPrefix` alone) an attacker chooses it; without this rule a signed-in visitor could be sent through sign-in to an attacker's site with a code. A gated outside host without a scope shows a "not set up" page (lint: **outside-zone**). Scope patterns may therefore lie outside the cookie domain; `*` does not make a host eligible.
- **Login CSRF.** The code works only with the state cookie of the browser that started the handoff, so a code minted for the attacker's own session cannot sign a victim's browser in. Both cookies use the `__Host-` prefix (`__Host-<GATEWAY_COOKIE_NAME>`, `__Host-<GATEWAY_COOKIE_NAME>_state`), so a sibling subdomain cannot plant one. Only the state's hash travels in URLs.
- **The code** is single-use, short-lived, bound to one host, useless without the state cookie, and travels only in the step 2 redirect (`Referrer-Policy: no-referrer` on both sides).
- A host session is valid for one host. Gateway cookies, including these two, are stripped before every backend.

## Accounts and enrollment

A person is an **account**: name, scopes, access period (days after first approval, or indefinite) and a **passkey limit** (default 2). Scopes and access apply to all of the account's passkeys and live sessions. An **invite** is a single-use enrollment link on an account: redeeming it creates exactly one passkey, after which the link is spent. Active passkeys and open (unused, unexpired, uncancelled) invites both count against the limit; revoked passkeys do not, so revoking a lost device frees its slot. A synced passkey counts once across the provider's devices.

1. An invite is issued:
   - by an admin (admin UI or `gatewayctl issue-invite`), either with a new account or as another link on an existing one; or
   - by the person (`<auth host>/account`), after a fresh user-verifying assertion from the passkey behind their current session (restricted by `allowCredentials`, checked server-side, challenge bound to the session). Self-service links last `GATEWAY_SELF_INVITE_MINUTES` (default 15) and can be cancelled from the same page. `GATEWAY_SELF_INVITES=false` turns this off.

   The link `https://<auth host>/enroll#<token>` is shown once. The token is in the fragment, so it never reaches access logs; it is stored hashed.
2. The new device opens the link. The auth host checks the invite is open and the account is under its limit, and runs WebAuthn registration with a discoverable credential and user verification required, excluding the account's existing credentials.
3. The gateway verifies the attestation, re-checks the invite and limit in the same transaction, stores the credential and marks the invite used.
4. By default the passkey is approved at once and the browser receives a normal session cookie straight away (with a direct link to the admin panel for admin accounts). With `GATEWAY_REQUIRE_APPROVAL=true` it is `pending` and shows a pairing code, which the admin compares before approving; invites issued with `gatewayctl issue-invite --preapprove` skip that step (lockout recovery). The first approval on an account starts its access period.

**Self-revoke.** On the same page a person can revoke any of their other passkeys (pending or approved), after the same session-bound confirmation. The passkey behind the current session is refused, server-side, so nobody can lock themselves out by accident and a stolen session cannot remove the passkey it came from; that one is revoked from another passkey or by the admin. Revocation deletes the passkey's sessions at once and frees its slot. This works even with self-service invites turned off. Signed in, the auth host's landing page links to this page, and to the admin panel when the account is an admin.

The short, single-use link is what makes approval optional: a leaked link yields at most one passkey, only until it expires, only within the account's limit, and every enrollment is audited (`credential.enroll`, with who issued the invite).

## Login and sessions

- **Login:** `navigator.credentials.get` with an empty allow list and user verification required. The gateway verifies the assertion, checks the credential is `approved`, checks the sign counter and issues a session.
- **WebAuthn challenges** are stored in the database (hashed key, purpose, optional binding, 5 minute TTL), so a gateway restart mid-ceremony does not break it. They are single-use: consumed (deleted) on first use whether or not they match.
- **Session cookie:** random opaque ID, stored hashed. `HttpOnly`, `Secure`, `SameSite=Lax`, `Domain=GATEWAY_COOKIE_DOMAIN` so one login covers every service. Browsers send it to every host under the cookie domain, including hosts not behind this gateway, so keep the cookie domain as narrow as possible (see *Multiple gateways*).
- **Expiry:** sliding idle timeout (7 days) plus an absolute cap (30 days). Revocation is immediate.
- **Return URL:** after login the gateway redirects to `rd` only if its host is the auth host, the admin host or inside the redirect domains (default: the cookie domain); a host outside the zone gets a handoff (or, with no state, a plain redirect so the host starts one) only if it matches a scope pattern and is not public. The authority must be exactly a valid hostname and optional port: Python's URL parser keeps a backslash inside the host where browsers treat it as `/`.
- **No refresh tokens, no JWTs, nothing in localStorage.** Sessions, admin sessions and challenges all survive restarts.
- **Cleanup:** an hourly task deletes expired and idle sessions, expired and idle admin sessions (with their step-up state) and abandoned challenges.

## Admin

### Over 443, with passkey step-up

The admin UI is served on `GATEWAY_ADMIN_HOST`. There is no separate admin account: one passkey per person.

- Admin routes authorize inside the app and fail closed even if the Traefik middleware is missing from the admin router. Requests for any other `Host` get 404.
- Admin is an explicit **flag on the account**, independent of scopes: `*` grants every service but never the admin panel, and an admin needs no particular scope. Accounts that held `*` before the flag existed are given it on upgrade, so nobody is locked out. An admin cannot remove their own flag from the web UI; removing it closes that account's open admin sessions.
- Entering admin requires a valid normal session whose account has the admin flag, then a fresh WebAuthn assertion with `userVerification: "required"` from **that session's credential** (the assertion is restricted to it by `allowCredentials` and checked server-side), with the admin host as expected origin. The step-up challenge is bound to the parent session.
- Success issues an **admin session**: cookie `GATEWAY_ADMIN_COOKIE_NAME`, host-only (no `Domain`), `Secure; HttpOnly; SameSite=Strict; Path=/`; stored hashed; bound to the parent session and credential and deleted with either (foreign keys and explicit revocation); 15 min idle, 1 h absolute (`ADMIN_IDLE_MINUTES`, `ADMIN_MAX_MINUTES`). The normal session cookie alone never grants admin, and the admin cookie is never accepted on another host.
- **Step-up:** creating an admin or `*` account (or a new invite for one), approving a passkey on such an account, granting or removing the admin flag, changing an account's scopes, adding or removing scope patterns, changing the public list, rejecting or revoking passkeys, revoking people, revoking sessions and deleting revoked records require an assertion within `ADMIN_STEPUP_SECONDS` (default 300). The browser runs the step-up automatically when the window has lapsed; the server enforces it regardless.
- **CSRF and Origin:** every state-changing request carries a per-admin-session CSRF token (form field or `X-CSRF-Token`) and must come from the admin origin. Because admin pages send `Referrer-Policy: no-referrer`, browsers send `Origin: null` even on same-origin POSTs (observed in Chromium); `null` is accepted only together with the browser-set `Sec-Fetch-Site: same-origin`. Any other or missing Origin is refused.
- **Rate limits:** admin actions, step-up and the LAN password share a per-IP limit (`GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE`, default 10) that must be lower than the login limit (default 20).
- **Headers:** strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'`), `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`. No inline script or style anywhere; the auth host pages use the same policy.

Pages: people (the dashboard: a sortable table of accounts by status, name, last login and session count, with passkeys used against the limit; approved people carry no flag, pending, invited, access-expired, invite-expired, passkeys-revoked and revoked do; a face per 30 days without a login, 😑 through 💀 at a year, purely as an indicator; rows expand to scopes, access, passkeys, open invites (cancellable), pairing codes and actions; revoked people and passkeys can be deleted), services (discovered routers, gated/public/unparsed/stale, matching scopes per host, discovery status and lint findings), scopes and the public list (with a preview of which discovered hosts a pattern matches before saving), audit log (filter by actor, action, time).

### Break-glass LAN admin

`ADMIN_LAN_ENABLED` (default true) keeps the password-protected admin UI on :8571, published on `ADMIN_LAN_BIND` and `ADMIN_LAN_PORT`. The password is `ADMIN_PASSWORD`, or else the one set in the setup wizard (stored as an scrypt hash); with neither, the listener does not start. Docker-published ports bypass ufw/firewalld INPUT rules, so bind it to a LAN address. It shares the pages, CSRF and Origin checks and audit log (actor `lan`), skips passkey step-up, and its sessions are stored server-side (12 h).

### CLI

`gatewayctl` (`docker compose exec gateway gatewayctl ...`) talks to the database directly, opens no listener and audits as actor `cli`: `issue-invite` (new person, optionally `--admin`, or `--account ID` for one more passkey), `set-admin ID on|off`, `list-accounts`, `show-account`, `revoke-account`, `cancel-invite`, `revoke-sessions`, `scopes list|add|remove`, `public list|add|remove`, `lint` (exit 1 on findings), `settings [--clear]` (the identity settings and where each comes from), `check` (reachability and DNS, exit 1 on errors), `audit [--since] [--json]`. Until setup is done, only `settings` runs.

### Audit log

Every admin, LAN and CLI change records timestamp, actor (account name/passkey label, `lan` or `cli`), action, target, before/after values where relevant, client IP and user agent. Admin entry, step-ups and LAN sign-in attempts are recorded too.

## Traefik discovery and lint

The gateway polls `TRAEFIK_API_URL` (`/api/http/routers`, `/api/http/middlewares`, following pagination) every `TRAEFIK_POLL_SECONDS`. The API is served on Traefik's internal `traefik` entrypoint, which is not published and never routed on `websecure`.

Router rules are parsed into hosts: `Host(...)` (including multi-argument v2 style), `HostRegexp(...)`, `||`, `&&` with non-host matchers, parentheses and negated non-host matchers. A rule whose hosts cannot be determined (no host matcher, a negated host, `Host || PathPrefix`, v2 `HostRegexp` syntax, …) is stored as `unparsed` and treated as unscoped. Each router is stored with name, hosts, provider, entrypoints, middlewares, Traefik status, whether the gateway middleware is attached, its Traefik service (provider-qualified), `first_seen` and `last_seen`; routers that disappear are marked stale, never deleted. Note that the API reports entrypoint-level middlewares on each router, and a router without explicit entrypoints appears once per entrypoint (`<entrypoint>-<name>`).

Lint findings with `PROTECT_MODE=entrypoint` (the bundled stack, the middleware on the entrypoint):

- **ungated** (error): a router on a public entrypoint (`TRAEFIK_PUBLIC_ENTRYPOINTS`) without the gateway middleware whose hosts are not all public.
- **unscoped** (warning): a gated router host that matches no scope pattern; a `HostRegexp` counts as covered only by an identical regex pattern.
- **unparsed** (warning): a gated router whose hosts cannot be determined.
- **outside-zone** (error): a gated router host outside the cookie domain that matches no scope pattern and is not on the public list; nobody can sign in to it until it has a scope (handoff) or is public. Such hosts are not also reported as unscoped.
- **middleware-missing / middleware-headers** (error): the forwardAuth middleware does not exist, or its `authResponseHeaders` lack `Cookie`, `X-Gateway-User` or `X-Gateway-Scopes`.

With `PROTECT_MODE=router` (an existing Traefik; routers opt in with the middleware label), the middleware checks stay and the router checks are scoped to the private zone, `GATEWAY_COOKIE_DOMAIN`:

- **ungated** (error): a router without the gateway middleware serving an exact host equal to or under the cookie domain, or an outside host that an exact scope pattern names (someone meant to protect it). An outside host matched only by a wildcard or regex pattern is a warning instead, since on an existing Traefik such a pattern also sweeps in siblings left open on purpose; the fix offers the public list. Other routers outside the zone are not checked.
- **bypass** (error): a Traefik service reached by at least one router with the middleware and at least one without it, wherever the second router's host is.
- **gateway-router-missing / gateway-router-broken** (error): `passkey-gateway-auth` or `passkey-gateway-admin` is not in Traefik, or is disabled.
- **unparsed** (warning): a router whose hosts cannot be determined or include a `HostRegexp`, so zone membership is unknown.
- **unscoped** (warning): as above, for protected routers in the zone.
- **nothing-protected** (warning): no router in the zone carries the middleware yet.
- **outside-zone** (error): a router with the middleware whose host lies outside the zone, matches no scope pattern and is not public; give it a scope or take the middleware off.

`gatewayctl lint` exits 1 on any finding in entrypoint mode, and only on errors in router mode.

Discovery failures are logged and shown in the admin UI. They never affect authorization: the forwardAuth path does not read discovered data or call the Traefik API.

## Data model

SQLite. Secrets (invite tokens, session, admin session and host session IDs, challenge and handoff keys) are stored as SHA-256 hashes. A database from before accounts existed (one multi-use invite per person) is migrated in place on start: each invite becomes an account, and a link that still had time and slots left becomes one open invite.

| Table | Key fields | Notes |
| --- | --- | --- |
| accounts | id, name, user\_handle, scopes, max\_passkeys, admin, access\_days, access\_expires\_at, revoked | The person. |
| invites | id, account\_id, token\_hash, expires\_at, preapproved, created\_by (admin / cli / self), used\_at, cancelled | Single-use enrollment links. |
| credentials | credential\_id, public\_key, sign\_count, account\_id, invite\_id, label, pairing\_code, status (pending / approved / revoked), aaguid, backed\_up, created\_at, approved\_at, last\_used\_at | One per device or passkey provider. |
| sessions | id\_hash, credential\_id, created\_at, last\_seen\_at, expires\_at | Deleted on logout, expiry or revocation. |
| admin\_sessions | id\_hash, kind (web / lan), parent\_hash → sessions, credential\_id → credentials, csrf, created\_at, last\_seen\_at, expires\_at, stepup\_at | Cascade-deleted with the parent session or credential. |
| host\_sessions | id\_hash, parent\_hash → sessions, host, created\_at, expires\_at | Sessions on hosts outside the zone (handoff). Cascade-deleted with the parent session. |
| challenges | id\_hash, purpose, challenge, invite\_id, binding, expires\_at | Single-use WebAuthn challenges, and the reachability probe's secret. |
| scope\_patterns | scope, pattern, kind | Unique per (scope, pattern). |
| public\_patterns | pattern, kind | |
| routes | host, target, insecure | Routes from the admin panel, written for Traefik's file provider. |
| services | name, provider, rule, hosts, entrypoints, middlewares, status, gated, stale, first\_seen, last\_seen | Discovered routers. Never read by forwardAuth. |
| audit | at, actor, action, target, before, after, ip, user\_agent | |
| meta | key, value | Discovery status, seed marker, policy revision, identity settings from setup, break-glass password (scrypt hash), last check results. |

## Revocation, recovery and failure modes

| Event | Result | Fix |
| --- | --- | --- |
| Cookie purged (ITP, privacy settings, cleared site data) | 401 / login redirect on next request | One passkey tap |
| Session expired | Login redirect | One passkey tap |
| Credential revoked by admin | Sessions and admin sessions deleted, login refused; its slot is freed | New invite on the same account if access should return |
| Passkey provider or hardware key lost | Cannot log in on that device | Revoke it; the person invites a replacement from another passkey, or the admin issues one |
| Every admin passkey lost | Admin UI unreachable over 443 | `gatewayctl issue-invite --scope '*' --label recovery --admin`, or the LAN admin |
| Gateway restarted mid-login | Ceremony completes (challenges are in the DB) | — |
| Traefik API unreachable | Discovery shows "failing"; authorization unaffected | Fix the API endpoint |
| Gateway down or unhealthy | forwardAuth cannot reach `/verify`, so every router on :443 returns 500 (labels instead of the file: Traefik drops the middleware and returns 404); nothing passes | Restart. The health check (1 s start interval) brings it back within seconds |

Keep at least two admin passkeys (for example a synced passkey and a hardware key).

## Multiple gateways

Each gateway under one parent domain gets its own label: RP ID and cookie domain `h.example.com` vs `v.example.com`, distinct cookie names, services at `svc.h.example.com`. Sharing the parent as cookie domain would send each gateway's session cookie to the other's backends. Wildcard certificates cover one label, so each gateway requests its own `*.h.example.com` / `*.v.example.com`; DNS records serving two-level wildcards must not be CDN-proxied because the CDN's edge certificate does not cover them.

## Security notes

- HTTPS everywhere; WebAuthn refuses to run without it. Origin and RP ID checks in assertion verification make passkeys phishing-resistant; the login and enrollment ceremonies expect the auth origin, step-up expects the admin origin.
- Rate-limit registration, login, admin and step-up endpoints per client IP. The client IP comes from `X-Forwarded-For`/`X-Real-IP` only when the immediate peer is in `TRUSTED_PROXIES`, walking `X-Forwarded-For` from the right past trusted hops. Behind a CDN or tunnel, set Traefik's `forwardedHeaders.trustedIPs` to the CDN ranges and add them to `TRUSTED_PROXIES`.
- Validate `rd` return URLs (no open redirect).
- The auth router excludes `/verify`, so the forwardAuth endpoint is never reachable from outside. The admin listener (8082) serves no `/verify`.
- A wildcard certificate via ACME DNS challenge keeps subdomain names out of certificate transparency logs. Start on the Let's Encrypt staging CA (`TRAEFIK_ACME_CA_SERVER`).
- forwardAuth fails closed. Do not set `trustForwardHeader` on a public entrypoint unless a trusted proxy sits in front.

## MCP clients (phase 2)

Claude.ai custom connectors cannot use a passkey cookie. They speak the MCP authorization spec, which is OAuth 2.1 with PKCE, discovery and client registration. The plan is for the gateway to also act as the authorization server:

- MCP hosts are listed separately. For those hosts, `/verify` accepts `Authorization: Bearer <token>` instead of the cookie. On failure it returns 401 with `WWW-Authenticate: Bearer resource_metadata=...`, which forwardAuth passes back to the client unchanged.
- The gateway serves the protected-resource and authorization-server metadata, client registration, `/authorize` and `/token` on the auth host. `/authorize` *is* the passkey login: the user taps a passkey and the gateway issues a code tied to that account's scopes.
- Access tokens are opaque and stored hashed like sessions, with refresh tokens bound to the credential. Revoking a credential kills its MCP tokens too.

Until then, such hosts go on the public list (protected some other way) or bypass the gateway.

## Managed routes

A service with no router on Traefik (a container with no labels, a port published on the host, a box on the LAN) can be routed from the admin panel's **Routes** tab or `gatewayctl routes`, without access to the Docker host. A route is a host and a backend URL, with an option to skip TLS verification for a self-signed https backend. The gateway stores routes in the database and writes them to `passkey-gateway-routes.yml` next to its own file in `TRAEFIK_DYNAMIC_DIR`, which Traefik reloads on its own. Discovery then lists them on Services like any other router.

- **Opt-in on the host.** Routes are off until `GATEWAY_ROUTE_TARGETS` lists where they may point: `containers` (single-label names, i.e. containers on Traefik's Docker network), CIDRs, and exact hostnames such as `host.docker.internal` (which the bundled Traefik resolves to the Docker host). Loopback, link-local and the gateway and Traefik themselves are refused regardless. Turning routes off removes the file, so Traefik drops them; the rows stay.
- **Why the allowlist.** Scopes decide who reaches what is routed; routes decide what is routed. Without a bound, a hijacked admin session could put any address Traefik can reach (a router's admin page, the Traefik API) on the internet, behind a passkey only it holds, or on the public list. The allowlist keeps that reach to what the operator chose on the host.
- **Closed by default.** Each route is gated, by the entrypoint middleware on the bundled stack or by the gateway middleware on its router in `PROTECT_MODE=router` (never both: a second pass would see the cookies the first one stripped). Until a scope matches its host only `*` reaches it.
- **Step-up and audit.** Adding or removing a route needs a fresh passkey assertion and is logged (`route.add`, `route.remove`).
- **Small on purpose.** Host → URL only, not a Traefik config editor. A host another router already serves is refused. Headers, path rules and the like stay in the operator's own files.

## Implementation

Python (Starlette, uvicorn, py\_webauthn, SQLite) in `gateway/`: `config.py` (env, stored settings and validation), `setup.py` (setup mode and wizard), `traefik.py` (the file for Traefik's file provider), `checks.py` (reachability and DNS checks), `detect.py` (an existing Traefik, through its API), `public.py` (forwardAuth and auth host), `admin.py` (both admin transports), `policy.py` (patterns and cache), `discovery.py` (Traefik API, rule parsing, lint), `store.py`, `cli.py` (`gatewayctl`), `pages.py` and `static/` (HTML, CSS, JS). `docker-compose.yml` is the generic production stack; `docker-compose.override.example.yml` and `.env.example` show site configuration. `deploy/dev/` is a local `*.pk.test` stack with its own CA, routed through the file the gateway writes. Unit tests use a software authenticator so real WebAuthn verification runs in-process; `tests/test_e2e.py` drives Chromium with a virtual authenticator against the dev stack.

## Keywords and building blocks

| Term | Where | What it is |
| --- | --- | --- |
| forwardAuth | Traefik middleware | Sends each request's metadata to an auth URL; 2xx passes, anything else is returned to the client as-is |
| authResponseHeaders | forwardAuth option | Headers deleted from the upstream request and replaced by the auth response's values (`Cookie`, `X-Gateway-User`, `X-Gateway-Scopes`) |
| X-Forwarded-Host / -Uri / -Method | forwardAuth request | How the gateway learns which host and path is being accessed |
| Entrypoint middleware | Traefik static config | Applies a middleware to every router on that entrypoint (default-closed) |
| Router labels | Docker provider | `traefik.http.routers.<name>.*` per container |
| WebAuthn | Browser API | `navigator.credentials.create` (register), `navigator.credentials.get` (login, step-up) |
| Relying Party (RP) ID | WebAuthn | Domain the credential is bound to |
| Discoverable credential / resident key | WebAuthn | Passkey the browser can list without a username |
| User verification | WebAuthn | Biometric or PIN required on the authenticator |
| Step-up | Admin | A fresh user-verifying assertion before sensitive actions |
| Sign counter | WebAuthn | Per-credential counter, helps detect cloned keys (synced passkeys often report 0) |
| ACME DNS challenge | Traefik certresolver | Wildcard certificate issuance |

Off-the-shelf alternatives if you skip building the gateway: Pocket ID (passkey-only OIDC) with Tinyauth or oauth2-proxy as the forwardAuth target, or Authelia with passkey login.
