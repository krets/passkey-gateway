# Passkey Auth Gateway: Design Spec

Nov 20, 2026 · @Jesse Kretschmer

## Purpose

A single passkey-based gate in front of a Traefik Docker host. Private services require a valid session obtained with an approved passkey. Public services pass through untouched. Each container declares which it is through its own Compose labels.

**Goals**

- No SSO provider, no passwords, no user directory. A passkey credential is the identity.
- Access survives browser storage purges: a lost session costs one passkey prompt, not a new invite.
- Every passkey is approved by the admin before it grants anything.
- Per-service opt-in or opt-out through Compose overrides, no central proxy config to edit.
- Unknown hosts reveal nothing.

**Non-goals**

- Multi-tenant user management, self-service account recovery, OIDC/OAuth for downstream apps.
- Authenticating non-browser clients in v1. Claude.ai MCP connectors are the exception planned next; see *MCP clients (phase 2)*.

## Architecture

&#91;embedded content: components · Traefik, auth worker, store\]

Traefik routes every request. forwardAuth sends gated requests to the auth worker, which also serves the passkey login page on the auth host and is the only writer to the store.

## Public vs private services

Each service's Compose override decides its exposure with Traefik labels. Two patterns:

| Pattern | How | Failure if a label is forgotten |
| --- | --- | --- |
| Opt-in | Private routers attach the `passkey-auth` forwardAuth middleware by label. Public routers attach nothing. | Private service exposed |
| Default-closed (preferred) | The forwardAuth middleware sits on the HTTPS entrypoint for every router. Public services either use a second entrypoint without it, or are listed on the worker's public allowlist so it returns 200 unchecked. | Public service gated (safe) |

**Chosen: default-closed with a public allowlist.** Port 443 has a single entrypoint, so public hosts are listed in the worker's `config.toml` rather than on a second entrypoint.

Scope per service: the worker maps the forwarded host to a scope name in `config.toml` (exact names or `*.suffix` patterns). A gated host that is not in the map requires the `*` scope, so a new container is admin-only until it is given a scope. The host map cannot be spoofed by a misconfigured container, unlike a per-service scope header.

A lint step (script or CI) lists every router and flags any that is neither gated nor on the public list.

## Request flow on a protected host

&#91;embedded content: request flow · 4 checks, 4 outcomes\]

Traefik answers unknown hosts itself (404, wildcard certificate as the default certificate). Everything else goes through forwardAuth: the worker passes public hosts, checks the session cookie (and that its credential is still approved), then the scope for the forwarded host. When there is no valid session, a top-level page load (`GET` with `Sec-Fetch-Mode: navigate` or `Accept: text/html`) gets a 302 to `auth.<domain>/?rd=<url>`, and any other request gets a plain 401. A wrong scope returns a 403 page. After the passkey tap the user lands back where they started.

## Enrollment

The existing named, scoped invite token becomes the enrollment ticket. Approval is the security boundary; the invite only limits who can create pending entries.

1. Admin issues an invite from the admin UI: name, scopes, max devices, link lifetime, and access period (days after first approval, or indefinite). The UI shows the link `https://auth.<domain>/enroll#<token>` once. The token is in the fragment, so it never reaches access logs. **New link** rotates the token if it is lost.
2. User opens the link on a device. The auth host validates the invite and runs WebAuthn registration (`navigator.credentials.create`) with a discoverable credential (resident key) and user verification required.
3. The worker verifies the attestation response and stores the credential ID, public key and sign counter, linked to the invite, status `pending`. The page shows a short pairing code.
4. Admin compares the pairing code and approves the credential in the admin UI. The first approval on an invite starts its access period.
5. The device's next passkey login issues a session.

The invite acts as the *person*: scopes and the access period live on the invite and apply to all of its credentials, so changing scopes or extending access takes effect on every device and on live sessions. Rejecting a pending credential returns its device slot. Each device enrolls its own passkey under the same invite until the device cap is hit. Synced passkeys (iCloud Keychain, Google Password Manager, 1Password) count as one credential across the provider's devices.

## Login and sessions

Sessions are cheap and disposable; the passkey is the durable part.

- **Login:** the auth host page calls `navigator.credentials.get` with an empty allow list, so the browser shows its passkey picker with no username field. The worker verifies the assertion against the stored public key, checks the credential is `approved`, checks the sign counter, and issues a session.
- **Session cookie:** random opaque session ID, server-side record. `HttpOnly`, `Secure`, `SameSite=Lax`, `Domain` set to the parent domain so one login covers all subdomains.
- **Expiry:** sliding idle timeout (for example 7 days) plus an absolute cap (for example 30 days). The worker re-checks credential status on each validation, so revocation is immediate.
- **Return URL:** the 401 page links to the auth host with `?rd=<original URL>`. After login the worker redirects there, only if the host is in your own domain list.
- **No refresh tokens, no JWTs, nothing in localStorage.** When Safari ITP or a privacy setting clears the cookie, the user hits the 401 page and taps the passkey again.

## Data model

Three tables in a small store (SQLite is enough).

| Table | Key fields | Notes |
| --- | --- | --- |
| invites | id, name, token\_hash, user\_handle, scopes, max\_devices, used\_count, link\_expires\_at, access\_days, access\_expires\_at, revoked | The person. Token stored hashed. `access_days` NULL = indefinite; `access_expires_at` set on first approval. |
| credentials | credential\_id, public\_key, sign\_count, invite\_id, label, pairing\_code, status (pending / approved / revoked), aaguid, backed\_up, created\_at, approved\_at, last\_used\_at | One per device or passkey provider. |
| sessions | session\_id hash, credential\_id, created\_at, last\_seen\_at, expires\_at | Deleted on logout, expiry or credential revocation. |

Relying party ID and cookie domain are `krets.com`, so one passkey and one login cover `grafana.krets.com`, `librechat.krets.com`, `n8n.krets.com` and the rest. The home lab hostname `ehrenberg.krets.com` is only where DNS points. Side effect: browsers also send the session cookie to VPS services under `krets.com`. Those services cannot validate it, but they could read it, so strip the `pkg_session` cookie on the VPS Traefik, or move the VPS behind the same gateway.

## Revocation, recovery and failure modes

| Event | Result | Fix |
| --- | --- | --- |
| Cookie purged (ITP, privacy settings, cleared site data) | 401 page on next request | One passkey tap |
| Session expired | 401 page | One passkey tap |
| Credential revoked by admin | Sessions deleted, next request 401, login refused | New invite if access should return |
| Passkey provider lost, or device-bound key (YubiKey) lost | Cannot log in | New invite, enroll, approve; revoke the old credential |
| Auth worker down or unhealthy | Traefik drops the `passkey-auth` middleware, so every router on :443 returns 404; nothing passes | Restart. The container health check (1s start interval) brings it back within seconds |

Keep at least two approved credentials for the admin (for example a synced passkey and a hardware key) so the backend stays reachable.

## Security notes

- HTTPS everywhere; WebAuthn refuses to run without it. The origin and RP ID checks in assertion verification are what make passkeys phishing-resistant, so do not loosen them.
- Rate-limit the registration and login endpoints, and cap pending credentials per invite.
- Store invite tokens and session IDs hashed.
- Validate `rd` return URLs against an allowlist of your own hosts (no open redirect).
- Strip the session cookie before forwarding to backends if they do not need it (Traefik `headers` middleware or the worker's response headers).
- Admin UI is a separate listener (port 8081) published only on the LAN address of underlord, behind a password (`ADMIN_PASSWORD`). Docker-published ports bypass ufw/firewalld INPUT rules, so bind the published port to the LAN IP; do not rely on the host firewall alone. The auth router also excludes `/verify` so the forwardAuth endpoint is never reachable from outside.
- A wildcard certificate via ACME DNS challenge keeps subdomain names out of certificate transparency logs.
- forwardAuth must fail closed. Do not set `trustForwardHeader` on a public entrypoint unless a trusted proxy sits in front.

## MCP clients (phase 2)

Claude.ai custom connectors cannot use a passkey cookie. They speak the MCP authorization spec, which is OAuth 2.1 with PKCE, discovery and client registration. The plan is for the worker to also act as the authorization server:

- MCP hosts are listed in a separate `[mcp]` map. For those hosts, `/verify` accepts `Authorization: Bearer <token>` instead of the cookie. On failure it returns 401 with `WWW-Authenticate: Bearer resource_metadata=...`, which forwardAuth passes back to the client unchanged.
- The worker serves the protected-resource and authorization-server metadata, client registration, `/authorize` and `/token` on the auth host. `/authorize` *is* the passkey login: Claude.ai opens it, the user taps a passkey, and the worker issues a code tied to that credential's scopes.
- Access tokens are opaque and stored hashed like sessions, with refresh tokens bound to the credential. Revoking a credential kills its MCP tokens too.

## Implementation (v1)

Python (Starlette, uvicorn, py_webauthn, SQLite) in `gateway/`. One process runs the public app (port 8080: `/verify` and the auth host pages) and the admin app (port 8081). `deploy/compose.yaml` is the production stack. `deploy/dev/` is a local `*.pk.test` stack with its own CA, used by `tests/test_e2e.py`, which drives Chromium with a virtual authenticator.

## Keywords and building blocks

| Term | Where | What it is |
| --- | --- | --- |
| forwardAuth | Traefik middleware | Sends each request's metadata to an auth URL; 2xx passes, anything else is returned to the client as-is |
| authResponseHeaders | forwardAuth option | Headers from the worker copied onto the upstream request (for example `X-Auth-Credential`, `X-Auth-Scopes`) |
| X-Forwarded-Host / -Uri / -Method | forwardAuth request | How the worker learns which host and path is being accessed |
| Entrypoint middleware | Traefik static config | Applies a middleware to every router on that entrypoint (default-closed) |
| Router labels | Docker provider | `traefik.http.routers.<name>.middlewares=...` per container |
| WebAuthn | Browser API | `navigator.credentials.create` (register), `navigator.credentials.get` (login) |
| Relying Party (RP) ID | WebAuthn | Domain the credential is bound to |
| Discoverable credential / resident key | WebAuthn | Passkey the browser can list without a username |
| User verification | WebAuthn | Biometric or PIN required on the authenticator |
| Attestation / assertion | WebAuthn | Registration response / login response the server verifies |
| Sign counter | WebAuthn | Per-credential counter, helps detect cloned keys (synced passkeys often report 0) |
| SimpleWebAuthn, py\_webauthn, go-webauthn, webauthn-rs | Libraries | Server-side verification so you never hand-roll CBOR/COSE parsing |
| ACME DNS challenge | Traefik certresolver | Wildcard certificate issuance |

Off-the-shelf alternatives if you skip building the worker: Pocket ID (passkey-only OIDC) with Tinyauth or oauth2-proxy as the forwardAuth target, or Authelia with passkey login.

