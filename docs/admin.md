# Administration

- [Ways in](#ways-in)
- [CLI reference](#cli-reference)
- [Lockout recovery](#lockout-recovery)
- [Accounts, invites and passkeys](#accounts-invites-and-passkeys)
- [Scope patterns](#scope-patterns)
- [The public list](#the-public-list)
- [Routes](#routes)
- [Database vs config.toml](#database-vs-configtoml)

## Ways in

- **Admin UI over 443** at `GATEWAY_ADMIN_HOST`. Requires a normal session whose account
  has the **admin flag** (`*` grants every service, never the admin panel), then a fresh
  user-verifying passkey assertion from that same passkey. That issues a separate admin
  session: host-only `Secure; HttpOnly; SameSite=Strict` cookie, stored hashed, bound to
  the parent session and passkey, 15 min idle / 1 h absolute. Creating an admin or `*`
  account (or inviting to one), granting or removing the admin flag, changing scopes or
  patterns, revoking anything, or changing the public list or routes needs another assertion if the
  last one is older than 5 minutes. The app enforces all of this itself, so it stays
  closed even if the middleware is missing.
- **Break-glass LAN admin** on `:8571` (`ADMIN_LAN_ENABLED`, default on), password
  `ADMIN_PASSWORD`, published on `ADMIN_LAN_BIND` (default `127.0.0.1`) and
  `ADMIN_LAN_PORT` (default `8571`). Docker-published ports bypass ufw/firewalld INPUT
  rules, so bind to a LAN address. Its actions are
  audited as actor `lan`. Disable it once 443 admin works if you do not want a password
  path at all.
- **CLI**, `docker compose exec gateway gatewayctl ...`: talks to the DB directly, opens
  no listener, audits as actor `cli`.

## CLI reference

```
gatewayctl issue-invite --label NAME --scope SCOPE [--scope ...] [--max-passkeys N]
                        [--access 30d] [--admin] [--expires 1d] [--preapprove]
gatewayctl issue-invite --account ID [--expires 1d] [--preapprove]   # one more passkey
gatewayctl list-accounts | show-account ID | revoke-account ID | cancel-invite ID
gatewayctl set-admin ID on|off
gatewayctl revoke-sessions (--account ID | --all)
gatewayctl scopes list | scopes add SCOPE PATTERN | scopes remove SCOPE [PATTERN]
gatewayctl public list | public add PATTERN | public remove PATTERN
gatewayctl routes list | routes add HOST URL [--insecure] | routes remove HOST
gatewayctl lint            # exit 1 on findings (PROTECT_MODE=router: on errors)
gatewayctl check           # DNS and HTTPS reachability checks, now
gatewayctl settings [--clear]
gatewayctl audit [--since 24h] [--json]
gatewayctl --version
```

## Lockout recovery

If no working passkey belongs to an admin account (lost device, revoked by mistake):

```sh
docker compose exec gateway gatewayctl issue-invite --scope '*' --label recovery --admin --preapprove
```

Open the link on a device and create a passkey; it works straight away (`--preapprove`
matters only with `GATEWAY_REQUIRE_APPROVAL` on, where it skips the pairing-code step).
Then revoke whatever was lost. Keep at least two admin passkeys (for example a synced
passkey and a hardware key).

## Accounts, invites and passkeys

A person is an **account**: name, scopes, access period and a **passkey limit** (default
`GATEWAY_DEFAULT_MAX_PASSKEYS`, 2). An **invite** is a single-use link that enrolls
exactly one passkey on an account. Active passkeys and open invites both count against
the limit; revoked passkeys do not. A synced passkey (iCloud Keychain, Google Password
Manager, 1Password) is one passkey however many devices it syncs to.

A signed-in person can open `https://$GATEWAY_AUTH_HOST/account`, confirm with their
passkey, and get a one-time link (valid `GATEWAY_SELF_INVITE_MINUTES`, default 15) to
enroll another passkey on their own account, with the same scopes and never beyond the
limit. The same page lets them revoke any of their other passkeys (a lost phone, an old
laptop), again after a passkey confirmation; the passkey they are signed in with cannot
revoke itself. Revoking frees the slot for a replacement. `GATEWAY_SELF_INVITES=false`
turns off self-service invites; self-revoke stays available. Signed in, the auth host's
landing page links to this page, and to the admin panel for admin accounts.

New passkeys work as soon as they are enrolled. Set `GATEWAY_REQUIRE_APPROVAL=true` to
hold each one as pending until an admin compares its pairing code and approves it.

## Scope patterns

| Pattern | Matches |
| --- | --- |
| `grafana.example.com` | exactly that host |
| `*.media.example.com` | exactly one label: `tv.media.example.com`, not `a.tv.media.example.com` or `media.example.com` |
| `**.media.example.com` | one or more labels |
| `^(tv\|radio)\.example\.com$` | anchored regex on the whole host, case-insensitive |

A host may match several scopes; access is granted if the person holds any of them.
`*` is all-access and needs no patterns. A host that matches no pattern is unscoped:
only accounts with `*` reach it. A pattern may lie outside `GATEWAY_COOKIE_DOMAIN`:
matching hosts then sign in by handoff (see [outside-zone.md](outside-zone.md)). The
admin UI previews which discovered hosts a pattern matches before you save it.

## The public list

Hosts on the public list pass unchecked. It accepts the same host patterns, plus an
optional URL path on an exact or wildcard host to leave only specific endpoints open
(such as webhook receivers) while keeping the rest of the host behind passkeys:
`app.example.com/healthz` (exact path), `app.example.com/api/*` (`/api` and anything
under `/api/…`), or `n8n.example.com/webhook*` (any path starting with `/webhook`).
Requests with ambiguous or traversal path segments fail closed, and gateway cookies and
spoofed `X-Gateway-*` headers are still stripped.

Non-browser clients (API clients, CLIs, remote MCP connectors such as a Claude.ai custom
connector) cannot sign in with a passkey. Until the OAuth phase in [spec.md](spec.md)
exists, put such hosts on the public list (and protect them some other way) or route them
around the gateway.

## Routes

The **Routes** tab sends a host to a backend that has no Traefik router of its own, a
container without labels or a port published on the Docker host, without touching the
host: Traefik picks the route up within seconds. It needs Traefik's file provider, so it
works on the bundled stack (or an existing Traefik with `TRAEFIK_DYNAMIC_DIR` mounted).

Routes are off until you allow them on the host, in `.env`, then `docker compose up -d`:

```
GATEWAY_ROUTE_TARGETS=containers host.docker.internal
```

That list bounds where a route may point, so that an admin session can't route to
anything else Traefik can reach:

| Entry | Allows |
| --- | --- |
| `containers` | single-label names: containers on Traefik's Docker network, e.g. `http://grafana:3000` |
| `host.docker.internal` | ports published on the Docker host, e.g. `http://host.docker.internal:8096` (the bundled Traefik resolves this name) |
| `192.168.1.0/24` | addresses on that network, e.g. `https://192.168.1.20:8006` |
| `nas.example.com` | that hostname, exactly |

Loopback and link-local addresses, `traefik` and the gateway itself are refused whatever
the list says. Leave the Docker networks' own ranges out: `containers` covers what is on
Traefik's network, and a CIDR such as `172.16.0.0/12` would also reach Traefik's API by
address. A port published on all interfaces is also reachable on your LAN without the
gateway; publish it on `127.0.0.1` and it stops being reachable through
`host.docker.internal` too, so use `containers` for a container you want only behind the
gateway (attach it to Traefik's network, `edge` on the bundled stack).

Every route passes the gateway: until a scope matches its host, only `*` gets in. After
adding one, the panel takes you to Scopes with the host filled in. The host still needs
DNS pointing at Traefik, and, without a wildcard certificate, Traefik requests one for it.
A host that another router already serves is refused. Removing a route, or clearing
`GATEWAY_ROUTE_TARGETS`, takes it out of Traefik.

## Database vs config.toml

The database is authoritative. `config.toml` (mounted at `/config/config.toml`) is a
bootstrap seed applied **once**, on the first start with an empty database; afterwards it
is ignored, and editing it changes nothing. Change scopes in the admin UI or with
`gatewayctl`.
