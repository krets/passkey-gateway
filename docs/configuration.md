# Configuration

Settings come from environment variables, normally in `.env` (gitignored);
`.env.example` lists them with comments. The identity settings can come from the setup
wizard instead (see [deploy.md](deploy.md#first-start-and-the-setup-wizard)).

## Environment reference

| Variable | Default | |
| --- | --- | --- |
| `GATEWAY_RP_ID` | env or setup | WebAuthn relying party ID; must equal or be a parent of the auth and admin hosts |
| `GATEWAY_RP_NAME` | RP ID | name shown in passkey prompts |
| `GATEWAY_AUTH_HOST` | env or setup | login and enrollment host |
| `GATEWAY_ADMIN_HOST` | env or setup | admin UI host over 443 (inside the RP ID; outside the cookie domain it signs in by handoff) |
| `GATEWAY_COOKIE_DOMAIN` | env or setup | session cookie domain (the private zone); must cover the auth host. Gated hosts outside it need a scope and sign in by handoff. Equal to the auth host: no shared zone, a host-only cookie |
| `GATEWAY_COOKIE_NAME` | `pkg_session` | session cookie |
| `GATEWAY_ADMIN_COOKIE_NAME` | `pkg_admin` | admin session cookie (host-only) |
| `GATEWAY_FORWARDAUTH_MIDDLEWARE` | `passkey-auth@docker` (compose: `passkey-auth@file`) | middleware name; the gateway defines it in the file it writes, discovery/lint look for it |
| `GATEWAY_REDIRECT_DOMAINS` | cookie domain | in-zone hosts `?rd=` may send users to directly after login; must lie inside the cookie domain. Hosts outside it go through scopes and the handoff instead |
| `GATEWAY_SESSION_IDLE_DAYS` / `_MAX_DAYS` | `7` / `30` | normal session lifetime |
| `GATEWAY_RATE_LIMIT_PER_MINUTE` | `20` | passkey login/enrollment, per client IP |
| `GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE` | `10` | admin actions, step-up, LAN password; must be lower |
| `ADMIN_IDLE_MINUTES` / `ADMIN_MAX_MINUTES` | `15` / `60` | admin session lifetime |
| `ADMIN_STEPUP_SECONDS` | `300` | freshness window for destructive actions |
| `GATEWAY_REQUIRE_APPROVAL` | `false` | hold new passkeys until an admin approves them by pairing code |
| `GATEWAY_SELF_INVITES` | `true` | signed-in people may invite another passkey of their own |
| `GATEWAY_SELF_INVITE_MINUTES` | `15` | lifetime of a self-service invite link |
| `GATEWAY_DEFAULT_MAX_PASSKEYS` | `2` | default passkey limit for new accounts |
| `ADMIN_LAN_ENABLED` | `true` | break-glass LAN listener |
| `ADMIN_LAN_BIND` | `127.0.0.1` | host address the LAN port is published on (compose) |
| `ADMIN_LAN_PORT` | `8571` | port the LAN admin listens and is published on (compose) |
| `ADMIN_PASSWORD` | — | LAN admin password; overrides the one set in setup. With neither, the LAN admin does not start |
| `TRUSTED_PROXIES` | none (compose: `172.16.0.0/12`) | CIDRs whose forwarding headers are believed |
| `TRAEFIK_API_URL` | off (compose: `http://traefik:8080`; external: what the wizard found) | discovery source |
| `TRAEFIK_POLL_SECONDS` | `60` | discovery interval |
| `TRAEFIK_PUBLIC_ENTRYPOINTS` | `websecure` | entrypoints lint treats as internet-facing (entrypoint mode) |
| `PROTECT_MODE` | `entrypoint` (external compose: `router`) | `entrypoint`: middleware on the whole entrypoint; `router`: opt-in per router, lint enforces the cookie domain |
| `GATEWAY_DB` | `/data/gateway.db` | SQLite file |
| `GATEWAY_SEED_CONFIG` | `/config/config.toml` | optional first-start seed |
| `TRAEFIK_DYNAMIC_DIR` | off (compose: `/traefik-dynamic`) | where the gateway writes its Traefik routes and middleware |
| `GATEWAY_ROUTE_TARGETS` | off | where routes from the admin panel may point: `containers`, CIDRs, hostnames (see [admin.md](admin.md#routes)); needs `TRAEFIK_DYNAMIC_DIR` |
| `GATEWAY_INTERNAL_HOST` | `gateway` | how Traefik reaches the gateway, in that file |
| `TRAEFIK_ENTRYPOINT` | `websecure` | entrypoint of the gateway's own routes |
| `TRAEFIK_CERT_RESOLVER` | none (compose: `le`, or `le-dns` with a DNS provider) | certificate resolver on the gateway's routes |
| `TRAEFIK_CERT_WILDCARD` | `false` (compose: on with a DNS provider) | request `TRAEFIK_CERT_DOMAIN` and `*.TRAEFIK_CERT_DOMAIN` |
| `TRAEFIK_CERT_DOMAIN` | the cookie domain (host-only cookie: the RP ID) | the wildcard certificate's domain |
| `GATEWAY_CHECK_SECONDS` | `900` | reachability and DNS checks (every minute while one fails); `0` turns them off |
| `GATEWAY_CHECK_CA_FILE` | none | extra CA bundle the reachability check trusts |
| `TRAEFIK_ACME_EMAIL`, `TRAEFIK_DNS_PROVIDER`, `TRAEFIK_ACME_CA_SERVER`, `CF_DNS_API_TOKEN` | | Traefik static config (compose); all optional |

## Validation

The identity settings (`GATEWAY_RP_ID`, `GATEWAY_RP_NAME`, `GATEWAY_AUTH_HOST`,
`GATEWAY_ADMIN_HOST`, `GATEWAY_COOKIE_DOMAIN`) come from `.env` if set there, otherwise from
the setup wizard. The gateway validates them at startup (RP ID vs hosts, cookie domain
coverage, wildcard coverage). On a
mismatch it starts in setup mode, or refuses to start if `.env` alone sets them; other
invalid settings, such as equal cookie names, always refuse to start.
