# passkey-gateway

A passkey-only [forwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/)
gateway for Traefik v3. No passwords, no user directory, no SSO provider: an admin
invites a person with a single-use link that enrolls one passkey, and the person can
add more passkeys of their own, up to a limit, from their account page. Admin approval
by pairing code is optional. Design and rationale: [spec.md](spec.md).

## Architecture

```
            ┌──────────── Traefik (:443, websecure) ────────────┐
 browser ──▶│ every router carries the passkey-auth middleware  │──▶ backends
            └──────┬───────────────────────────────▲────────────┘     (gateway cookies stripped,
                   │ forwardAuth /verify           │ API poll          X-Gateway-User/Scopes set)
                   ▼                               │ (internal :8080)
            ┌──────────────────────── gateway ─────┴───────────────┐
            │ :8080  /verify + passkey pages on GATEWAY_AUTH_HOST  │
            │ :8082  admin UI on GATEWAY_ADMIN_HOST (via Traefik)  │
            │ :8081  break-glass LAN admin (optional, password)    │
            │ SQLite: accounts, invites, passkeys, sessions, admin │
            │ scopes, public list, discovered routers, audit log   │
            └──────────────────────────────────────────────────────┘
```

- **Default-closed.** The middleware sits on the `websecure` entrypoint, so every router
  is gated. Hosts on the public list pass unchecked; hosts that match no scope pattern
  are unscoped: only accounts with `*` reach them.
- **Hosts outside the zone work too.** The session cookie only reaches the protected zone,
  so a host elsewhere (`shop.example.org`) gets its own session by handoff from the sign-in
  host once you give it a scope. No DNS changes, no moving it under the zone (see
  *Protecting hosts outside the zone*).
- **Backends never see gateway cookies.** On every allow, the gateway returns the request's
  `Cookie` header minus every gateway cookie, and Traefik
  swaps it in because `Cookie` is listed in `authResponseHeaders` (verified against
  Traefik 3.7). `X-Gateway-User` and `X-Gateway-Scopes` are listed too, so client-supplied
  copies are always replaced or removed.
- **Discovery is advisory.** The gateway polls the Traefik API to list routers and lint
  them. Authorization never consults it; if the API is down, nothing changes except a
  warning in the admin UI.

## Deploy

```sh
docker compose up -d --build
docker compose logs gateway        # prints the one-time setup link
```

That is all the bundled stack needs to start. Without a domain the gateway runs in
**setup mode**: it lets nothing through and logs a link,
`http://localhost:8081/setup?token=…` (also in `/data/setup-token` in the container; on a
headless server, `ssh -L 8081:localhost:8081 <server>` first). The wizard asks for the
**protected zone**, say `h.example.com`: every service under it is protected, sign-in is
at `auth.h.example.com`, the admin panel at `admin.h.example.com`. On this bundled stack
every HTTPS router goes through the gateway, so a host outside the zone needs a scope (it
then signs in by handoff) or a place on the public list. If the zone also holds sites
with logins of their own, choose to keep the session cookie on the sign-in host (see *No
spare subdomain?* below). It creates the first admin and shows that person's passkey invite
link, optionally sets a break-glass password for the LAN admin, and restarts the gateway
with the new settings. The gateway then writes its own routes and certificate request into
Traefik's file provider directory (the shared `traefik-dynamic` volume), so nothing else
needs editing. What remains is outside the machine: DNS for the zone must point here,
and, for the default per-host certificates, port 443 must be reachable from the internet
(see *Certificates*). The wizard checks DNS when you save; after the restart the gateway
checks that its hosts reach it over HTTPS and logs the result, and the admin panel's
Services page shows it
(`docker compose exec gateway gatewayctl check` runs the checks at once; the gateway never
changes DNS records). `gatewayctl settings` shows the stored settings; `--clear` returns
the next start to setup mode. Details: *Onboarding* in [spec.md](spec.md).

Open the invite link on your device and create the passkey (that signs you in straight away),
then open `https://<admin host>/`. To add services, copy `docker-compose.override.example.yml` to
`docker-compose.override.yml` and edit it; give their hosts scopes or a place on the
public list in the admin panel. `.env.example` lists every setting you can change, and
`config.example.toml` can seed scopes and the public list on the first start. To skip
the wizard, set the identity in `.env` instead (`GATEWAY_RP_ID`, `GATEWAY_AUTH_HOST`,
`GATEWAY_ADMIN_HOST`, `GATEWAY_COOKIE_DOMAIN`) and issue the first invite with
`docker compose exec gateway gatewayctl issue-invite --scope '*' --label me --admin`. Everything site-specific lives in `.env` and
`docker-compose.override.yml`, both gitignored; the tracked files contain no domain.

### Protect a container

With the zone `h.example.com`, putting a container behind the passkey takes three steps:

1. Add it to `docker-compose.override.yml` on the `edge` network, with a router on
   `websecure`:

   ```yaml
   services:
     notes:
       image: example/notes
       networks: [edge]
       labels:
         - traefik.enable=true
         - traefik.http.routers.notes.rule=Host(`notes.h.example.com`)
         - traefik.http.routers.notes.entrypoints=websecure
         # if the image exposes several ports, or none:
         # - traefik.http.services.notes.loadbalancer.server.port=8080
   ```

   and run `docker compose up -d`.
2. DNS: nothing to do if a wildcard record `*.h.example.com` points here; otherwise add
   a record for `notes.h.example.com`.
3. Admin panel → Scopes: add the pattern `notes.h.example.com` to a scope, say `notes`,
   then grant `notes` to the people who should get in (People → Edit). Until then only
   accounts with `*` can open it.

It is closed from the start: anyone else who opens `https://notes.h.example.com` is sent
to sign in. A host outside the zone works the same way once it has a scope (see
*Protecting hosts outside the zone*). On a Traefik you already run, also add the
middleware label (see the next section).

### Using an existing Traefik

`docker-compose.yml` runs Traefik itself, on ports 80 and 443, and gets the certificate.
If you already run Traefik v3 on the machine, use `docker-compose.external.yml` instead:
it runs only the gateway, on your Traefik's Docker network. That network has to be known
before the gateway starts, so `.env` needs two lines:

```
COMPOSE_FILE=docker-compose.external.yml    # :docker-compose.override.yml if you have one
TRAEFIK_NETWORK=proxy                       # the network your Traefik reaches containers on
```

To find the network: `docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' <traefik container>`.
Then `docker compose up -d` and open the setup link as above. The wizard reads your
Traefik's API (`http://traefik:8080` unless you give another address) and shows what it
found: version, HTTPS entrypoint, the certificate resolver your routers use, and whether
Traefik reads Docker labels. After saving it prints the rest of `.env`, for example:

```
GATEWAY_AUTH_HOST=auth.h.example.com
GATEWAY_ADMIN_HOST=admin.h.example.com
TRAEFIK_ENTRYPOINT=https          # only if it is not websecure
TRAEFIK_CERT_RESOLVER=le          # the resolver your routers use, if any
```

and lists the routers in the zone that still need the gateway's label. Add the lines and
run `docker compose up -d` again: the gateway's routes are Docker labels, which need the
host names when the container is created. The API address is stored for discovery and
lint; for those, the API must be on an internal entrypoint (`--api=true
--api.insecure=true`), never published or routed. The gateway never takes the Docker
socket.

**Protection is opt-in.** Adding the gateway changes nothing for the routers already on
your Traefik: no static configuration changes, nothing on the entrypoint. To put a login
in front of a service, give its router one label and recreate the container:

```
traefik.http.routers.<name>.middlewares=passkey-auth@docker
```

If the router already has middlewares, append it to the comma-separated list
(`...middlewares=compress@docker,passkey-auth@docker`). A file-provider route lists it
under `middlewares:`. A service meant to be open but living inside the private zone still gets the
label, plus its host on the public list: the gateway then lets everyone in but strips its
cookies before the request reaches the service.

**Lint enforces the private zone.** `GATEWAY_COOKIE_DOMAIN` is the private zone (for
example `private.example.com`). `gatewayctl lint` (also shown on the admin panel's Services page)
requires the label on every router whose `Host` is that domain or a name under it, and
reports one that lacks it as an error (exit 1). Routers outside the zone are checked only
when their host has a scope (then they need the label too; a warning if only a wildcard
or regex pattern matches it), or when they carry the label
but their host has no scope, which leaves nobody able to sign in.
Rules whose hosts cannot be read (`HostRegexp`, no `Host`, `Host(...) || PathPrefix(...)`)
are warnings: check them yourself. Lint also requires the gateway's own routers
(`passkey-gateway-auth`, `passkey-gateway-admin`) to exist and be enabled, and warns
while no router in the zone uses the middleware yet.

**Watch for a second router.** Protection belongs to a router, not to the service
behind it. If a Traefik service has one router with `passkey-auth` and another without it
(an extra LAN hostname, a path-specific router, an HTTP twin), the unprotected one reaches
the same backend without a login. Lint reports such a service as an error whatever the
second router's host is; remove that router or label it too.

**Existing services keep their own logins.** The gateway's cookies are scoped to the
private zone, so browsers never send them to hosts outside it, and the gateway never sees
those requests unless you label the router (see *Protecting hosts outside the zone*).
Services elsewhere on the same Traefik, and their user management, are
left exactly as they were. Inside the zone, an unlabelled router would receive the
gateway's session cookie, which is one more reason lint treats it as an error.

**No spare subdomain? Keep the cookie on the sign-in host.** If your services and the
sites with their own logins all live directly under `example.com` (a `*.example.com`
certificate, or Cloudflare's Universal SSL, does not cover `auth.h.example.com`), choose
"sign-in host only" in the wizard, or set `GATEWAY_COOKIE_DOMAIN` to the auth host
(`auth.example.com`) with `GATEWAY_RP_ID=example.com`. The session cookie then never
leaves `auth.example.com`, and lint leaves `www.example.com` and the rest alone. Each
protected host, and the admin panel, gets its own session by handoff, as hosts outside
the zone do: give every protected host a scope, since `*` does not open an unscoped one.

Your Traefik must:

- read Docker labels (`providers.docker`). If it uses `providers.docker.constraints`,
  give the gateway matching labels in the override. A Traefik that only reads files
  (`providers.file`) can instead take the gateway's routes and middleware from a file
  the gateway writes: mount Traefik's dynamic configuration directory into the gateway,
  set `TRAEFIK_DYNAMIC_DIR` to it, `GATEWAY_INTERNAL_HOST` to the name Traefik reaches
  the gateway by and `GATEWAY_FORWARDAUTH_MIDDLEWARE=passkey-auth@file`, as the
  bundled stack does;
- have certificates for the auth and admin hosts. The gateway's routers set `tls=true`
  and `tls.certresolver=$TRAEFIK_CERT_RESOLVER` (none when blank);
- for discovery and lint, serve its API on the internal `traefik` entrypoint
  (`--api=true --api.insecure=true`), never published or routed.

To protect the whole entrypoint instead, as the full stack does, set
`PROTECT_MODE=entrypoint` and add `--entrypoints.<ep>.http.middlewares=passkey-auth@docker`
to your Traefik's static configuration. Every router on that entrypoint then needs a
login or a place on the public list, and lint checks them all. The full stack
(`docker-compose.yml`) always works this way.

The gateway's routers are named `passkey-gateway-auth` and `passkey-gateway-admin`, and
Traefik reaches it by the network alias `passkey-gateway`, so neither collides with
containers already on a shared network. Both compose files use the project name `edge`, so
switching keeps the gateway's database; run `docker compose up -d --remove-orphans` once
after switching to stop the old Traefik.

A service joins by putting a router on the `edge` network with
`entrypoints=websecure` (see the override example). It is unscoped (only `*` reaches it) until its host is
given a scope (admin UI → Scopes, or `gatewayctl scopes add`), or put on the public list.

### Services on other machines

Traefik can route to a service that is not a container here through its file provider.
On the bundled stack, mount a file into Traefik's dynamic configuration directory from
`docker-compose.override.yml`:

```yaml
services:
  traefik:
    volumes:
      - ./traefik-services.yml:/etc/traefik/dynamic/services.yml:ro
```

```yaml
# traefik-services.yml (gitignored)
http:
  routers:
    nas:
      rule: Host(`nas.h.example.com`)
      entryPoints: [websecure]
      service: nas
  services:
    nas:
      loadBalancer:
        servers: [{url: "http://192.0.2.20:5000"}]
```

Every router on `websecure` already passes the gateway. Give the host a scope in the admin
panel, as for any other service.

### Protecting hosts outside the zone

A service whose host is not under the protected zone, say `shop.example.org` next to the
zone `h.example.com`, can sit behind the passkey without moving it or changing its DNS:

1. Give the host a scope: admin panel → Scopes, or `gatewayctl scopes add shop
   shop.example.org`. A wildcard such as `*.example.org` works too, but on an existing
   Traefik it also matches routers you left open (`www.example.org`): lint warns about
   each until it is gated or on the public list. A scope pattern is also what lets the
   auth host send signed-in people on to a host, so keep it as narrow as the hosts you
   mean.
2. On an existing Traefik, add the middleware label to its router, as for any protected
   service. On the bundled stack every router already has it.
3. Grant the scope to the people who should get in.

The host's certificate and DNS stay as they are. (On the bundled stack with
`TRAEFIK_DNS_PROVIDER` set, `websecure` requests certificates by DNS challenge; if the
token only covers the zone's domain, give the outside router
`traefik.http.routers.<name>.tls.certresolver=le` for a TLS-ALPN certificate, or use a
token for both domains.) The first visit goes to
`auth.h.example.com` to sign in (or straight through, if this browser is already signed
in there) and comes back with a session cookie for that host only. It ends with the
sign-in on the auth host: signing out there, or revoking the session, a passkey or a
person, signs the host out too. Details and the security reasoning: *Hosts outside the
zone* in [spec.md](spec.md).

A gated host outside the zone that has no scope shows a "not set up" page instead, and
lint reports it as **outside-zone**: only hosts an admin has given a scope can receive a
session, because the host name comes from the request.

### Certificates

**By default** Traefik requests one certificate per host with the TLS-ALPN challenge on
port 443: no credentials, but :443 must be reachable from the internet, and every host
name appears in certificate transparency logs. `TRAEFIK_ACME_EMAIL` is optional.

**A wildcard certificate** keeps service names out of those logs and needs no inbound
port. Set a DNS provider and its credentials; the gateway then requests
`TRAEFIK_CERT_DOMAIN` + `*.TRAEFIK_CERT_DOMAIN` (default: the protected zone; a wildcard
covers exactly one label) with the DNS challenge, and every service one label below the
zone shares it. For Cloudflare:

```sh
TRAEFIK_DNS_PROVIDER=cloudflare
CF_DNS_API_TOKEN=...       # API token with Zone:DNS:Edit on the zone, held by Traefik only
TRAEFIK_ACME_CA_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory
```

Start on the **staging CA**: Let's Encrypt's production rate limits are easy to hit while
DNS or tokens are wrong. Browsers do not trust staging certificates, and passkeys refuse
to work on a page with a certificate error, so nobody can sign in yet. Once staging issues
a certificate, remove
`TRAEFIK_ACME_CA_SERVER` (production is the default), delete the staging `acme.json`
(`docker compose down && docker volume rm edge_letsencrypt`) and start again. Other lego
DNS providers work the same way; add their credential variables to the `traefik` service
in your override. The gateway itself never sees DNS credentials.

`acme.json` holds the account key and certificates. It lives in the `letsencrypt` named
volume so it survives container rebuilds; Traefik creates it with mode `600` and refuses
to use it otherwise. If you switch to a bind mount, create it first: `touch acme.json &&
chmod 600 acme.json`.

### Traefik API for discovery

The base compose enables the API on Traefik's internal `traefik` entrypoint (`:8080`),
which is **not published** and has no router on `websecure`:

```
--api=true --api.insecure=true --api.dashboard=false --entrypoints.traefik.address=:8080
```

The gateway reaches it on the Docker network as `http://traefik:8080`. Never add a
router for `api@internal` on a public entrypoint. Any container on the `edge` network can
read the API (router names, rules, middleware config); if that matters, put Traefik and
the gateway on a separate internal network for it.

### Client IPs behind a CDN or tunnel

Rate limits use the client IP. The gateway believes `X-Forwarded-For`/`X-Real-IP` only
when the immediate peer is in `TRUSTED_PROXIES`, and then walks `X-Forwarded-For` from the
right, skipping trusted hops. Set it to the `edge` network's subnet
(`docker network inspect edge -f '{{(index .IPAM.Config 0).Subnet}}'`; the default
`172.16.0.0/12` covers Docker's usual pools).

If a CDN or tunnel sits in front of Traefik, tell Traefik to keep its forwarding headers
and list the same ranges in `TRUSTED_PROXIES`:

```
--entrypoints.websecure.forwardedHeaders.trustedIPs=<CDN ranges>
TRUSTED_PROXIES=172.16.0.0/12,<CDN ranges>
```

Without `trustedIPs`, Traefik overwrites the headers with the CDN's address and every
user shares one rate-limit bucket.

## Admin

- **Admin UI over 443** at `GATEWAY_ADMIN_HOST`. Requires a normal session whose account
  has the **admin flag** (`*` grants every service, never the admin panel), then a fresh user-verifying passkey assertion from that same passkey. That
  issues a separate admin session: host-only `Secure; HttpOnly; SameSite=Strict` cookie,
  stored hashed, bound to the parent session and passkey, 15 min idle / 1 h absolute.
  Creating an admin or `*` account (or inviting to one), granting or removing the admin
  flag, changing scopes or patterns, revoking anything, or changing the
  public list needs another assertion if the last one is older than 5 minutes. The app
  enforces all of this itself, so it stays closed even if the middleware is missing.
- **Break-glass LAN admin** on `:8081` (`ADMIN_LAN_ENABLED`, default on), password
  `ADMIN_PASSWORD`, published on `ADMIN_LAN_BIND` (default `127.0.0.1`). Docker-published
  ports bypass ufw/firewalld INPUT rules, so bind to a LAN address. Its actions are
  audited as actor `lan`. Disable it once 443 admin works if you do not want a password
  path at all.
- **CLI**, `docker compose exec gateway gatewayctl ...`: talks to the DB directly, opens
  no listener, audits as actor `cli`.

```
gatewayctl issue-invite --label NAME --scope SCOPE [--scope ...] [--max-passkeys N]
                        [--access 30d] [--admin] [--expires 1d] [--preapprove]
gatewayctl issue-invite --account ID [--expires 1d] [--preapprove]   # one more passkey
gatewayctl list-accounts | show-account ID | revoke-account ID | cancel-invite ID
gatewayctl set-admin ID on|off
gatewayctl revoke-sessions (--account ID | --all)
gatewayctl scopes list | scopes add SCOPE PATTERN | scopes remove SCOPE [PATTERN]
gatewayctl public list | public add PATTERN | public remove PATTERN
gatewayctl lint            # exit 1 on findings (PROTECT_MODE=router: on errors)
gatewayctl audit [--since 24h] [--json]
```

### Lockout recovery

If no working passkey belongs to an admin account (lost device, revoked by mistake):

```sh
docker compose exec gateway gatewayctl issue-invite --scope '*' --label recovery --admin --preapprove
```

Open the link on a device and create a passkey; it works straight away (`--preapprove`
matters only with `GATEWAY_REQUIRE_APPROVAL` on, where it skips the pairing-code step).
Then revoke whatever was lost. Keep at least two admin passkeys (for example a synced
passkey and a hardware key).

### Accounts, invites and passkeys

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

### Scope patterns

| Pattern | Matches |
| --- | --- |
| `grafana.example.com` | exactly that host |
| `*.media.example.com` | exactly one label: `tv.media.example.com`, not `a.tv.media.example.com` or `media.example.com` |
| `**.media.example.com` | one or more labels |
| `^(tv\|radio)\.example\.com$` | anchored regex on the whole host, case-insensitive |

A host may match several scopes; access is granted if the person holds any of them.
`*` is all-access and needs no patterns. A pattern may lie outside
`GATEWAY_COOKIE_DOMAIN`: matching hosts then sign in by handoff. The admin UI previews which discovered hosts a pattern matches
before you save it.

The **public list** accepts the same host patterns, plus an optional URL path on an exact or
wildcard host to leave only specific endpoints open (such as webhook receivers) while keeping
the rest of the host behind passkeys: `app.example.com/healthz` (exact path),
`app.example.com/api/*` (`/api` and anything under `/api/…`), or `n8n.example.com/webhook*`
(any path starting with `/webhook`). Requests with ambiguous or traversal path segments fail
closed, and gateway cookies and spoofed `X-Gateway-*` headers are still stripped.

**Precedence:** the database is authoritative. `config.toml` (mounted at
`/config/config.toml`) is a bootstrap seed applied **once**, on the first start with an
empty database; afterwards it is ignored, and editing it changes nothing. Change scopes
in the admin UI or with `gatewayctl`.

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
| `ADMIN_LAN_ENABLED` | `true` | break-glass LAN listener on :8081 |
| `ADMIN_LAN_BIND` | `127.0.0.1` | host address the LAN port is published on (compose) |
| `ADMIN_PASSWORD` | — | LAN admin password; overrides the one set in setup. With neither, the LAN admin does not start |
| `TRUSTED_PROXIES` | none (compose: `172.16.0.0/12`) | CIDRs whose forwarding headers are believed |
| `TRAEFIK_API_URL` | off (compose: `http://traefik:8080`; external: what the wizard found) | discovery source |
| `TRAEFIK_POLL_SECONDS` | `60` | discovery interval |
| `TRAEFIK_PUBLIC_ENTRYPOINTS` | `websecure` | entrypoints lint treats as internet-facing (entrypoint mode) |
| `PROTECT_MODE` | `entrypoint` (external compose: `router`) | `entrypoint`: middleware on the whole entrypoint; `router`: opt-in per router, lint enforces the cookie domain |
| `GATEWAY_DB` | `/data/gateway.db` | SQLite file |
| `GATEWAY_SEED_CONFIG` | `/config/config.toml` | optional first-start seed |
| `TRAEFIK_DYNAMIC_DIR` | off (compose: `/traefik-dynamic`) | where the gateway writes its Traefik routes and middleware |
| `GATEWAY_INTERNAL_HOST` | `gateway` | how Traefik reaches the gateway, in that file |
| `TRAEFIK_ENTRYPOINT` | `websecure` | entrypoint of the gateway's own routes |
| `TRAEFIK_CERT_RESOLVER` | none (compose: `le`, or `le-dns` with a DNS provider) | certificate resolver on the gateway's routes |
| `TRAEFIK_CERT_WILDCARD` | `false` (compose: on with a DNS provider) | request `TRAEFIK_CERT_DOMAIN` and `*.TRAEFIK_CERT_DOMAIN` |
| `TRAEFIK_CERT_DOMAIN` | the cookie domain (host-only cookie: the RP ID) | the wildcard certificate's domain |
| `GATEWAY_CHECK_SECONDS` | `900` | reachability and DNS checks (every minute while one fails); `0` turns them off |
| `GATEWAY_CHECK_CA_FILE` | none | extra CA bundle the reachability check trusts |
| `TRAEFIK_ACME_EMAIL`, `TRAEFIK_DNS_PROVIDER`, `TRAEFIK_ACME_CA_SERVER`, `CF_DNS_API_TOKEN` | | Traefik static config (compose); all optional |

The identity settings (`GATEWAY_RP_ID`, `GATEWAY_RP_NAME`, `GATEWAY_AUTH_HOST`,
`GATEWAY_ADMIN_HOST`, `GATEWAY_COOKIE_DOMAIN`) come from `.env` if set there, otherwise from
the setup wizard. The gateway validates them at startup (RP ID vs hosts, cookie domain
coverage, wildcard coverage). On a
mismatch it starts in setup mode, or refuses to start if `.env` alone sets them; other
invalid settings, such as equal cookie names, always refuse to start.

## More than one gateway under one parent domain

Each gateway needs its own RP ID, cookie domain and cookie names, nested under a label of
its own. For a home lab and a VPS under `example.com`:

| | home lab | VPS |
| --- | --- | --- |
| `GATEWAY_RP_ID`, `GATEWAY_COOKIE_DOMAIN` | `h.example.com` | `v.example.com` |
| `GATEWAY_AUTH_HOST` | `auth.h.example.com` | `auth.v.example.com` |
| `GATEWAY_ADMIN_HOST` | `admin.h.example.com` | `admin.v.example.com` |
| cookie names | `pkg_session_h`, `pkg_admin_h` | `pkg_session_v`, `pkg_admin_v` |
| services | `grafana.h.example.com` | `n8n.v.example.com` |
| `TRAEFIK_CERT_DOMAIN` | `h.example.com` | `v.example.com` |

Do not share `example.com` as cookie domain: each gateway's session cookie would then be
sent to (and readable by) the other's backends. A wildcard certificate covers one label
only, so `*.example.com` does not cover `grafana.h.example.com`; each gateway requests its
own `*.h.example.com` / `*.v.example.com`. DNS records serving two-level wildcards must
not be CDN-proxied (for Cloudflare: grey cloud), because the CDN's edge certificate does
not cover them either. Passkeys are per RP ID, so people enroll once per gateway.

## Non-browser clients

Passkey sessions need a browser. API clients, CLIs and remote MCP connectors (for
example a Claude.ai custom connector) cannot sign in. Until the OAuth phase in the spec
exists, put such hosts on the public list (and protect them some other way) or route them
around the gateway.

## Dev and tests

```sh
uv sync
deploy/dev/make-certs.sh
docker compose -f deploy/dev/compose.yaml up -d --build
uv run playwright install chromium
uv run pytest
```

The dev stack serves `*.pk.test` on `127.0.0.1:8443` (Chromium is pointed at it with
host-resolver rules and an SPKI pin; dev certs are git-ignored), the 443 admin at
`admin.pk.test`, and the LAN admin on `127.0.0.1:8081` (password `devpass`). It includes
deliberately misconfigured routers so lint has something to find. Unit tests run without
it (a software authenticator drives real WebAuthn verification); `tests/test_e2e.py`
needs it and is skipped otherwise.

## Releases

Releases are `vX.Y.Z` git tags following Semantic Versioning;
[CHANGELOG.md](CHANGELOG.md) lists what each one changed. The running version shows in
the admin bar, in the first log line, and from `gatewayctl --version`.

To cut a release:

1. Move the `Unreleased` notes in CHANGELOG.md under a new `## X.Y.Z - YYYY-MM-DD`
   heading, leaving an empty `Unreleased` above it.
2. Set the version in `gateway/__init__.py` and `pyproject.toml`, then run `uv lock`
   (`tests/test_version.py` checks they agree and that the changelog has the entry).
3. Commit, then tag and push: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin main vX.Y.Z`.

## License

MIT, see [LICENSE](LICENSE).
