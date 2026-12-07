# Using an existing Traefik

`docker-compose.yml` runs Traefik itself, on ports 80 and 443, and gets the certificate.
If you already run Traefik v3 on the machine, use `docker-compose.external.yml` instead:
it runs only the gateway, on your Traefik's Docker network.

- [Setup](#setup)
- [What your Traefik needs](#what-your-traefik-needs)
- [Protecting a service](#protecting-a-service)
- [Lint](#lint)
- [No spare subdomain? Keep the cookie on the sign-in host](#no-spare-subdomain-keep-the-cookie-on-the-sign-in-host)
- [Protecting the whole entrypoint](#protecting-the-whole-entrypoint)
- [Switching between the compose files](#switching-between-the-compose-files)

## Setup

The Traefik network has to be known before the gateway starts, so `.env` needs two lines:

```
COMPOSE_FILE=docker-compose.external.yml    # :docker-compose.override.yml if you have one
TRAEFIK_NETWORK=proxy                       # the network your Traefik reaches containers on
```

To find the network: `docker inspect -f '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}' <traefik container>`.

Then `docker compose up -d` and open the setup link as for the bundled stack (see
[deploy.md](deploy.md#first-start-and-the-setup-wizard)). The wizard reads your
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
lint. The gateway never takes the Docker socket.

## What your Traefik needs

- **Docker labels** (`providers.docker`). If it uses `providers.docker.constraints`,
  give the gateway matching labels in the override. A Traefik that only reads files
  (`providers.file`) can instead take the gateway's routes and middleware from a file
  the gateway writes: mount Traefik's dynamic configuration directory into the gateway,
  set `TRAEFIK_DYNAMIC_DIR` to it, `GATEWAY_INTERNAL_HOST` to the name Traefik reaches
  the gateway by and `GATEWAY_FORWARDAUTH_MIDDLEWARE=passkey-auth@file`, as the
  bundled stack does.
- **Certificates for the auth and admin hosts.** The gateway's routers set `tls=true`
  and `tls.certresolver=$TRAEFIK_CERT_RESOLVER` (none when blank).
- **For discovery and lint**, its API on the internal `traefik` entrypoint
  (`--api=true --api.insecure=true`), never published or routed.

The gateway's routers are named `passkey-gateway-auth` and `passkey-gateway-admin`, and
Traefik reaches it by the network alias `passkey-gateway`, so neither collides with
containers already on a shared network.

## Protecting a service

**Protection is opt-in.** Adding the gateway changes nothing for the routers already on
your Traefik: no static configuration changes, nothing on the entrypoint. To put a login
in front of a service, give its router one label and recreate the container:

```
traefik.http.routers.<name>.middlewares=passkey-auth@docker
```

If the router already has middlewares, append it to the comma-separated list
(`...middlewares=compress@docker,passkey-auth@docker`). A file-provider route lists it
under `middlewares:`. Then give its host a scope (admin UI → Scopes, or `gatewayctl
scopes add`); until then only accounts with `*` reach it.

A service meant to be open but living inside the private zone still gets the label, plus
its host on the public list: the gateway then lets everyone in but strips its cookies
before the request reaches the service.

**Watch for a second router.** Protection belongs to a router, not to the service
behind it. If a Traefik service has one router with `passkey-auth` and another without it
(an extra LAN hostname, a path-specific router, an HTTP twin), the unprotected one reaches
the same backend without a login. Lint reports such a service as an error whatever the
second router's host is; remove that router or label it too.

**Existing services keep their own logins.** The gateway's cookies are scoped to the
private zone, so browsers never send them to hosts outside it, and the gateway never sees
those requests unless you label the router (see [outside-zone.md](outside-zone.md)).
Services elsewhere on the same Traefik, and their user management, are left exactly as
they were. Inside the zone, an unlabelled router would receive the gateway's session
cookie, which is one more reason lint treats it as an error.

## Lint

`GATEWAY_COOKIE_DOMAIN` is the private zone (for example `private.example.com`).
`gatewayctl lint` (also shown on the admin panel's Services page) requires the label on
every router whose `Host` is that domain or a name under it, and reports one that lacks it
as an error (exit 1).

Routers outside the zone are checked only when their host has a scope (then they need the
label too; a warning if only a wildcard or regex pattern matches it), or when they carry
the label but their host has no scope, which leaves nobody able to sign in.

Rules whose hosts cannot be read (`HostRegexp`, no `Host`, `Host(...) || PathPrefix(...)`)
are warnings: check them yourself. Lint also requires the gateway's own routers
(`passkey-gateway-auth`, `passkey-gateway-admin`) to exist and be enabled, and warns
while no router in the zone uses the middleware yet.

## No spare subdomain? Keep the cookie on the sign-in host

If your services and the sites with their own logins all live directly under
`example.com` (a `*.example.com` certificate, or Cloudflare's Universal SSL, does not
cover `auth.h.example.com`), choose "sign-in host only" in the wizard, or set
`GATEWAY_COOKIE_DOMAIN` to the auth host (`auth.example.com`) with
`GATEWAY_RP_ID=example.com`. The session cookie then never leaves `auth.example.com`, and
lint leaves `www.example.com` and the rest alone. Each protected host, and the admin
panel, gets its own session by handoff, as hosts outside the zone do: give every
protected host a scope, since `*` does not open an unscoped one.

## Protecting the whole entrypoint

To protect the whole entrypoint instead, as the bundled stack does, set
`PROTECT_MODE=entrypoint` and add `--entrypoints.<ep>.http.middlewares=passkey-auth@docker`
to your Traefik's static configuration. Every router on that entrypoint then needs a
login or a place on the public list, and lint checks them all. The bundled stack
(`docker-compose.yml`) always works this way.

## Switching between the compose files

Both compose files use the project name `edge`, so switching keeps the gateway's
database; run `docker compose up -d --remove-orphans` once after switching to stop the
old Traefik.
