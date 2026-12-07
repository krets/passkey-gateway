# Deploying

This page covers the bundled stack (`docker-compose.yml`), which runs Traefik and the
gateway together. To add the gateway to a Traefik you already run, see
[existing-traefik.md](existing-traefik.md).

- [First start and the setup wizard](#first-start-and-the-setup-wizard)
- [Protect a container](#protect-a-container)
- [Services on other machines](#services-on-other-machines)
- [Certificates](#certificates)
- [Traefik API for discovery](#traefik-api-for-discovery)
- [Client IPs behind a CDN or tunnel](#client-ips-behind-a-cdn-or-tunnel)
- [More than one gateway under one parent domain](#more-than-one-gateway-under-one-parent-domain)

## First start and the setup wizard

```sh
docker compose up -d --build
docker compose logs gateway        # prints the one-time setup link
```

That is all the bundled stack needs to start. Without a domain the gateway runs in
**setup mode**: it lets nothing through and logs a link,
`http://localhost:8081/setup?token=…` (also in `/data/setup-token` in the container; on a
headless server, `ssh -L 8081:localhost:8081 <server>` first).

The wizard asks for the **protected zone**, say `h.example.com`: every service under it
is protected, sign-in is at `auth.h.example.com`, the admin panel at
`admin.h.example.com`. On this bundled stack every HTTPS router goes through the gateway,
so a host outside the zone needs a scope (it then signs in by handoff, see
[outside-zone.md](outside-zone.md)) or a place on the public list. If the zone also holds
sites with logins of their own, choose to keep the session cookie on the sign-in host
(see [No spare subdomain?](existing-traefik.md#no-spare-subdomain-keep-the-cookie-on-the-sign-in-host)).

The wizard creates the first admin and shows that person's passkey invite link,
optionally sets a break-glass password for the LAN admin, and restarts the gateway with
the new settings. The gateway then writes its own routes and certificate request into
Traefik's file provider directory (the shared `traefik-dynamic` volume), so nothing else
needs editing.

What remains is outside the machine: DNS for the zone must point here, and, for the
default per-host certificates, port 443 must be reachable from the internet (see
[Certificates](#certificates)). The wizard checks DNS when you save; after the restart
the gateway checks that its hosts reach it over HTTPS and logs the result, and the admin
panel's Services page shows it (`docker compose exec gateway gatewayctl check` runs the
checks at once; the gateway never changes DNS records). `gatewayctl settings` shows the
stored settings; `--clear` returns the next start to setup mode. Details: *Onboarding* in
[spec.md](spec.md).

Open the invite link on your device and create the passkey (that signs you in straight
away), then open `https://<admin host>/`.

### Skipping the wizard

Set the identity in `.env` instead (`GATEWAY_RP_ID`, `GATEWAY_AUTH_HOST`,
`GATEWAY_ADMIN_HOST`, `GATEWAY_COOKIE_DOMAIN`) and issue the first invite with:

```sh
docker compose exec gateway gatewayctl issue-invite --scope '*' --label me --admin
```

`.env.example` lists every setting you can change (see also
[configuration.md](configuration.md)), and `config.example.toml` can seed scopes and the
public list on the first start. Everything site-specific lives in `.env` and
`docker-compose.override.yml`, both gitignored; the tracked files contain no domain.

## Protect a container

With the zone `h.example.com`, putting a container behind the passkey takes three steps:

1. Copy `docker-compose.override.example.yml` to `docker-compose.override.yml` if you
   have not yet. Add the service on the `edge` network, with a router on `websecure`:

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
[outside-zone.md](outside-zone.md)). On a Traefik you already run, also add the
middleware label (see [existing-traefik.md](existing-traefik.md)).

## Services on other machines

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

## Certificates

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
a certificate, remove `TRAEFIK_ACME_CA_SERVER` (production is the default), delete the
staging `acme.json` (`docker compose down && docker volume rm edge_letsencrypt`) and start
again. Other lego DNS providers work the same way; add their credential variables to the
`traefik` service in your override. The gateway itself never sees DNS credentials.

`acme.json` holds the account key and certificates. It lives in the `letsencrypt` named
volume so it survives container rebuilds; Traefik creates it with mode `600` and refuses
to use it otherwise. If you switch to a bind mount, create it first: `touch acme.json &&
chmod 600 acme.json`.

## Traefik API for discovery

The gateway polls the Traefik API to list routers and lint them. Discovery is advisory:
authorization never consults it, and if the API is down nothing changes except a warning
in the admin UI.

The base compose enables the API on Traefik's internal `traefik` entrypoint (`:8080`),
which is **not published** and has no router on `websecure`:

```
--api=true --api.insecure=true --api.dashboard=false --entrypoints.traefik.address=:8080
```

The gateway reaches it on the Docker network as `http://traefik:8080`. Never add a
router for `api@internal` on a public entrypoint. Any container on the `edge` network can
read the API (router names, rules, middleware config); if that matters, put Traefik and
the gateway on a separate internal network for it.

## Client IPs behind a CDN or tunnel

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
