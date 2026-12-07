# passkey-gateway

A passkey-only [forwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/)
gateway for Traefik v3. It puts a passkey login in front of your self-hosted services,
with no passwords, no user directory and no SSO provider to run.

An admin invites a person with a single-use link that enrolls one passkey. That person
can add more passkeys of their own, up to a limit, from their account page. Admin
approval by pairing code is optional.

## Why

- **Closed by default.** On the bundled stack every HTTPS router goes through the
  gateway. A host nobody has given a scope stays reachable only by all-access (`*`)
  accounts until an admin opens it up.
- **Backends never see gateway cookies.** They are stripped on every request, and
  `X-Gateway-User` / `X-Gateway-Scopes` are always set by the gateway, never by the
  client.
- **Works beyond one domain.** Hosts outside the protected zone get their own session by
  handoff from the sign-in host, with no DNS changes.
- **Hard to lock yourself out.** Admin actions need a fresh passkey assertion, a CLI
  inside the container can always issue a recovery invite, and an optional break-glass
  LAN admin is available.
- **Lint for your Traefik config.** The gateway reads the Traefik API and flags routers
  that would leak around the login.

## How it works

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

Traefik asks the gateway about every request. A signed-in person whose account holds a
scope matching the host gets through; everyone else is sent to sign in.

## Quick start

You need Docker, a domain whose DNS you control, and (for the default certificates)
port 443 reachable from the internet.

```sh
docker compose up -d --build
docker compose logs gateway        # prints the one-time setup link
```

Open the setup link. The wizard asks for a **protected zone**, such as `h.example.com`:
services under it are protected, sign-in is at `auth.h.example.com` and the admin panel
at `admin.h.example.com`. It creates the first admin and gives you a passkey invite
link. Point DNS for the zone at the machine, open the invite link, create your passkey,
and you're in.

Already running Traefik? Use `docker-compose.external.yml` instead; see
[docs/existing-traefik.md](docs/existing-traefik.md).

## Protect a service

Add the service to `docker-compose.override.yml` (copy it from
`docker-compose.override.example.yml`) with a router on `websecure`:

```yaml
services:
  notes:
    image: example/notes
    networks: [edge]
    labels:
      - traefik.enable=true
      - traefik.http.routers.notes.rule=Host(`notes.h.example.com`)
      - traefik.http.routers.notes.entrypoints=websecure
```

Then in the admin panel, add `notes.h.example.com` to a scope and grant that scope to
the people who should get in.

## Documentation

| | |
| --- | --- |
| [Deploying](docs/deploy.md) | setup wizard, certificates, services on other machines, CDNs, several gateways |
| [Using an existing Traefik](docs/existing-traefik.md) | opt-in protection per router, lint, keeping the cookie on the sign-in host |
| [Hosts outside the zone](docs/outside-zone.md) | protecting `shop.example.org` from a gateway on `h.example.com` |
| [Administration](docs/admin.md) | admin panel, CLI, lockout recovery, accounts and passkeys, scopes, public list |
| [Configuration](docs/configuration.md) | every environment variable |
| [Design](docs/spec.md) | design and security rationale |
| [Contributing](CONTRIBUTING.md) | dev stack, tests, releases |

## Limitations

Passkey sessions need a browser. API clients, CLIs and remote MCP connectors cannot sign
in yet; put such hosts on the public list and protect them some other way (see
[docs/admin.md](docs/admin.md#the-public-list)).

## License

MIT, see [LICENSE](LICENSE). Changes per release: [CHANGELOG.md](CHANGELOG.md).
