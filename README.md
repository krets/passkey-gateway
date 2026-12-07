# passkey-gateway

A passkey-only [forwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/)
gateway for Traefik v3. Add it next to the Traefik you already run, then put a passkey
login in front of the services you choose. There are no passwords, no user directory and
no SSO provider to run, and the services you leave alone keep working exactly as before.

An admin invites a person with a single-use link that enrolls one passkey. That person
can add more passkeys of their own, up to a limit, from their account page. Admin
approval by pairing code is optional.

## Why

- **Opt-in, one service at a time.** Adding the gateway changes nothing on its own. Give
  a router one middleware label and that service needs a passkey. Every other service,
  including any login it already has, is untouched. If you'd rather gate everything,
  the gateway can sit on the whole entrypoint instead.
- **Only the people you choose.** A protected service lets in the accounts you've granted
  its scope, plus any all-access (`*`) accounts, and nobody else.
- **Backends never see gateway cookies.** They are stripped on every request, and
  `X-Gateway-User` / `X-Gateway-Scopes` are always set by the gateway, never by the
  client.
- **Works beyond one domain.** Hosts outside the protected zone get their own session by
  handoff from the sign-in host, with no DNS changes.
- **Hard to lock yourself out.** A CLI inside the container can always issue a recovery
  invite, and an optional break-glass LAN admin is available.
- **Lint for your Traefik config.** The gateway reads the Traefik API and flags routers
  in the zone that lack the middleware, and protected services that are still reachable
  through a second, unprotected router.

## How it works

```
            ┌──────────────── Traefik (:443) ───────────────────┐
 browser ──▶│ routers with the passkey-auth middleware ask the  │──▶ backends
            │ gateway first; all other routers work as before   │     (gateway cookies stripped,
            └──────┬───────────────────────────────▲────────────┘      X-Gateway-User/Scopes set)
                   │ forwardAuth /verify           │ API poll
                   ▼                               │ (lint only)
            ┌──────────────────────── gateway ─────┴───────────────┐
            │ sign-in and passkey pages, admin panel               │
            │ SQLite: accounts, passkeys, sessions, scopes, audit  │
            └──────────────────────────────────────────────────────┘
```

For a protected service, a signed-in person whose account holds a scope matching the
host gets through; everyone else is sent to sign in.

## Quick start

You need Docker, a domain whose DNS you control, and Traefik v3, or let the bundled
stack run Traefik for you.

### Add it to the Traefik you already run

Tell the gateway which Docker network your Traefik uses, in `.env`:

```
COMPOSE_FILE=docker-compose.external.yml
TRAEFIK_NETWORK=proxy
```

```sh
docker compose up -d
docker compose logs gateway        # prints the one-time setup link
```

Open the setup link. The wizard asks for a **zone**, such as `h.example.com`, puts
sign-in at `auth.h.example.com` and the admin panel at `admin.h.example.com`, and reads
your Traefik's API to fill in its settings. It then prints a few more lines for `.env`;
add them, run `docker compose up -d` again, and open the passkey invite link it gave you.
Nothing is protected yet. Details: [docs/existing-traefik.md](docs/existing-traefik.md).

### Or start from scratch

`docker-compose.yml` runs Traefik as well, gets the certificates and protects **every**
HTTPS router by default. That suits a new machine where everything should sit behind a
passkey. It starts the same way, without the `.env` lines:
[docs/deploy.md](docs/deploy.md).

## Protect a service

Add the middleware to the service's router and recreate the container:

```yaml
labels:
  - traefik.http.routers.notes.middlewares=passkey-auth@docker
```

Then in the admin panel, add `notes.h.example.com` to a scope and grant that scope to
the people who should get in. (On the bundled stack every router already has the
middleware, so only the scope step is needed.)

## Documentation

| | |
| --- | --- |
| [Using an existing Traefik](docs/existing-traefik.md) | setup, protecting a service, lint, keeping the cookie on the sign-in host |
| [Deploying the bundled stack](docs/deploy.md) | setup wizard, certificates, services on other machines, CDNs, several gateways |
| [Hosts outside the zone](docs/outside-zone.md) | protecting `shop.example.org` from a gateway on `h.example.com` |
| [Administration](docs/admin.md) | admin panel, CLI, lockout recovery, accounts and passkeys, scopes, public list |
| [Configuration](docs/configuration.md) | every environment variable |
| [Design](docs/spec.md) | design and security rationale |
| [Contributing](CONTRIBUTING.md) | dev stack, tests, releases |

## Limitations

Passkey sessions need a browser. API clients, CLIs and remote MCP connectors cannot sign
in to a protected service yet. Leave such services unprotected, or put them on the
public list and protect them some other way (see
[docs/admin.md](docs/admin.md#the-public-list)).

## License

MIT, see [LICENSE](LICENSE). Changes per release: [CHANGELOG.md](CHANGELOG.md).
