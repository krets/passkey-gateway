# Changelog

All notable changes to this project are recorded here. The format follows
Keep a Changelog, versions follow Semantic Versioning, and each release is a
`vX.Y.Z` git tag.

## Unreleased

### Added

- Routes from the admin panel: a **Routes** tab (and `gatewayctl routes`) sends a host
  to a backend without access to the Docker host, written for Traefik's file provider.
  Off until `GATEWAY_ROUTE_TARGETS` lists where routes may point. The bundled Traefik
  now resolves `host.docker.internal` to the Docker host.

### Changed

- The break-glass LAN admin moved from port 8081 to 8571, which is less likely
  to clash with other containers; set `ADMIN_LAN_PORT=8081` to keep the old
  port. The dev stack now uses 8573 (HTTPS) and 8574 (LAN admin).
- The README is now a short introduction; the full documentation lives in
  `docs/`, and the design spec moved to `docs/spec.md`.

## 0.2.0 - 2026-12-06

First tagged release.

### Added

- Passkey (WebAuthn) forwardAuth gateway for Traefik, with sessions shared across
  a parent domain and cookies stripped before requests reach backends.
- People as accounts with single-use invites, an explicit admin flag, optional
  pairing-code approval, access periods and self-service passkey management.
- Admin panel on 443 behind passkey step-up, plus a break-glass LAN admin.
- Host scopes and a public list stored in the database; the public list accepts
  URL path patterns.
- `gatewayctl` for shell administration and lockout recovery.
- Traefik router discovery and lint, and reachability/DNS checks for the
  gateway's own hosts.
- Setup mode with a browser-based wizard that detects an existing Traefik and
  lets the gateway write its own Traefik routes.
- Running behind an existing Traefik, with protection opt-in per router.
- Sign-in by handoff for hosts outside the cookie zone.
- Version shown in the admin bar, logged at startup and printed by
  `gatewayctl --version`.
