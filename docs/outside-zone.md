# Protecting hosts outside the zone

The session cookie only reaches the protected zone. A service whose host is not under
it, say `shop.example.org` next to the zone `h.example.com`, can still sit behind the
passkey without moving it or changing its DNS: it gets its own session by handoff from
the sign-in host.

1. Give the host a scope: admin panel → Scopes, or `gatewayctl scopes add shop
   shop.example.org`. A wildcard such as `*.example.org` works too, but on an existing
   Traefik it also matches routers you left open (`www.example.org`): lint warns about
   each until it is gated or on the public list. A scope pattern is also what lets the
   auth host send signed-in people on to a host, so keep it as narrow as the hosts you
   mean.
2. On an existing Traefik, add the middleware label to its router, as for any protected
   service (see [existing-traefik.md](existing-traefik.md#protecting-a-service)). On the
   bundled stack every router already has it.
3. Grant the scope to the people who should get in.

The host's certificate and DNS stay as they are. (On the bundled stack with
`TRAEFIK_DNS_PROVIDER` set, `websecure` requests certificates by DNS challenge; if the
token only covers the zone's domain, give the outside router
`traefik.http.routers.<name>.tls.certresolver=le` for a TLS-ALPN certificate, or use a
token for both domains.)

## How the handoff works

The first visit goes to `auth.h.example.com` to sign in (or straight through, if this
browser is already signed in there) and comes back with a session cookie for that host
only. It ends with the sign-in on the auth host: signing out there, or revoking the
session, a passkey or a person, signs the host out too. Details and the security
reasoning: *Hosts outside the zone* in [spec.md](spec.md).

A gated host outside the zone that has no scope shows a "not set up" page instead, and
lint reports it as **outside-zone**: only hosts an admin has given a scope can receive a
session, because the host name comes from the request.
