"""Routes added from the admin panel (or gatewayctl), for Traefik's file provider.

A route is a host and the URL of the backend Traefik should send it to. The
gateway keeps them in its database and writes them to their own file next to
passkey-gateway.yml, which Traefik reloads on its own: adding a service needs no
container recreated, nothing rebuilt and no access to the Docker host.

This gives an admin session more reach than scopes alone: it decides what is
routed, not only who gets in. So it is off until the host opts in with
GATEWAY_ROUTE_TARGETS, which bounds where a route may point:

    containers         single-label names: containers on Traefik's Docker network
    192.168.1.0/24     IP addresses inside this network
    nas.example.com            this hostname, exactly (e.g. host.docker.internal)

Loopback, link-local (cloud metadata), and the gateway and Traefik themselves
are refused whatever the list says. Every route is gated: on the bundled stack
by the entrypoint middleware, otherwise by the gateway middleware on its router,
so a new route is closed (only "*" gets in) until a scope matches its host.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from . import traefik
from .config import HOSTNAME_RE, Config, within

FILENAME = "passkey-gateway-routes.yml"
HEADER = ("# Routes from the passkey gateway's admin panel, rewritten on every change.\n"
          "# Edits are overwritten: change them on the Routes page or with gatewayctl routes.\n")
PREFIX = "pkg-route-"
CONTAINERS = "containers"
# Traefik's own API listens on the "traefik" container; the gateway on its internal host.
NEVER_NAMES = {"traefik", "localhost", "gateway", "passkey-gateway"}


def _network(item: str):
    try:
        return ipaddress.ip_network(item, strict=False)
    except ValueError:
        return None


def target_problems(allowed: list[str]) -> list[str]:
    """GATEWAY_ROUTE_TARGETS entries that are none of: containers, a CIDR, a hostname."""
    return [f"GATEWAY_ROUTE_TARGETS: {item!r} is not '{CONTAINERS}', a CIDR or a hostname"
            for item in allowed
            if item != CONTAINERS and _network(item) is None and not HOSTNAME_RE.match(item)]


def check_host(host: str, cfg: Config) -> str:
    """The route's host, normalized. ValueError says why it cannot have a route."""
    host = host.strip().lower().rstrip(".")
    if not HOSTNAME_RE.match(host) or "." not in host:
        raise ValueError(f"{host!r} is not a hostname such as app.{cfg.service_domain}")
    if host in (cfg.auth_host, cfg.admin_host):
        raise ValueError(f"{host} is the gateway's own host")
    return host


def _never(ip: ipaddress._BaseAddress) -> bool:
    return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast


def check_target(url: str, cfg: Config) -> str:
    """The backend URL, rebuilt from its checked parts. ValueError says why not."""
    url = url.strip()
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError(f"{url!r} is not a URL such as http://app:8080") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{url!r} is not an http:// or https:// URL such as http://app:8080")
    if parts.username is not None or parts.password is not None:
        raise ValueError("The target URL must not hold a user name or password")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("The target URL must not have a path: Traefik forwards the request's own path")
    name = parts.hostname.lower()
    allowed = cfg.route_targets
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        ip = None
    if ip is not None:
        if _never(ip):
            raise ValueError(f"{name} is never a route target (loopback, link-local or unspecified)")
        if not any(ip in net for net in map(_network, allowed) if net is not None):
            raise ValueError(f"{name} is outside GATEWAY_ROUTE_TARGETS ({' '.join(allowed)})")
        host = f"[{ip}]" if ip.version == 6 else str(ip)
    else:
        if not HOSTNAME_RE.match(name):
            raise ValueError(f"{name!r} is not a hostname")
        if name in NEVER_NAMES or name == cfg.internal_host:
            raise ValueError(f"{name} is the gateway or Traefik itself, never a route target")
        names = {a for a in allowed if _network(a) is None}
        if name not in names and not ("." not in name and CONTAINERS in names):
            hint = (" (single-label container names need 'containers' there)"
                    if "." not in name else "")
            raise ValueError(f"{name} is not allowed by GATEWAY_ROUTE_TARGETS "
                             f"({' '.join(allowed)}){hint}")
        host = name
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def router_name(route) -> str:
    """Unique per route (by id) and readable on the Services page."""
    return f"{PREFIX}{route['id']}-{route['host'].replace('.', '-')}"


def covered_by_wildcard(host: str, cfg: Config) -> bool:
    if not (cfg.cert_resolver and cfg.cert_wildcard):
        return False
    label = host[:-len(cfg.cert_domain) - 1] if within(host, cfg.cert_domain) else None
    return host == cfg.cert_domain or bool(label and "." not in label)


def dynamic_config(cfg: Config, routes) -> dict:
    routers, services, transports = {}, {}, {}
    for r in routes:
        name = router_name(r)
        tls: dict = {}
        if cfg.cert_resolver:
            tls["certResolver"] = cfg.cert_resolver
            if covered_by_wildcard(r["host"], cfg):
                tls["domains"] = [{"main": cfg.cert_domain, "sans": [f"*.{cfg.cert_domain}"]}]
        router = {"rule": f"Host(`{r['host']}`)", "entryPoints": [cfg.traefik_entrypoint],
                  "service": name, "tls": tls}
        # On the bundled stack the entrypoint already runs the middleware. Running it
        # twice would break sign-in: the first pass strips the gateway cookies.
        if cfg.protect_mode == "router":
            router["middlewares"] = [cfg.forwardauth_middleware]
        routers[name] = router
        lb: dict = {"servers": [{"url": r["target"]}], "passHostHeader": True}
        if r["insecure"] and r["target"].startswith("https://"):
            transports[name] = {"insecureSkipVerify": True}
            lb["serversTransport"] = name
        services[name] = {"loadBalancer": lb}
    http: dict = {"routers": routers, "services": services}
    if transports:
        http["serversTransports"] = transports
    return {"http": http}


def conflict(host: str, routers) -> str | None:
    """A discovered router, not one of ours, that already serves this exact host."""
    for r in routers:
        if r.name.split("@")[0].startswith(PREFIX):
            continue
        if any(h["kind"] == "exact" and h["value"] == host for h in r.hosts or []):
            return r.name
    return None


def add(cfg: Config, store, host: str, target: str, insecure: bool = False):
    """Check, store and publish a route. Returns its row; ValueError says why not."""
    if not cfg.routes_enabled:
        raise ValueError("Routes are off: set GATEWAY_ROUTE_TARGETS on the gateway to allow them")
    host, target = check_host(host, cfg), check_target(target, cfg)
    taken = conflict(host, store.routers())
    if taken:
        raise ValueError(f"Traefik already routes {host} (router {taken}); "
                         "a second router for the same host would be ambiguous")
    row = store.add_route(host, target, insecure and target.startswith("https://"))
    traefik.write_routes(cfg, store.routes())
    return row


def remove(cfg: Config, store, host: str):
    """Remove a route and publish the rest. Returns its row, or None if there was none.
    Works with routes off too, so a left-over route can always be cleaned up."""
    row = store.remove_route(host.strip().lower())
    if row is not None:
        traefik.write_routes(cfg, store.routes())
    return row


def describe(row) -> dict:
    """A route as the audit log records it."""
    return {"host": row["host"], "target": row["target"], "insecure": bool(row["insecure"])}
