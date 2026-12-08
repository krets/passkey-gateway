"""The gateway's own Traefik configuration, for Traefik's file provider.

In the bundled stack the gateway and Traefik share a volume that Traefik's file
provider watches. At every start the gateway writes its forwardAuth middleware
there (so the entrypoint middleware exists even in setup mode) and, once set up,
the routers and services for the auth and admin hosts, with their certificate
request. Traefik reloads the file on its own, so no label needs the domain.

The file is JSON under a YAML comment line: JSON is valid YAML, and it needs no
quoting rules of its own. Writes are atomic (a dot-file renamed into place;
Traefik ignores names without a .yml/.yaml/.toml extension).
"""

from __future__ import annotations

import json
import logging
import os

from .config import Config
from .discovery import GATEWAY_ROUTERS, REQUIRED_AUTH_RESPONSE_HEADERS

log = logging.getLogger("gateway.traefik")

FILENAME = "passkey-gateway.yml"
HEADER = "# Written by passkey-gateway at every start. Edits are overwritten.\n"
MAX_RESPONSE_BODY = 1 << 20  # the gateway's deny pages are a few kilobytes


def dynamic_config(cfg: Config, configured: bool) -> dict:
    """The middleware always; routers and services once the identity is set."""
    middleware = cfg.forwardauth_middleware.split("@")[0]
    http: dict = {"middlewares": {middleware: {"forwardAuth": {
        "address": f"http://{cfg.internal_host}:{cfg.listen[1]}/verify",
        "trustForwardHeader": False,
        "maxResponseBodySize": MAX_RESPONSE_BODY,
        "authResponseHeaders": list(REQUIRED_AUTH_RESPONSE_HEADERS),
    }}}}
    out: dict = {"http": http}
    if not configured:
        return out

    tls: dict = {}
    if cfg.cert_resolver:
        tls["certResolver"] = cfg.cert_resolver
        if cfg.cert_wildcard:
            domain = {"main": cfg.cert_domain, "sans": [f"*.{cfg.cert_domain}"]}
            tls["domains"] = [domain]
            # Unknown SNI names get the wildcard too, not Traefik's default certificate.
            out["tls"] = {"stores": {"default": {"defaultGeneratedCert": {
                "resolver": cfg.cert_resolver, "domain": domain}}}}
    auth_router, admin_router = GATEWAY_ROUTERS
    routes = [(auth_router, f"Host(`{cfg.auth_host}`) && !PathPrefix(`/verify`)", cfg.listen[1])]
    if cfg.admin_host:
        # The admin UI authorizes in-app, so it stays closed even without the middleware.
        routes.append((admin_router, f"Host(`{cfg.admin_host}`)", cfg.admin_listen[1]))
    http["routers"] = {name: {"rule": rule, "entryPoints": [cfg.traefik_entrypoint],
                              "service": name, "tls": tls}
                       for name, rule, _ in routes}
    http["services"] = {name: {"loadBalancer": {"servers": [
                            {"url": f"http://{cfg.internal_host}:{port}"}]}}
                        for name, _, port in routes}
    return out


def render(cfg: Config, configured: bool) -> str:
    return HEADER + json.dumps(dynamic_config(cfg, configured), indent=2) + "\n"


def write(cfg: Config, configured: bool) -> bool:
    """Write the file if TRAEFIK_DYNAMIC_DIR is set and the content changed.
    Returns True if it was written. Failure is logged, never fatal: Traefik keeps
    the last good file, and without one nothing on the entrypoint passes."""
    if not cfg.traefik_dynamic_dir:
        return False
    return put(cfg.traefik_dynamic_dir, FILENAME, render(cfg, configured))


def write_routes(cfg: Config, routes) -> bool:
    """The admin panel's routes (see routes.py), in a file of their own. With routes
    off (or none) the file is removed, so Traefik drops them."""
    from . import routes as r
    if not cfg.traefik_dynamic_dir:
        return False
    if not cfg.routes_enabled or not routes:
        return remove(cfg.traefik_dynamic_dir, r.FILENAME)
    content = r.HEADER + json.dumps(r.dynamic_config(cfg, routes), indent=2) + "\n"
    return put(cfg.traefik_dynamic_dir, r.FILENAME, content)


def put(directory: str, filename: str, content: str) -> bool:
    """Atomically replace directory/filename if its content differs. True if written."""
    path = os.path.join(directory, filename)
    try:
        with open(path) as f:
            if f.read() == content:
                return False
    except OSError:
        pass
    tmp = os.path.join(directory, f".{filename}.tmp")
    try:
        with open(tmp, "w") as f:
            f.write(content)
        os.replace(tmp, path)
    except OSError as e:
        log.error("Could not write Traefik configuration %s: %s", path, e)
        return False
    log.info("Wrote Traefik configuration %s", path)
    return True


def remove(directory: str, filename: str) -> bool:
    path = os.path.join(directory, filename)
    try:
        os.remove(path)
    except FileNotFoundError:
        return False
    except OSError as e:
        log.error("Could not remove Traefik configuration %s: %s", path, e)
        return False
    log.info("Removed Traefik configuration %s", path)
    return True
