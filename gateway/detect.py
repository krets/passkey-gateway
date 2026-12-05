"""What the setup wizard can learn about a Traefik the gateway did not bring.

Joining that Traefik's Docker network (TRAEFIK_NETWORK) has to happen before the
gateway starts. Once it is on the network, the gateway reads Traefik's API: the
HTTPS entrypoint, the certificate resolver its routers use, whether it reads
Docker labels, whether the gateway's middleware sits on the entrypoint, and the
routers that will need protecting. The gateway never takes the Docker socket.
"""

from __future__ import annotations

import json
import urllib.request
from collections import Counter
from dataclasses import dataclass, field

from .config import Config
from .discovery import Router, fetch_all, parse_routers

CANDIDATES = ("http://traefik:8080",)
TIMEOUT = 3.0


@dataclass
class Traefik:
    api_url: str
    version: str = ""
    entrypoint: str = ""             # the HTTPS entrypoint the gateway's routers should use
    entrypoints: list[str] = field(default_factory=list)
    resolver: str = ""               # certificate resolver for the gateway's routers
    providers: list[str] = field(default_factory=list)
    entrypoint_middlewares: list[str] = field(default_factory=list)
    routers: list[Router] = field(default_factory=list)
    error: str = ""

    @property
    def found(self) -> bool:
        return not self.error

    @property
    def reads_labels(self) -> bool:
        return any(p.lower() == "docker" for p in self.providers)


def get(url: str):
    with urllib.request.urlopen(url, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode())


def https_entrypoint(eps: list[dict], fallback: str) -> dict | None:
    """The entrypoint on :443, else one with TLS, else one named like HTTPS."""
    for test in (lambda e: str(e.get("address", "")).endswith(":443"),
                 lambda e: "tls" in (e.get("http") or {}),
                 lambda e: e.get("name") in (fallback, "websecure", "https")):
        for e in eps:
            if test(e):
                return e
    return None


def probe(api_url: str, cfg: Config) -> Traefik:
    t = Traefik(api_url.rstrip("/"))
    try:
        t.version = get(f"{t.api_url}/api/version").get("Version", "")
        eps = get(f"{t.api_url}/api/entrypoints")
        t.providers = list(get(f"{t.api_url}/api/overview").get("providers") or [])
        raw = fetch_all(f"{t.api_url}/api/http/routers", timeout=TIMEOUT)
    except Exception as e:  # noqa: BLE001 - reported to the person, never raised
        t.error = f"{e.__class__.__name__}: {e}"
        return t
    t.entrypoints = [e.get("name", "") for e in eps]
    t.routers = parse_routers(raw, cfg.forwardauth_middleware)
    ep = https_entrypoint(eps, cfg.traefik_entrypoint)
    if ep:
        t.entrypoint = ep.get("name", "")
        http = ep.get("http") or {}
        t.entrypoint_middlewares = list(http.get("middlewares") or [])
        t.resolver = (http.get("tls") or {}).get("certResolver", "")
    if not t.resolver:
        used = Counter(r.cert_resolver for r in t.routers
                       if r.cert_resolver and (not t.entrypoint or t.entrypoint in r.entrypoints))
        t.resolver = used.most_common(1)[0][0] if used else ""
    return t


def detect(cfg: Config, api_url: str = "") -> Traefik:
    """The first candidate API that answers, or the last failure."""
    urls = [api_url or cfg.traefik_api_url] if (api_url or cfg.traefik_api_url) else list(CANDIDATES)
    t = Traefik("")
    for url in urls:
        t = probe(url, cfg)
        if t.found:
            break
    return t
