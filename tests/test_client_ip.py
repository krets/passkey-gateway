from __future__ import annotations

from starlette.requests import Request

from gateway.config import parse_networks
from gateway.public import client_ip

TRAEFIK = parse_networks("172.16.0.0/12")
WITH_CDN = parse_networks("172.16.0.0/12, 203.0.113.0/24")


def req(peer: str, **headers) -> Request:
    raw = [(k.replace("_", "-").lower().encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "client": (peer, 1234), "headers": raw})


def test_untrusted_peer_headers_are_ignored():
    r = req("198.51.100.7", x_forwarded_for="1.2.3.4", x_real_ip="1.2.3.4")
    assert client_ip(r, TRAEFIK) == "198.51.100.7"
    assert client_ip(r, []) == "198.51.100.7"


def test_trusted_peer_uses_rightmost_untrusted_hop():
    # A client-supplied first hop cannot override what Traefik appended.
    r = req("172.18.0.2", x_forwarded_for="6.6.6.6, 198.51.100.7")
    assert client_ip(r, TRAEFIK) == "198.51.100.7"


def test_cdn_hops_are_skipped_when_trusted():
    r = req("172.18.0.2", x_forwarded_for="6.6.6.6, 198.51.100.7, 203.0.113.9")
    assert client_ip(r, WITH_CDN) == "198.51.100.7"
    assert client_ip(r, TRAEFIK) == "203.0.113.9"


def test_fallbacks():
    assert client_ip(req("172.18.0.2", x_real_ip="198.51.100.7"), TRAEFIK) == "198.51.100.7"
    assert client_ip(req("172.18.0.2"), TRAEFIK) == "172.18.0.2"
    assert client_ip(req("172.18.0.2", x_forwarded_for="172.18.0.9"), TRAEFIK) == "172.18.0.9"
    assert client_ip(req("172.18.0.2", x_forwarded_for="garbage"), TRAEFIK) == "172.18.0.2"
