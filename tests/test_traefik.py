from __future__ import annotations

import json

from gateway import traefik
from gateway.config import from_env, load

from .conftest import ENV


def parsed(text: str) -> dict:
    header, body = text.split("\n", 1)
    assert header.startswith("# ")
    return json.loads(body)


def test_setup_mode_writes_only_the_middleware():
    cfg = from_env({"GATEWAY_FORWARDAUTH_MIDDLEWARE": "passkey-auth@file"})
    out = traefik.dynamic_config(cfg, configured=False)
    assert set(out) == {"http"} and set(out["http"]) == {"middlewares"}
    fa = out["http"]["middlewares"]["passkey-auth"]["forwardAuth"]
    assert fa["address"] == "http://gateway:8080/verify" and fa["trustForwardHeader"] is False
    assert fa["authResponseHeaders"] == ["Cookie", "X-Gateway-User", "X-Gateway-Scopes"]


def test_routes_for_the_gateway_hosts():
    cfg = from_env({**ENV, "GATEWAY_INTERNAL_HOST": "pkg", "TRAEFIK_ENTRYPOINT": "https"})
    http = traefik.dynamic_config(cfg, configured=True)["http"]
    auth, admin = http["routers"]["passkey-gateway-auth"], http["routers"]["passkey-gateway-admin"]
    assert auth["rule"] == "Host(`auth.example.com`) && !PathPrefix(`/verify`)"
    assert admin["rule"] == "Host(`admin.example.com`)"
    assert auth["entryPoints"] == ["https"] and auth["tls"] == {}
    assert http["services"]["passkey-gateway-admin"]["loadBalancer"]["servers"] == [
        {"url": "http://pkg:8082"}]


def test_wildcard_certificate():
    env = {**ENV, "GATEWAY_RP_ID": "h.example.com", "GATEWAY_AUTH_HOST": "auth.h.example.com",
           "GATEWAY_ADMIN_HOST": "admin.h.example.com", "GATEWAY_COOKIE_DOMAIN": "h.example.com",
           "TRAEFIK_CERT_RESOLVER": "le-dns", "TRAEFIK_CERT_WILDCARD": "true"}
    out = traefik.dynamic_config(from_env(env), configured=True)
    domain = {"main": "h.example.com", "sans": ["*.h.example.com"]}
    assert out["http"]["routers"]["passkey-gateway-auth"]["tls"] == {
        "certResolver": "le-dns", "domains": [domain]}
    assert out["tls"]["stores"]["default"]["defaultGeneratedCert"] == {
        "resolver": "le-dns", "domain": domain}
    # Per-host certificates: no wildcard, no default certificate.
    out = traefik.dynamic_config(from_env({**env, "TRAEFIK_CERT_WILDCARD": ""}), configured=True)
    assert "tls" not in out
    assert out["http"]["routers"]["passkey-gateway-auth"]["tls"] == {"certResolver": "le-dns"}


def test_wildcard_must_cover_the_gateway_hosts():
    env = {**ENV, "GATEWAY_RP_ID": "h.example.com", "GATEWAY_AUTH_HOST": "auth.h.example.com",
           "GATEWAY_ADMIN_HOST": "admin.h.example.com", "GATEWAY_COOKIE_DOMAIN": "h.example.com",
           "TRAEFIK_CERT_RESOLVER": "le-dns", "TRAEFIK_CERT_WILDCARD": "true"}
    assert from_env(env).problems() == []
    problems = from_env({**env, "TRAEFIK_CERT_DOMAIN": "example.com"}).identity_problems()
    assert any("does not cover GATEWAY_AUTH_HOST" in p for p in problems)
    assert any("TRAEFIK_CERT_RESOLVER" in p
               for p in from_env({**env, "TRAEFIK_CERT_RESOLVER": ""}).problems())


def test_write_is_atomic_and_only_on_change(tmp_path):
    cfg, _ = load({**ENV, "TRAEFIK_DYNAMIC_DIR": str(tmp_path)})
    assert traefik.write(cfg, configured=True)
    path = tmp_path / traefik.FILENAME
    assert "passkey-gateway-auth" in parsed(path.read_text())["http"]["routers"]
    assert not traefik.write(cfg, configured=True)
    assert traefik.write(cfg, configured=False)
    assert "routers" not in parsed(path.read_text())["http"]
    assert sorted(p.name for p in tmp_path.iterdir()) == [traefik.FILENAME]


def test_no_directory_no_file(tmp_path):
    assert not traefik.write(from_env(ENV), configured=True)
    cfg = from_env({**ENV, "TRAEFIK_DYNAMIC_DIR": str(tmp_path / "missing")})
    assert not traefik.write(cfg, configured=True)   # logged, not fatal
