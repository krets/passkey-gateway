from __future__ import annotations

import io
import ssl
import urllib.error
from types import SimpleNamespace

import dns.resolver
import pytest
from starlette.testclient import TestClient

from gateway import admin, checks, cli, public
from gateway.checks import Lookup
from gateway.config import from_env
from gateway.discovery import lint, parse_router

from .conftest import ENV

HERE = ["203.0.113.7"]
PROXIED = ["104.16.1.1"]  # inside Cloudflare's ranges


@pytest.fixture
def dns_records(monkeypatch):
    """Fake DNS: host -> addresses; anything else does not exist."""
    records: dict[str, list[str]] = {}

    def resolve(host):
        if host in records:
            return Lookup(records[host])
        if host.startswith("pkg-check-") and "*" in records:
            return Lookup(records["*"])
        return Lookup([], "does not exist in DNS")
    monkeypatch.setattr(checks, "resolve", resolve)
    monkeypatch.setattr(checks, "caa_problem", lambda domain, wildcard: None)
    return records


@pytest.fixture
def via_gateway(monkeypatch, cfg, store):
    """Route the probe's HTTPS request to the gateway's own app, as Traefik would."""
    app = TestClient(public.create_app(cfg, store))

    def urlopen(req, timeout, context):
        r = app.get(req.full_url.split(cfg.auth_host, 1)[-1])
        if r.status_code != 200:
            raise urllib.error.HTTPError(req.full_url, r.status_code, "", {}, None)
        return io.BytesIO(r.content)
    monkeypatch.setattr(checks.urllib.request, "urlopen", urlopen)


def kinds(found):
    return {(f.severity, f.kind, f.router) for f in found}


def test_probe_answers_once(cfg, store):
    app = TestClient(public.create_app(cfg, store))
    key = store.put_challenge("probe", b"s3cret", 60)
    assert app.get(f"{checks.PROBE_PREFIX}{key}").text == "s3cret"
    assert app.get(f"{checks.PROBE_PREFIX}{key}").status_code == 404
    other = store.put_challenge("login", b"x", 60)
    assert app.get(f"{checks.PROBE_PREFIX}{other}").status_code == 404


def test_reachable_through_the_gateway(cfg, store, dns_records, via_gateway):
    dns_records.update({"auth.example.com": HERE, "admin.example.com": HERE, "*": HERE})
    found = checks.run(cfg, store)
    assert ("ok", "reachable", "auth.example.com") in kinds(found)
    assert ("ok", "dns-wildcard", "*.example.com") in kinds(found)
    assert checks.problems(found) == []


def test_probe_failures_are_explained(cfg, store, monkeypatch):
    def fails(exc):
        def urlopen(req, timeout, context):
            raise exc
        monkeypatch.setattr(checks.urllib.request, "urlopen", urlopen)
        return checks.probe(cfg, store, "auth.example.com")

    cert = ssl.SSLCertVerificationError("bad")
    cert.verify_message = "unable to get local issuer certificate"
    assert "staging" in fails(urllib.error.URLError(cert))
    assert "hairpin NAT" in fails(urllib.error.URLError(ConnectionRefusedError("refused")))
    assert "not from this gateway" in fails(urllib.error.HTTPError("u", 404, "", {}, None))
    monkeypatch.setattr(checks.urllib.request, "urlopen", lambda req, timeout, context: io.BytesIO(b"hi"))
    assert "another server" in checks.probe(cfg, store, "auth.example.com")
    # Nothing is left behind for a probe nobody answered.
    assert store.q("SELECT COUNT(*) AS n FROM challenges WHERE purpose='probe'")[0]["n"] == 0


def test_dns_findings(cfg, store, dns_records):
    dns_records.update({"auth.example.com": PROXIED})
    found = checks.run(cfg, store, reach=False)
    assert {("warning", "cdn", "auth.example.com"), ("error", "dns", "admin.example.com"),
            ("info", "dns-wildcard", "*.example.com")} <= kinds(found)
    trusted = from_env({**ENV, "TRUSTED_PROXIES": " ".join(str(n) for n in checks.CLOUDFLARE)})
    assert ("warning", "cdn", "auth.example.com") not in kinds(checks.run(trusted, store, reach=False))


def test_routers_in_the_zone_must_resolve(cfg, store, dns_records, monkeypatch):
    dns_records.update({"auth.example.com": HERE, "admin.example.com": HERE,
                        "grafana.example.com": HERE})
    routers = [parse_router({"name": n, "rule": f"Host(`{h}`)", "middlewares": ["passkey-auth@docker"],
                             "status": "enabled"}, cfg.forwardauth_middleware)
               for n, h in [("grafana@docker", "grafana.example.com"), ("wiki@docker", "wiki.example.com"),
                            ("blog@docker", "blog.example.org"), ("shop@docker", "shop.example.org")]]
    store.add_scope_pattern("shop", "shop.example.org")       # outside the zone, but ours
    monkeypatch.setattr(store, "routers", lambda: routers)
    found = kinds(checks.run(cfg, store, reach=False))
    assert {k[2] for k in found if k[1] == "dns-missing"} == {"wiki@docker", "shop@docker"}


class FakeCAA:
    def __init__(self, zone: dict[str, list[tuple[str, str]]]):
        self.zone = zone

    def __call__(self, name, rtype, lifetime):
        assert rtype == "CAA"
        if name not in self.zone:
            raise dns.resolver.NoAnswer()
        return [SimpleNamespace(tag=t.encode(), value=v.encode()) for t, v in self.zone[name]]


def test_caa(monkeypatch):
    monkeypatch.setattr(dns.resolver, "resolve", FakeCAA({}))
    assert checks.caa_problem("auth.h.example.com", False) is None
    monkeypatch.setattr(dns.resolver, "resolve", FakeCAA({"example.com": [("issue", "pki.goog")]}))
    problem = checks.caa_problem("auth.h.example.com", False)
    assert "pki.goog" in problem and 'CAA 0 issue "letsencrypt.org"' in problem
    monkeypatch.setattr(dns.resolver, "resolve", FakeCAA({
        "h.example.com": [("issue", "letsencrypt.org")], "example.com": [("issue", "pki.goog")]}))
    assert checks.caa_problem("auth.h.example.com", False) is None      # the nearest decides
    monkeypatch.setattr(dns.resolver, "resolve", FakeCAA({
        "example.com": [("issue", "letsencrypt.org"), ("issuewild", ";")]}))
    assert "issuewild" in checks.caa_problem("example.com", True)


def test_top_level_domain_is_refused():
    problems = from_env({**ENV, "GATEWAY_RP_ID": "com", "GATEWAY_COOKIE_DOMAIN": "com"}).problems()
    assert any("at least two labels" in p for p in problems)


def test_outside_zone_lint(cfg, store):
    """Outside the zone, a gated host needs a scope (it signs in by handoff) or the
    public list; without either, nobody can sign in to it."""
    store.add_public("www.example.org")
    store.add_scope_pattern("shop", "shop.example.org")
    raw = [{"name": f"{n}@docker", "rule": f"Host(`{n}.example.org`)", "entryPoints": ["websecure"],
            "middlewares": ["passkey-auth@docker"], "status": "enabled"} for n in ("blog", "www", "shop")]
    routers = [parse_router(r, cfg.forwardauth_middleware) for r in raw]
    found = {(f.kind, f.router) for f in lint(routers, store.load_policy(), cfg)}
    assert found == {("outside-zone", "blog@docker")}


def test_cli_check_and_admin_page(cfg, store, env, dns_records, via_gateway, capsys):
    dns_records.update({"auth.example.com": HERE})
    assert cli.main(["check"], env) == 1          # admin.example.com does not resolve
    out = capsys.readouterr().out
    assert "admin.example.com does not exist" in out and "reaches this gateway" in out
    lan = TestClient(admin.create_app(cfg, store, "lan"), base_url="http://lan:8081",
                     headers={"Origin": "http://lan:8081"})
    lan.post("/login", data={"password": "lanpass"})
    page = lan.get("/services").text
    assert "Reachability and DNS" in page and "1 problem" in page
    banner = lan.get("/").text                    # the people list points there
    assert "1 reachability or DNS problem" in banner and "href=/services" in banner
