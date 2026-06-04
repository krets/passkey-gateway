"""Rule parsing, router classification and lint, against JSON captured from a real
Traefik v3.7 API (tests/fixtures, from the deploy/dev stack)."""

from __future__ import annotations

import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from starlette.testclient import TestClient

from gateway import public
from gateway.config import from_env
from gateway.discovery import Discovery, lint, parse_routers, parse_rule
from gateway.policy import Policy, compile_pattern

from .conftest import ENV, approved_session

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
ROUTERS = json.loads((FIXTURES / "traefik_routers.json").read_text())
MIDDLEWARES = json.loads((FIXTURES / "traefik_middlewares.json").read_text())


def ex(*hosts):
    return [{"kind": "exact", "value": h} for h in sorted(hosts)]


@pytest.mark.parametrize("rule, hosts", [
    ("Host(`a.example.com`)", ex("a.example.com")),
    ("Host(`A.Example.com`)", ex("a.example.com")),
    ('Host("a.example.com")', ex("a.example.com")),
    ("Host(`a.example.com`, `b.example.com`)", ex("a.example.com", "b.example.com")),  # v2 style
    ("Host(`a.example.com`) || Host(`b.example.com`)", ex("a.example.com", "b.example.com")),
    ("(Host(`a.example.com`) || Host(`b.example.com`)) && PathPrefix(`/x`)",
     ex("a.example.com", "b.example.com")),
    ("Host(`auth.example.com`) && !PathPrefix(`/verify`)", ex("auth.example.com")),
    ("Host(`a.example.com`) && Host(`a.example.com`)", ex("a.example.com")),
    ("HostRegexp(`^.+\\.example\\.com$`)", [{"kind": "regex", "value": "^.+\\.example\\.com$"}]),
    ("Host(`a.example.com`) || HostRegexp(`^b\\.example\\.com$`)",
     [{"kind": "exact", "value": "a.example.com"}, {"kind": "regex", "value": "^b\\.example\\.com$"}]),
])
def test_parse_rule(rule, hosts):
    assert parse_rule(rule) == hosts


@pytest.mark.parametrize("rule", [
    "PathPrefix(`/weird`)",                                  # every host
    "Host(`a.example.com`) || PathPrefix(`/x`)",             # every host on /x
    "!Host(`a.example.com`)",                                # everything but one host
    "HostRegexp(`{sub:[a-z]+}.example.com`)",                # v2 syntax
    "HostRegexp(`^a\\.example\\.com$`) && Host(`a.example.com`)",
    "HostRegexp(`(`)",
    "Host(`a.example.com`",
    "Host(a.example.com)",
    "HostSNI(`a.example.com`)",
    "",
])
def test_unparseable_rules(rule):
    assert parse_rule(rule) is None


def test_parse_routers_from_fixture():
    routers = {r.name: r for r in parse_routers(ROUTERS, "passkey-auth@docker")}
    assert "api@internal" not in routers
    assert routers["websecure-grafana@docker"].gated
    assert routers["websecure-grafana@docker"].hosts == ex("grafana.pk.test")
    assert not routers["grafana@docker"].gated                 # default router, leaked to :8000
    assert routers["grafana@docker"].entrypoints == ["plain"]
    assert routers["leaky@docker"].middlewares == ["nocache@docker"] and not routers["leaky@docker"].gated
    assert routers["websecure-multi@docker"].hosts == ex("a.pk.test", "b.pk.test")
    assert routers["websecure-media@docker"].hosts[0]["kind"] == "regex"
    assert routers["websecure-weird@docker"].unparsed
    assert routers["auth@docker"].hosts == ex("auth.pk.test")
    # Middleware name without provider suffix matches any provider.
    assert all(r.gated for r in parse_routers(ROUTERS, "passkey-auth")
               if "passkey-auth@docker" in r.middlewares)


@pytest.fixture
def dev_cfg():
    cfg = from_env({**ENV, "GATEWAY_RP_ID": "pk.test", "GATEWAY_AUTH_HOST": "auth.pk.test",
                    "GATEWAY_ADMIN_HOST": "admin.pk.test", "GATEWAY_COOKIE_DOMAIN": "pk.test",
                    "TRAEFIK_PUBLIC_ENTRYPOINTS": "websecure,plain"})
    return cfg


@pytest.fixture
def dev_policy():
    return Policy({"grafana": [compile_pattern("grafana.pk.test")],
                   "n8n": [compile_pattern("n8n.pk.test")]},
                  [compile_pattern("www.pk.test")], ("auth.pk.test", "admin.pk.test"))


def by_kind(findings):
    out: dict[str, set[str]] = {}
    for f in findings:
        out.setdefault(f.kind, set()).add(f.router)
    return out


def test_lint_fixture(dev_cfg, dev_policy):
    routers = parse_routers(ROUTERS, dev_cfg.forwardauth_middleware)
    found = by_kind(lint(routers, dev_policy, dev_cfg, MIDDLEWARES))
    # Routers without explicit entrypoints also landed on the ungated :8000.
    assert found["ungated"] == {"grafana@docker", "leaky@docker", "media@docker", "multi@docker",
                                "n8n@docker", "secret@docker", "weird@docker"}
    assert found["admin-only"] == {"websecure-secret@docker", "websecure-multi@docker",
                                   "websecure-media@docker"}
    assert found["unparsed"] == {"websecure-weird@docker"}
    assert "middleware-headers" not in found and "middleware-missing" not in found
    # Public (www) and the gateway's own auth router are fine on any entrypoint.
    flagged = set().union(*found.values())
    assert not {"www@docker", "websecure-www@docker", "auth@docker"} & flagged


def test_lint_only_public_entrypoints(dev_cfg, dev_policy):
    dev_cfg.public_entrypoints = ["websecure"]
    found = by_kind(lint(parse_routers(ROUTERS, dev_cfg.forwardauth_middleware),
                         dev_policy, dev_cfg, MIDDLEWARES))
    assert "ungated" not in found


def test_lint_middleware_headers(dev_cfg, dev_policy):
    mws = json.loads(json.dumps(MIDDLEWARES))
    fa = next(m for m in mws if m["type"] == "forwardauth")
    fa["forwardAuth"]["authResponseHeaders"] = ["X-Gateway-User"]
    findings = lint([], dev_policy, dev_cfg, mws)
    assert [f.kind for f in findings] == ["middleware-headers"]
    assert "Cookie" in findings[0].message and "X-Gateway-Scopes" in findings[0].message
    assert [f.kind for f in lint([], dev_policy, dev_cfg, [])] == ["middleware-missing"]


class FakeTraefik:
    """Serves the fixture routers two per page, like Traefik's X-Next-Page pagination."""

    def __init__(self, routers):
        self.routers = routers
        fake = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                path, _, query = self.path.partition("?")
                params = dict(p.split("=") for p in query.split("&") if p)
                items = fake.routers if path == "/api/http/routers" else MIDDLEWARES
                page, per = int(params.get("page", 1)), 2
                chunk = items[(page - 1) * per: page * per]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if page * per < len(items):
                    self.send_header("X-Next-Page", str(page + 1))
                self.end_headers()
                self.wfile.write(json.dumps(chunk).encode())

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()


def test_poll_persists_and_marks_stale(cfg, store):
    fake = FakeTraefik(ROUTERS)
    try:
        cfg.traefik_api_url = fake.url
        disc = Discovery(cfg, store)
        assert disc.poll_once()
        names = {r.name for r in store.routers()}
        assert "websecure-grafana@docker" in names and "api@internal" not in names
        first = store.one("SELECT first_seen FROM services WHERE name='leaky@docker'")["first_seen"]
        assert store.get_meta("discovery")["ok"] is True
        assert store.get_meta("forwardauth_middlewares")[0]["name"] == "passkey-auth@docker"

        fake.routers = [r for r in ROUTERS if r["name"] != "leaky@docker"]
        store.q("UPDATE services SET last_seen=last_seen-10")   # next poll is "later"
        assert disc.poll_once()
        row = store.one("SELECT * FROM services WHERE name='leaky@docker'")
        assert row["stale"] == 1 and row["first_seen"] == first
        assert "leaky@docker" not in {r.name for r in store.routers()}
        assert "leaky@docker" in {r.name for r in store.routers(include_stale=True)}
    finally:
        fake.close()


def test_api_down_is_reported_and_never_blocks_authorization(cfg, store):
    cfg.traefik_api_url = "http://127.0.0.1:9"   # nothing listens
    assert Discovery(cfg, store).poll_once() is False
    status = store.get_meta("discovery")
    assert status["ok"] is False and status["error"]

    token, _ = approved_session(store, cfg, "Alice", "grafana")
    client = TestClient(public.create_app(cfg, store))
    r = client.get("/verify", headers={"X-Forwarded-Host": "grafana.example.com",
                                       "Cookie": f"pkg_session={token}"})
    assert r.status_code == 200


def test_lint_regex_router_covered_by_identical_regex_scope(dev_cfg, dev_policy):
    rx = r"^[a-z]+\.media\.pk\.test$"
    policy = Policy({**dev_policy.scopes, "media": [compile_pattern(rx)]}, dev_policy.public)
    found = by_kind(lint(parse_routers(ROUTERS, dev_cfg.forwardauth_middleware), policy, dev_cfg))
    assert "websecure-media@docker" not in found["admin-only"]
