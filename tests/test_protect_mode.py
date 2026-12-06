"""PROTECT_MODE=router: opt-in protection on an existing Traefik. Lint requires the
middleware only on routers serving hosts inside the cookie domain (the private zone)."""

from __future__ import annotations

import json
import pathlib

import pytest

from gateway import cli
from gateway.config import from_env
from gateway.discovery import lint, parse_routers
from gateway.policy import Policy, compile_pattern
from gateway.store import Store

from .conftest import ENV

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
MW = "passkey-auth@docker"
MIDDLEWARES = [{"name": MW, "type": "forwardauth", "provider": "docker",
                "forwardAuth": {"address": "http://passkey-gateway:8080/verify",
                                "authResponseHeaders": ["Cookie", "X-Gateway-User", "X-Gateway-Scopes"]}}]
ZONE_ENV = {**ENV, "GATEWAY_RP_ID": "private.example.com", "GATEWAY_AUTH_HOST": "auth.private.example.com",
            "GATEWAY_ADMIN_HOST": "admin.private.example.com", "GATEWAY_COOKIE_DOMAIN": "private.example.com"}


def router(name, rule, service, middlewares=(), status="enabled", entrypoints=("https",)):
    return {"name": f"{name}@docker", "provider": "docker", "rule": rule, "service": service,
            "middlewares": list(middlewares), "status": status, "entryPoints": list(entrypoints)}


GATEWAY = [
    router("passkey-gateway-auth", "Host(`auth.private.example.com`) && !PathPrefix(`/verify`)",
           "passkey-gateway-auth"),
    router("passkey-gateway-admin", "Host(`admin.private.example.com`)", "passkey-gateway-admin"),
]


@pytest.fixture
def zone_cfg():
    return from_env({**ZONE_ENV, "PROTECT_MODE": "router"})


@pytest.fixture
def policy():
    return Policy({"grafana": [compile_pattern("grafana.private.example.com")]}, [],
                  ("auth.private.example.com", "admin.private.example.com"))


def findings(raw, cfg, policy, middlewares=MIDDLEWARES):
    return lint(parse_routers(raw, cfg.forwardauth_middleware), policy, cfg, middlewares)


def kinds(fs):
    out: dict[str, set[str]] = {}
    for f in fs:
        out.setdefault(f.kind, set()).add((f.severity, f.router))
    return out


def test_protect_mode_is_validated():
    assert from_env(ZONE_ENV).protect_mode == "entrypoint"
    assert from_env({**ZONE_ENV, "PROTECT_MODE": "Router"}).protect_mode == "router"
    assert any("PROTECT_MODE" in p for p in from_env({**ZONE_ENV, "PROTECT_MODE": "x"}).problems())


def test_protected_in_zone_router_passes_without_the_entrypoint_middleware(zone_cfg, policy):
    raw = GATEWAY + [router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW])]
    assert findings(raw, zone_cfg, policy) == []


def test_unprotected_in_zone_router_is_an_error(zone_cfg, policy):
    raw = GATEWAY + [router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW]),
                     router("wiki", "Host(`wiki.private.example.com`)", "wiki", ["compress@docker"])]
    fs = findings(raw, zone_cfg, policy)
    assert kinds(fs) == {"ungated": {("error", "wiki@docker")}}
    assert "traefik.http.routers.wiki.middlewares=passkey-auth@docker" in fs[0].message
    filed = [{**router("w", "Host(`w.private.example.com`)", "w"), "name": "w@file", "provider": "file"}]
    msg = next(f for f in findings(GATEWAY + filed, zone_cfg, policy) if f.kind == "ungated").message
    assert "add passkey-auth@docker to its middlewares" in msg
    # Subdomains of the zone count; the zone apex counts too.
    for host in ("a.b.private.example.com", "private.example.com"):
        raw2 = GATEWAY + [router("x", f"Host(`{host}`)", "x")]
        assert ("error", "x@docker") in kinds(findings(raw2, zone_cfg, policy))["ungated"]


def test_out_of_zone_routers_are_left_alone(zone_cfg, policy):
    raw = GATEWAY + [
        router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW]),
        router("blog", "Host(`blog.example.com`)", "blog"),                      # parent domain
        router("shop", "Host(`shop.example.net`)", "shop", ["compress@docker"]),
        router("lookalike", "Host(`private.example.com.example.net`)", "lookalike"),
        router("notprivate", "Host(`xprivate.example.com`)", "notprivate"),
    ]
    assert findings(raw, zone_cfg, policy) == []


def test_outside_routers_with_a_scope_need_the_label(zone_cfg):
    """An outside host signs in by handoff once it has a scope; a scope on a router
    without the middleware means someone meant to protect it and did not."""
    policy = Policy({"shop": [compile_pattern("shop.example.net"), compile_pattern("old.example.net")]},
                    [], ("auth.private.example.com", "admin.private.example.com"))
    raw = GATEWAY + [
        router("shop", "Host(`shop.example.net`)", "shop", [MW]),                 # handoff: fine
        router("old", "Host(`old.example.net`)", "old"),                          # scoped, open
        router("blog", "Host(`blog.example.net`)", "blog", [MW]),                 # no scope
    ]
    found = findings(raw, zone_cfg, policy)
    assert kinds(found) == {"ungated": {("error", "old@docker")},
                            "outside-zone": {("error", "blog@docker")}}
    assert any("old.example.net has a scope but the router lacks passkey-auth" in f.message
               for f in found)


def test_a_wildcard_scope_only_warns_about_open_siblings(zone_cfg):
    """*.example.net on an existing Traefik also matches routers nobody meant to gate."""
    policy = Policy({"shop": [compile_pattern("*.example.net"), compile_pattern("old.example.net")]},
                    [], ("auth.private.example.com", "admin.private.example.com"))
    raw = GATEWAY + [
        router("shop", "Host(`shop.example.net`)", "shop", [MW]),
        router("www", "Host(`www.example.net`)", "www"),                          # only the wildcard
        router("old", "Host(`old.example.net`)", "old"),                          # named exactly
    ]
    found = findings(raw, zone_cfg, policy)
    assert kinds(found) == {"ungated": {("warning", "www@docker"), ("error", "old@docker")}}
    assert "public list" in next(f.message for f in found if f.router == "www@docker")


def test_a_second_unprotected_router_on_a_protected_service_is_a_bypass(zone_cfg, policy):
    raw = GATEWAY + [
        router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW]),
        router("grafana-lan", "Host(`grafana.lan.example.org`)", "grafana"),     # out of zone, same service
        router("api", "Host(`api.private.example.com`)", "api@file", [MW]),
        router("api-alt", "Host(`api.private.example.com`) && PathPrefix(`/v2`)", "api@file", [MW]),
    ]
    fs = kinds(findings(raw, zone_cfg, policy))
    assert fs["bypass"] == {("error", "grafana-lan@docker")}            # api: both routers protected
    assert set(fs) == {"bypass", "unscoped"}                           # api has no scope: a warning
    msg = next(f for f in findings(raw, zone_cfg, policy) if f.kind == "bypass").message
    assert "grafana@docker" in msg and "grafana-lan@docker" in msg


def test_unparseable_hosts_warn_without_failing(zone_cfg, policy):
    raw = GATEWAY + [
        router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW]),
        router("media", "HostRegexp(`^[a-z]+\\.media\\.private\\.example\\.com$`)", "media"),
        router("catchall", "PathPrefix(`/`)", "catchall"),
        router("odd", "Host(`a.private.example.com`) || PathPrefix(`/x`)", "odd"),
    ]
    fs = findings(raw, zone_cfg, policy)
    assert kinds(fs) == {"unparsed": {("warning", "media@docker"), ("warning", "catchall@docker"),
                                      ("warning", "odd@docker")}}


def test_gateway_routers_must_exist_and_work(zone_cfg, policy):
    protected = [router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW])]
    fs = kinds(findings(protected, zone_cfg, policy))
    assert fs == {"gateway-router-missing": {("error", "passkey-gateway-auth"),
                                             ("error", "passkey-gateway-admin")}}
    broken = [GATEWAY[0], {**GATEWAY[1], "status": "disabled"}] + protected
    assert kinds(findings(broken, zone_cfg, policy)) == {
        "gateway-router-broken": {("error", "passkey-gateway-admin@docker")}}
    assert kinds(findings(GATEWAY + protected, zone_cfg, policy, [])) == {
        "middleware-missing": {("error", MW)}}


def test_warns_when_nothing_in_the_zone_is_protected(zone_cfg, policy):
    fs = findings(GATEWAY + [router("blog", "Host(`blog.example.com`)", "blog")], zone_cfg, policy)
    assert kinds(fs) == {"nothing-protected": {("warning", MW)}}


def test_unscoped_protected_router_still_warns(zone_cfg, policy):
    raw = GATEWAY + [router("wiki", "Host(`wiki.private.example.com`)", "wiki", [MW])]
    assert kinds(findings(raw, zone_cfg, policy)) == {"unscoped": {("warning", "wiki@docker")}}


def test_entrypoint_mode_is_unchanged(policy):
    """The same routers in entrypoint mode: every router on a public entrypoint needs the
    middleware, wherever its host is, and the gateway's router names are not required."""
    cfg = from_env({**ZONE_ENV, "TRAEFIK_PUBLIC_ENTRYPOINTS": "https"})
    raw = [router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW]),
           router("grafana-lan", "Host(`grafana.lan.example.org`)", "grafana"),
           router("blog", "Host(`blog.example.com`)", "blog")]
    assert kinds(findings(raw, cfg, policy)) == {
        "ungated": {("error", "grafana-lan@docker"), ("error", "blog@docker")}}


def test_service_names_are_provider_qualified():
    rs = parse_routers([router("a", "Host(`a.x`)", "a-svc"), router("b", "Host(`b.x`)", "b@file")], MW)
    assert [r.service for r in rs] == ["a-svc@docker", "b@file"]


def test_store_keeps_the_service_and_upgrades_old_databases(tmp_path):
    db = tmp_path / "old.db"
    s = Store(str(db))
    s.db.execute("ALTER TABLE services DROP COLUMN service")
    s.db.close()
    s = Store(str(db))                                            # _upgrade adds it back
    s.sync_services(parse_routers([router("a", "Host(`a.x`)", "a-svc")], MW), [])
    assert s.routers()[0].service == "a-svc@docker"


@pytest.fixture
def ctl(tmp_path, capsys):
    env = {**ZONE_ENV, "GATEWAY_DB": str(tmp_path / "gateway.db")}

    def run(raw, mode):
        store = Store(env["GATEWAY_DB"])
        store.sync_services(parse_routers(raw, MW), MIDDLEWARES)
        store.db.close()
        code = cli.main(["lint"], {**env, "PROTECT_MODE": mode, "TRAEFIK_PUBLIC_ENTRYPOINTS": "https"})
        return code, capsys.readouterr().out
    return run


def test_cli_exit_codes_in_router_mode(ctl):
    grafana = router("grafana", "Host(`grafana.private.example.com`)", "grafana", [MW])
    code, out = ctl(GATEWAY + [grafana, router("odd", "PathPrefix(`/`)", "odd")], "router")
    assert code == 0 and "unparsed" in out and "unscoped" in out   # warnings only
    code, out = ctl(GATEWAY + [grafana, router("wiki", "Host(`wiki.private.example.com`)", "wiki")], "router")
    assert code == 1 and "ungated" in out
    # Entrypoint mode still fails on warnings, as before.
    code, out = ctl(GATEWAY + [grafana, router("odd", "PathPrefix(`/`)", "odd")], "entrypoint")
    assert code == 1


def test_real_traefik_fixture_in_router_mode():
    """The captured dev-stack routers, linted as if that Traefik were an existing one."""
    cfg = from_env({**ENV, "GATEWAY_RP_ID": "pk.test", "GATEWAY_AUTH_HOST": "auth.pk.test",
                    "GATEWAY_ADMIN_HOST": "admin.pk.test", "GATEWAY_COOKIE_DOMAIN": "pk.test",
                    "PROTECT_MODE": "router"})
    raw = json.loads((FIXTURES / "traefik_routers.json").read_text())
    policy = Policy({}, [], ("auth.pk.test", "admin.pk.test"))
    fs = kinds(lint(parse_routers(raw, cfg.forwardauth_middleware), policy, cfg, MIDDLEWARES))
    # That stack names its routers auth/admin (bundled), so router mode misses them.
    assert {r for _, r in fs["gateway-router-missing"]} == {"passkey-gateway-auth", "passkey-gateway-admin"}
    # Unlabelled routers on its plain entrypoint serve pk.test hosts: errors.
    assert ("error", "grafana@docker") in fs["ungated"]
    # Their websecure twins carry the entrypoint middleware, so the service is split.
    assert any("grafana@docker" in r for _, r in fs["bypass"])
