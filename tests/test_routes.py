"""Routes from the admin panel: target allowlist, Traefik output, admin UI, CLI."""

from __future__ import annotations

import json
import pathlib

import pytest

from gateway import admin, cli, routes, traefik
from gateway.config import from_env
from gateway.discovery import Router

from .conftest import ENV
from .test_admin import Clock, Person, csrf_of, step_up

TARGETS = "containers host.docker.internal 192.168.1.0/24 10.0.0.5"


def routed_cfg(tmp_path, **extra):
    d = tmp_path / "dynamic"
    d.mkdir(exist_ok=True)
    return from_env({**ENV, "GATEWAY_DB": str(tmp_path / "gateway.db"),
                     "TRAEFIK_DYNAMIC_DIR": str(d), "GATEWAY_ROUTE_TARGETS": TARGETS, **extra})


def file_of(cfg) -> dict | None:
    path = pathlib.Path(cfg.traefik_dynamic_dir) / routes.FILENAME
    if not path.exists():
        return None
    text = path.read_text()
    assert text.startswith("# ")
    return json.loads("".join(line for line in text.splitlines(True) if not line.startswith("#")))


# ---- the allowlist -------------------------------------------------------------

@pytest.mark.parametrize("url,expected", [
    ("http://grafana:3000", "http://grafana:3000"),
    ("HTTP://Grafana:3000/", "http://grafana:3000"),
    ("https://host.docker.internal:8096", "https://host.docker.internal:8096"),
    ("https://192.168.1.20:8006", "https://192.168.1.20:8006"),
    ("http://10.0.0.5", "http://10.0.0.5"),
])
def test_allowed_targets(tmp_path, url, expected):
    assert routes.check_target(url, routed_cfg(tmp_path)) == expected


@pytest.mark.parametrize("url,why", [
    ("http://nas.example.com:5000", "not allowed"),               # not listed
    ("http://192.168.2.1", "outside"),                    # other network
    ("http://10.0.0.6", "outside"),                       # a bare IP allows only itself
    ("http://127.0.0.1:8080", "never"),                   # Traefik's own loopback
    ("http://169.254.169.254", "never"),                  # cloud metadata
    ("http://[::1]:80", "never"),
    ("http://traefik:8080", "itself"),                    # Traefik's API
    ("http://gateway:8082", "itself"),                    # the admin listener
    ("http://localhost:8080", "itself"),
    ("ftp://grafana", "http"),
    ("http://user:pw@grafana", "user name"),
    ("http://grafana:3000/admin", "path"),
    ("http://grafana:3000?x=1", "path"),
    ("http://grafana:99999", "not a URL"),
    ("http://graf`ana", "hostname"),
    ("grafana:3000", "http"),
])
def test_refused_targets(tmp_path, url, why):
    with pytest.raises(ValueError, match=why):
        routes.check_target(url, routed_cfg(tmp_path))


def test_containers_must_be_listed(tmp_path):
    cfg = routed_cfg(tmp_path, GATEWAY_ROUTE_TARGETS="192.168.1.0/24")
    with pytest.raises(ValueError, match="'containers'"):
        routes.check_target("http://grafana:3000", cfg)


def test_hosts(tmp_path):
    cfg = routed_cfg(tmp_path)
    assert routes.check_host(" App.Example.com. ", cfg) == "app.example.com"
    for bad in ("auth.example.com", "admin.example.com", "app", "app.example.com`)||Host(`x",
                "*.example.com"):
        with pytest.raises(ValueError):
            routes.check_host(bad, cfg)


def test_setting_is_validated(tmp_path):
    assert routed_cfg(tmp_path).problems() == []
    problems = routed_cfg(tmp_path, GATEWAY_ROUTE_TARGETS="containers http://x").other_problems()
    assert any("'http://x' is not 'containers'" in p for p in problems)
    no_dir = from_env({**ENV, "GATEWAY_ROUTE_TARGETS": "containers"})
    assert not no_dir.routes_enabled
    assert any("needs TRAEFIK_DYNAMIC_DIR" in p for p in no_dir.other_problems())


# ---- what Traefik gets ---------------------------------------------------------

def row(id_, host, target, insecure=0):
    return {"id": id_, "host": host, "target": target, "insecure": insecure}


def test_dynamic_config_entrypoint_mode(tmp_path):
    cfg = routed_cfg(tmp_path, TRAEFIK_CERT_RESOLVER="le")
    http = routes.dynamic_config(cfg, [row(3, "app.example.com", "http://app:80")])["http"]
    r = http["routers"]["pkg-route-3-app-example-com"]
    assert r == {"rule": "Host(`app.example.com`)", "entryPoints": ["websecure"],
                 "service": "pkg-route-3-app-example-com", "tls": {"certResolver": "le"}}
    # The entrypoint runs the middleware; a second pass would see the cookies stripped.
    assert "middlewares" not in r
    assert http["services"]["pkg-route-3-app-example-com"]["loadBalancer"]["servers"] == [
        {"url": "http://app:80"}]
    assert "serversTransports" not in http


def test_dynamic_config_router_mode_insecure_and_wildcard(tmp_path):
    cfg = routed_cfg(tmp_path, PROTECT_MODE="router", GATEWAY_FORWARDAUTH_MIDDLEWARE="passkey-auth@file",
                     TRAEFIK_CERT_RESOLVER="le-dns", TRAEFIK_CERT_WILDCARD="true")
    http = routes.dynamic_config(cfg, [row(1, "pve.example.com", "https://192.168.1.2:8006", 1),
                                       row(2, "a.b.example.com", "http://ab:80")])["http"]
    pve, deep = http["routers"]["pkg-route-1-pve-example-com"], http["routers"]["pkg-route-2-a-b-example-com"]
    assert pve["middlewares"] == ["passkey-auth@file"]
    assert pve["tls"]["domains"] == [{"main": "example.com", "sans": ["*.example.com"]}]
    assert deep["tls"] == {"certResolver": "le-dns"}            # the wildcard does not cover it
    assert http["serversTransports"] == {"pkg-route-1-pve-example-com": {"insecureSkipVerify": True}}
    assert http["services"]["pkg-route-1-pve-example-com"]["loadBalancer"]["serversTransport"] == \
        "pkg-route-1-pve-example-com"


def test_file_follows_the_routes(tmp_path, store):
    cfg = routed_cfg(tmp_path)
    assert traefik.write_routes(cfg, []) is False and file_of(cfg) is None
    routes.add(cfg, store, "app.example.com", "http://app:80")
    assert set(file_of(cfg)["http"]["routers"]) == {"pkg-route-1-app-example-com"}
    with pytest.raises(ValueError, match="already has a route"):
        routes.add(cfg, store, "app.example.com", "http://other:80")
    # Turned off on the host: Traefik drops them, the database keeps them.
    cfg.route_targets = []
    with pytest.raises(ValueError, match="Routes are off"):
        routes.add(cfg, store, "b.example.com", "http://b:80")
    assert traefik.write_routes(cfg, store.routes()) is True and file_of(cfg) is None
    assert [r["host"] for r in store.routes()] == ["app.example.com"]
    assert routes.remove(cfg, store, "app.example.com") is not None and store.routes() == []


def test_host_already_routed_elsewhere_is_refused(tmp_path, store):
    cfg = routed_cfg(tmp_path)
    store.sync_services([Router("grafana@docker", "docker", "Host(`grafana.example.com`)",
                                [{"kind": "exact", "value": "grafana.example.com"}])], [])
    with pytest.raises(ValueError, match="grafana@docker"):
        routes.add(cfg, store, "grafana.example.com", "http://grafana:3000")


# ---- admin UI ------------------------------------------------------------------

@pytest.fixture
def routed(tmp_path, store):
    cfg = routed_cfg(tmp_path)
    boss = Person(cfg, store, "Boss", "*", admin=True)
    c = boss.client(admin.create_app(cfg, store, "web"))
    assert step_up(c, boss.dev).status_code == 200
    return cfg, c


def test_admin_adds_and_removes_a_route(routed, store, monkeypatch):
    cfg, c = routed
    assert "href='/routes'" in c.get("/").text
    page = c.get("/routes")
    assert page.status_code == 200 and "Add a route" in page.text and "host.docker.internal" in page.text
    csrf = csrf_of(c, "/routes")

    bad = c.post("/routes", data={"csrf": csrf, "back": "/routes", "host": "app.example.com",
                                  "target": "http://traefik:8080"})
    assert bad.status_code == 400 and "Traefik itself" in bad.text
    assert "value='app.example.com'" in bad.text                      # nothing typed is lost

    r = c.post("/routes", data={"csrf": csrf, "back": "/routes", "host": "app.example.com",
                                "target": "http://app:80"})
    assert r.status_code == 303 and r.headers["location"] == "/scopes?pattern=app.example.com#add"
    assert "Only all-access people" in c.get("/scopes").text
    assert "pkg-route-1-app-example-com" in file_of(cfg)["http"]["routers"]
    entry = store.audit_log(action="route.add")[0]
    assert json.loads(entry["after"]) == {"host": "app.example.com", "target": "http://app:80",
                                          "insecure": False}
    assert "All-access (<code>*</code>) only" in c.get("/routes").text

    # A host that already has a scope goes straight back to Routes.
    r = c.post("/routes", data={"csrf": csrf, "back": "/routes", "host": "grafana.example.com",
                                "target": "http://grafana:3000"})
    assert r.headers["location"] == "/routes"

    # Removing is destructive: it needs a fresh step-up like the rest.
    Clock(monkeypatch).advance(301)
    data = {"csrf": csrf, "back": "/routes", "host": "app.example.com"}
    assert c.post("/routes/remove", data=data).status_code == 403
    assert c.post("/routes", data={**data, "target": "http://x:1"}).status_code == 403
    assert len(store.routes()) == 2


def test_routes_off_shows_how_to_enable(tmp_path, store):
    cfg = routed_cfg(tmp_path, GATEWAY_ROUTE_TARGETS="")
    boss = Person(cfg, store, "Boss", "*", admin=True)
    c = boss.client(admin.create_app(cfg, store, "web"))
    step_up(c, boss.dev)
    page = c.get("/routes").text
    assert "Routes are off" in page and "Add a route" not in page
    r = c.post("/routes", data={"csrf": csrf_of(c, "/routes"), "back": "/routes",
                                "host": "app.example.com", "target": "http://app:80"})
    assert r.status_code == 400 and "Routes are off" in r.text


def test_no_routes_tab_without_the_file_provider(cfg, store):
    boss = Person(cfg, store, "Boss", "*", admin=True)
    c = boss.client(admin.create_app(cfg, store, "web"))
    step_up(c, boss.dev)
    assert "href='/routes'" not in c.get("/").text


# ---- gatewayctl ----------------------------------------------------------------

def test_cli_routes(tmp_path, store, capsys):
    cfg = routed_cfg(tmp_path)
    env = {**ENV, "GATEWAY_DB": cfg.db_path, "TRAEFIK_DYNAMIC_DIR": cfg.traefik_dynamic_dir,
           "GATEWAY_ROUTE_TARGETS": TARGETS}
    assert cli.main(["routes", "add", "pve.example.com", "https://192.168.1.2:8006", "--insecure"], env) == 0
    assert cli.main(["routes", "list"], env) == 0
    out = capsys.readouterr().out
    assert "pve.example.com" in out and "https://192.168.1.2:8006" in out
    assert "serversTransports" in file_of(cfg)["http"]
    assert cli.main(["routes", "add", "x.example.com", "http://nas.example.com"], env) == 2
    assert cli.main(["routes", "remove", "pve.example.com"], env) == 0
    assert cli.main(["routes", "remove", "pve.example.com"], env) == 2
    assert [a["action"] for a in store.audit_log(action="route.")] == ["route.remove", "route.add"]
