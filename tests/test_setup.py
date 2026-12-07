from __future__ import annotations

import os
import re

import pytest
from starlette.testclient import TestClient

from gateway import admin, checks, cli, detect, setup
from gateway.config import load
from gateway.store import Store

from .test_cli import redeem

LAN = "http://localhost:8571"
TOKEN = "setup-token-for-tests"


@pytest.fixture
def bare_env(tmp_path) -> dict[str, str]:
    """No identity at all: a fresh `docker compose up` without .env."""
    return {"GATEWAY_DB": str(tmp_path / "gateway.db"), "GATEWAY_SEED_CONFIG": "/nonexistent",
            "GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE": "1000", "GATEWAY_RATE_LIMIT_PER_MINUTE": "1000"}


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    """The wizard runs the DNS checks on its last page; no real lookups in tests."""
    monkeypatch.setattr(checks, "resolve", lambda host: checks.Lookup([], "does not exist in DNS"))
    monkeypatch.setattr(checks, "caa_problem", lambda domain, wildcard: None)
    monkeypatch.setattr(detect, "detect", lambda cfg, api_url="": detect.Traefik(
        api_url or "http://traefik:8080", error="URLError: no such host"))


@pytest.fixture
def wizard(bare_env):
    store = Store(bare_env["GATEWAY_DB"])
    finished = []

    def make(env=None):
        env = env or bare_env
        cfg, problems = load(env, store.settings())
        app = setup.wizard_app(env, cfg, store, problems, TOKEN, lambda: finished.append(True))
        return TestClient(app, base_url=LAN, headers={"Origin": LAN}, follow_redirects=False)
    yield make, store, finished
    store.db.close()


def signed_in(client: TestClient) -> str:
    """Exchange the token for the setup cookie; returns the form's CSRF token."""
    r = client.get(f"/setup?token={TOKEN}")
    assert r.status_code == 303 and r.headers["location"] == "/setup"
    page = client.get("/setup")
    assert page.status_code == 200 and "Protected zone" in page.text
    assert "<main class='mid'>" in page.text and "favicon.svg" in page.text
    return re.search(r"name=csrf value='([^']+)'", page.text).group(1)


def test_fresh_start_is_setup_mode(bare_env):
    cfg, problems = load(bare_env)
    assert problems
    auth = TestClient(setup.auth_app(cfg))
    assert auth.get("/verify", headers={"X-Forwarded-Host": "app.example.com"}).status_code == 503
    assert auth.get("/healthz").status_code == 200
    assert auth.get("/favicon.ico").status_code == 200
    assert auth.get("/static/favicon.svg").headers["content-type"].startswith("image/svg+xml")
    assert auth.get("/anything").status_code == 503


def test_wizard_needs_the_token(wizard):
    make, _, _ = wizard
    c = make()
    assert c.get("/setup").status_code == 401
    assert c.get("/setup?token=wrong").status_code == 403
    assert c.post("/setup", data={"zone": "h.example.com"}).status_code == 401
    csrf = signed_in(c)
    assert c.post("/setup", data={"zone": "h.example.com", "csrf": "x"}).status_code == 403
    assert c.post("/setup", data={"zone": "h.example.com", "csrf": csrf},
                  headers={"Origin": "https://evil.example.net"}).status_code == 403


def test_zone_sets_everything_and_enrolls_the_first_admin(wizard, bare_env):
    make, store, finished = wizard
    c = make()
    csrf = signed_in(c)
    r = c.post("/setup", data={"csrf": csrf, "zone": "H.Example.com", "admin_name": "Jo",
                               "password": "correct horse battery", "password2": "correct horse battery"})
    assert r.status_code == 200, r.text
    assert finished == [True]
    assert store.settings() == {
        "GATEWAY_RP_ID": "h.example.com", "GATEWAY_COOKIE_DOMAIN": "h.example.com",
        "GATEWAY_AUTH_HOST": "auth.h.example.com", "GATEWAY_ADMIN_HOST": "admin.h.example.com",
        "GATEWAY_RP_NAME": "h.example.com"}
    link = re.search(r"https://auth\.h\.example\.com/enroll#[\w-]+", r.text).group(0)
    assert "<main class='mid'>" in r.text and "<main class='narrow'>" not in r.text
    assert f"<div class=link id=newlink>{link}</div>" in r.text
    assert "data-copy=newlink" in r.text and "class=ic-copy" in r.text
    assert "/static/copy.js" in r.text and c.get("/static/copy.js").status_code == 200
    assert "GATEWAY_AUTH_HOST=auth.h.example.com" in r.text

    # The wizard is closed once setup is saved, even with the old cookie.
    assert c.get("/setup").status_code == 401

    cfg, problems = load(bare_env, store.settings())
    assert problems == []
    _, resp = redeem(cfg, store, link)
    assert resp.status_code == 200, resp.text
    acct = store.q("SELECT * FROM accounts WHERE name='Jo'")[0]
    assert acct["admin"] == 1 and acct["scopes"] == "*"
    assert store.q("SELECT status FROM credentials")[0]["status"] == "approved"

    # The break-glass password works on the LAN admin.
    lan = TestClient(admin.create_app(cfg, store, "lan"), base_url=LAN, headers={"Origin": LAN},
                     follow_redirects=False)
    assert lan.post("/login", data={"password": "wrong password!!"}).status_code == 401
    assert lan.post("/login", data={"password": "correct horse battery"}).status_code == 303


def test_host_only_cookie_for_a_shared_domain(wizard, bare_env):
    """example.com also holds www and a Nextcloud: the cookie stays on the auth host."""
    make, store, _ = wizard
    c = make()
    csrf = signed_in(c)
    assert "value=zone checked" in c.get("/setup").text                  # shared is the default
    r = c.post("/setup", data={"csrf": csrf, "zone": "example.com", "cookie": "host",
                               "admin_name": "Jo"})
    assert r.status_code == 200, r.text
    assert store.settings()["GATEWAY_COOKIE_DOMAIN"] == "auth.example.com"
    assert store.settings()["GATEWAY_RP_ID"] == "example.com"
    cfg, problems = load(bare_env, store.settings())
    assert problems == [] and cfg.host_only
    # Reopened, the wizard shows the zone and the choice as saved.
    page = make().get(f"/setup?token={TOKEN}", follow_redirects=True).text
    assert "value='example.com'" in page and "value=host checked" in page


def test_problems_are_shown_and_nothing_is_stored(wizard):
    make, store, finished = wizard
    c = make()
    csrf = signed_in(c)
    for data, fragment in [
        ({"zone": ""}, "Enter the protected zone"),
        ({"zone": "h.example.com", "GATEWAY_AUTH_HOST": "auth.example.org"}, "suffix of"),
        ({"zone": "https://h.example.com"}, "not a lowercase hostname"),
        ({"zone": "h.example.com", "admin_name": ""}, "name for the first admin"),
        ({"zone": "h.example.com", "password": "short", "password2": "short"}, "at least 12"),
        ({"zone": "h.example.com", "password": "a" * 12, "password2": "b" * 12}, "differ"),
    ]:
        r = c.post("/setup", data={"csrf": csrf, "admin_name": "Jo", **data})
        assert r.status_code == 400 and fragment in r.text, (data, r.text)
        assert "password" not in data or data["password"] not in r.text
    assert store.settings() == {} and not store.has_admin() and finished == []


def test_environment_values_are_locked(wizard, bare_env):
    make, store, _ = wizard
    env = {**bare_env, "GATEWAY_RP_NAME": "Home"}
    c = make(env)
    csrf = signed_in(c)
    page = c.get("/setup").text
    assert "set by GATEWAY_RP_NAME" in page
    assert "<details open><summary>Advanced</summary>" in page
    r = c.post("/setup", data={"csrf": csrf, "zone": "h.example.com", "admin_name": "Jo",
                               "GATEWAY_RP_NAME": "Ignored"})
    assert r.status_code == 200
    assert "GATEWAY_RP_NAME" not in store.settings()
    cfg, _ = load(env, store.settings())
    assert cfg.rp_name == "Home"


def test_existing_admin_is_kept(wizard):
    make, store, _ = wizard
    store.create_account("Old", "*", 2, None, admin=True)
    c = make()
    csrf = signed_in(c)
    r = c.post("/setup", data={"csrf": csrf, "zone": "h.example.com"})
    assert r.status_code == 200 and "/enroll#" not in r.text
    assert "The link works once" not in r.text and "The passkey link below" not in r.text
    assert "gatewayctl issue-invite" in r.text
    assert store.q("SELECT COUNT(*) AS n FROM accounts")[0]["n"] == 1


def test_existing_admin_can_reissue_invite_on_rerun(wizard, bare_env):
    make, store, finished = wizard
    acct = store.create_account("Old", "*", 1, None, admin=True)
    old_inv, _ = store.create_invite(acct, 3600, "setup", preapproved=True)
    c = make()
    csrf = signed_in(c)
    page = c.get("/setup").text
    assert "name=reissue_invite" in page and "Old" in page
    r = c.post("/setup", data={"csrf": csrf, "zone": "new.example.com", "reissue_invite": "1"})
    assert r.status_code == 200 and finished == [True]
    link = re.search(r"https://auth\.new\.example\.com/enroll#[\w-]+", r.text).group(0)
    assert store.invite(old_inv)["cancelled"] == 1
    assert len(store.open_invites(acct)) == 1
    cfg, problems = load(bare_env, store.settings())
    assert problems == []
    _, resp = redeem(cfg, store, link)
    assert resp.status_code == 200 and resp.json()["approved"] is True


def test_reissue_invite_respects_passkey_limit(wizard):
    make, store, finished = wizard
    acct = store.create_account("Old", "*", 1, None, admin=True)
    inv, _ = store.create_invite(acct, 3600, "setup", preapproved=True)
    store.add_credential(inv, b"k" * 16, b"pk", 0, "phone", "", True)
    store.approve(b"k" * 16)
    c = make()
    csrf = signed_in(c)
    r = c.post("/setup", data={"csrf": csrf, "zone": "new.example.com", "reissue_invite": "1"})
    assert r.status_code == 400 and "passkey limit" in r.text
    assert store.settings() == {} and finished == []


def test_token_file(bare_env, tmp_path):
    cfg, problems = load(bare_env)
    setup.announce(cfg, problems, TOKEN)
    path = tmp_path / "setup-token"
    assert path.read_text().strip() == TOKEN and (os.stat(path).st_mode & 0o077) == 0
    setup.remove_token(cfg)
    assert not path.exists()


def test_cli_settings(bare_env, capsys):
    assert cli.main(["list-accounts"], bare_env) == 2
    assert "not set up" in capsys.readouterr().err
    store = Store(bare_env["GATEWAY_DB"])
    store.save_settings({"GATEWAY_RP_ID": "h.example.com", "GATEWAY_COOKIE_DOMAIN": "h.example.com",
                         "GATEWAY_AUTH_HOST": "auth.h.example.com"})
    store.db.close()
    env = {**bare_env, "GATEWAY_ADMIN_HOST": "admin.h.example.com"}
    assert cli.main(["settings"], env) == 0
    out = capsys.readouterr().out
    assert re.search(r"GATEWAY_AUTH_HOST\s+auth\.h\.example\.com\s+setup", out)
    assert re.search(r"GATEWAY_ADMIN_HOST\s+admin\.h\.example\.com\s+environment", out)
    assert cli.main(["list-accounts"], env) == 0
    assert cli.main(["settings", "--clear"], env) == 0
    capsys.readouterr()
    assert cli.main(["list-accounts"], env) == 2


def test_bundled_stack_needs_only_dns(wizard, bare_env, tmp_path):
    make, store, _ = wizard
    env = {**bare_env, "TRAEFIK_DYNAMIC_DIR": str(tmp_path)}
    c = make(env)
    csrf = signed_in(c)
    r = c.post("/setup", data={"csrf": csrf, "zone": "h.example.com", "admin_name": "Jo"})
    assert r.status_code == 200
    assert "Traefik has the gateway's routes already" in r.text
    assert "auth.h.example.com and admin.h.example.com" in r.text and "TLS-ALPN" in r.text
    assert "GATEWAY_AUTH_HOST=" not in r.text
    assert "auth.h.example.com does not exist in DNS" in r.text


def fake_traefik(api_url: str = "http://traefik:8080") -> detect.Traefik:
    from gateway.discovery import parse_routers
    raw = [{"name": n, "rule": f"Host(`{h}`)", "entryPoints": ["https"], "middlewares": mw,
            "status": "enabled", "provider": "docker", "service": n.split("@")[0],
            "tls": {"certResolver": "myresolver"}}
           for n, h, mw in [("wiki@docker", "wiki.h.example.com", []),
                            ("blog@docker", "blog.example.com", [])]]
    return detect.Traefik(api_url, version="3.7.19", entrypoint="https", entrypoints=["http", "https"],
                          resolver="myresolver", providers=["Docker", "File"],
                          routers=parse_routers(raw, "passkey-auth@docker"))


def test_existing_traefik_gets_a_snippet(wizard, bare_env, monkeypatch):
    make, store, _ = wizard
    monkeypatch.setattr(detect, "detect", lambda cfg, api_url="": fake_traefik(api_url or "http://traefik:8080"))
    env = {**bare_env, "PROTECT_MODE": "router"}
    c = make(env)
    csrf = signed_in(c)
    page = c.get("/setup").text
    assert "Traefik 3.7.19" in page and "<code>https</code>" in page and "myresolver" in page
    r = c.post("/setup", data={"csrf": csrf, "zone": "h.example.com", "admin_name": "Jo",
                               "TRAEFIK_API_URL": "http://proxy:8080"})
    assert r.status_code == 200, r.text
    for line in ("GATEWAY_AUTH_HOST=auth.h.example.com", "TRAEFIK_ENTRYPOINT=https",
                 "TRAEFIK_CERT_RESOLVER=myresolver"):
        assert line in r.text
    assert "wiki.h.example.com is in h.example.com but the router lacks passkey-auth" in r.text
    assert "blog" not in r.text                      # outside the zone, not gated: left alone
    # The link is dead until .env has the hosts, so the Traefik steps come first.
    assert r.text.index("docker compose up -d") < r.text.index("/enroll#")
    assert "Once Traefik serves that host" in r.text
    assert store.settings()["TRAEFIK_API_URL"] == "http://proxy:8080"
    cfg, _ = load(env, store.settings())
    assert cfg.traefik_api_url == "http://proxy:8080"


def test_traefik_api_address_is_validated(wizard):
    make, store, _ = wizard
    c = make()
    csrf = signed_in(c)
    r = c.post("/setup", data={"csrf": csrf, "zone": "h.example.com", "admin_name": "Jo",
                               "TRAEFIK_API_URL": "traefik:8080"})
    assert r.status_code == 400 and "starts with http://" in r.text and store.settings() == {}


def test_external_wizard_can_test_traefik_api_before_saving(wizard, bare_env, monkeypatch):
    make, store, finished = wizard

    def probe(cfg, api_url=""):
        if api_url == "http://proxy:8080":
            t = fake_traefik(api_url)
            from gateway.discovery import parse_router
            t.routers.append(parse_router({"name": "passkey-gateway-auth@docker",
                                           "rule": "Host(``)", "status": "disabled"},
                                          cfg.forwardauth_middleware))
            return t
        return detect.Traefik(api_url or "http://traefik:8080", error="URLError: no such host")

    monkeypatch.setattr(detect, "detect", probe)
    c = make({**bare_env, "PROTECT_MODE": "router"})
    csrf = signed_in(c)
    assert "not found" in c.get("/setup").text
    r = c.post("/setup", data={"csrf": csrf, "op": "detect", "zone": "h.example.com",
                               "admin_name": "Jo", "TRAEFIK_API_URL": "http://proxy:8080"})
    assert r.status_code == 200
    assert "Traefik 3.7.19" in r.text and "2 routers" in r.text
    assert "value='h.example.com'" in r.text and "value='Jo'" in r.text
    assert store.settings() == {} and finished == []
    bad = c.post("/setup", data={"csrf": csrf, "op": "detect", "TRAEFIK_API_URL": "proxy:8080"})
    assert bad.status_code == 400 and "starts with http://" in bad.text and finished == []
