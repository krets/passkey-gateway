"""No shared zone: GATEWAY_COOKIE_DOMAIN is the auth host itself.

The session cookie stays on auth.example.com, so www.example.com and other sites
under example.com with logins of their own never receive it. Every protected host,
the admin host included, gets a session of its own by handoff (see public.py).
"""

from __future__ import annotations

from urllib.parse import parse_qs, quote, urlsplit

import pytest
from starlette.testclient import TestClient

from gateway import admin, public
from gateway.config import from_env
from gateway.public import HANDOFF_PATH
from gateway.store import Store

from .conftest import approved_session
from .test_admin import AUTH, ADMIN, Person, step_up
from .test_handoff import HOST_COOKIE, STATE_COOKIE, code_from, set_cookie, signed_in, verify


@pytest.fixture
def cfg(env):
    return from_env({**env, "GATEWAY_COOKIE_DOMAIN": "auth.example.com"})


@pytest.fixture
def store(cfg):
    s = Store(cfg.db_path)
    s.add_scope_pattern("grafana", "grafana.example.com")
    yield s
    s.db.close()


@pytest.fixture
def gw(cfg, store):
    return TestClient(public.create_app(cfg, store), base_url="http://gateway:8080",
                      follow_redirects=False)


@pytest.fixture
def auth(cfg, store):
    return TestClient(public.create_app(cfg, store), base_url=AUTH, follow_redirects=False)


def test_session_cookie_stays_on_the_auth_host(cfg, store):
    boss = Person(cfg, store, "Boss", "*", admin=True)
    c = TestClient(public.create_app(cfg, store), base_url=AUTH, headers={"Origin": AUTH})
    opts = c.post("/api/login/options").json()
    r = c.post("/api/login/verify", json={"credential": boss.dev.assertion(opts, AUTH), "rd": ""})
    _, attrs = set_cookie(r, "pkg_session")
    assert "domain" not in attrs and "path=/" in attrs
    r = c.post("/logout", headers={"Cookie": "pkg_session=x"}, follow_redirects=False)
    assert "domain" not in set_cookie(r, "pkg_session")[1]


def test_services_under_the_rp_id_sign_in_by_handoff(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "grafana")
    r = verify(gw, "grafana.example.com", "/d", f"pkg_session={token}")   # never sent there anyway
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    state = set_cookie(r, STATE_COOKIE)[0]
    code = code_from(signed_in(auth, token, q["rd"][0], q["state"][0]).headers["location"],
                     "grafana.example.com")
    r = verify(gw, "grafana.example.com", f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}")
    assert r.status_code == 302 and r.headers["location"] == "https://grafana.example.com/d"
    session = set_cookie(r, HOST_COOKIE)[0]
    assert verify(gw, "grafana.example.com", "/", f"{HOST_COOKIE}={session}").status_code == 200
    # Nothing scoped, nothing handed off: even "*" cannot open an unscoped host.
    assert verify(gw, "www.example.com").status_code == 403


def test_admin_host_signs_in_by_handoff(cfg, store, auth):
    boss = Person(cfg, store, "Boss", "*", admin=True)
    adm = TestClient(admin.create_app(cfg, store, "web"), base_url=ADMIN, headers={"Origin": ADMIN},
                     follow_redirects=False)
    adm.cookies.set("pkg_session", boss.session)        # a stray cookie changes nothing here
    r = adm.get("/scopes?pattern=a.example.org")
    assert r.status_code == 302
    u = urlsplit(r.headers["location"])
    assert f"{u.scheme}://{u.netloc}" == AUTH
    q = parse_qs(u.query)
    assert q["rd"] == [f"{ADMIN}/scopes?pattern=a.example.org"]
    state = set_cookie(r, STATE_COOKIE)[0]

    # The auth host does not send the browser straight back: it hands off a code.
    code = code_from(signed_in(auth, boss.session, q["rd"][0], q["state"][0]).headers["location"],
                     "admin.example.com")
    other = TestClient(adm.app, base_url=ADMIN)                              # another browser
    assert other.get(f"{HANDOFF_PATH}?code={code}").status_code == 403
    code = code_from(signed_in(auth, boss.session, q["rd"][0], q["state"][0]).headers["location"],
                     "admin.example.com")
    assert adm.cookies.get(STATE_COOKIE) == state                           # kept by the jar
    r = adm.get(f"{HANDOFF_PATH}?code={code}")
    assert r.status_code == 302 and r.headers["location"] == q["rd"][0]
    adm.cookies.set(HOST_COOKIE, set_cookie(r, HOST_COOKIE)[0])

    assert adm.get("/").status_code == 200                                 # the step-up page
    assert step_up(adm, boss.dev).status_code == 200
    assert "<h1>People</h1>" in adm.get("/").text

    # Signing out on the auth host ends the admin host's session too.
    auth.post("/logout", headers={"Cookie": f"pkg_session={boss.session}"})
    assert adm.get("/").status_code == 302


def test_no_handoff_route_while_the_admin_host_is_in_the_zone(env, store):
    shared = from_env(env)
    adm = TestClient(admin.create_app(shared, store, "web"), base_url=ADMIN)
    assert adm.get(f"{HANDOFF_PATH}?code=x").status_code == 404
    r = TestClient(admin.create_app(shared, store, "web"), base_url=ADMIN,
                   follow_redirects=False).get("/")
    assert r.headers["location"] == f"{AUTH}/?rd={quote(ADMIN + '/', safe='')}"


def test_lint_needs_a_scope_on_every_protected_host(env):
    """On an existing Traefik, siblings under the RP ID are not the gateway's business
    unless labelled; a labelled one without a scope is closed to everyone."""
    from gateway.discovery import lint, parse_routers
    from gateway.policy import Policy, compile_pattern
    c = from_env({**env, "GATEWAY_COOKIE_DOMAIN": "auth.example.com", "PROTECT_MODE": "router"})
    policy = Policy({"grafana": [compile_pattern("grafana.example.com")]}, [],
                    (c.auth_host, c.admin_host))
    mw = [c.forwardauth_middleware]
    raw = [{"name": f"{n}@docker", "provider": "docker", "rule": f"Host(`{h}`)", "service": n,
            "middlewares": m, "status": "enabled", "entryPoints": ["websecure"]}
           for n, h, m in (("passkey-gateway-auth", c.auth_host, []),
                           ("passkey-gateway-admin", c.admin_host, []),
                           ("grafana", "grafana.example.com", mw),
                           ("www", "www.example.com", []),            # its own business
                           ("cloud", "cloud.example.com", []),        # its own login
                           ("wiki", "wiki.example.com", mw))]         # labelled, no scope
    found = lint(parse_routers(raw, c.forwardauth_middleware), policy, c)
    assert {(f.kind, f.router) for f in found} == {("outside-zone", "wiki@docker")}
    assert next(f for f in found).message.startswith("wiki.example.com matches no scope pattern")
