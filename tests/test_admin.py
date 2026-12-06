"""Admin panel over 443: passkey step-up, admin sessions, CSRF/Origin, audit.

Everything runs in-process without Traefik, which is the point: the admin app
must enforce all of this itself."""

from __future__ import annotations

import re
import time

import pytest
from starlette.testclient import TestClient

from gateway import admin, public
from gateway.admin import LAN_TTL

from .softauthn import SoftAuthenticator

AUTH = "https://auth.example.com"
ADMIN = "https://admin.example.com"


class Person:
    def __init__(self, cfg, store, name: str, scopes: str, devices: int = 1, admin: bool = False):
        self.account_id = store.create_account(name, scopes, 3, None, admin)
        self.cfg, self.store = cfg, store
        self.devices = [SoftAuthenticator(cfg.rp_id) for _ in range(devices)]
        auth = TestClient(public.create_app(cfg, store), base_url=AUTH)
        for dev in self.devices:
            _, token = store.create_invite(self.account_id, 3600, "admin")
            opts = auth.post("/api/enroll/options", json={"token": token}).json()
            r = auth.post("/api/enroll/verify", json={"credential": dev.register(opts, AUTH)})
            assert r.status_code == 200, r.text
            store.approve(dev.cred_id)
        self.dev = self.devices[0]
        self.session = self.login(self.dev)

    def login(self, dev) -> str:
        auth = TestClient(public.create_app(self.cfg, self.store), base_url=AUTH)
        opts = auth.post("/api/login/options").json()
        r = auth.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH), "rd": ""})
        assert r.status_code == 200, r.text
        return r.cookies["pkg_session"]

    def client(self, app, base=ADMIN) -> TestClient:
        c = TestClient(app, base_url=base, headers={"Origin": ADMIN}, follow_redirects=False)
        c.cookies.set("pkg_session", self.session)
        return c


def step_up(c: TestClient, dev, csrf: str = "", uv: bool = True):
    opts = c.post("/api/stepup/options", headers={"x-csrf-token": csrf})
    assert opts.status_code == 200, opts.text
    return c.post("/api/stepup/verify", headers={"x-csrf-token": csrf},
                  json={"credential": dev.assertion(opts.json(), ADMIN, uv=uv)})


def csrf_of(c: TestClient, path: str = "/") -> str:
    m = re.search(r"<meta name=csrf content='([^']+)'>", c.get(path).text)
    assert m, "no CSRF token on page (not in admin?)"
    return m.group(1)


@pytest.fixture
def app(cfg, store):
    return admin.create_app(cfg, store, "web")


@pytest.fixture
def boss(cfg, store):
    return Person(cfg, store, "Boss", "*", devices=2, admin=True)


@pytest.fixture
def entered(boss, app):
    c = boss.client(app)
    r = step_up(c, boss.dev)
    assert r.status_code == 200, r.text
    return c


class Clock:
    def __init__(self, monkeypatch):
        self.offset = 0
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + self.offset)

    def advance(self, seconds: int):
        self.offset += seconds


# ---- entry --------------------------------------------------------------

def test_no_session_redirects_to_login(app):
    r = TestClient(app, base_url=ADMIN, follow_redirects=False).get("/audit")
    assert r.status_code == 302
    assert r.headers["location"] == f"{AUTH}/?rd=https%3A%2F%2Fadmin.example.com%2Faudit"
    r = TestClient(app, base_url=ADMIN, follow_redirects=False).get("/scopes?pattern=a.example.org")
    assert r.headers["location"] == (f"{AUTH}/?rd=https%3A%2F%2Fadmin.example.com%2Fscopes"
                                     "%3Fpattern%3Da.example.org")


def test_normal_session_alone_never_grants_admin(boss, app):
    c = boss.client(app)
    page = c.get("/")
    assert page.status_code == 200 and "id=enter" in page.text
    assert "<h1>People</h1>" not in page.text and "name=csrf" not in page.text
    for path in ("/", "/audit", "/scopes"):
        assert "id=enter" in c.get(path).text
    r = c.post("/sessions/revoke", data={"csrf": "x", "back": "/"})
    assert r.status_code == 401
    assert boss.store.q("SELECT COUNT(*) AS n FROM sessions")[0]["n"] >= 1


def test_non_admin_sessions_are_refused_even_with_star(cfg, store, app):
    for name, scopes in (("User", "grafana"), ("Everything", "*")):
        c = Person(cfg, store, name, scopes).client(app)
        r = c.get("/")
        assert r.status_code == 403 and "not an admin account" in r.text, name
        assert c.post("/api/stepup/options").status_code == 403, name


def test_admin_flag_needs_no_star(cfg, store, app):
    ops = Person(cfg, store, "Ops", "grafana", admin=True)
    c = ops.client(app)
    assert step_up(c, ops.dev).status_code == 200
    assert "<h1>People</h1>" in c.get("/").text


def test_admin_flag_is_toggled_with_step_up_and_not_on_yourself(entered, store, cfg, boss, monkeypatch):
    csrf = csrf_of(entered)
    other = Person(cfg, store, "Deputy", "grafana")
    r = entered.post(f"/accounts/{other.account_id}/admin",
                     data={"csrf": csrf, "back": "/", "admin": "1"})
    assert r.status_code == 303 and store.account(other.account_id)["admin"] == 1
    entry = store.audit_log(action="account.admin")[0]
    assert entry["before"] == '{"admin": false}' and entry["after"] == '{"admin": true}'
    r = entered.post(f"/accounts/{boss.account_id}/admin",
                     data={"csrf": csrf, "back": "/", "admin": "0"})
    assert r.status_code == 400 and "own admin flag" in r.text
    assert store.account(boss.account_id)["admin"] == 1
    Clock(monkeypatch).advance(301)
    r = entered.post(f"/accounts/{other.account_id}/admin",
                     data={"csrf": csrf, "back": "/", "admin": "0"})
    assert r.status_code == 403 and store.account(other.account_id)["admin"] == 1


def test_removing_admin_closes_their_admin_session(store, cfg, app):
    ops = Person(cfg, store, "Ops", "grafana", admin=True)
    c = ops.client(app)
    step_up(c, ops.dev)
    assert c.get("/").status_code == 200
    store.set_admin(ops.account_id, False)
    assert c.get("/").status_code == 403


def test_step_up_issues_strict_host_only_admin_cookie(boss, app):
    c = boss.client(app)
    r = step_up(c, boss.dev)
    assert r.status_code == 200, r.text
    cookie = next(v for k, v in r.headers.multi_items()
                  if k == "set-cookie" and v.startswith("pkg_admin="))
    attrs = {a.strip().split("=")[0].lower() for a in cookie.split(";")[1:]}
    assert {"secure", "httponly", "samesite", "path"} <= attrs
    assert "domain" not in attrs
    assert "samesite=strict" in cookie.lower() and "path=/" in cookie.lower()
    page = c.get("/")
    assert "<h1>People</h1>" in page.text
    entry = boss.store.audit_log(action="admin.enter")[0]
    assert entry["actor"].startswith("Boss/") and entry["ip"]


def test_step_up_requires_user_verification(boss, app):
    c = boss.client(app)
    assert step_up(c, boss.dev, uv=False).status_code == 403
    assert "id=enter" in c.get("/").text


def test_step_up_must_use_the_session_passkey(boss, app):
    """The second device on the same invite cannot step up a session it did not create."""
    c = boss.client(app)
    opts = c.post("/api/stepup/options").json()
    other = boss.devices[1]
    opts["allowCredentials"] = []      # a hostile client ignoring allowCredentials
    r = c.post("/api/stepup/verify", json={"credential": other.assertion(opts, ADMIN)})
    assert r.status_code == 403 and "signed in with" in r.json()["error"]


def test_step_up_rejects_wrong_origin_assertion(boss, app):
    c = boss.client(app)
    opts = c.post("/api/stepup/options").json()
    r = c.post("/api/stepup/verify", json={"credential": boss.dev.assertion(opts, AUTH)})
    assert r.status_code == 403


def test_step_up_challenge_bound_to_session(boss, app):
    c = boss.client(app)
    opts = c.post("/api/stepup/options").json()
    c.cookies.set("pkg_session", boss.login(boss.dev))   # a different session
    r = c.post("/api/stepup/verify", json={"credential": boss.dev.assertion(opts, ADMIN)})
    assert r.status_code == 400


# ---- admin cookie scope and lifetime -------------------------------------

def test_admin_cookie_rejected_on_other_hosts(entered, app, cfg, store):
    admin_cookie = entered.cookies.get("pkg_admin")
    for base in (AUTH, "https://grafana.example.com", "http://gateway:8082"):
        c = TestClient(app, base_url=base, headers={"Origin": ADMIN}, follow_redirects=False)
        c.cookies.set("pkg_admin", admin_cookie)
        c.cookies.set("pkg_session", entered.cookies.get("pkg_session"))
        assert c.get("/").status_code == 404
        assert c.post("/sessions/revoke", data={"back": "/"}).status_code == 404
    # The auth host's own app has no admin routes at all.
    auth = TestClient(public.create_app(cfg, store), base_url=AUTH)
    auth.cookies.set("pkg_admin", admin_cookie)
    assert auth.get("/invites").status_code == 404


def test_admin_cookie_bound_to_parent_session(entered, boss, app):
    entered.cookies.set("pkg_session", boss.login(boss.dev))   # same passkey, new session
    assert "id=enter" in entered.get("/").text


def test_admin_cookie_alone_is_not_enough(entered, app):
    c = TestClient(app, base_url=ADMIN, follow_redirects=False)
    c.cookies.set("pkg_admin", entered.cookies.get("pkg_admin"))
    assert c.get("/").status_code == 302


def test_admin_session_idle_expiry(entered, monkeypatch):
    clock = Clock(monkeypatch)
    clock.advance(14 * 60)
    assert "<h1>People</h1>" in entered.get("/").text     # activity slides the idle window
    clock.advance(14 * 60)
    assert "<h1>People</h1>" in entered.get("/").text
    clock.advance(16 * 60)
    assert "id=enter" in entered.get("/").text


def test_admin_session_absolute_expiry(entered, monkeypatch):
    clock = Clock(monkeypatch)
    for _ in range(5):
        clock.advance(10 * 60)
        assert "<h1>People</h1>" in entered.get("/").text
    clock.advance(9 * 60)                    # 59 minutes, active all along
    assert "<h1>People</h1>" in entered.get("/").text
    clock.advance(2 * 60)                    # past the 1 hour cap despite activity
    assert "id=enter" in entered.get("/").text


def test_admin_session_dies_with_parent_or_credential(entered, boss, app):
    boss.store.delete_session(boss.session)
    assert entered.get("/").status_code == 302           # parent gone: back to login

    boss.session = boss.login(boss.dev)
    c = boss.client(app)
    assert step_up(c, boss.dev).status_code == 200
    assert "<h1>People</h1>" in c.get("/").text
    boss.store.revoke(boss.dev.cred_id)
    assert boss.store.q("SELECT COUNT(*) AS n FROM admin_sessions WHERE kind='web'")[0]["n"] == 0


# ---- destructive actions need a fresh step-up ------------------------------

def test_destructive_actions_require_fresh_step_up(entered, boss, monkeypatch):
    clock = Clock(monkeypatch)
    csrf = csrf_of(entered)
    r = entered.post("/scopes", data={"csrf": csrf, "back": "/scopes", "op": "save",
                                      "scope": "n8n", "pattern": "n8n.example.com"})
    assert r.status_code == 303                           # fresh from entry

    clock.advance(301)                                     # past the 5 minute window
    csrf = csrf_of(entered)
    stale = [
        ("/scopes", {"op": "save", "scope": "x", "pattern": "x.example.com"}),
        ("/scopes/remove", {"scope": "n8n", "pattern": "n8n.example.com"}),
        ("/public", {"op": "save", "pattern": "blog.example.com"}),
        ("/public/remove", {"pattern": "www.example.com"}),
        ("/accounts", {"name": "Root2", "scopes": "*", "max_passkeys": "1", "link_hours": "1"}),
        ("/accounts", {"name": "Adm2", "scopes": "grafana", "admin": "1", "link_hours": "1"}),
        ("/sessions/revoke", {}),
        (f"/credentials/{boss.devices[1].cred_id.hex()}/revoke", {}),
        (f"/accounts/{boss.account_id}/scopes", {"scopes": "x"}),
    ]
    for path, data in stale:
        r = entered.post(path, data={"csrf": csrf, "back": "/", **data})
        assert r.status_code == 403, path
        assert "fresh passkey confirmation" in r.text, path
    assert {p["pattern"] for p in boss.store.scope_patterns()} >= {"n8n.example.com"}

    # Not destructive: preview, a non-* invite.
    r = entered.post("/scopes", data={"csrf": csrf, "back": "/scopes", "op": "preview",
                                      "scope": "x", "pattern": "*.example.com"})
    assert r.status_code == 200 and "matches these discovered hosts" in r.text
    r = entered.post("/accounts", data={"csrf": csrf, "back": "/", "name": "Kid",
                                        "scopes": "grafana", "max_passkeys": "1", "link_hours": "1"})
    assert r.status_code == 200 and "/enroll#" in r.text

    assert step_up(entered, boss.dev, csrf).status_code == 200
    r = entered.post("/scopes/remove", data={"csrf": csrf, "back": "/scopes", "scope": "n8n",
                                             "pattern": "n8n.example.com"})
    assert r.status_code == 303
    assert "n8n.example.com" not in {p["pattern"] for p in boss.store.scope_patterns()}
    assert boss.store.audit_log(action="admin.stepup")


# ---- CSRF and Origin ---------------------------------------------------------

def test_csrf_and_origin_enforced(entered, store):
    csrf = csrf_of(entered)
    data = {"back": "/public", "op": "save", "pattern": "blog.example.com"}
    assert entered.post("/public", data=data).status_code == 403                       # no token
    assert entered.post("/public", data={**data, "csrf": "wrong"}).status_code == 403
    assert entered.post("/public", data={**data, "csrf": csrf},
                        headers={"Origin": "https://evil.example.org"}).status_code == 403
    assert entered.post("/public", data={**data, "csrf": csrf},
                        headers={"Origin": AUTH}).status_code == 403
    for site in ("cross-site", "same-site", None):     # opaque origin must prove same-origin
        h = {"Origin": "null", **({"Sec-Fetch-Site": site} if site else {})}
        assert entered.post("/public", data={**data, "csrf": csrf}, headers=h).status_code == 403
    no_origin = TestClient(entered.app, base_url=ADMIN, follow_redirects=False)
    no_origin.cookies = entered.cookies
    assert no_origin.post("/public", data={**data, "csrf": csrf}).status_code == 403
    assert entered.post("/api/stepup/options", headers={"Origin": "https://evil.example.org",
                                                        "x-csrf-token": csrf}).status_code == 403
    assert entered.post("/api/stepup/options", headers={"x-csrf-token": "wrong"}).status_code == 403
    assert not store.public_patterns() or "blog.example.com" not in {
        p["pattern"] for p in store.public_patterns()}
    assert entered.post("/public", data={**data, "csrf": csrf}).status_code == 303
    # What Chromium actually sends for a same-origin form POST under no-referrer:
    r = entered.post("/public/remove", data={"csrf": csrf, "back": "/public", "pattern": "blog.example.com"},
                     headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 303


def test_admin_rate_limit_is_tighter(cfg, store):
    cfg.admin_rate_limit_per_minute = 3
    boss = Person(cfg, store, "Boss", "*", admin=True)
    c = boss.client(admin.create_app(cfg, store, "web"))
    codes = [c.post("/api/stepup/options").status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_security_headers(entered, boss, app):
    for r in (entered.get("/"), boss.client(app).get("/"), entered.get("/audit")):
        h = r.headers
        assert "frame-ancestors 'none'" in h["content-security-policy"]
        assert "script-src 'self'" in h["content-security-policy"]
        assert "unsafe-inline" not in h["content-security-policy"]
        assert h["cache-control"] == "no-store"
        assert h["referrer-policy"] == "no-referrer"
        assert "<link rel=icon href='/static/favicon.svg' type=image/svg+xml>" in r.text
        assert "<script>" not in r.text and " style=" not in r.text and "onclick" not in r.text
    for path in ("/static/favicon.svg", "/favicon.ico"):
        icon = boss.client(app).get(path)
        assert icon.status_code == 200 and icon.headers["content-type"].startswith("image/svg+xml")


# ---- audit and pages -------------------------------------------------------

def test_actions_are_audited_with_before_and_after(entered, store, boss):
    csrf = csrf_of(entered)
    acct = boss.account_id
    entered.post(f"/accounts/{acct}/passkeys", data={"csrf": csrf, "back": f"/#account-{acct}",
                                                     "max_passkeys": "5"})
    entry = store.audit_log(action="account.passkeys")[0]
    assert entry["before"] == '{"max_passkeys": 3}' and entry["after"] == '{"max_passkeys": 5}'
    assert entry["actor"].startswith("Boss/") and entry["target"] == f"account {acct} (Boss)"
    page = entered.get("/audit?action=account.passkeys")
    assert "account.passkeys" in page.text and "admin.enter" not in page.text
    assert "admin.enter" in entered.get("/audit?actor=Boss").text


def test_pages_render(entered, store, cfg):
    import json
    import pathlib

    from gateway.discovery import parse_routers
    fixture = pathlib.Path(__file__).parent / "fixtures" / "traefik_routers.json"
    store.sync_services(parse_routers(json.loads(fixture.read_text()), cfg.forwardauth_middleware), [])
    for path, text in (("/services", "Traefik API"), ("/services", "websecure-grafana@docker"),
                       ("/scopes", "grafana.example.com"), ("/", "Boss"),
                       ("/public", "www.example.com"), ("/audit", "admin.enter")):
        r = entered.get(path)
        assert r.status_code == 200 and text in r.text, path


def host_section(page: str, host: str) -> str:
    """The Services section (tbody id hs-<key>) whose rows list `host`."""
    import re
    for key, body in re.findall(r"<tbody class='sec[^']*' id=hs-(\w+)>(.*?)</tbody>", page, re.S):
        if f"<tr><td><code>{host}</code>" in body:
            return key
    return ""


def test_services_group_hosts_by_who_gets_in(entered, store, cfg):
    from gateway.discovery import parse_routers
    raw = [{"name": n, "rule": r, "entryPoints": ["websecure"], "status": "enabled",
            "middlewares": ["passkey-auth@docker"]}
           for n, r in (("grafana@docker", "Host(`grafana.example.com`)"),
                        ("notes@docker", "Host(`notes.example.com`)"),
                        ("blog@docker", "Host(`blog.example.org`)"),
                        ("www@docker", "Host(`www.example.com`)"),
                        ("auth@docker", "Host(`auth.example.com`)"),
                        ("odd@docker", "PathPrefix(`/odd`)"))]
    raw += [{"name": n, "rule": r, "entryPoints": ["plain"], "status": "enabled", "middlewares": []}
            for n, r in (("open@docker", "Host(`open.example.com`)"),
                         ("grafana-lan@docker", "Host(`grafana.example.com`)"))]
    store.sync_services(parse_routers(raw, cfg.forwardauth_middleware), [])
    store.create_account("Gina", "grafana", 2, None)
    page = entered.get("/services").text
    assert host_section(page, "grafana.example.com") == "protected"
    assert host_section(page, "notes.example.com") == "unscoped"
    assert host_section(page, "blog.example.org") == "locked"
    assert host_section(page, "www.example.com") == "public"
    assert host_section(page, "open.example.com") == "open"
    assert host_section(page, "auth.example.com") == "gateway"
    assert "<code>PathPrefix(`/odd`)</code>" in page.split("id=hs-unparsed>")[1]
    # Who holds the scope, and the second router that skips the gateway
    assert "<a href='/?q=grafana'>grafana</a> <span class=muted>· 2 people incl. 1 all-access" in page
    assert "also reachable through an ungated router" in page
    # Actions only where a scope or a public entry would change something
    assert "href='/scopes?pattern=notes.example.com#add'>Give it a scope</a>" in page
    assert "href='/public?pattern=notes.example.com#add'>Make public</a>" in page
    assert "href='/scopes?pattern=blog.example.org#add'>Give it a scope</a>" in page
    assert "pattern=open.example.com" not in page             # no gateway: a scope changes nothing
    assert "value='notes.example.com'" in entered.get("/scopes?pattern=notes.example.com").text
    assert "value='notes.example.com'" in entered.get("/public?pattern=notes.example.com").text


def test_scopes_are_grouped_with_holders_and_matching_hosts(entered, store, cfg):
    from gateway.discovery import parse_routers
    raw = [{"name": "grafana@docker", "rule": "Host(`grafana.example.com`)", "entryPoints": ["websecure"],
            "status": "enabled", "middlewares": ["passkey-auth@docker"]},
           {"name": "jelly@docker", "rule": "Host(`jelly.media.example.com`)", "entryPoints": ["websecure"],
            "status": "enabled", "middlewares": ["passkey-auth@docker"]}]
    store.sync_services(parse_routers(raw, cfg.forwardauth_middleware), [])
    store.create_account("Gina", "grafana media", 2, None)
    store.create_account("Max", "media", 2, None)
    page = entered.get("/scopes").text
    grafana = page.split("id='scope-grafana'>")[1].split("</tbody>")[0]
    media = page.split("id='scope-media'>")[1].split("</tbody>")[0]
    assert "<a href='/?q=grafana'>1 person</a>" in grafana
    assert "<a href='/?q=media'>2 people</a>" in media
    assert "<code>jelly.media.example.com</code>" in media and "jelly" not in grafana
    assert "href='/scopes?scope=media#add'>Add a pattern</a>" in media
    assert "<code>*</code> all-access · <a href='/?q=%2A'>1 person</a>" in page   # the admin fixture
    assert "name=scope required value='media'" in entered.get("/scopes?scope=media").text


def test_account_lifecycle_through_admin(entered, store, boss):
    csrf = csrf_of(entered, "/")
    r = entered.post("/accounts", data={"csrf": csrf, "back": "/", "name": "Ann",
                                        "scopes": "grafana", "max_passkeys": "2", "link_hours": "1"})
    assert "/enroll#" in r.text and "enrolls one passkey" in r.text
    assert "data-copy=newlink" in r.text and "class=ic-copy" in r.text and " style=" not in r.text
    acct = store.q("SELECT * FROM accounts WHERE name='Ann'")[0]
    assert acct["max_passkeys"] == 2 and len(store.open_invites(acct["id"])) == 1
    # A second link fills the limit of 2; a third is refused.
    assert "/enroll#" in entered.post(f"/accounts/{acct['id']}/invite",
                                      data={"csrf": csrf, "back": "/"}).text
    r = entered.post(f"/accounts/{acct['id']}/invite", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 400 and "at the limit of 2" in r.text
    first = store.open_invites(acct["id"])[0]["id"]
    assert entered.post(f"/invites/{first}/cancel",
                        data={"csrf": csrf, "back": "/"}).status_code == 303
    assert len(store.open_invites(acct["id"])) == 1
    assert entered.post(f"/accounts/{acct['id']}/access",
                        data={"csrf": csrf, "back": "/", "mode": "after_approval", "days": "30"}
                        ).status_code == 303
    assert store.account(acct["id"])["access_days"] == 30
    assert entered.post(f"/accounts/{acct['id']}/revoke",
                        data={"csrf": csrf, "back": "/"}).status_code == 303
    assert store.account(acct["id"])["revoked"] == 1
    assert store.open_invites(acct["id"]) == []                  # revoking cancels open links


# ---- LAN break-glass ---------------------------------------------------------

def test_lan_admin(cfg, store):
    lan = TestClient(admin.create_app(cfg, store, "lan"), base_url="http://192.0.2.10:8081",
                     headers={"Origin": "http://192.0.2.10:8081"}, follow_redirects=False)
    assert "Admin password" in lan.get("/").text
    assert lan.post("/login", data={"password": "nope"}).status_code == 401
    assert lan.post("/login", data={"password": "lanpass"},
                    headers={"Origin": "http://evil.example.org"}).status_code == 403
    r = lan.post("/login", data={"password": "lanpass"})
    assert r.status_code == 303
    assert "pkg_admin_lan" in r.headers["set-cookie"]
    csrf = csrf_of(lan)
    assert lan.post("/public", data={"back": "/public", "op": "save",
                                     "pattern": "blog.example.com"}).status_code == 403
    r = lan.post("/public", data={"csrf": csrf, "back": "/public", "op": "save",
                                  "pattern": "blog.example.com"})
    assert r.status_code == 303                              # no passkey step-up on LAN
    actions = [(a["actor"], a["action"]) for a in store.audit_log()]
    assert ("lan", "public.add") in actions and ("lan", "lan.login") in actions
    assert ("lan", "lan.login_failed") in actions
    # LAN sessions survive a restart (they are in the DB, not signed with a process key).
    again = TestClient(admin.create_app(cfg, store, "lan"), base_url="http://192.0.2.10:8081")
    again.cookies = lan.cookies
    assert "<h1>People</h1>" in again.get("/").text


def test_hourly_purge_covers_every_kind_of_record(entered, store, cfg, monkeypatch):
    store.put_challenge("login", b"c", 300)
    lan_token, _ = store.create_admin_session("lan", LAN_TTL)
    count = lambda t: store.q(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"]  # noqa: E731
    assert count("admin_sessions") == 2 and count("challenges") >= 1

    clock = Clock(monkeypatch)
    clock.advance(16 * 60)                    # web admin idle, challenge expired
    store.purge_expired(cfg.session_idle, cfg.admin_idle)
    assert count("challenges") == 0
    assert [r["kind"] for r in store.q("SELECT kind FROM admin_sessions")] == ["lan"]
    assert count("sessions") >= 1             # normal sessions idle for days, not minutes

    clock.advance(LAN_TTL)
    clock.advance(cfg.session_idle)
    store.purge_expired(cfg.session_idle, cfg.admin_idle)
    assert count("admin_sessions") == 0 and count("sessions") == 0


def test_public_paths_in_admin_ui_and_services(entered, store, cfg):
    from gateway.discovery import REQUIRED_AUTH_RESPONSE_HEADERS, Router
    cfg.traefik_api_url = "http://traefik:8080"
    store.sync_services([Router("n8n@file", "file", "Host(`n8n.example.com`)",
                                [{"kind": "exact", "value": "n8n.example.com"}],
                                ["websecure"], ["passkey-auth@docker"], "enabled", True, "n8n@file")],
                        [{"name": "passkey-auth@docker",
                          "forwardAuth": {"authResponseHeaders": list(REQUIRED_AUTH_RESPONSE_HEADERS)}}])
    csrf = csrf_of(entered)
    bad = entered.post("/scopes", data={"csrf": csrf, "back": "/scopes", "op": "save",
                                        "scope": "n8n", "pattern": "n8n.example.com/webhook*"})
    assert bad.status_code == 400 and "whole hosts only" in bad.text

    assert entered.post("/scopes", data={"csrf": csrf, "back": "/scopes", "op": "save",
                                         "scope": "n8n", "pattern": "n8n.example.com"}).status_code == 303
    prev = entered.post("/public", data={"csrf": csrf, "back": "/public", "op": "preview",
                                         "pattern": "n8n.example.com/webhook*"})
    assert prev.status_code == 200 and "n8n.example.com" in prev.text
    assert entered.post("/public", data={"csrf": csrf, "back": "/public", "op": "save",
                                         "pattern": "n8n.example.com/webhook*"}).status_code == 303

    svc = entered.get("/services").text
    assert "/webhook* public" in svc and "No lint findings." in svc
