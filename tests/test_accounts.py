"""Accounts, single-use invites, optional approval, self-service invites and the v1 migration."""

from __future__ import annotations

import sqlite3

import pytest
from starlette.testclient import TestClient

from gateway import public
from gateway.config import from_env
from gateway.store import Store

from .conftest import approved_session, enroll
from .softauthn import SoftAuthenticator

AUTH = "https://auth.example.com"


class Member:
    """A person signed in on the auth host with a real (soft) passkey."""

    def __init__(self, cfg, store, name="Pat", scopes="grafana", cap=2, admin=False):
        self.cfg, self.store = cfg, store
        self.account_id = store.create_account(name, scopes, cap, None, admin)
        _, token = store.create_invite(self.account_id, 600, "admin")
        self.passkey, r = self.redeem(token)
        assert r.json().get("approved") is True, r.text
        self.c = TestClient(public.create_app(cfg, store), base_url=AUTH,
                            headers={"Origin": AUTH}, follow_redirects=False)
        opts = self.c.post("/api/login/options").json()
        r = self.c.post("/api/login/verify", json={"credential": self.passkey.assertion(opts, AUTH), "rd": ""})
        assert r.status_code == 200, r.text

    def redeem(self, token: str, cfg=None):
        dev = SoftAuthenticator(self.cfg.rp_id)
        auth = TestClient(public.create_app(cfg or self.cfg, self.store), base_url=AUTH)
        opts = auth.post("/api/enroll/options", json={"token": token})
        if opts.status_code != 200:
            return dev, opts
        return dev, auth.post("/api/enroll/verify",
                              json={"credential": dev.register(opts.json(), AUTH), "label": "laptop"})

    def self_invite(self, dev=None, uv=True):
        opts = self.c.post("/api/account/options")
        if opts.status_code != 200:
            return opts
        options = {**opts.json(), "allowCredentials": []} if dev else opts.json()  # a hostile client
        return self.c.post("/api/account/invite",
                           json={"credential": (dev or self.passkey).assertion(options, AUTH, uv=uv)})


def test_self_service_invite_adds_a_second_passkey(cfg, store):
    m = Member(cfg, store)
    page = m.c.get("/account")
    assert page.status_code == 200 and "1 of 2 passkey slots used" in page.text and "id=add" in page.text
    r = m.self_invite()
    assert r.status_code == 200, r.text
    link = r.json()["link"]
    assert link.startswith(f"{AUTH}/enroll#")
    invite = store.open_invites(m.account_id)[0]
    assert invite["created_by"] == "self" and invite["expires_at"] - invite["created_at"] == 15 * 60
    # The limit of 2 is now used (1 passkey + 1 open link): no more self-service invites.
    assert "id=add" not in m.c.get("/account").text
    r = m.self_invite()
    assert r.status_code == 403 and "at the limit" in r.json()["error"]

    dev2, r = m.redeem(link.split("#", 1)[1])
    assert r.json() == {"approved": True}
    cred = store.credential(dev2.cred_id)
    assert cred["account_id"] == m.account_id and cred["status"] == "approved"
    assert "2 of 2 passkey slots used" in m.c.get("/account").text
    assert any(a["action"] == "invite.create" and a["actor"].startswith("Pat/")
               for a in store.audit_log())


def test_self_invite_needs_the_sessions_own_passkey_with_uv(cfg, store):
    m = Member(cfg, store, cap=3)
    assert m.self_invite(uv=False).status_code == 403
    other = Member(cfg, store, name="Other")               # a real passkey, but not this session's
    r = m.self_invite(dev=other.passkey)
    assert r.status_code == 403 and "signed in with" in r.json()["error"]
    assert store.open_invites(m.account_id) == []


def test_self_invite_refuses_cross_origin_and_anonymous(cfg, store):
    m = Member(cfg, store)
    assert m.c.post("/api/account/options", headers={"Origin": "https://evil.example.org"}).status_code == 403
    anon = TestClient(public.create_app(cfg, store), base_url=AUTH, headers={"Origin": AUTH})
    assert anon.post("/api/account/options").status_code == 401
    r = anon.get("/account", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith("/?rd=")


def test_self_invites_can_be_turned_off(env, store):
    cfg = from_env({**env, "GATEWAY_SELF_INVITES": "false"})
    m = Member(cfg, store)
    assert "Ask the admin" in m.c.get("/account").text
    r = m.self_invite()
    assert r.status_code == 403 and "turned off" in r.json()["error"]


def test_cancel_own_invite_only(cfg, store):
    m = Member(cfg, store)
    m.self_invite()
    mine = store.open_invites(m.account_id)[0]["id"]
    other = store.create_account("Other", "grafana", 2, None)
    theirs, _ = store.create_invite(other, 600, "admin")
    assert m.c.post(f"/api/account/invites/{theirs}/cancel").status_code == 404
    assert m.c.post(f"/api/account/invites/{mine}/cancel").json() == {"ok": True}
    assert store.open_invites(m.account_id) == [] and len(store.open_invites(other)) == 1


def test_approval_required_mode(env, store):
    strict = from_env({**env, "GATEWAY_REQUIRE_APPROVAL": "1"})
    acct = store.create_account("Quinn", "grafana", 2, None)
    _, token = store.create_invite(acct, 600, "admin")
    dev = SoftAuthenticator(strict.rp_id)
    auth = TestClient(public.create_app(strict, store), base_url=AUTH)
    opts = auth.post("/api/enroll/options", json={"token": token}).json()
    r = auth.post("/api/enroll/verify", json={"credential": dev.register(opts, AUTH)})
    assert "pairing_code" in r.json() and store.credential(dev.cred_id)["status"] == "pending"
    assert "pkg_session" not in r.headers.get("set-cookie", "")


def test_immediate_enrollment_signs_user_in(cfg, store):
    acct = store.create_account("Una", "grafana", 2, None, admin=True)
    _, token = store.create_invite(acct, 600, "admin")
    dev = SoftAuthenticator(cfg.rp_id)
    auth = TestClient(public.create_app(cfg, store), base_url=AUTH, follow_redirects=False)
    opts = auth.post("/api/enroll/options", json={"token": token}).json()
    r = auth.post("/api/enroll/verify", json={"credential": dev.register(opts, AUTH), "label": "Mac"})
    assert r.status_code == 200
    assert r.json() == {"approved": True, "admin_url": "https://admin.example.com/"}
    session = r.cookies.get("pkg_session")
    assert session and store.identity(session, cfg.session_idle).name == "Una"
    assert store.credential(dev.cred_id)["last_used_at"] is not None

    # Enrolling a different person in the same browser ends the old session.
    other = store.create_account("Vic", "grafana", 2, None)
    _, token2 = store.create_invite(other, 600, "admin")
    dev2 = SoftAuthenticator(cfg.rp_id)
    opts2 = auth.post("/api/enroll/options", json={"token": token2}).json()
    r2 = auth.post("/api/enroll/verify", json={"credential": dev2.register(opts2, AUTH)})
    assert r2.json() == {"approved": True}
    assert store.identity(session, cfg.session_idle) is None
    assert store.identity(r2.cookies.get("pkg_session"), cfg.session_idle).name == "Vic"


def test_limit_counts_active_passkeys_not_revoked(cfg, store):
    acct = store.create_account("Rae", "grafana", 1, None)
    first = enroll(store, acct)
    with pytest.raises(ValueError, match="at the limit of 1"):
        store.create_invite(acct, 600, "admin")
    store.revoke(first)
    store.create_invite(acct, 600, "admin")                    # revoked keys free their slot
    assert store.slots(acct) == (1, 1)


def test_lowered_limit_blocks_redeeming_an_open_invite(cfg, store):
    acct = store.create_account("Sam", "grafana", 2, None)
    enroll(store, acct)
    invite_id, _ = store.create_invite(acct, 600, "admin")
    store.set_max_passkeys(acct, 1)
    with pytest.raises(ValueError, match="as many passkeys"):
        store.add_credential(invite_id, b"y" * 16, b"pk", 0, "", "", False)


def test_identity_carries_account(cfg, store):
    token, _ = approved_session(store, cfg, "Tess")
    ident = store.identity(token, cfg.session_idle)
    assert store.account(ident.account_id)["name"] == "Tess"


V1_SCHEMA = """
CREATE TABLE invites (id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
    user_handle BLOB NOT NULL, scopes TEXT NOT NULL, max_devices INTEGER NOT NULL,
    used_count INTEGER NOT NULL DEFAULT 0, link_expires_at INTEGER NOT NULL, access_days REAL,
    access_expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE credentials (credential_id BLOB PRIMARY KEY, public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL, invite_id INTEGER NOT NULL REFERENCES invites(id),
    label TEXT NOT NULL DEFAULT '', pairing_code TEXT NOT NULL, status TEXT NOT NULL, aaguid TEXT,
    backed_up INTEGER, created_at INTEGER NOT NULL, approved_at INTEGER, last_used_at INTEGER);
CREATE TABLE sessions (id_hash TEXT PRIMARY KEY,
    credential_id BLOB NOT NULL REFERENCES credentials(credential_id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE challenges (id_hash TEXT PRIMARY KEY, purpose TEXT NOT NULL, challenge BLOB NOT NULL,
    invite_id INTEGER, binding TEXT, expires_at INTEGER NOT NULL);
INSERT INTO invites VALUES (7, 'Old Al', 'h1', x'01', 'grafana', 3, 1, 4102444800, NULL, NULL, 0, 1);
INSERT INTO invites VALUES (8, 'Gone Gil', 'h2', x'02', '*', 1, 1, 1, 30, 99, 1, 1);
INSERT INTO credentials VALUES (x'aa', x'00', 0, 7, 'phone', '111 111', 'approved', '', 1, 1, 1, 5);
INSERT INTO sessions VALUES ('s1', x'aa', 1, 1, 4102444800);
"""


def test_v1_database_is_migrated(tmp_path):
    path = str(tmp_path / "v1.db")
    db = sqlite3.connect(path)
    db.executescript(V1_SCHEMA)
    db.close()
    s = Store(path)
    accounts = {a["id"]: a for a in s.q("SELECT * FROM accounts")}
    assert accounts[7]["name"] == "Old Al" and accounts[7]["max_passkeys"] == 3
    assert accounts[8]["revoked"] == 1 and accounts[8]["access_expires_at"] == 99
    assert accounts[7]["admin"] == 0 and accounts[8]["admin"] == 1   # "*" used to mean admin
    cred = s.credential(b"\xaa")
    assert cred["account_id"] == 7 and cred["status"] == "approved" and cred["label"] == "phone"
    # Al's link still had slots and time left: it survives as one open invite; Gil's does not.
    assert [i["token_hash"] for i in s.open_invites(7)] == ["h1"] and s.open_invites(8) == []
    # Sessions still reference the (new) credentials table, and cascade with it.
    assert s.q("SELECT COUNT(*) AS n FROM sessions")[0]["n"] == 1
    s.q("DELETE FROM credentials")
    assert s.q("SELECT COUNT(*) AS n FROM sessions")[0]["n"] == 0
    assert s.q("PRAGMA foreign_key_check") == []
    Store(path)                                                # idempotent on the next start


def revoke_own(m: Member, cid: bytes, dev=None):
    opts = m.c.post("/api/account/options")
    assert opts.status_code == 200, opts.text
    return m.c.post(f"/api/account/credentials/{cid.hex()}/revoke",
                    json={"credential": (dev or m.passkey).assertion(opts.json(), AUTH)})


def test_self_revoke_other_passkey(cfg, store):
    m = Member(cfg, store)
    link = m.self_invite().json()["link"]
    laptop, _ = m.redeem(link.split("#", 1)[1])
    laptop_session = store.create_session(laptop.cred_id, cfg.session_max)
    page = m.c.get("/account").text
    assert f"data-revoke={laptop.cred_id.hex()}" in page            # others can be revoked
    assert f"data-revoke={m.passkey.cred_id.hex()}" not in page         # the current one cannot

    r = revoke_own(m, laptop.cred_id)
    assert r.json() == {"ok": True}
    assert store.credential(laptop.cred_id)["status"] == "revoked"
    assert store.identity(laptop_session, cfg.session_idle) is None  # its sessions die at once
    entry = store.audit_log(action="credential.revoke")[0]
    assert entry["actor"].startswith("Pat/") and '"by": "self"' in entry["after"]
    assert store.slots(m.account_id) == (1, 2)                       # the slot is free again
    assert revoke_own(m, laptop.cred_id).status_code == 409


def test_self_revoke_refuses_current_passkey(cfg, store):
    m = Member(cfg, store)
    r = revoke_own(m, m.passkey.cred_id)
    assert r.status_code == 403 and "signed in with" in r.json()["error"]
    assert store.credential(m.passkey.cred_id)["status"] == "approved"


def test_self_revoke_only_own_and_needs_confirmation(cfg, store):
    m = Member(cfg, store)
    other = Member(cfg, store, name="Other")
    assert revoke_own(m, other.passkey.cred_id).status_code == 404
    assert store.credential(other.passkey.cred_id)["status"] == "approved"
    second = enroll(store, m.account_id, "tablet")
    # No valid assertion: refused.
    r = m.c.post(f"/api/account/credentials/{second.hex()}/revoke", json={})
    assert r.status_code in (400, 403) and store.credential(second)["status"] == "approved"
    r = m.c.post(f"/api/account/credentials/{second.hex()}/revoke",
                 headers={"Origin": "https://evil.example.org"}, json={})
    assert r.status_code == 403


def test_self_revoke_works_with_self_invites_off(env, store):
    cfg = from_env({**env, "GATEWAY_SELF_INVITES": "false"})
    m = Member(cfg, store)
    second = enroll(store, m.account_id, "tablet")
    assert revoke_own(m, second).json() == {"ok": True}


def test_landing_page_links(cfg, store):
    m = Member(cfg, store)
    page = m.c.get("/").text
    assert "href='/account'" in page and "Admin panel" not in page and "id=go" not in page
    star = Member(cfg, store, name="Star", scopes="*")              # all services, not admin
    assert "Admin panel" not in star.c.get("/").text
    ops = Member(cfg, store, name="Ops", scopes="grafana", admin=True)
    page = ops.c.get("/").text
    assert "href='/account'" in page and f"href='{cfg.admin_origin}/'" in page
    anon = TestClient(public.create_app(cfg, store), base_url=AUTH).get("/").text
    assert "id=go" in anon and "/account" not in anon
    assert "<link rel=icon href='/static/favicon.svg' type=image/svg+xml>" in anon


def test_auth_favicon_and_denial_icon_csp(cfg, store):
    auth = TestClient(public.create_app(cfg, store), base_url=AUTH)
    for path in ("/static/favicon.svg", "/favicon.ico"):
        r = auth.get(path)
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("image/svg+xml")
        assert r.headers["cross-origin-resource-policy"] == "cross-origin"
    token, _ = approved_session(store, cfg, "Limited", "grafana")
    denial = auth.get("/verify", headers={
        "X-Forwarded-Host": "secret.example.com",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Uri": "/",
        "Accept": "text/html",
        "Cookie": f"pkg_session={token}",
    })
    assert denial.status_code == 403
    assert f"<link rel=icon href='{AUTH}/static/favicon.svg'" in denial.text
    assert f"img-src 'self' {AUTH}" in denial.headers["content-security-policy"]


def test_v2_database_gets_admin_flag_from_star(tmp_path):
    path = str(tmp_path / "v2.db")
    s = Store(path)
    s.create_account("Root", "*", 2, None)
    s.create_account("User", "grafana", 2, None)
    s.db.executescript("ALTER TABLE accounts DROP COLUMN admin;")   # as before the flag existed
    s.db.close()
    flags = {a["name"]: a["admin"] for a in Store(path).q("SELECT * FROM accounts")}
    assert flags == {"Root": 1, "User": 0}
