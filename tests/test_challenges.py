"""Pending WebAuthn challenges live in the DB: single use, short TTL, survive restarts."""

from __future__ import annotations

import time

from starlette.testclient import TestClient

from gateway import public
from gateway.store import Store

from .softauthn import SoftAuthenticator

AUTH = "https://auth.example.com"


def test_single_use_and_purpose_bound(store):
    key = store.put_challenge("login", b"c1", 300)
    assert store.pop_challenge(key, "login") == (b"c1", None)
    assert store.pop_challenge(key, "login") is None             # consumed
    key = store.put_challenge("login", b"c2", 300)
    assert store.pop_challenge(key, "enroll") is None             # wrong purpose...
    assert store.pop_challenge(key, "login") is None              # ...still consumed
    assert store.pop_challenge(None, "login") is None
    assert store.pop_challenge("unknown", "login") is None


def test_binding(store):
    key = store.put_challenge("stepup", b"c", 300, binding="session-a")
    assert store.pop_challenge(key, "stepup", binding="session-b") is None
    key = store.put_challenge("stepup", b"c", 300, binding="session-a")
    assert store.pop_challenge(key, "stepup", binding="session-a") == (b"c", None)


def test_expiry_and_purge(store, monkeypatch):
    key = store.put_challenge("login", b"c", 300)
    other = store.put_challenge("login", b"d", 300)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 301)
    assert store.pop_challenge(key, "login") is None
    store.purge_expired()
    assert store.q("SELECT COUNT(*) AS n FROM challenges")[0]["n"] == 0
    assert store.pop_challenge(other, "login") is None


def test_ceremonies_survive_restart(cfg, store):
    """Options from one gateway process, verification by a fresh one on the same DB."""
    _, token = store.create_invite(store.create_account("Alice", "grafana", 2, None), 3600, "admin")
    dev = SoftAuthenticator(cfg.rp_id)

    first = TestClient(public.create_app(cfg, store), base_url=AUTH)
    opts = first.post("/api/enroll/options", json={"token": token})
    assert opts.status_code == 200

    restarted_store = Store(cfg.db_path)
    second = TestClient(public.create_app(cfg, restarted_store), base_url=AUTH)
    second.cookies = first.cookies
    r = second.post("/api/enroll/verify", json={"credential": dev.register(opts.json(), AUTH)})
    assert r.status_code == 200, r.text
    assert r.json() == {"approved": True}

    opts = second.post("/api/login/options").json()
    third = TestClient(public.create_app(cfg, Store(cfg.db_path)), base_url=AUTH)
    third.cookies = second.cookies
    r = third.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH), "rd": ""})
    assert r.status_code == 200, r.text
    assert "pkg_session" in r.headers["set-cookie"]
    # The challenge was consumed: replaying the same assertion fails.
    r = third.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH), "rd": ""})
    assert r.status_code == 400
