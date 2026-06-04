from __future__ import annotations

import secrets

import pytest

from gateway.config import from_env
from gateway.store import Store

ENV = {
    "GATEWAY_RP_ID": "example.com",
    "GATEWAY_AUTH_HOST": "auth.example.com",
    "GATEWAY_ADMIN_HOST": "admin.example.com",
    "GATEWAY_COOKIE_DOMAIN": "example.com",
    "ADMIN_PASSWORD": "lanpass",
    "GATEWAY_SEED_CONFIG": "/nonexistent/config.toml",
    "GATEWAY_RATE_LIMIT_PER_MINUTE": "1000",
    "GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE": "1000",
}


@pytest.fixture
def env(tmp_path) -> dict[str, str]:
    return {**ENV, "GATEWAY_DB": str(tmp_path / "gateway.db")}


@pytest.fixture
def cfg(env):
    return from_env(env)


@pytest.fixture
def store(cfg):
    s = Store(cfg.db_path)
    s.add_scope_pattern("grafana", "grafana.example.com", cfg)
    s.add_scope_pattern("media", "*.media.example.com", cfg)
    s.add_public("www.example.com")
    yield s
    s.db.close()


def account_of(store: Store, name: str) -> int:
    return store.q("SELECT id FROM accounts WHERE name=?", name)[0]["id"]


def enroll(store: Store, account_id: int, label: str = "device", approve: bool = True) -> bytes:
    """Redeem a fresh invite on `account_id` for a fake passkey. Returns its credential id."""
    invite_id, _ = store.create_invite(account_id, 3600, "admin")
    cred_id = secrets.token_bytes(16)
    store.add_credential(invite_id, cred_id, b"pk", 0, label, "", False)
    if approve:
        store.approve(cred_id)
    return cred_id


def approved_session(store: Store, cfg, name: str = "Alice", scopes: str = "grafana") -> tuple[str, bytes]:
    """A new person with one approved passkey and a live session. Returns (token, cred_id)."""
    account_id = store.create_account(name, scopes, 3, None)
    cred_id = enroll(store, account_id, f"{name} device")
    return store.create_session(cred_id, cfg.session_max), cred_id
