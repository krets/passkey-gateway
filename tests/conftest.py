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
    c = from_env(env)
    c.host_scopes = {"grafana.example.com": "grafana", "*.media.example.com": "media"}
    c.public_hosts = ["www.example.com"]
    return c


@pytest.fixture
def store(cfg):
    s = Store(cfg.db_path)
    yield s
    s.db.close()


def approved_session(store: Store, cfg, name: str = "Alice", scopes: str = "grafana") -> tuple[str, bytes]:
    """An approved credential on a fresh invite, with a live session. Returns (token, cred_id)."""
    invite_id, _ = store.create_invite(name, scopes, 3, 1, None)
    cred_id = secrets.token_bytes(16)
    store.add_credential(invite_id, cred_id, b"pk", 0, f"{name} device", "", False)
    store.approve(cred_id)
    return store.create_session(cred_id, cfg.session_max), cred_id
