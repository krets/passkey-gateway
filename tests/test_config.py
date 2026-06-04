from __future__ import annotations

import pytest

from gateway.config import from_env, load, within

BASE = {
    "GATEWAY_RP_ID": "example.com",
    "GATEWAY_AUTH_HOST": "auth.example.com",
    "GATEWAY_ADMIN_HOST": "admin.example.com",
    "GATEWAY_COOKIE_DOMAIN": "example.com",
    "ADMIN_PASSWORD": "x",
    "GATEWAY_SEED_CONFIG": "/nonexistent/config.toml",
}


def problems(**overrides) -> list[str]:
    env = {**BASE, **overrides}
    return from_env({k: v for k, v in env.items() if v is not None}).problems()


def test_within_requires_label_boundary():
    assert within("a.example.com", "example.com")
    assert within("example.com", "example.com")
    assert not within("ample.example.com", "le.example.com")


def test_valid_config():
    assert problems() == []
    cfg = load(BASE)
    assert cfg.rp_name == "example.com"
    assert cfg.redirect_domains == ["example.com"]
    assert cfg.cookie_name == "pkg_session" and cfg.admin_cookie_name == "pkg_admin"


def test_nested_gateway_config_is_valid():
    assert problems(GATEWAY_RP_ID="h.example.com", GATEWAY_AUTH_HOST="auth.h.example.com",
                    GATEWAY_ADMIN_HOST="admin.h.example.com",
                    GATEWAY_COOKIE_DOMAIN="h.example.com") == []


@pytest.mark.parametrize("overrides, fragment", [
    ({"GATEWAY_RP_ID": None}, "GATEWAY_RP_ID must be set"),
    ({"GATEWAY_AUTH_HOST": "https://auth.example.com"}, "not a lowercase hostname"),
    ({"GATEWAY_RP_ID": "example.org"}, "suffix of GATEWAY_AUTH_HOST"),
    ({"GATEWAY_RP_ID": "le.example.com", "GATEWAY_AUTH_HOST": "ample.example.com"},
     "suffix of GATEWAY_AUTH_HOST"),
    ({"GATEWAY_ADMIN_HOST": "admin.example.org"}, "not inside GATEWAY_RP_ID"),
    ({"GATEWAY_COOKIE_DOMAIN": "svc.example.com"}, "does not cover GATEWAY_AUTH_HOST"),
    ({"GATEWAY_COOKIE_DOMAIN": "auth.example.com"}, "does not cover GATEWAY_ADMIN_HOST"),
    ({"GATEWAY_ADMIN_HOST": "auth.example.com"}, "must differ from GATEWAY_AUTH_HOST"),
    ({"GATEWAY_ADMIN_COOKIE_NAME": "pkg_session"}, "must differ"),
    ({"GATEWAY_COOKIE_NAME": "bad name;"}, "not a valid cookie name"),
    ({"GATEWAY_REDIRECT_DOMAINS": "example.org"}, "outside GATEWAY_COOKIE_DOMAIN"),
    ({"ADMIN_PASSWORD": ""}, "ADMIN_PASSWORD must be set"),
])
def test_mismatches_are_rejected(overrides, fragment):
    found = problems(**overrides)
    assert any(fragment in p for p in found), found


def test_lan_admin_disabled_needs_no_password():
    assert problems(ADMIN_PASSWORD="", ADMIN_LAN_ENABLED="false") == []


def test_load_refuses_to_start(tmp_path):
    with pytest.raises(SystemExit, match="Refusing to start"):
        load({**BASE, "GATEWAY_RP_ID": "example.org"})


def test_seed_hosts_must_be_inside_cookie_domain(tmp_path):
    seed = tmp_path / "config.toml"
    seed.write_text('[hosts]\n"grafana.example.org" = "grafana"\n')
    with pytest.raises(SystemExit, match="outside GATEWAY_COOKIE_DOMAIN"):
        load({**BASE, "GATEWAY_SEED_CONFIG": str(seed)})
