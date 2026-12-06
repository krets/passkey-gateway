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
    cfg, setup_problems = load(BASE)
    assert setup_problems == []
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
    ({"GATEWAY_ADMIN_HOST": "auth.example.com"}, "must differ from GATEWAY_AUTH_HOST"),
    ({"GATEWAY_ADMIN_COOKIE_NAME": "pkg_session"}, "must differ"),
    ({"GATEWAY_COOKIE_NAME": "bad name;"}, "not a valid cookie name"),
    ({"GATEWAY_REDIRECT_DOMAINS": "example.org"}, "outside GATEWAY_COOKIE_DOMAIN"),
])
def test_mismatches_are_rejected(overrides, fragment):
    found = problems(**overrides)
    assert any(fragment in p for p in found), found


def test_host_only_cookie():
    """The cookie domain set to the auth host: no shared zone."""
    assert problems(GATEWAY_COOKIE_DOMAIN="auth.example.com") == []
    cfg = from_env({**BASE, "GATEWAY_COOKIE_DOMAIN": "auth.example.com"})
    assert cfg.host_only and cfg.session_cookie_domain is None
    assert not cfg.in_zone("admin.example.com") and not cfg.in_zone("grafana.example.com")
    assert cfg.cert_domain == "example.com"                     # *.example.com covers both hosts
    assert cfg.redirect_allowed("auth.example.com") and not cfg.redirect_allowed("admin.example.com")
    shared = from_env(BASE)
    assert not shared.host_only and shared.session_cookie_domain == "example.com"
    assert shared.redirect_allowed("admin.example.com")


def test_lan_admin_needs_no_password_in_the_environment():
    # Setup can store one; without either, the LAN admin simply does not start.
    assert problems(ADMIN_PASSWORD="") == []


def test_load_refuses_to_start(tmp_path):
    with pytest.raises(SystemExit, match="Refusing to start"):
        load({**BASE, "GATEWAY_RP_ID": "example.org"})


def test_settings_fill_what_the_environment_leaves_blank():
    stored = {"GATEWAY_RP_ID": "h.example.com", "GATEWAY_AUTH_HOST": "auth.h.example.com",
              "GATEWAY_ADMIN_HOST": "admin.h.example.com", "GATEWAY_COOKIE_DOMAIN": "h.example.com"}
    cfg, setup_problems = load({"GATEWAY_RP_ID": "", "ADMIN_PASSWORD": "x"}, stored)
    assert setup_problems == [] and cfg.auth_host == "auth.h.example.com"
    assert cfg.redirect_domains == ["h.example.com"] and cfg.rp_name == "h.example.com"


def test_environment_wins_over_settings():
    cfg, setup_problems = load(BASE, {"GATEWAY_AUTH_HOST": "auth.h.example.com"})
    assert setup_problems == [] and cfg.auth_host == "auth.example.com"


def test_incomplete_identity_means_setup_mode():
    cfg, setup_problems = load({})
    assert any("GATEWAY_RP_ID must be set" in p for p in setup_problems)
    # Partly configured by settings, inconsistent: setup mode too, not a refusal.
    _, setup_problems = load({}, {"GATEWAY_RP_ID": "example.org",
                                  "GATEWAY_AUTH_HOST": "auth.example.com",
                                  "GATEWAY_COOKIE_DOMAIN": "example.com"})
    assert any("suffix of GATEWAY_AUTH_HOST" in p for p in setup_problems)


def test_non_identity_problems_always_refuse():
    with pytest.raises(SystemExit, match="cookie name"):
        load({"GATEWAY_COOKIE_NAME": "bad name;"})
