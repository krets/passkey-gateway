"""Scope patterns, the public list, default deny and the compiled-policy cache."""

from __future__ import annotations

import time

import pytest

from gateway.discovery import Router
from gateway.policy import Policy, PolicyCache, compile_pattern, preview
from gateway.store import Store


@pytest.mark.parametrize("text, kind, yes, no", [
    ("grafana.example.com", "exact", ["grafana.example.com"],
     ["x.grafana.example.com", "grafana.example.net"]),
    ("Grafana.Example.com.", "exact", ["grafana.example.com"], []),
    ("*.media.example.com", "wildcard", ["tv.media.example.com"],
     ["media.example.com", "a.tv.media.example.com", "tvmedia.example.com"]),
    ("**.media.example.com", "wildcard", ["tv.media.example.com", "a.tv.media.example.com"],
     ["media.example.com", "xmedia.example.com"]),
    (r"^(tv|radio)\.example\.com$", "regex", ["tv.example.com", "RADIO.example.com"],
     ["tv.example.com.example.org", "xtv.example.com"]),
])
def test_pattern_matching(text, kind, yes, no):
    p = compile_pattern(text)
    assert p.kind == kind
    for host in yes:
        assert p.matches(host.lower()), host
    for host in no:
        assert not p.matches(host), host


@pytest.mark.parametrize("text, why", [
    ("", "empty"),
    ("^tv\\.example\\.com", "anchored"),          # no $
    ("tv\\.example\\.com$", "anchored"),          # no ^
    ("^tv\\.example\\.com\\$", "anchored"),       # escaped $ is not an anchor
    ("^tv(\\.example\\.com$", "invalid regex"),
    ("a.*.example.com", "wildcard"),
    ("*.com", "wildcard"),
    ("*example.com", "wildcard"),
    ("***.example.com", "wildcard"),
    ("https://a.example.com", "not a valid hostname"),
    ("a_b.example.com", "not a valid hostname"),
])
def test_invalid_patterns_rejected(text, why):
    with pytest.raises(ValueError, match=why):
        compile_pattern(text)


@pytest.fixture
def policy():
    c = compile_pattern
    return Policy(
        {"grafana": [c("grafana.example.com")],
         "media": [c("*.media.example.com"), c(r"^radio\d\.example\.com$")],
         "deep": [c("**.lab.example.com")],
         "both": [c("grafana.example.com")]},
        [c("www.example.com"), c("*.static.example.com")],
        ("auth.example.com",))


def test_scopes_for(policy):
    assert policy.scopes_for("grafana.example.com") == {"grafana", "both"}
    assert policy.scopes_for("tv.media.example.com") == {"media"}
    assert policy.scopes_for("radio7.example.com") == {"media"}
    assert policy.scopes_for("a.b.lab.example.com") == {"deep"}
    assert policy.scopes_for("unmapped.example.com") == set()


def test_default_deny_and_all_access(policy):
    assert policy.allows({"grafana"}, "grafana.example.com")
    assert policy.allows({"both"}, "grafana.example.com")
    assert not policy.allows({"grafana"}, "tv.media.example.com")
    assert not policy.allows({"grafana", "media"}, "unmapped.example.com")   # admin-only
    assert not policy.allows(set(), "grafana.example.com")
    assert policy.allows({"*"}, "unmapped.example.com")
    assert policy.allows({"*"}, "grafana.example.com")


def test_public(policy):
    assert policy.is_public("www.example.com")
    assert policy.is_public("css.static.example.com")
    assert policy.is_public("auth.example.com")
    assert not policy.is_public("static.example.com")
    assert not policy.is_public("grafana.example.com")


def test_decision_path_is_fast(policy):
    # Many patterns; a lookup must stay well under the cost of the session query.
    c = compile_pattern
    big = Policy({f"s{i}": [c(f"h{i}.example.com"), c(f"*.w{i}.example.com")] for i in range(2000)},
                 [], ())
    t = time.perf_counter()
    for i in range(2000):
        assert big.allows({f"s{i}"}, f"x.w{i}.example.com")
    assert (time.perf_counter() - t) / 2000 < 50e-6


def test_preview_against_discovered_hosts():
    routers = [Router("a@docker", "docker", "", [{"kind": "exact", "value": "tv.media.example.com"}]),
               Router("b@docker", "docker", "", [{"kind": "exact", "value": "media.example.com"}]),
               Router("c@docker", "docker", "", [{"kind": "regex", "value": r"^x\.example\.com$"}]),
               Router("d@docker", "docker", "", None)]
    assert preview(compile_pattern("*.media.example.com"), routers) == [
        ("tv.media.example.com", "a@docker")]
    assert preview(compile_pattern(r"^x\.example\.com$"), routers) == [
        (r"^x\.example\.com$", "c@docker")]


def test_store_validation(cfg, store):
    with pytest.raises(ValueError, match="outside GATEWAY_COOKIE_DOMAIN"):
        store.add_scope_pattern("x", "app.example.org", cfg)
    with pytest.raises(ValueError, match="outside GATEWAY_COOKIE_DOMAIN"):
        store.add_scope_pattern("x", "*.example.org", cfg)
    with pytest.raises(ValueError, match="built-in"):
        store.add_scope_pattern("*", "a.example.com", cfg)
    with pytest.raises(ValueError, match="already"):
        store.add_scope_pattern("grafana", "grafana.example.com", cfg)
    with pytest.raises(ValueError, match="anchored"):
        store.add_public("^www")


def test_cache_sees_local_changes(cfg, store):
    cache = PolicyCache(store, cfg)
    first = cache.get()
    assert cache.get() is first                       # no change, no recompile
    assert not first.allows({"n8n"}, "n8n.example.com")
    store.add_scope_pattern("n8n", "n8n.example.com", cfg)
    assert cache.get().allows({"n8n"}, "n8n.example.com")
    store.remove_scope_pattern("n8n")
    assert not cache.get().allows({"n8n"}, "n8n.example.com")


def test_cache_sees_other_process_changes(cfg, store):
    """gatewayctl writes through its own connection."""
    cache = PolicyCache(store, cfg)
    assert not cache.get().is_public("blog.example.com")
    other = Store(cfg.db_path)
    other.add_public("blog.example.com")
    assert cache.get().is_public("blog.example.com")
    other.db.close()


def test_seed_applies_once(cfg, tmp_path):
    s = Store(str(tmp_path / "seed.db"))
    seed = {"hosts": {"grafana.example.com": "grafana"},
            "scopes": {"media": ["*.media.example.com", r"^tv\.example\.com$"]},
            "public": {"hosts": ["www.example.com"]}}
    assert s.seed_policy(seed, cfg) is True
    assert {(r["scope"], r["pattern"]) for r in s.scope_patterns()} == {
        ("grafana", "grafana.example.com"), ("media", "*.media.example.com"),
        ("media", r"^tv\.example\.com$")}
    s.remove_scope_pattern("grafana")
    assert s.seed_policy(seed, cfg) is False          # DB wins after first start
    assert "grafana" not in {r["scope"] for r in s.scope_patterns()}


def test_bad_seed_writes_nothing(cfg, tmp_path):
    s = Store(str(tmp_path / "seed.db"))
    with pytest.raises(ValueError, match="outside GATEWAY_COOKIE_DOMAIN"):
        s.seed_policy({"hosts": {"ok.example.com": "ok", "grafana.example.org": "g"}}, cfg)
    assert s.scope_patterns() == [] and not s.get_meta("seeded")


def test_policy_problems_after_config_change(cfg, store, env):
    from gateway.config import from_env
    narrowed = from_env({**env, "GATEWAY_COOKIE_DOMAIN": "media.example.com",
                         "GATEWAY_AUTH_HOST": "auth.media.example.com",
                         "GATEWAY_ADMIN_HOST": "admin.media.example.com"})
    problems = store.policy_problems(narrowed)
    assert any("grafana.example.com" in p for p in problems)
