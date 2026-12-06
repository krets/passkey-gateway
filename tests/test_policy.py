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
    assert not policy.allows({"grafana", "media"}, "unmapped.example.com")   # unscoped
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
    # Hosts outside the cookie domain are allowed: they sign in by handoff.
    assert store.add_scope_pattern("x", "app.example.org") == ("x", "app.example.org")
    assert store.add_scope_pattern("x", "*.example.org") == ("x", "*.example.org")
    with pytest.raises(ValueError, match="must look like"):
        store.add_scope_pattern("x", "*.org")
    with pytest.raises(ValueError, match="built-in"):
        store.add_scope_pattern("*", "a.example.com")
    with pytest.raises(ValueError, match="already"):
        store.add_scope_pattern("grafana", "grafana.example.com")
    with pytest.raises(ValueError, match="anchored"):
        store.add_public("^www")


def test_cache_sees_local_changes(cfg, store):
    cache = PolicyCache(store, cfg)
    first = cache.get()
    assert cache.get() is first                       # no change, no recompile
    assert not first.allows({"n8n"}, "n8n.example.com")
    store.add_scope_pattern("n8n", "n8n.example.com")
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
    assert s.seed_policy(seed) is True
    assert {(r["scope"], r["pattern"]) for r in s.scope_patterns()} == {
        ("grafana", "grafana.example.com"), ("media", "*.media.example.com"),
        ("media", r"^tv\.example\.com$")}
    s.remove_scope_pattern("grafana")
    assert s.seed_policy(seed) is False          # DB wins after first start
    assert "grafana" not in {r["scope"] for r in s.scope_patterns()}


def test_bad_seed_writes_nothing(cfg, tmp_path):
    s = Store(str(tmp_path / "seed.db"))
    with pytest.raises(ValueError, match="anchored"):
        s.seed_policy({"hosts": {"ok.example.com": "ok", "^grafana": "g"}})
    assert s.scope_patterns() == [] and not s.get_meta("seeded")


def test_public_path_patterns():
    c = lambda t: compile_pattern(t, allow_path=True)  # noqa: E731
    p = Policy({"n8n": [compile_pattern("n8n.example.com")],
                "api": [compile_pattern("app.example.com")]},
               [c("N8N.Example.com/webhook*"),
                c("app.example.com/api/*"),
                c("app.example.com/healthz"),
                c("*.hooks.example.com/in/*")],
               ("auth.example.com",))

    # Whole-host checks (lint, handoff eligibility) stay False: the rest of the host is gated.
    assert not p.is_public("n8n.example.com")
    assert not p.is_public("app.example.com")
    assert p.public_paths_for("n8n.example.com") == ["/webhook*"]
    assert p.public_paths_for("app.example.com") == ["/api/*", "/healthz"]
    assert p.public_paths_for("a.hooks.example.com") == ["/in/*"]

    # Prefix match (/webhook*): covers /webhook, /webhook/..., /webhook-test/...
    for uri in ("/webhook", "/webhook/", "/webhook/123?x=a%2fb", "/webhook-test/abc", "/webhook-waiting/9"):
        assert p.is_public("n8n.example.com", uri), uri
    for uri in ("/", "/rest/workflows", "/Webhook/123", "/home"):
        assert not p.is_public("n8n.example.com", uri), uri

    # Segment prefix (/api/*) vs exact path (/healthz).
    for uri in ("/api", "/api/", "/api/v1/users?limit=10", "/healthz", "/healthz?probe=1"):
        assert p.is_public("app.example.com", uri), uri
    for uri in ("/apikeys", "/api-v2", "/healthz/", "/healthz/debug", "/"):
        assert not p.is_public("app.example.com", uri), uri

    # Wildcard host + path.
    assert p.is_public("gh.hooks.example.com", "/in/push")
    assert not p.is_public("gh.hooks.example.com", "/admin")
    assert not p.is_public("hooks.example.com", "/in/push")


@pytest.mark.parametrize("bad_uri", [
    "/webhook/../rest/login",
    "/webhook/..",
    "/webhook/./../rest",
    "/webhook/%2e%2e/rest",
    "/webhook/%2E%2e/rest",
    "/webhook/%252e%252e/rest",
    "/webhook/..;jsessionid=1/rest",
    "/webhook/.;x/rest",
    "/webhook%2f..%2frest",
    "/webhook/a%2fb",
    "/webhook\\..\\rest",
    "/webhook%5c..%5crest",
    "/webhook/%00/rest",
    "//webhook/123",
    "http://n8n.example.com/webhook/123",
    "",
])
def test_public_path_traversal_and_ambiguous_uris_fail_closed(bad_uri):
    p = Policy({}, [compile_pattern("n8n.example.com/webhook*", allow_path=True)])
    assert not p.is_public("n8n.example.com", bad_uri), bad_uri


@pytest.mark.parametrize("bad, allow_path, why", [
    ("n8n.example.com/webhook*", False, "scope patterns match whole hosts"),
    ("n8n.example.com/", True, "omit '/'"),
    ("n8n.example.com/*", True, "omit '/\\*'"),
    ("n8n.example.com/web*hook", True, "end of the path"),
    ("n8n.example.com/webhook?x=1", True, "without spaces"),
    ("n8n.example.com/webhook#frag", True, "without spaces"),
    ("n8n.example.com/web hook", True, "without spaces"),
    ("n8n.example.com//webhook", True, "'//'"),
    ("n8n.example.com/webhook/../admin", True, "'\\.\\.'"),
    (r"^n8n\.example\.com/webhook$", True, "hostnames only"),
])
def test_invalid_path_patterns_rejected(bad, allow_path, why):
    with pytest.raises(ValueError, match=why):
        compile_pattern(bad, allow_path=allow_path)


def test_store_and_seed_with_public_paths(tmp_path):
    s = Store(str(tmp_path / "paths.db"))
    with pytest.raises(ValueError, match="whole hosts"):
        s.add_scope_pattern("n8n", "n8n.example.com/webhook*")
    assert s.seed_policy({"hosts": {"n8n.example.com": "n8n"},
                          "public": {"hosts": ["n8n.example.com/webhook*"]}}) is True
    pol = s.load_policy()
    assert pol.is_public("n8n.example.com", "/webhook/1")
    assert not pol.is_public("n8n.example.com", "/")
    assert pol.allows({"n8n"}, "n8n.example.com")
    s.db.close()
