"""The forwardAuth decision and the headers it hands Traefik for the backend."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from gateway import public
from gateway.public import cookie_value, strip_cookies

from .conftest import approved_session

GW = ("pkg_session", "pkg_admin")


def test_strip_cookies_removes_only_gateway_cookies():
    raw = "a=1; pkg_session=SECRET; b=two=2;pkg_admin=ADM ; c="
    assert strip_cookies(raw, GW) == "a=1; b=two=2; c="
    assert strip_cookies("pkg_session=x; pkg_admin=y", GW) == ""
    assert strip_cookies("", GW) == ""
    # Prefix lookalikes are someone else's cookies.
    assert strip_cookies("pkg_session2=x; xpkg_admin=y", GW) == "pkg_session2=x; xpkg_admin=y"


def test_cookie_value():
    assert cookie_value("a=1; pkg_session=tok; b=2", "pkg_session") == "tok"
    assert cookie_value('pkg_session="tok"', "pkg_session") == "tok"
    assert cookie_value("pkg_session2=tok", "pkg_session") is None


@pytest.fixture
def client(cfg, store):
    return TestClient(public.create_app(cfg, store), base_url="http://gateway:8080")


def fwd(host: str, cookie: str | None = None, **extra) -> dict:
    h = {"X-Forwarded-Host": host, "X-Forwarded-Proto": "https", "X-Forwarded-Uri": "/",
         "X-Forwarded-Method": "GET", **extra}
    if cookie is not None:
        h["Cookie"] = cookie
    return h


def test_allowed_request_strips_gateway_cookies_and_sets_identity(client, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "grafana")
    r = client.get("/verify", headers=fwd(
        "grafana.example.com", f"theme=dark; pkg_session={token}; pkg_admin=adm; lang=en",
        **{"X-Gateway-User": "mallory", "X-Gateway-Scopes": "*"}))
    assert r.status_code == 200
    assert r.headers["cookie"] == "theme=dark; lang=en"
    assert r.headers["x-gateway-user"] == "Alice"
    assert r.headers["x-gateway-scopes"] == "grafana"


def test_session_in_second_cookie_header_is_found(client, cfg, store):
    token, _ = approved_session(store, cfg)
    headers = [("x-forwarded-host", "grafana.example.com"), ("cookie", "a=1"),
               ("cookie", f"pkg_session={token}")]
    r = client.get("/verify", headers=headers)
    assert r.status_code == 200
    assert r.headers["cookie"] == "a=1"


def test_no_other_cookies_means_no_cookie_header(client, cfg, store):
    """Omitting Cookie makes Traefik drop it; an empty value would be forwarded empty."""
    token, _ = approved_session(store, cfg)
    r = client.get("/verify", headers=fwd("grafana.example.com", f"pkg_session={token}"))
    assert r.status_code == 200
    assert "cookie" not in r.headers


def test_public_host_is_stripped_and_carries_no_identity(client):
    r = client.get("/verify", headers=fwd("www.example.com", "pkg_session=x; pkg_admin=y; z=1",
                                          **{"X-Gateway-User": "mallory"}))
    assert r.status_code == 200
    assert r.headers["cookie"] == "z=1"
    assert "x-gateway-user" not in r.headers and "x-gateway-scopes" not in r.headers


def test_gateway_hosts_keep_their_cookies(client):
    for host in ("auth.example.com", "admin.example.com"):
        r = client.get("/verify", headers=fwd(host, "pkg_session=x; pkg_admin=y"))
        assert r.status_code == 200
        assert r.headers["cookie"] == "pkg_session=x; pkg_admin=y"
        assert "x-gateway-user" not in r.headers


def test_denials(client, cfg, store):
    assert client.get("/verify", headers=fwd("grafana.example.com")).status_code == 401
    page = client.get("/verify", headers=fwd("grafana.example.com", Accept="text/html"),
                      follow_redirects=False)
    assert page.status_code == 302
    assert page.headers["location"].startswith("https://auth.example.com/?rd=")
    token, _ = approved_session(store, cfg, "Bob", "grafana")
    assert client.get("/verify", headers=fwd("secret.example.com", f"pkg_session={token}")
                      ).status_code == 403
    assert client.get("/verify", headers=fwd("")).status_code == 403


def test_public_path_bypasses_auth_strips_cookies_and_keeps_rest_gated(client, cfg, store):
    store.add_scope_pattern("n8n", "n8n.example.com")
    store.add_public("n8n.example.com/webhook*")

    # Open webhook paths pass without a session, with gateway cookies and spoofed headers stripped.
    for uri in ("/webhook/telegram-123", "/webhook-test/abc?x=1"):
        r = client.get("/verify", headers=fwd("n8n.example.com", "pkg_session=s; other=1",
                                              **{"X-Forwarded-Uri": uri, "X-Gateway-User": "evil"}))
        assert r.status_code == 200
        assert r.headers["cookie"] == "other=1"
        assert "x-gateway-user" not in r.headers

    # Root and traversal paths still require a passkey session with the n8n scope.
    for uri in ("/", "/rest/login", "/webhook/../rest/login", "/webhook/%2e%2e/rest/login"):
        assert client.get("/verify", headers=fwd("n8n.example.com", **{"X-Forwarded-Uri": uri})
                          ).status_code == 401

    token, _ = approved_session(store, cfg, "Alice", "n8n")
    r = client.get("/verify", headers=fwd("n8n.example.com", f"pkg_session={token}",
                                          **{"X-Forwarded-Uri": "/workflows"}))
    assert r.status_code == 200 and r.headers["x-gateway-user"] == "Alice"


def test_public_path_never_swallows_outside_handoff_callback(cfg, store):
    """Even if /.well-known/* is made public on an outside host, the gateway's own
    handoff callback on that host still redeems the session rather than leaking the code."""
    store.add_scope_pattern("shop", "shop.example.org")
    store.add_public("shop.example.org/.well-known/*")
    c = TestClient(public.create_app(cfg, store), base_url="http://gateway:8080")
    assert c.get("/verify", headers=fwd("shop.example.org",
                                        **{"X-Forwarded-Uri": "/.well-known/security.txt"})).status_code == 200
    r = c.get("/verify", headers=fwd("shop.example.org",
                                     **{"X-Forwarded-Uri": "/.well-known/passkey-gateway/session?code=bad"}))
    assert r.status_code == 403 and "Sign-in expired" in r.text
