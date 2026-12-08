"""Hosts outside the cookie domain: a session handed off from the auth host.

The session cookie never reaches shop.example.org (the zone is example.com), so
/verify sends the browser to the auth host with a state, the auth host answers
with a single-use code for that host, and /verify trades the code for a
host-only session cookie. See public.py.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from starlette.testclient import TestClient

from gateway import public
from gateway.public import HANDOFF_PATH
from gateway.store import sha256

from .conftest import approved_session
from .softauthn import SoftAuthenticator

AUTH = "https://auth.example.com"
SHOP = "shop.example.org"
HOST_COOKIE = "__Host-pkg_session"
STATE_COOKIE = "__Host-pkg_session_state"


@pytest.fixture
def app(cfg, store):
    store.add_scope_pattern("shop", SHOP)
    store.add_scope_pattern("shop", "other.example.org")
    return public.create_app(cfg, store)


@pytest.fixture
def gw(app):
    """Traefik's side: forwardAuth requests to /verify."""
    return TestClient(app, base_url="http://gateway:8080", follow_redirects=False)


@pytest.fixture
def auth(app):
    return TestClient(app, base_url=AUTH, follow_redirects=False)


def verify(gw, host: str, uri: str = "/", cookie: str = "", page: bool = True, method: str = "GET"):
    h = {"X-Forwarded-Host": host, "X-Forwarded-Proto": "https", "X-Forwarded-Uri": uri,
         "X-Forwarded-Method": method}
    if page:
        h["Sec-Fetch-Mode"] = "navigate"
    if cookie:
        h["Cookie"] = cookie
    return gw.get("/verify", headers=h)


def set_cookie(resp, name: str) -> tuple[str, str]:
    """(value, attributes) of the Set-Cookie for `name`."""
    for line in resp.headers.get_list("set-cookie"):
        k, _, rest = line.partition("=")
        if k == name:
            value, _, attrs = rest.partition(";")
            return value, attrs.lower()
    raise AssertionError(f"no Set-Cookie for {name}: {resp.headers.get_list('set-cookie')}")


def start(gw, host: str = SHOP, uri: str = "/cart?x=1", cookie: str = "") -> tuple[str, str, str]:
    """Step 1. Returns (rd, state hash, state cookie value)."""
    r = verify(gw, host, uri, cookie)
    assert r.status_code == 302, r.text
    u = urlsplit(r.headers["location"])
    assert f"{u.scheme}://{u.netloc}" == AUTH
    q = parse_qs(u.query)
    state, attrs = set_cookie(r, STATE_COOKIE)
    assert "secure" in attrs and "httponly" in attrs and "path=/" in attrs and "domain" not in attrs
    assert q["state"] == [sha256(state)]
    return q["rd"][0], q["state"][0], state


def code_from(location: str, host: str = SHOP) -> str:
    u = urlsplit(location)
    assert (u.scheme, u.netloc, u.path) == ("https", host, HANDOFF_PATH), location
    return parse_qs(u.query)["code"][0]


def signed_in(auth, token: str, rd: str, state: str):
    """Step 2 for someone already signed in on the auth host."""
    return auth.get(f"/?rd={quote(rd, safe='')}&state={state}", headers={"Cookie": f"pkg_session={token}"})


def full_handoff(gw, auth, token: str, host: str = SHOP) -> tuple[str, str]:
    """Steps 1-3. Returns (host session cookie value, where step 3 redirected)."""
    rd, state_hash, state = start(gw, host)
    code = code_from(signed_in(auth, token, rd, state_hash).headers["location"], host)
    r = verify(gw, host, f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}")
    assert r.status_code == 302, r.text
    value, attrs = set_cookie(r, HOST_COOKIE)
    assert "secure" in attrs and "httponly" in attrs and "path=/" in attrs and "domain" not in attrs
    assert "samesite=lax" in attrs
    return value, r.headers["location"]


def test_handoff_signs_in_an_outside_host(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "shop")
    session, back = full_handoff(gw, auth, token)
    assert back == f"https://{SHOP}/cart?x=1"
    r = verify(gw, SHOP, "/cart", f"theme=dark; {HOST_COOKIE}={session}; {STATE_COOKIE}=s; pkg_session=x")
    assert r.status_code == 200
    assert r.headers["x-gateway-user"] == "Alice" and r.headers["x-gateway-scopes"] == "shop"
    assert r.headers["cookie"] == "theme=dark"          # every gateway cookie is stripped


def test_login_with_passkey_hands_off(gw, auth, cfg, store):
    """The same, through the passkey login rather than an existing session."""
    account = store.create_account("Bea", "shop", 2, None)
    _, invite = store.create_invite(account, 600, "admin")
    dev = SoftAuthenticator(cfg.rp_id)
    c = TestClient(auth.app, base_url=AUTH, headers={"Origin": AUTH})
    opts = c.post("/api/enroll/options", json={"token": invite}).json()
    assert c.post("/api/enroll/verify", json={"credential": dev.register(opts, AUTH)}).json()["approved"]
    rd, state_hash, state = start(gw)
    opts = c.post("/api/login/options").json()
    r = c.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH), "rd": rd,
                                          "state": state_hash})
    code = code_from(r.json()["redirect"])
    r = verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}")
    assert r.status_code == 302 and r.headers["location"] == rd


def test_code_is_single_use_and_bound_to_the_state(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "shop")
    rd, state_hash, state = start(gw)
    code = code_from(signed_in(auth, token, rd, state_hash).headers["location"])
    # Login CSRF: a code minted for one browser's state does not work in another.
    assert verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}=attacker").status_code == 403
    # Every attempt consumes the code, right or wrong.
    r = verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}")
    assert r.status_code == 403 and "Try again" in r.text
    assert verify(gw, SHOP, f"{HANDOFF_PATH}?code=", f"{STATE_COOKIE}={state}").status_code == 403
    assert verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}").status_code == 403


def test_code_and_session_are_bound_to_their_host(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "shop")
    rd, state_hash, state = start(gw)
    code = code_from(signed_in(auth, token, rd, state_hash).headers["location"])
    r = verify(gw, "other.example.org", f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}")
    assert r.status_code == 403
    session, _ = full_handoff(gw, auth, token)
    r = verify(gw, "other.example.org", "/", f"{HOST_COOKIE}={session}")
    assert r.status_code == 302 and r.headers["location"].startswith(f"{AUTH}/?rd=")


def test_existing_state_is_reused_across_tabs(gw):
    _, first_hash, state = start(gw)
    _, second_hash, again = start(gw, cookie=f"{STATE_COOKIE}={state}")
    assert (second_hash, again) == (first_hash, state)


def test_no_code_for_hosts_without_a_scope_or_with_a_bad_state(auth, cfg, store):
    """The host comes from the request; a router matching any Host (PathPrefix alone)
    must not be able to send a code to a site of the attacker's choosing."""
    token, _ = approved_session(store, cfg, "Alice", "*")
    good = "a" * 64
    for rd, state in (("https://evil.example.net/", good),          # no scope pattern
                      (f"https://{SHOP}/", "nothex"),                   # malformed state
                      (f"http://{SHOP}/", good),                        # wrong scheme
                      (f"https://x@{SHOP}/", good)):                    # userinfo
        assert signed_in(auth, token, rd, state).headers["location"] == "/", rd
    # No state at all: no handoff under way, so back to the host to start one.
    assert signed_in(auth, token, f"https://{SHOP}/", "").headers["location"] == f"https://{SHOP}/"
    assert store.q("SELECT COUNT(*) AS n FROM challenges WHERE purpose='handoff'")[0]["n"] == 0
    # Inside the zone nothing changes: straight back to rd.
    r = signed_in(auth, token, "https://grafana.example.com/x", "")
    assert r.headers["location"] == "https://grafana.example.com/x"


def test_unscoped_outside_host_explains_itself(gw):
    r = verify(gw, "blog.example.org")
    assert r.status_code == 403 and "has no scope" in r.text
    assert "https://admin.example.com/scopes?pattern=blog.example.org#add" in r.text
    css = TestClient(gw.app, base_url=AUTH).get("/static/app.css")    # loaded cross-site here
    assert css.headers["cross-origin-resource-policy"] == "cross-origin"
    assert STATE_COOKIE not in r.headers.get("set-cookie", "")
    assert verify(gw, SHOP, page=False).status_code == 401       # API clients: no redirect


def test_handoff_path_is_only_special_outside_the_zone(gw, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "grafana")
    r = verify(gw, "grafana.example.com", f"{HANDOFF_PATH}?code=x", f"pkg_session={token}")
    assert r.status_code == 200                       # the backend's own path, gated as usual
    r = verify(gw, SHOP, f"{HANDOFF_PATH}?code=x", method="POST", page=False)
    assert r.status_code == 401                       # only a GET redeems


def test_host_session_ends_with_its_parent(gw, auth, cfg, store):
    token, cred = approved_session(store, cfg, "Alice", "shop")
    session, _ = full_handoff(gw, auth, token)
    assert verify(gw, SHOP, "/", f"{HOST_COOKIE}={session}").status_code == 200
    auth.post("/logout", headers={"Cookie": f"pkg_session={token}"})
    assert verify(gw, SHOP, "/", f"{HOST_COOKIE}={session}").status_code == 302
    assert store.q("SELECT COUNT(*) AS n FROM host_sessions")[0]["n"] == 0

    token, cred = approved_session(store, cfg, "Bob", "shop")
    session, _ = full_handoff(gw, auth, token)
    store.revoke(cred)
    assert verify(gw, SHOP, "/", f"{HOST_COOKIE}={session}").status_code == 302


def test_scopes_still_decide_access(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Carol", "grafana")
    session, _ = full_handoff(gw, auth, token)
    r = verify(gw, SHOP, "/", f"{HOST_COOKIE}={session}")
    assert r.status_code == 403 and "Carol is not allowed to use shop.example.org" in r.text
    assert f"href='{AUTH}/?switch=1&amp;rd=https%3A%2F%2F{SHOP}%2F'" in r.text


def test_plain_http_names_for_local_testing(env, tmp_path):
    from gateway.config import from_env
    c = from_env({**env, "GATEWAY_SCHEME": "http"})
    assert (c.host_cookie_name, c.state_cookie_name) == ("pkg_session_host", "pkg_session_state")
    assert re.fullmatch(r"__Host-pkg_session", from_env(env).host_cookie_name)


def test_backslash_hosts_are_refused(auth, cfg, store):
    """urlsplit keeps a backslash inside the host; browsers read it as "/" and go to
    the part before it. Neither an in-zone nor a scoped outside rd may slip one by."""
    store.add_scope_pattern("wide", "**.example.org")
    token, _ = approved_session(store, cfg, "Alice", "*")
    for rd in ("https://evil.example.net\\x.example.com/", "https://evil.example.net\\x.example.com:443/",
               "https://1572395042\\x.example.org/", "https://evil.example.net%5cx.example.com/",
               "https://grafana.example.com:99999/"):
        assert signed_in(auth, token, rd, "a" * 64).headers["location"] == "/", rd
    assert store.q("SELECT COUNT(*) AS n FROM challenges WHERE purpose='handoff'")[0]["n"] == 0
    for rd in ("https://grafana.example.com:8443/x", "https://Grafana.Example.com/x"):
        assert signed_in(auth, token, rd, "").headers["location"] == rd


def test_public_hosts_get_no_code(auth, cfg, store):
    store.add_scope_pattern("wide", "*.example.org")
    store.add_public("www.example.org")
    token, _ = approved_session(store, cfg, "Alice", "*")
    assert signed_in(auth, token, "https://www.example.org/", "a" * 64).headers["location"] == "/"
    assert store.q("SELECT COUNT(*) AS n FROM challenges WHERE purpose='handoff'")[0]["n"] == 0


def test_handoffs_in_several_tabs_all_complete(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "shop")
    rd, state_hash, state = start(gw)
    _, again_hash, _ = start(gw, uri="/other", cookie=f"{STATE_COOKIE}={state}")
    first = code_from(signed_in(auth, token, rd, state_hash).headers["location"])
    second = code_from(signed_in(auth, token, f"https://{SHOP}/other", again_hash).headers["location"])
    for code, back in ((first, rd), (second, f"https://{SHOP}/other")):
        r = verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}")
        assert r.status_code == 302 and r.headers["location"] == back
        assert STATE_COOKIE not in r.headers.get("set-cookie", "")   # left for the other tabs


def test_code_without_a_state_cookie_is_still_consumed(gw, auth, cfg, store):
    token, _ = approved_session(store, cfg, "Alice", "shop")
    rd, state_hash, state = start(gw)
    code = code_from(signed_in(auth, token, rd, state_hash).headers["location"])
    assert verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}").status_code == 403
    assert verify(gw, SHOP, f"{HANDOFF_PATH}?code={code}", f"{STATE_COOKIE}={state}").status_code == 403


def test_no_access_offers_a_different_passkey(gw, auth, cfg, store):
    store.add_scope_pattern("x", "other.example.com")
    token, _ = approved_session(store, cfg, "Alice", "grafana")
    session, _ = full_handoff(gw, auth, token)
    for host, cookie in (("other.example.com", f"pkg_session={token}"),
                         (SHOP, f"{HOST_COOKIE}={session}")):
        r = verify(gw, host, "/", cookie)
        assert r.status_code == 403 and "No access" in r.text, host
        link = re.search(r"href='([^']*switch=1[^']*)'", r.text).group(1).replace("&amp;", "&")
        assert link == f"{AUTH}/?switch=1&rd={quote(f'https://{host}/', safe='')}"
    # Already signed in: the switch link shows the prompt, not a redirect back.
    r = auth.get(f"/?switch=1&rd={quote('https://other.example.com/', safe='')}",
                 headers={"Cookie": f"pkg_session={token}"})
    assert r.status_code == 200 and "Sign in with passkey" in r.text and "Alice" in r.text


def test_switching_passkeys_ends_the_old_session_and_its_hosts(gw, auth, cfg, store):
    """Bob, signed in and handed off to shop, signs in as Bea: shop starts a fresh handoff."""
    bob, _ = approved_session(store, cfg, "Bob", "grafana")
    session, _ = full_handoff(gw, auth, bob)
    account = store.create_account("Bea", "shop", 2, None)
    _, invite = store.create_invite(account, 600, "admin")
    dev = SoftAuthenticator(cfg.rp_id)
    c = TestClient(auth.app, base_url=AUTH, headers={"Origin": AUTH})
    opts = c.post("/api/enroll/options", json={"token": invite}).json()
    assert c.post("/api/enroll/verify", json={"credential": dev.register(opts, AUTH)}).json()["approved"]
    c.cookies.set("pkg_session", bob)
    opts = c.post("/api/login/options").json()
    r = c.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH),
                                          "rd": f"https://{SHOP}/"})
    assert r.json()["redirect"] == f"https://{SHOP}/"
    assert store.identity(bob, cfg.session_idle) is None
    r = verify(gw, SHOP, "/", f"{HOST_COOKIE}={session}")
    assert r.status_code == 302 and r.headers["location"].startswith(f"{AUTH}/?rd=")


def test_denial_page_allows_cross_origin_fonts(gw, auth, cfg, store):
    store.add_scope_pattern("x", "other.example.com")
    token, _ = approved_session(store, cfg, "Alice", "grafana")
    r = verify(gw, "other.example.com", "/", f"pkg_session={token}")
    assert r.status_code == 403
    csp = r.headers["content-security-policy"]
    assert f"font-src 'self' {AUTH}" in csp
    assert f"style-src 'self' {AUTH}" in csp
    assert f"{AUTH}/static/app.css" in r.text
    font = auth.get("/static/ibm-plex-sans-400.woff2")
    assert font.status_code == 200
    assert font.headers["content-type"].startswith("font/woff2")
    assert font.headers["access-control-allow-origin"] == "*"
    assert font.headers["cross-origin-resource-policy"] == "cross-origin"
