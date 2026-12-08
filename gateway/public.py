"""Public app: the forwardAuth endpoint plus the passkey pages on the auth host.

Hosts outside the cookie domain never receive the session cookie, so they get a
session of their own by handoff:

  1. /verify, seeing no host session, sets a state cookie on that host and sends
     the browser to the auth host with ?rd=<url>&state=<sha256 of the cookie>.
  2. Once the person is signed in there, the auth host stores a single-use code
     bound to their session, the host and the state, and sends the browser to
     https://<host>/.well-known/passkey-gateway/session?code=<code>.
  3. forwardAuth passes that request to /verify like any other. /verify redeems
     the code against the state cookie and answers 302 to <url>, setting a host
     session cookie. Traefik returns a non-2xx auth answer to the browser as-is,
     so the backend never sees the request.

Only hosts that match a scope pattern take part: the host comes from the request,
and a router that matches any Host header (PathPrefix alone) must not be able to
send a code to a site of an attacker's choosing. The admin host, when it lies outside
the cookie domain (always, with a host-only cookie), takes part too; it runs steps 1
and 3 itself (admin.py) rather than through /verify.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import re
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import parse_qs, quote, urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from . import pages
from .checks import PROBE_PREFIX
from .config import HOSTNAME_RE, Config
from .policy import PolicyCache
from .store import Store, sha256

CHALLENGE_COOKIE = "pkg_chal"
SELF_COOKIE = "pkg_self"
CHALLENGE_TTL = 300
HANDOFF_PATH = "/.well-known/passkey-gateway/session"
HANDOFF_TTL = 120       # the code, from the auth host to the outside host
STATE_TTL = 600         # the state cookie on the outside host
STATE_RE = re.compile(r"^[0-9a-f]{64}$")


class RateLimit:
    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        t = time.time()
        q = self.hits[key]
        while q and q[0] < t - 60:
            q.popleft()
        if len(q) >= self.per_minute:
            return False
        q.append(t)
        return True


def _ip(value: str):
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def client_ip(request: Request, trusted: list) -> str:
    """The real client address. Forwarding headers are believed only when the
    immediate peer is a trusted proxy; X-Forwarded-For is then walked from the
    right, skipping further trusted hops (e.g. a CDN in front of Traefik)."""
    peer = request.client.host if request.client else ""
    peer_ip = _ip(peer)
    is_trusted = lambda ip: ip is not None and any(ip in net for net in trusted)  # noqa: E731
    if not is_trusted(peer_ip):
        return peer or "?"
    hops = [h for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        ip = _ip(hop)
        if ip is None:
            break
        if not is_trusted(ip):
            return str(ip)
    if hops and _ip(hops[0]) is not None:
        return str(_ip(hops[0]))       # every hop is trusted: the leftmost is the origin
    real = _ip(request.headers.get("x-real-ip", ""))
    return str(real) if real is not None else peer


def same_origin(request: Request, origin: str) -> bool:
    """Strict Origin check for state-changing requests. Under Referrer-Policy:
    no-referrer browsers send "Origin: null" even same-origin; that is accepted
    only with the browser-set Sec-Fetch-Site: same-origin, which pages cannot forge."""
    sent = request.headers.get("origin", "")
    if sent == "null":
        return request.headers.get("sec-fetch-site") == "same-origin"
    return bool(sent) and hmac.compare_digest(sent, origin)


def header_safe(value: str) -> str:
    return "".join(c for c in value if 32 <= ord(c) < 127)


def raw_cookies(request: Request) -> str:
    """Every Cookie header on the request, joined. Clients may send more than one,
    and Starlette's request.cookies only reads the first."""
    return "; ".join(v for v in request.headers.getlist("cookie") if v.strip())


def cookie_value(raw: str, name: str) -> str | None:
    for part in raw.split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k.strip() == name:
            return v.strip().strip('"')
    return None


def strip_cookies(raw: str, names: tuple[str, ...]) -> str:
    """The Cookie header minus the named cookies, other pairs kept byte-for-byte."""
    kept = [p.strip() for p in raw.split(";")
            if p.strip() and p.split("=", 1)[0].strip() not in names]
    return "; ".join(kept)


def upstream_headers(raw_cookie: str, identity_headers: dict[str, str] | None = None) -> dict:
    """forwardAuth allow response. Traefik deletes every header listed in
    authResponseHeaders from the upstream request and copies ours in their place,
    so an omitted header is removed (an empty one would be sent as empty)."""
    headers = dict(identity_headers or {})
    if raw_cookie:
        headers["Cookie"] = raw_cookie
    return headers


def probe_answer(store: Store, key: str) -> Response:
    """The reachability check's request (see checks.py): answer with the secret
    stored under the key, which proves the request reached this gateway."""
    found = store.pop_challenge(key, "probe")
    if found is None:
        return PlainTextResponse("Not found", 404)
    return PlainTextResponse(found[0].decode(), headers={"Cache-Control": "no-store"})


def start_handoff(cfg: Config, raw: str, target: str, headers: dict) -> Response:
    """Step 1: off to the auth host, with a state cookie on this host. An existing
    state is reused, so sign-ins started in several tabs all complete."""
    state = cookie_value(raw, cfg.state_cookie_name) or secrets.token_urlsafe(32)
    resp = RedirectResponse(
        f"{cfg.auth_origin}/?rd={quote(target, safe='')}&state={sha256(state)}", 302,
        headers=headers)
    resp.set_cookie(cfg.state_cookie_name, state, max_age=STATE_TTL, path="/",
                    secure=cfg.secure_cookies, httponly=True, samesite="lax")
    return resp


def redeem_code(cfg: Config, store: Store, raw: str, host: str, uri: str) -> tuple[str, int, str] | None:
    """Step 3: trade the code in `uri` for a host session, in this browser only.
    Returns (host session token, lifetime, where to go next) or None. Every attempt
    consumes the code, even without a state cookie to match."""
    code = (parse_qs(urlsplit(uri).query).get("code") or [""])[0]
    state = cookie_value(raw, cfg.state_cookie_name)
    found = store.pop_challenge(code, "handoff", binding=f"{host} {sha256(state)}" if state else "")
    data = json.loads(found[0]) if found else {}
    made = store.create_host_session(data["session"], host) if data else None
    return (*made, data["rd"]) if made else None


def expired_text(cfg: Config, host: str, fwd_host: str) -> tuple[str, str, str]:
    """(title, text, retry link) for a code that did not redeem."""
    return ("Sign-in expired", f"This sign-in link for {host} has expired, was already used, "
            "or was opened in a different browser.", f"{cfg.scheme}://{fwd_host}/")


def set_host_session(cfg: Config, resp: Response, token: str, max_age: int) -> Response:
    # The state cookie stays until it expires: other tabs may still redeem codes against it.
    resp.set_cookie(cfg.host_cookie_name, token, max_age=max_age, path="/",
                    secure=cfg.secure_cookies, httponly=True, samesite="lax")
    return resp


def create_app(cfg: Config, store: Store) -> Starlette:
    limiter = RateLimit(per_minute=cfg.rate_limit_per_minute)
    policies = PolicyCache(store, cfg)
    site = cfg.rp_name
    # Denial pages are rendered on backend hosts, so their CSS comes from the auth origin.
    headers = pages.security_headers(cfg.auth_origin)

    def page(body: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(body, status, headers=headers)

    def handoff_host(host: str) -> bool:
        """An outside host may receive a session only if an admin gave it a scope."""
        if cfg.in_zone(host):
            return False
        if host == cfg.admin_host:
            return True
        p = policies.get()
        return not p.is_public(host) and bool(p.scopes_for(host))

    def destination(token: str, rd: str, state: str) -> str:
        """Where a signed-in person goes next: `rd` itself inside the zone, a
        handoff to rd's host outside it (see the module docstring), else home."""
        try:
            u = urlsplit(rd)
            host = u.hostname or ""
            port = u.port
        except ValueError:
            return "/"
        # The netloc must be exactly host[:port]: urlsplit keeps a backslash in the host,
        # where browsers read it as "/" and go to whatever precedes it.
        if (u.scheme != cfg.scheme or not HOSTNAME_RE.match(host)
                or u.netloc.lower() != (f"{host}:{port}" if port is not None else host)):
            return "/"
        if cfg.redirect_allowed(u.netloc):
            return rd
        if not handoff_host(host):
            return "/"
        if not state:
            # No handoff under way (e.g. after switching passkeys): the host starts one.
            return rd
        if not STATE_RE.match(state):
            return "/"
        code = store.put_challenge("handoff", json.dumps({"session": sha256(token), "rd": rd}).encode(),
                                   HANDOFF_TTL, binding=f"{host} {state}")
        return f"{cfg.scheme}://{u.netloc}{HANDOFF_PATH}?code={code}"

    def err(msg: str, status: int = 400, **extra) -> JSONResponse:
        return JSONResponse({"error": msg, **extra}, status_code=status)

    def with_challenge(resp: Response, key: str) -> Response:
        resp.set_cookie(CHALLENGE_COOKIE, key, max_age=CHALLENGE_TTL, path="/api",
                        httponly=True, secure=cfg.secure_cookies, samesite="strict")
        return resp

    def current_identity(request: Request):
        token = cookie_value(raw_cookies(request), cfg.cookie_name)
        return store.identity(token, cfg.session_idle) if token else None

    # ---- forwardAuth ---------------------------------------------------

    async def verify(request: Request) -> Response:
        h = request.headers
        fwd_host = h.get("x-forwarded-host", "")
        host = fwd_host.split(":")[0].lower()
        if not host:
            return PlainTextResponse("Forbidden", 403)
        raw = raw_cookies(request)
        if host in (cfg.auth_host, cfg.admin_host):
            # The gateway's own hosts read its cookies themselves.
            return Response(status_code=200, headers=upstream_headers(raw))
        stripped = strip_cookies(raw, cfg.gateway_cookies)
        uri = h.get("x-forwarded-uri") or "/"
        method = h.get("x-forwarded-method", "GET")
        outside = not cfg.in_zone(host)
        policy = policies.get()
        if outside and method == "GET" and urlsplit(uri).path == HANDOFF_PATH and not policy.is_public(host):
            return redeem(raw, host, fwd_host, uri)
        if policy.is_public(host, uri):
            return Response(status_code=200, headers=upstream_headers(stripped))

        if outside:
            token = cookie_value(raw, cfg.host_cookie_name)
            ident = store.host_identity(token, host, cfg.session_idle) if token else None
        else:
            ident = current_identity(request)
        if ident is None:
            target = f"{h.get('x-forwarded-proto', 'https')}://{fwd_host}{uri}"
            wants_page = (method == "GET"
                          and (h.get("sec-fetch-mode") == "navigate" or "text/html" in h.get("accept", "")))
            if not wants_page:
                return PlainTextResponse("Authentication required", 401, headers=headers)
            if not outside:
                return RedirectResponse(f"{cfg.auth_origin}/?rd={quote(target, safe='')}", 302,
                                        headers=headers)
            if not handoff_host(host):
                fix = (f"{cfg.admin_origin}/scopes?pattern={quote(host, safe='')}#add"
                       if cfg.admin_host else None)
                return page(pages.message_page(
                    "Not set up", f"{host} " + ("" if cfg.host_only else f"is not inside {cfg.cookie_domain} and ")
                    + "has no scope yet, so nobody can sign in to it. The administrator can give it one.",
                    fix, asset_base=cfg.auth_origin,
                    link_text="Give it a scope in the admin panel",
                    site=site, stamp="403 NO SCOPE", tone="bad"), 403)
            return start_handoff(cfg, raw, target, headers)

        if not policy.allows(ident.scopes, host):
            again = f"{cfg.auth_origin}/?switch=1&rd={quote(cfg.scheme + '://' + fwd_host + '/', safe='')}"
            return page(pages.message_page(
                "No access", f"{ident.name} is not allowed to use {host}.", again,
                asset_base=cfg.auth_origin, site=site, stamp="403 NO ACCESS", tone="bad"), 403)

        return Response(status_code=200, headers=upstream_headers(stripped, {
            "X-Gateway-User": header_safe(ident.name),
            "X-Gateway-Scopes": " ".join(sorted(ident.scopes)),
        }))

    def redeem(raw: str, host: str, fwd_host: str, uri: str) -> Response:
        made = redeem_code(cfg, store, raw, host, uri)
        if made is None:
            return page(pages.message_page(*expired_text(cfg, host, fwd_host),
                                           link_text="Try again", asset_base=cfg.auth_origin,
                                           site=site, stamp="403 EXPIRED", tone="bad"), 403)
        token, max_age, rd = made
        return set_host_session(cfg, RedirectResponse(rd, 302, headers=headers), token, max_age)

    # ---- pages ---------------------------------------------------------

    def admin_link(ident) -> str | None:
        return cfg.admin_origin + "/" if ident and cfg.admin_host and ident.admin else None

    async def index(request: Request) -> Response:
        ident = current_identity(request)
        rd = request.query_params.get("rd", "")
        if request.query_params.get("switch"):
            # Signed in, but that passkey cannot open rd: offer the prompt again.
            return page(pages.login_page(site, None, switching_from=ident.name if ident else None))
        if ident and rd:
            return RedirectResponse(destination(session_token(request), rd,
                                                request.query_params.get("state", "")),
                                    302, headers=headers)
        return page(pages.login_page(site, ident.name if ident else None, admin_link(ident)))

    async def enroll(request: Request) -> Response:
        return page(pages.enroll_page(site))

    async def logout(request: Request) -> Response:
        token = cookie_value(raw_cookies(request), cfg.cookie_name)
        if token:
            store.delete_session(token)
        resp = RedirectResponse("/", 303)
        resp.delete_cookie(cfg.cookie_name, domain=cfg.session_cookie_domain, path="/",
                           secure=cfg.secure_cookies, httponly=True, samesite="lax")
        return resp

    async def health(request: Request) -> Response:
        return PlainTextResponse("ok")

    async def probe(request: Request) -> Response:
        return probe_answer(store, request.path_params["key"])

    # ---- WebAuthn API --------------------------------------------------

    async def guarded_json(request: Request) -> dict | Response:
        if not limiter.allow(client_ip(request, cfg.trusted_proxies)):
            return err("Too many attempts. Wait a minute and try again.", 429)
        try:
            return await request.json()
        except Exception:
            return {}

    async def login_options(request: Request) -> Response:
        body = await guarded_json(request)
        if isinstance(body, Response):
            return body
        opts = generate_authentication_options(
            rp_id=cfg.rp_id, user_verification=UserVerificationRequirement.REQUIRED)
        key = store.put_challenge("login", opts.challenge, CHALLENGE_TTL)
        return with_challenge(Response(options_to_json(opts), media_type="application/json"), key)

    async def login_verify(request: Request) -> Response:
        body = await guarded_json(request)
        if isinstance(body, Response):
            return body
        state = store.pop_challenge(request.cookies.get(CHALLENGE_COOKIE), "login")
        if state is None:
            return err("Login timed out. Try again.")
        cred_json = body.get("credential") or {}
        try:
            cred = store.credential(base64url_to_bytes(cred_json.get("rawId", "")))
        except Exception:
            cred = None
        if cred is None:
            return err("This passkey is not registered here. It may have been removed.", 403)
        try:
            result = verify_authentication_response(
                credential=cred_json, expected_challenge=state[0], expected_rp_id=cfg.rp_id,
                expected_origin=cfg.auth_origin, credential_public_key=cred["public_key"],
                credential_current_sign_count=cred["sign_count"], require_user_verification=True)
        except Exception as e:
            return err(f"Passkey check failed: {e}", 403)

        if cred["status"] == "pending":
            return err("This passkey has not been approved yet.", 403,
                       pairing_code=cred["pairing_code"])
        expired = cred["access_expires_at"] is not None and cred["access_expires_at"] <= time.time()
        if cred["status"] != "approved" or cred["account_revoked"] or expired:
            return err("This passkey no longer has access.", 403)

        store.record_login(cred["credential_id"], result.new_sign_count)
        previous = session_token(request)
        before = store.identity(previous, cfg.session_idle) if previous else None
        if before and before.credential_id != cred["credential_id"]:
            # Switched passkeys in this browser: end the old session, and with it the
            # host sessions handed off from it, so those hosts hand off afresh.
            store.delete_session(previous)
        token = store.create_session(cred["credential_id"], cfg.session_max)
        resp = JSONResponse({"redirect": destination(token, str(body.get("rd") or ""),
                                                     str(body.get("state") or ""))})
        resp.set_cookie(cfg.cookie_name, token, max_age=cfg.session_max, domain=cfg.session_cookie_domain,
                        path="/", secure=cfg.secure_cookies, httponly=True, samesite="lax")
        return resp

    async def enroll_options(request: Request) -> Response:
        body = await guarded_json(request)
        if isinstance(body, Response):
            return body
        invite = store.invite_for_token(str(body.get("token", "")))
        if invite is None:
            return err("This invite link is invalid, expired or already used.", 403)
        existing = store.credentials_for(invite["account_id"])
        opts = generate_registration_options(
            rp_id=cfg.rp_id, rp_name=cfg.rp_name, user_id=invite["user_handle"],
            user_name=invite["name"], user_display_name=invite["name"],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=r["credential_id"]) for r in existing])
        key = store.put_challenge("enroll", opts.challenge, CHALLENGE_TTL, invite["id"])
        return with_challenge(Response(options_to_json(opts), media_type="application/json"), key)

    async def enroll_verify(request: Request) -> Response:
        body = await guarded_json(request)
        if isinstance(body, Response):
            return body
        state = store.pop_challenge(request.cookies.get(CHALLENGE_COOKIE), "enroll")
        if state is None:
            return err("Setup timed out. Reload the page and try again.")
        challenge, invite_id = state
        try:
            result = verify_registration_response(
                credential=body.get("credential") or {}, expected_challenge=challenge,
                expected_rp_id=cfg.rp_id, expected_origin=cfg.auth_origin,
                require_user_verification=True)
        except Exception as e:
            return err(f"Passkey check failed: {e}", 403)
        invite = store.invite(invite_id)
        if invite is None:
            return err("This invite is no longer valid.", 403)
        try:
            code = store.add_credential(
                invite_id, result.credential_id, result.credential_public_key, result.sign_count,
                str(body.get("label") or "").strip(), result.aaguid, result.credential_backed_up)
        except ValueError as e:
            return err(str(e), 403)
        except Exception:
            return err("This passkey is already registered.", 409)
        approved = not cfg.require_approval or bool(invite["preapproved"])
        if approved:
            store.approve(result.credential_id)
        store.audit(f"{invite['name']} (account {invite['account_id']})", "credential.enroll",
                    f"credential {result.credential_id.hex()[:12]} of {invite['name']}",
                    after={"invite": invite_id, "issued_by": invite["created_by"],
                           "status": "approved" if approved else "pending",
                           "label": str(body.get("label") or "").strip()[:60]},
                    ip=client_ip(request, cfg.trusted_proxies),
                    user_agent=request.headers.get("user-agent", ""), account_id=invite["account_id"])
        if approved:
            acct = store.account(invite["account_id"])
            expired = acct is None or (acct["access_expires_at"] is not None
                                       and acct["access_expires_at"] <= time.time())
            body_out: dict = {"approved": True}
            if acct and acct["admin"] and cfg.admin_host:
                body_out["admin_url"] = cfg.admin_origin + "/"
            resp = JSONResponse(body_out)
            if acct and not acct["revoked"] and not expired:
                store.record_login(result.credential_id, result.sign_count)
                previous = session_token(request)
                before = store.identity(previous, cfg.session_idle) if previous else None
                if before and before.credential_id != result.credential_id:
                    store.delete_session(previous)
                token = store.create_session(result.credential_id, cfg.session_max)
                resp.set_cookie(cfg.cookie_name, token, max_age=cfg.session_max,
                                domain=cfg.session_cookie_domain, path="/",
                                secure=cfg.secure_cookies, httponly=True, samesite="lax")
            return resp
        return JSONResponse({"pairing_code": code})

    # ---- self-service: a signed-in person's own passkeys -----------------

    def session_token(request: Request) -> str | None:
        return cookie_value(raw_cookies(request), cfg.cookie_name)

    async def account(request: Request) -> Response:
        ident = current_identity(request)
        if ident is None:
            return RedirectResponse(f"/?rd={quote(cfg.auth_origin + '/account', safe='')}", 302,
                                    headers=headers)
        acct = store.account(ident.account_id)
        used, cap = store.slots(ident.account_id)
        if not cfg.self_invites:
            blocked = "Ask the admin for an invite to add a passkey."
        elif used >= cap:
            blocked = (f"You have used all {cap} of your passkey slots (open invites count). "
                       "Cancel an invite, or ask the admin to remove an old passkey.")
        else:
            blocked = ""
        return page(pages.account_page(
            site, acct, ident, store.credentials_for(ident.account_id),
            store.open_invites(ident.account_id), used, cap, blocked,
            cfg.self_invite_ttl // 60, cfg.require_approval, admin_link(ident)))

    async def self_guard(request: Request):
        """(identity, session token, JSON body) or an error response."""
        if not same_origin(request, cfg.auth_origin):
            return err("Cross-origin request refused", 403)
        if not limiter.allow(client_ip(request, cfg.trusted_proxies)):
            return err("Too many attempts. Wait a minute and try again.", 429)
        token = session_token(request)
        ident = store.identity(token, cfg.session_idle) if token else None
        if ident is None:
            return err("Your session has ended. Sign in again.", 401)
        try:
            body = await request.json()
        except Exception:
            body = {}
        return ident, token, body if isinstance(body, dict) else {}

    async def self_options(request: Request) -> Response:
        g = await self_guard(request)
        if isinstance(g, Response):
            return g
        ident, token, _ = g
        opts = generate_authentication_options(
            rp_id=cfg.rp_id, user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=ident.credential_id)])
        key = store.put_challenge("self", opts.challenge, CHALLENGE_TTL, binding=sha256(token))
        resp = Response(options_to_json(opts), media_type="application/json")
        resp.set_cookie(SELF_COOKIE, key, max_age=CHALLENGE_TTL, path="/api/account",
                        httponly=True, secure=cfg.secure_cookies, samesite="strict")
        return resp

    def confirm(request: Request, ident, token: str, body: dict) -> Response | None:
        """Check a fresh user-verifying assertion from the passkey behind this session
        (challenge from /api/account/options, bound to the session). None when valid."""
        state = store.pop_challenge(request.cookies.get(SELF_COOKIE), "self", binding=sha256(token))
        if state is None:
            return err("Confirmation timed out. Try again.")
        cred_json = body.get("credential") or {}
        try:
            raw_id = base64url_to_bytes(cred_json.get("rawId", ""))
        except Exception:
            return err("Malformed request")
        if raw_id != ident.credential_id:
            return err("Confirm with the passkey you signed in with.", 403)
        cred = store.credential(raw_id)
        try:
            result = verify_authentication_response(
                credential=cred_json, expected_challenge=state[0], expected_rp_id=cfg.rp_id,
                expected_origin=cfg.auth_origin, credential_public_key=cred["public_key"],
                credential_current_sign_count=cred["sign_count"], require_user_verification=True)
        except Exception as e:
            return err(f"Passkey check failed: {e}", 403)
        store.record_login(raw_id, result.new_sign_count)
        return None

    def self_actor(ident) -> str:
        return f"{ident.name}/{ident.label or 'passkey'} (account {ident.account_id})"

    async def self_invite(request: Request) -> Response:
        """Issue an invite for one more passkey on the caller's own account, after a
        fresh user-verifying assertion from the passkey behind this session."""
        g = await self_guard(request)
        if isinstance(g, Response):
            return g
        ident, token, body = g
        if not cfg.self_invites:
            return err("Self-service invites are turned off here.", 403)
        refused = confirm(request, ident, token, body)
        if refused is not None:
            return refused
        try:
            invite_id, invite_token = store.create_invite(ident.account_id, cfg.self_invite_ttl, "self")
        except ValueError as e:
            return err(str(e), 403)
        store.audit(self_actor(ident),
                    "invite.create", f"invite {invite_id} for account {ident.account_id}",
                    after={"issued_by": "self", "ttl_seconds": cfg.self_invite_ttl},
                    ip=client_ip(request, cfg.trusted_proxies),
                    user_agent=request.headers.get("user-agent", ""), account_id=ident.account_id)
        return JSONResponse({"link": f"{cfg.auth_origin}/enroll#{invite_token}",
                             "expires_at": time.time() + cfg.self_invite_ttl})

    async def self_revoke(request: Request) -> Response:
        """Revoke one of the caller's own passkeys, never the one this session uses."""
        g = await self_guard(request)
        if isinstance(g, Response):
            return g
        ident, token, body = g
        try:
            cid = bytes.fromhex(request.path_params["cid"])
        except ValueError:
            return err("No such passkey.", 404)
        cred = store.credential(cid)
        if cred is None or cred["account_id"] != ident.account_id:
            return err("No such passkey.", 404)
        if cid == ident.credential_id:
            return err("You cannot revoke the passkey you are signed in with. "
                       "Sign in with another passkey to remove this one.", 403)
        if cred["status"] == "revoked":
            return err("That passkey is already revoked.", 409)
        refused = confirm(request, ident, token, body)
        if refused is not None:
            return refused
        store.revoke(cid)
        store.audit(self_actor(ident), "credential.revoke",
                    f"credential {cred['label'] or cid.hex()[:12]} of {cred['name']}",
                    {"status": cred["status"]}, {"status": "revoked", "by": "self"},
                    ip=client_ip(request, cfg.trusted_proxies),
                    user_agent=request.headers.get("user-agent", ""), account_id=ident.account_id)
        return JSONResponse({"ok": True})

    async def self_cancel(request: Request) -> Response:
        g = await self_guard(request)
        if isinstance(g, Response):
            return g
        ident, _, _ = g
        inv = store.invite(request.path_params["id"])
        if inv is None or inv["account_id"] != ident.account_id:
            return err("No such invite.", 404)
        if store.cancel_invite(inv["id"]):
            store.audit(self_actor(ident),
                        "invite.cancel", f"invite {inv['id']} for account {ident.account_id}",
                        {"status": "open"}, {"status": "cancelled", "by": "self"},
                        ip=client_ip(request, cfg.trusted_proxies),
                        user_agent=request.headers.get("user-agent", ""), account_id=ident.account_id)
        return JSONResponse({"ok": True})

    return Starlette(routes=[
        Route("/account", account),
        Route("/api/account/options", self_options, methods=["POST"]),
        Route("/api/account/invite", self_invite, methods=["POST"]),
        Route("/api/account/invites/{id:int}/cancel", self_cancel, methods=["POST"]),
        Route("/api/account/credentials/{cid}/revoke", self_revoke, methods=["POST"]),
        Route("/verify", verify),
        Route("/", index),
        Route("/enroll", enroll),
        Route("/logout", logout, methods=["POST"]),
        Route("/healthz", health),
        Route(PROBE_PREFIX + "{key}", probe),
        Route("/favicon.ico", pages.favicon),
        Route("/static/{name}", pages.static),
        Route("/api/login/options", login_options, methods=["POST"]),
        Route("/api/login/verify", login_verify, methods=["POST"]),
        Route("/api/enroll/options", enroll_options, methods=["POST"]),
        Route("/api/enroll/verify", enroll_verify, methods=["POST"]),
    ])
