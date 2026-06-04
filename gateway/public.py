"""Public app: the forwardAuth endpoint plus the passkey pages on the auth host."""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict, deque
from urllib.parse import quote, urlsplit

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
from .config import Config
from .policy import PolicyCache
from .store import Store

CHALLENGE_COOKIE = "pkg_chal"
CHALLENGE_TTL = 300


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


def create_app(cfg: Config, store: Store) -> Starlette:
    limiter = RateLimit(per_minute=cfg.rate_limit_per_minute)
    policies = PolicyCache(store, cfg)
    site = cfg.rp_name
    # Denial pages are rendered on backend hosts, so their CSS comes from the auth origin.
    headers = pages.security_headers(cfg.auth_origin)

    def page(body: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(body, status, headers=headers)

    def safe_redirect(rd: str) -> str:
        try:
            u = urlsplit(rd)
        except ValueError:
            return "/"
        if u.scheme == cfg.scheme and u.netloc and cfg.redirect_allowed(u.netloc):
            return rd
        return "/"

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
        policy = policies.get()
        if policy.is_public(host):
            return Response(status_code=200, headers=upstream_headers(stripped))

        ident = current_identity(request)
        if ident is None:
            target = f"{h.get('x-forwarded-proto', 'https')}://{fwd_host}{h.get('x-forwarded-uri', '/')}"
            wants_page = (h.get("x-forwarded-method", "GET") == "GET"
                          and (h.get("sec-fetch-mode") == "navigate" or "text/html" in h.get("accept", "")))
            if wants_page:
                return RedirectResponse(f"{cfg.auth_origin}/?rd={quote(target, safe='')}", 302,
                                        headers=headers)
            return PlainTextResponse("Authentication required", 401, headers=headers)

        if not policy.allows(ident.scopes, host):
            return page(pages.message_page(
                "No access", f"{ident.name} is not allowed to use {host}.",
                f"{cfg.auth_origin}/?rd={quote(cfg.scheme + '://' + fwd_host + '/', safe='')}",
                asset_base=cfg.auth_origin), 403)

        return Response(status_code=200, headers=upstream_headers(stripped, {
            "X-Gateway-User": header_safe(ident.name),
            "X-Gateway-Scopes": " ".join(sorted(ident.scopes)),
        }))

    # ---- pages ---------------------------------------------------------

    async def index(request: Request) -> Response:
        ident = current_identity(request)
        rd = request.query_params.get("rd", "")
        if ident and rd:
            return RedirectResponse(safe_redirect(rd), 302, headers=headers)
        return page(pages.login_page(site, ident.name if ident else None))

    async def enroll(request: Request) -> Response:
        return page(pages.enroll_page(site))

    async def logout(request: Request) -> Response:
        token = cookie_value(raw_cookies(request), cfg.cookie_name)
        if token:
            store.delete_session(token)
        resp = RedirectResponse("/", 303)
        resp.delete_cookie(cfg.cookie_name, domain=cfg.cookie_domain, path="/",
                           secure=cfg.secure_cookies, httponly=True, samesite="lax")
        return resp

    async def health(request: Request) -> Response:
        return PlainTextResponse("ok")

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
        if cred["status"] != "approved" or cred["invite_revoked"] or expired:
            return err("This passkey no longer has access.", 403)

        store.record_login(cred["credential_id"], result.new_sign_count)
        token = store.create_session(cred["credential_id"], cfg.session_max)
        resp = JSONResponse({"redirect": safe_redirect(body.get("rd") or "")})
        resp.set_cookie(cfg.cookie_name, token, max_age=cfg.session_max, domain=cfg.cookie_domain,
                        path="/", secure=cfg.secure_cookies, httponly=True, samesite="lax")
        return resp

    async def enroll_options(request: Request) -> Response:
        body = await guarded_json(request)
        if isinstance(body, Response):
            return body
        invite = store.invite_for_token(str(body.get("token", "")))
        if invite is None:
            return err("This invite link is invalid, expired or already used.", 403)
        existing = store.q("SELECT credential_id FROM credentials WHERE invite_id=?", invite["id"])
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
        invite = store.one("SELECT * FROM invites WHERE id=?", invite_id)
        if invite is None or invite["revoked"] or invite["link_expires_at"] < time.time():
            return err("This invite is no longer valid.", 403)
        try:
            code = store.add_credential(
                invite_id, result.credential_id, result.credential_public_key, result.sign_count,
                str(body.get("label") or "").strip(), result.aaguid, result.credential_backed_up)
        except ValueError as e:
            return err(str(e), 403)
        except Exception:
            return err("This passkey is already registered.", 409)
        if invite["preapproved"]:
            # Issued with gatewayctl --preapprove: the lockout recovery path.
            store.approve(result.credential_id)
            store.audit("cli", "credential.approve", f"credential {result.credential_id.hex()[:12]}"
                        f" of {invite['name']} (pre-approved invite {invite_id})",
                        ip=client_ip(request, cfg.trusted_proxies),
                        user_agent=request.headers.get("user-agent", ""))
            return JSONResponse({"approved": True})
        return JSONResponse({"pairing_code": code})

    return Starlette(routes=[
        Route("/verify", verify),
        Route("/", index),
        Route("/enroll", enroll),
        Route("/logout", logout, methods=["POST"]),
        Route("/healthz", health),
        Route("/static/{name}", pages.static),
        Route("/api/login/options", login_options, methods=["POST"]),
        Route("/api/login/verify", login_verify, methods=["POST"]),
        Route("/api/enroll/options", enroll_options, methods=["POST"]),
        Route("/api/enroll/verify", enroll_verify, methods=["POST"]),
    ])
