"""Admin UI. Two transports share the same pages and actions:

web  GATEWAY_ADMIN_HOST over 443, through Traefik. Requires a valid normal
     session whose account carries the admin flag (outside the cookie domain: a
     host session handed off from it, see public.py), then a fresh user-verifying assertion from
     that session's passkey, which issues a separate short-lived admin session
     (host-only cookie, bound to the parent session and credential). Destructive
     actions need another assertion within ADMIN_STEPUP_SECONDS.
lan  The optional break-glass listener (ADMIN_LAN_ENABLED), password login.

All authorization happens here, inside the app, so the admin UI fails closed
even if the Traefik middleware is missing from the admin router.
"""

from __future__ import annotations

import hmac
import json
import math
import re
import time
from dataclasses import dataclass
from html import escape
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from webauthn import generate_authentication_options, options_to_json, verify_authentication_response
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from . import __version__, pages, routes
from .config import Config
from . import checks
from .checks import PROBE_PREFIX
from .discovery import lint, service_is_gateway_host
from .people import (SECTION_LABEL, SECTIONS, access_mode, access_policy, allowed, blocked_reason,
                     fmt_date, fmt_day, invite_is_open, left, num, person_state, plural)
from .policy import PolicyCache, compile_pattern, preview
from .public import (CHALLENGE_TTL, HANDOFF_PATH, RateLimit, client_ip, cookie_value, expired_text,
                     probe_answer, raw_cookies, redeem_code, set_host_session, start_handoff)
from .store import Identity, Store, normalize_scopes, now, sha256

LAN_TTL = 12 * 3600
STEPUP_COOKIE = "pkg_stepup"
PAGES = ("/", "/services", "/routes", "/scopes", "/public", "/audit")
PERSON_RE = re.compile(r"^/people/(\d+)$")
DAY = 86400
SOON = DAY  # an Expires cell turns amber below this

STALE_AFTER_DAYS = 30
DORMANT_AFTER_DAYS = 180
SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2, "ok": 3}

# People list sorting, applied within each section. Default: name ascending.
SORT_KEYS = ("name", "scopes", "passkeys", "login", "sessions", "expires")
DESC_FIRST = ("passkeys", "login", "sessions")
LIST_PARAMS = ("sort", "dir", "q")
# POST paths whose form lives on a page: on an error that page is re-rendered with
# the submitted values, so nothing typed is lost.
FORM_PAGES = {"/accounts": "/", "/scopes": "/scopes", "/public": "/public", "/routes": "/routes"}


def safe_back(back: str) -> str:
    """Where an action may send the browser afterwards: an admin page (the people
    list with its sort/filter state, or a person page) on this host, else "/"."""
    try:
        parts = urlsplit(back)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        return "/"
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        return "/"
    if parts.path == "/":
        params = LIST_PARAMS
    elif PERSON_RE.match(parts.path):
        params = ("back",)
    elif parts.path in PAGES:
        params = ()
    else:
        return "/"
    for k, v in pairs:
        if (k not in params or (k == "sort" and v not in SORT_KEYS)
                or (k == "dir" and v not in ("asc", "desc"))
                or (k == "back" and v and safe_back("/?" + v) == "/")):
            return "/"
    if parts.fragment and not re.fullmatch(r"account-\d+", parts.fragment):
        return "/"
    query = urlencode(pairs)
    return parts.path + (f"?{query}" if query else "") + (f"#{parts.fragment}" if parts.fragment else "")


def list_state(qp) -> tuple[str, str, str]:
    """(sort key, direction, filter) of the people list; anything unknown, such as the
    retired sort=status, falls back to name ascending."""
    key = qp.get("sort") if qp.get("sort") in SORT_KEYS else "name"
    direction = qp.get("dir") if qp.get("dir") in ("asc", "desc") and key == qp.get("sort") else "asc"
    return key, direction, str(qp.get("q") or "")


def list_query(key: str, direction: str, q: str) -> str:
    pairs = [] if (key, direction) == ("name", "asc") else [("sort", key), ("dir", direction)]
    return urlencode(pairs + ([("q", q)] if q else []))


def back_query(raw: str) -> str:
    """The people-list query string carried by a person page's ?back=, validated."""
    return urlsplit(safe_back("/?" + raw)).query if raw else ""


def fmt_time(ts: int | None) -> str:
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def access_prefill(acct) -> str:
    """The days to show in the Access dialog, so saving it untouched keeps the
    current expiry (to within a quarter hour) rather than changing it."""
    days, exp = acct["access_days"], acct["access_expires_at"]
    if days is None:
        return ""
    if exp is not None and exp > now():
        return num(math.ceil((exp - now()) / DAY * 100) / 100)
    return num(days)  # not started yet, or expired (saving renews it)


def scopes_html(scopes: str, known) -> str:
    """Scopes for display: "*" as an "all" pill, names without host patterns flagged."""
    out = []
    for name in (scopes or "").split():
        if name == "*":
            out.append("<span class='pill all' title='* : every gated host'>all</span>")
        elif name in known:
            out.append(escape(name))
        else:
            out.append(f"<span class=unknown title='No host pattern uses this scope'>{escape(name)}</span>")
    return " ".join(out)


def days_since(ts: int | None) -> int | None:
    return None if not ts else max(0, (now() - ts) // DAY)


def stale_badge(ts: int | None) -> str:
    days = days_since(ts)
    if days is None or days < STALE_AFTER_DAYS:
        return ""
    dormant = days >= DORMANT_AFTER_DAYS
    cls = "stale-dormant" if dormant else "stale-warn"
    kind = "Dormant" if dormant else "Stale"
    tip = f"No login for {days} days"
    return (f"<span class='stale-mark {cls}' title='{tip}' aria-hidden=true></span>"
            f"<span class=sr>{kind}: {tip.lower()}. </span>")


def ago(ts: int | None) -> str:
    days = days_since(ts)
    if days is None:
        return "never"
    if days == 0:
        return "today"
    if days == 1:
        return "yesterday"
    if days < 60:
        return f"{days} days ago"
    if days < 730:
        return f"{days // 30}mo ago"
    return f"{days // 365}y ago"


def short_ua(ua: str) -> str:
    """Short human-readable client label from a User-Agent string."""
    if not ua:
        return "—"
    m = re.search(r"python-httpx/(\d+\.\d+)", ua)
    if m:
        return f"httpx {m.group(1)}"
    m = re.search(r"\bcurl/(\d+\.\d+)", ua)
    if m:
        return f"curl {m.group(1)}"
    browser = ""
    if "Edg/" in ua:
        browser = "Edge"
    elif "OPR/" in ua or "Opera" in ua:
        browser = "Opera"
    elif "Firefox/" in ua:
        browser = "Firefox"
    elif "Chrome/" in ua:
        browser = "Chrome"
    elif "Safari/" in ua:
        browser = "Safari"
    os_name = ""
    if "Windows" in ua:
        os_name = "Windows"
    elif "iPhone" in ua or "iPad" in ua:
        os_name = "iOS"
    elif "Android" in ua:
        os_name = "Android"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_name = "macOS"
    elif "Linux" in ua:
        os_name = "Linux"
    if browser and os_name:
        return f"{browser} / {os_name}"
    if browser:
        return browser
    if os_name:
        return os_name
    return ua[:32] + ("…" if len(ua) > 32 else "")


def format_actor(actor: str) -> str:
    if "/" in actor:
        name, dev = actor.split("/", 1)
        return f"<div class=actor-name>{escape(name)}</div><div class='actor-dev muted'>{escape(dev)}</div>"
    return f"<div class=actor-name>{escape(actor)}</div>"


def _fmt_diff_val(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "none"
    return str(v)


def format_diff(before_raw: str | None, after_raw: str | None) -> str:
    try:
        before = json.loads(before_raw) if before_raw else None
    except ValueError:
        before = None
    try:
        after = json.loads(after_raw) if after_raw else None
    except ValueError:
        after = None
    if isinstance(before, dict) or isinstance(after, dict):
        b = before if isinstance(before, dict) else {}
        a = after if isinstance(after, dict) else {}
        keys = sorted(set(b) | set(a))
        lines = []
        for k in keys:
            if k in b and k in a:
                lines.append(f"<div class=diff-line><span class=diff-key>{escape(k)}:</span> "
                             f"{escape(_fmt_diff_val(b[k]))} → {escape(_fmt_diff_val(a[k]))}</div>")
            elif k in a:
                lines.append(f"<div class=diff-line><span class=diff-key>{escape(k)}:</span> "
                             f"{escape(_fmt_diff_val(a[k]))}</div>")
            else:
                lines.append(f"<div class=diff-line><span class=diff-key>{escape(k)}:</span> "
                             f"{escape(_fmt_diff_val(b[k]))} → —</div>")
        return f"<div class=diff-lines>{''.join(lines)}</div>" if lines else ""
    raw = f"{before_raw or ''}{' → ' if before_raw and after_raw else ''}{after_raw or ''}"
    return f"<pre class=diff>{escape(raw)}</pre>" if raw else ""


def public_kind(pattern: str, host_kind: str) -> str:
    if "/" in pattern:
        path = pattern.partition("/")[2]
        if path.endswith("/*"):
            return "wildcard"
        if path.endswith("*"):
            return "prefix"
    return host_kind


def sort_people(people: list[dict], key: str, direction: str) -> list[dict]:
    """Sort rows, ties by name ascending either way; rows without a last login or an
    expiry stay last when sorting by those."""
    by_name = sorted(people, key=lambda p: p["name"].lower())
    desc = direction == "desc"
    if key == "name":
        return by_name[::-1] if desc else by_name
    if key in ("login", "expires"):
        field = "last_login" if key == "login" else "expires"
        have = [p for p in by_name if p[field]]
        return (sorted(have, key=lambda p: p[field], reverse=desc)
                + [p for p in by_name if not p[field]])
    keyfn = {"sessions": lambda p: p["sessions"], "passkeys": lambda p: p["live_keys"],
             "scopes": lambda p: (p["scopes"] != "*", p["scopes"])}[key]  # "*" (all) first
    return sorted(by_name, key=keyfn, reverse=desc)  # stable: ties keep name order


def parse_days(value) -> float | None:
    value = str(value or "").strip()
    if not value:
        return None
    days = float(value)
    if days <= 0:
        raise ValueError("Days must be positive.")
    return days


def has_star(scopes: str) -> bool:
    return "*" in (scopes or "").replace(",", " ").split()


def scopes_from(form) -> str:
    """The scopes a form asks for: ticked chips (name=scope), the Other… field, and a
    plain "scopes" text field (gatewayctl-style clients). "*" absorbs the rest."""
    parts = [str(v) for v in form.getlist("scope")] if hasattr(form, "getlist") else []
    parts += [str(form.get("scopes_other") or ""), str(form.get("scopes") or "")]
    return normalize_scopes(" ".join(parts))


def privileged(acct) -> bool:
    """Accounts whose changes need a fresh step-up: admins and all-access holders."""
    return bool(acct["admin"]) or has_star(acct["scopes"])


@dataclass
class Ctx:
    """An authorized admin request."""
    mode: str
    actor: str
    csrf: str
    token: str
    stepup_at: int
    ip: str
    user_agent: str
    window: int
    account_id: int = 0

    @property
    def fresh(self) -> bool:
        return self.mode == "lan" or now() < self.stepup_at + self.window

    @property
    def remaining(self) -> int:
        return 10 ** 6 if self.mode == "lan" else max(0, self.stepup_at + self.window - now())


@dataclass
class Flash:
    """An action's outcome: shown on the page it redirects to."""
    text: str
    warn: bool = False
    account: int | None = None
    to: str | None = None  # redirect here instead of the form's back target


@dataclass
class Shown:
    """HTML to show once, rendered straight into the response rather than kept for
    after a redirect (an invite link must never be stored)."""
    html: str


def create_app(cfg: Config, store: Store, mode: str = "web") -> Starlette:
    assert mode in ("web", "lan")
    web = mode == "web"
    cookie_name = cfg.admin_cookie_name if web else f"{cfg.admin_cookie_name}_lan"
    limiter = RateLimit(per_minute=cfg.admin_rate_limit_per_minute)
    policies = PolicyCache(store, cfg)
    headers = pages.security_headers()

    # ---- request plumbing ----------------------------------------------

    def host_ok(request: Request) -> bool:
        if not web:
            return True
        host = request.headers.get("host", "").split(":")[0].lower()
        return bool(cfg.admin_host) and host == cfg.admin_host

    def expected_origin(request: Request) -> str:
        return cfg.admin_origin if web else f"{request.url.scheme}://{request.headers.get('host', '')}"

    def origin_ok(request: Request) -> bool:
        """Strict Origin check. Under Referrer-Policy: no-referrer, browsers send
        "Origin: null" even for same-origin POSTs; that is accepted only together
        with the browser-set Sec-Fetch-Site: same-origin (pages cannot forge it)."""
        origin = request.headers.get("origin", "")
        if origin == "null":
            return request.headers.get("sec-fetch-site") == "same-origin"
        return bool(origin) and hmac.compare_digest(origin, expected_origin(request))

    def ip(request: Request) -> str:
        return client_ip(request, cfg.trusted_proxies)

    site = cfg.rp_name or cfg.rp_id
    admin_title = f"Passkey gateway admin · {site}"

    def html(body: str, status: int = 200, title: str = admin_title, *, narrow: bool = False,
             scripts: tuple[str, ...] = ("webauthn.js", "copy.js", "admin.js"), meta=None) -> HTMLResponse:
        return HTMLResponse(pages.page(title, body, narrow=narrow, scripts=scripts, meta=meta),
                            status, headers=headers)

    def deny(status: int, text: str) -> Response:
        return PlainTextResponse(text, status, headers=headers)

    handed_off = web and bool(cfg.admin_host) and not cfg.in_zone(cfg.admin_host)

    def principal(request: Request) -> tuple[Identity | None, str | None]:
        """The normal session behind a web admin request, and its hash. Outside the
        cookie domain the admin host knows it through its own host session."""
        raw = raw_cookies(request)
        if handed_off:
            token = cookie_value(raw, cfg.host_cookie_name)
            found = store.host_session(token, cfg.admin_host, cfg.session_idle) if token else None
            return found or (None, None)
        parent = cookie_value(raw, cfg.cookie_name)
        ident = store.identity(parent, cfg.session_idle) if parent else None
        return (ident, sha256(parent)) if ident else (None, None)

    def actor_of(ident: Identity) -> str:
        return f"{ident.name}/{ident.label or 'passkey'} (account {ident.account_id})"

    def resolve(request: Request) -> Ctx | Response:
        """Ctx for an authorized admin, or the response for everyone else."""
        is_get = request.method in ("GET", "HEAD")
        token = cookie_value(raw_cookies(request), cookie_name)
        if not web:
            adm = store.admin_session(token, "lan", LAN_TTL)
            if adm is None:
                return lan_login_form() if is_get else deny(401, "Sign in first")
            return Ctx("lan", "lan", adm["csrf"], token, adm["stepup_at"], ip(request),
                       request.headers.get("user-agent", ""), cfg.stepup_window)
        ident, parent = principal(request)
        if ident is None:
            if is_get:
                target = cfg.admin_origin + request.url.path + (
                    f"?{request.url.query}" if request.url.query else "")
                if handed_off:
                    return start_handoff(cfg, raw_cookies(request), target, headers)
                return RedirectResponse(f"{cfg.auth_origin}/?rd={quote(target, safe='')}", 302,
                                        headers=headers)
            return deny(401, "Authentication required")
        if not ident.admin:
            return html(f"<div class='card card-bad'>{pages.card_bar(site, '403 NO ACCESS')}<h1>No admin access</h1>"
                        f"<p>{escape(ident.name)} is not an admin account.</p>"
                        f"<div class='row mt-lg'><a class='btn primary' href='{escape(cfg.auth_origin)}/'>Back to {escape(site)}</a></div></div>",
                        403, narrow=True, scripts=())
        adm = store.admin_session(token, "web", cfg.admin_idle, parent, ident.credential_id)
        if adm is None:
            return enter_page(ident) if is_get else deny(401, "Confirm with your passkey first")
        return Ctx("web", actor_of(ident), adm["csrf"], token, adm["stepup_at"], ip(request),
                   request.headers.get("user-agent", ""), cfg.stepup_window, ident.account_id)

    def audit(ctx: Ctx, action: str, target: str | None = None, before=None, after=None, *,
              account: int | None = None) -> None:
        store.audit(ctx.actor, action, target, before, after, ctx.ip, ctx.user_agent,
                    account_id=account)

    # ---- page chrome ---------------------------------------------------

    def hidden(ctx: Ctx, back: str) -> str:
        return (f"<input type=hidden name=csrf value='{escape(ctx.csrf)}'>"
                f"<input type=hidden name=back value='{escape(back)}'>")

    def form(ctx: Ctx, action: str, inner: str, *, back: str, cls: str = "inline",
             stepup: str | None = None, confirm: str | None = None) -> str:
        attrs = f" data-stepup='{stepup}'" if stepup else ""
        if confirm:
            attrs += f" data-confirm='{escape(confirm)}'"
        return (f"<form class='{cls}' method=post action='{escape(action)}'{attrs}>"
                f"{hidden(ctx, back)}{inner}</form>")

    def button(ctx: Ctx, action: str, label: str, *, back: str, danger: bool = False,
               stepup: bool = False, confirm: str | None = None, disabled: str = "") -> str:
        cls = "small danger" if danger else "small"
        off = f" disabled title='{escape(disabled)}'" if disabled else ""
        return form(ctx, action, f"<button class='{cls}'{off}>{escape(label)}</button>", back=back,
                    stepup="1" if stepup else None, confirm=confirm)

    def flash(text: str, error: bool = False, warn: bool = False, account: int | None = None) -> str:
        cls = "err" if error else "warnflash" if warn else ""
        mark = f" data-account={account}" if account else ""
        role = "alert" if error else "status"
        return f"<div class='card flash {cls}' role={role}{mark}>{escape(text)}</div>"

    # Routes are written for Traefik's file provider: no tab without one to write to.
    TABS = (("/", "People"), ("/services", "Services"),
            *((("/routes", "Routes"),) if cfg.traefik_dynamic_dir else ()),
            ("/scopes", "Scopes"), ("/public", "Public access"), ("/audit", "Audit log"))

    def identity() -> str:
        """What this panel administers: the site, the hosts it protects and where people sign in."""
        protects = ("" if cfg.host_only else
                    f"protects <code>*.{escape(cfg.cookie_domain)}</code> · ")
        return (f"{protects}sign-in at <a href='{escape(cfg.auth_origin)}/'>"
                f"{escape(cfg.auth_host)}</a>")

    def tab_counts() -> dict[str, str]:
        """Small badges on the tabs, so waiting approvals and Traefik problems show from any page."""
        waiting = store.q("SELECT COUNT(*) AS n FROM credentials WHERE status='pending'")[0]["n"]
        issues = health_issues()
        return {"/": f"<span class='badge attn' title='Passkeys waiting for approval'>{waiting} waiting</span>"
                     if waiting else "",
                "/services": (f"<span class='badge bad' title='{escape(', '.join(issues))}'>⚠"
                              f"<span class=sr> {escape(', '.join(issues))}</span></span>")
                             if issues else ""}

    def chrome(ctx: Ctx, current: str, body: str, shown: str = "", status: int = 200,
               *, head: str = "") -> HTMLResponse:
        counts = tab_counts()
        nav = "".join(f"<a href='{href}'{' class=on aria-current=page' if href == current else ''}>"
                      f"{label}{counts.get(href, '')}</a>" for href, label in TABS)
        who = "LAN break-glass" if ctx.mode == "lan" else escape(ctx.actor)
        signout = form(ctx, "/logout", "<button class=small>Sign out</button>", back="/")
        kept = store.pop_flash(ctx.token)
        if kept:
            shown = flash(kept["text"], warn=kept.get("warn", False), account=kept.get("account")) + shown
        tab = dict(TABS).get(current, "")
        return html(f"""<header class=adminbar><div><a class=brand href=/><img src=/static/favicon.svg alt='' width=18 height=18> {escape(site)}
<span class=muted>· passkey gateway admin <span title=Version>v{__version__}</span></span></a><div class=muted>{identity()}</div></div>
<span class=spacer></span><span class=muted>{who}</span>{signout}</header>
<nav aria-label=Admin>{nav}</nav>{head}
<div id=err class=err></div>{shown}{body}""", status,
                    title=f"{tab} · {admin_title}" if tab else admin_title,
                    meta={"csrf": ctx.csrf, "stepup-remaining": str(ctx.remaining),
                          "tz-offset": str(time.localtime().tm_gmtoff)})

    def lan_login_form(error: str = "") -> HTMLResponse:
        return html(f"""
<div class='card {('card-bad' if error else 'card-neutral')}'>{pages.card_bar(site, 'LAN ADMIN')}<h1>Passkey gateway admin</h1>
<p class=muted>{escape(site)} · {identity()}</p>
<form method=post action=/login>
  <label for=pw>Admin password</label><input id=pw type=password name=password autofocus>
  <button class='primary mt-lg'>Sign in</button>
</form><div class=err>{escape(error)}</div></div>""", 401 if error else 200, narrow=True, scripts=())

    def enter_page(ident: Identity) -> HTMLResponse:
        return html(f"""
<div class='card card-warn'>{pages.card_bar(site, 'STEP-UP')}<h1>Passkey gateway admin</h1>
<p class=muted>{escape(site)} · {identity()}</p>
<p>Signed in as <strong>{escape(ident.name)}</strong> ({escape(ident.label or 'passkey')}).
Confirm with your passkey to open the admin panel.</p>
<button id=enter class=primary>Confirm with passkey</button>
<div id=err class=err></div></div>""", narrow=True)

    # ---- people: data ----------------------------------------------------

    def load_people(account_id: int | None = None) -> list[dict]:
        """Every person (or just one) with their passkeys, invites and derived state."""
        t = now()
        one = account_id is not None
        args = (account_id,) if one else ()
        creds = store.q(
            "SELECT c.*, (SELECT COUNT(*) FROM sessions s WHERE s.credential_id=c.credential_id"
            " AND s.expires_at > ?) AS sessions FROM credentials c"
            + (" WHERE c.account_id=?" if one else "") + " ORDER BY created_at", t, *args)
        invites = store.q("SELECT * FROM invites" + (" WHERE account_id=?" if one else "")
                          + " ORDER BY created_at", *args)
        by_account: dict[int, list] = {}
        for c in creds:
            by_account.setdefault(c["account_id"], []).append(c)
        invites_of: dict[int, list] = {}
        for i in invites:
            invites_of.setdefault(i["account_id"], []).append(i)
        people = []
        for acct in store.q("SELECT * FROM accounts" + (" WHERE id=?" if one else ""), *args):
            cs, invs = by_account.get(acct["id"], []), invites_of.get(acct["id"], [])
            open_links = [i for i in invs if invite_is_open(i, t)]
            approved = [c for c in cs if c["status"] == "approved"]
            last_login = max((c["last_used_at"] or 0 for c in cs), default=0) or None
            # Never logged in since approval counts from the approval.
            stale_ref = last_login or max((c["approved_at"] or 0 for c in approved), default=0) or None
            state = person_state(acct, cs, invs, t)
            live = sum(c["status"] != "revoked" for c in cs)
            sessions = sum(c["sessions"] for c in cs)
            exp = acct["access_expires_at"]
            if state.key == "invited":
                expires, expires_kind = min(i["expires_at"] for i in open_links), "link"
            elif state.key in ("active", "needs_approval") and exp is not None and exp > t:
                expires, expires_kind = exp, "access"
            else:
                expires, expires_kind = None, ""
            people.append({
                "account": acct, "creds": cs, "invites": open_links, "id": acct["id"],
                "name": acct["name"], "scopes": acct["scopes"], "state": state,
                "last_login": last_login, "live_keys": live, "sessions": sessions,
                "used": live + len(open_links), "expires": expires, "expires_kind": expires_kind,
                "approved_ever": exp is not None or any(c["approved_at"] for c in cs),
                "stale_ref": stale_ref if state.key == "active" else None,
                "allowed": allowed(state, live_keys=live, open_invites=len(open_links),
                                   sessions=sessions, cap=acct["max_passkeys"])})
        return people

    def person_or_fail(account_id: int) -> dict:
        found = load_people(account_id)
        if not found:
            raise ValueError("No such person.")
        return found[0]

    def admin_lock(ctx: Ctx, p: dict) -> str:
        """Why the Edit dialog's Admin box cannot be changed, or "" if it can."""
        if p["account"]["admin"]:
            return ("You cannot remove your own admin flag; another admin can."
                    if ctx.account_id == p["id"] else "")
        return "" if p["allowed"].admin else "Only active, invited or waiting people can be made admin."

    def person_data(ctx: Ctx, p: dict, back: str = "") -> str:
        """The data-* attributes the Edit dialog starts from, on the row or page header."""
        acct = p["account"]
        data = {"person-id": p["id"], "name": acct["name"], "scopes": acct["scopes"],
                "max": acct["max_passkeys"], "used": p["used"], "days": access_prefill(acct),
                "mode": access_mode(acct), "approved": int(p["approved_ever"]),
                "access": access_policy(acct), "admin": int(bool(acct["admin"])),
                "admin-lock": admin_lock(ctx, p)}
        if back:
            data["back"] = back
        return " ".join(f"data-{k}='{escape(str(v))}'" for k, v in data.items())

    # ---- people: shared pieces ---------------------------------------------

    def person_menu(ctx: Ctx, p: dict, back: str) -> str:
        """The ⋮ menu of person-level actions, built from what the person's state allows.
        Edit… opens the Edit dialog (scopes, access, passkey limit, admin); the rest
        are plain POST forms."""
        acct, base, a = p["account"], f"/accounts/{p['id']}", p["allowed"]
        name = acct["name"]

        def item(action: str, label: str, *, danger: bool = False, stepup: bool = False,
                 confirm: str | None = None, extra: str = "") -> str:
            cls = " class=danger" if danger else ""
            return form(ctx, action, f"{extra}<button{cls}>{escape(label)}</button>", back=back, cls="",
                        stepup="1" if stepup else None, confirm=confirm)

        groups: list[list[str]] = [[], [], []]
        if a.edit:
            groups[0].append("<button type=button data-edit>Edit…</button>")
        if a.invite:
            if a.invite_blocked:
                tip = escape(a.invite_blocked)
                groups[1].append(f"<div title='{tip}'><button type=button disabled "
                                 f"title='{tip}'>New invite link</button></div>")
            else:
                groups[1].append(item(f"{base}/invite", "New invite link", stepup=privileged(acct)))
        if a.revoke_sessions:
            groups[1].append(item(f"{base}/sessions/revoke", "Revoke sessions", stepup=True,
                                  confirm=f"Sign {name} out on every device?"))
        if a.revoke_all:
            groups[2].append(item(f"{base}/revoke", "Revoke all", danger=True, stepup=True,
                                  confirm=f"Revoke {name}, their passkeys and open invites?"))
        if a.delete:
            groups[2].append(item(f"{base}/delete", "Delete person", danger=True, stepup=True,
                                  confirm=f"Delete {name} and all their passkey records?"))
        items = "<hr>".join("".join(g) for g in groups if g)
        mid = f"menu-{p['id']}"
        return (f"<button type=button class=kebab id=kebab-{p['id']} popovertarget={mid} "
                f"aria-haspopup=menu aria-label='Actions for {escape(name)}'>⋮</button>"
                f"<div id={mid} popover class=menu role=menu>{items}</div>")

    def scope_chips(prefix: str, selected: str = "") -> str:
        """The scope control: a chip per known scope, "all (*)", and Other… for custom
        names. Plain checkboxes (name=scope) plus a text field, so it works without JS."""
        known = policies.get().scope_names
        chosen = set(selected.split())

        def chip(value: str, label: str, cls: str = "chip") -> str:
            on = " checked" if value in chosen else ""
            return (f"<label class='{cls}'><input type=checkbox name=scope value='{escape(value)}'{on}>"
                    f"{escape(label)}</label>")

        custom = " ".join(sorted(s for s in chosen if s != "*" and s not in known))
        chips = "".join(chip(n, n) for n in known) + chip("*", "all (*)", "chip all")
        return f"""<div class=scope-pick data-known='{escape(json.dumps(known))}'>{chips}
<details class=other{' open' if custom else ''}><summary>Other…</summary>
<input name=scopes_other id={prefix}-other value='{escape(custom)}' autocomplete=off
  aria-label='Custom scopes, space-separated' placeholder='custom scope names'>
<p class=unknown-note aria-live=polite></p></details></div>"""

    def edit_dialog(ctx: Ctx, back: str) -> str:
        """The Edit dialog: scopes, access, passkey limit and admin in one form. admin.js
        fills it from the person's data-* attributes, so saving it untouched changes
        nothing; access only counts as changed once its controls are touched."""
        return f"""<dialog id=edit aria-labelledby=edit-title><form method=post data-stepup=edit>{hidden(ctx, back)}
<h2 id=edit-title></h2>
<fieldset><legend>Scopes</legend>{scope_chips('edit')}</fieldset>
<fieldset class=access><legend>Access ends</legend>
<input type=hidden name=access_changed value=''>
<div class=radios>
<label class=check data-mode=after_approval><input type=radio name=mode value=after_approval> After first approval</label>
<label class=check><input type=radio name=mode value=from_now> From now</label>
<label class=check><input type=radio name=mode value=none> No expiry</label></div>
<label for=edit-days>Days</label><input id=edit-days name=days type=number min=0.01 step=any required>
<p class=preview id=edit-preview aria-live=polite></p></fieldset>
<fieldset><legend>Passkeys</legend>
<label for=edit-max>Passkey limit</label><input id=edit-max name=max_passkeys type=number min=1 step=1 required>
<p class=muted id=edit-max-hint></p></fieldset>
<fieldset><legend>Admin panel</legend>
<input type=hidden name=admin_shown value=1>
<label class=check id=edit-admin-label><input type=checkbox name=admin value=1 id=edit-admin> Admin
  <span class=muted>may open this panel</span></label></fieldset>
<div class='row end'><button type=submit formmethod=dialog formnovalidate value=cancel>Cancel</button>
<button class='primary auto'>Save</button></div></form></dialog>"""

    # ---- pages ---------------------------------------------------------

    def findings_table(findings, where: str = "Router") -> str:
        ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        rows = "".join(f"<tr><td><span class='pill {f.severity}'>{f.severity}</span></td>"
                       f"<td>{escape(f.kind)}</td><td>{escape(f.router)}</td><td>{escape(f.message)}</td></tr>"
                       for f in ordered)
        return (f"<table><tr><th></th><th>Kind</th><th>{where}</th><th>Finding</th></tr>{rows}</table>"
                if rows else "<p class=muted>No lint findings.</p>")

    def checks_section() -> str:
        if not cfg.check_seconds:
            return "<p class=muted>Reachability and DNS checks are off (GATEWAY_CHECK_SECONDS=0).</p>"
        at, found = checks.stored(store)
        if at is None:
            return "<p class=muted>Reachability and DNS checks have not run yet.</p>"
        bad = sorted(checks.problems(found), key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        passing = [f for f in found if f.severity in ("ok", "info")]
        errors = sum(f.severity == "error" for f in bad)
        state = ("<span class='pill ok'>ok</span>" if not bad else
                 f"<span class='pill {'error' if errors else 'warning'}'>{len(bad)} "
                 f"problem{'s' if len(bad) != 1 else ''}</span>")
        prob_html = (f"<details{' open' if errors or bad else ''}><summary>Problems ({len(bad)})</summary>"
                     f"{findings_table(bad, 'Host')}</details>" if bad else "")
        pass_html = (f"<details><summary>Passing checks ({len(passing)})</summary>"
                     f"{findings_table(passing, 'Host')}</details>" if passing else "")
        return (f"<p>Reachability and DNS {state} · checked <span class=ts>{fmt_time(at)}</span> · "
                f"<code>gatewayctl check</code> runs them now</p>{prob_html}{pass_html}")

    def discovery_section() -> str:
        disc = store.get_meta("discovery")
        if not cfg.traefik_api_url:
            return "<p class=muted>Traefik discovery is off (TRAEFIK_API_URL is not set).</p>"
        if disc is None:
            return "<p class=muted>Waiting for the first poll of the Traefik API.</p>"
        state = ("<span class='pill ok'>ok</span>" if disc["ok"] else
                 f"<span class='pill error'>failing</span> <code>{escape(disc.get('error') or '')}</code>")
        findings = sorted(lint(store.routers(), policies.get(), cfg, store.get_meta("forwardauth_middlewares")),
                          key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        errors = sum(f.severity == "error" for f in findings)
        summary = (f"{len(findings)} lint finding{'s' if len(findings) != 1 else ''}"
                   + (f", <span class=error>{errors} error{'s' if errors != 1 else ''}</span>" if errors else ""))
        return (f"<p>Traefik API {state} · last success <span class=ts>{fmt_time(disc.get('ok_at'))}</span> · "
                f"{disc.get('routers', 0)} routers</p>"
                + (f"<details{' open' if errors else ''}><summary>{summary}</summary>{findings_table(findings)}</details>"
                   if findings else "<p class=muted>No lint findings.</p>"))

    def health_issues() -> list[str]:
        """What is wrong on the Services page right now, if anything."""
        issues = []
        disc = store.get_meta("discovery")
        if cfg.traefik_api_url and disc is not None:
            if not disc["ok"]:
                issues.append("the Traefik API is failing")
            errors = sum(f.severity == "error" for f in lint(
                store.routers(), policies.get(), cfg, store.get_meta("forwardauth_middlewares")))
            if errors:
                issues.append(plural(errors, "lint error"))
        if cfg.check_seconds:
            _, found = checks.stored(store)
            bad = checks.problems(found or [])
            if bad:
                issues.append(plural(len(bad), "reachability or DNS problem"))
        return issues

    def health_banner() -> str:
        """On the people list, a pointer to the Services page while anything there is wrong."""
        issues = health_issues()
        if not issues:
            return ""
        return (f"<div class='card mb attention'><strong>Traefik:</strong> {', '.join(issues)}. "
                "<a href=/services>See Services</a></div>")

    def expires_cell(p: dict) -> str:
        acct, exp, t = p["account"], p["expires"], now()
        if p["expires_kind"] == "link":
            tip = f"Invite link expires {fmt_date(exp)} · Access: {access_policy(acct)}"
        elif p["expires_kind"] == "access":
            tip = f"Access ends {fmt_date(exp)} · {plural(acct['access_days'], 'day')} access"
        else:
            tip = f"Access: {access_policy(acct)}"
        soon = " soon" if exp and exp - t < SOON else ""
        return f"<td class='c-expires{soon}' title='{escape(tip)}'>{left(exp - t) if exp else ''}</td>"

    def person_row(ctx: Ctx, p: dict, known, dup: bool, list_q: str) -> str:
        acct, pid, st = p["account"], p["id"], p["state"]
        href = f"/people/{pid}" + (f"?{urlencode({'back': list_q})}" if list_q else "")
        back = "/" + (f"?{list_q}" if list_q else "") + f"#account-{pid}"
        dup_mark = f" <span class=muted>#{pid}</span>" if dup else ""
        admin_pill = " <span class='pill admin'>admin</span>" if acct["admin"] else ""
        reason = f"<span class=reason> · {escape(st.reason)}</span>" if st.key == "inactive" else ""
        tip = acct["name"] + (f" · {st.reason}" if st.reason else "")
        keys_tip = f"{p['live_keys']} of {acct['max_passkeys']}" + (
            f" (+{len(p['invites'])} open invite{'s' if len(p['invites']) != 1 else ''})"
            if p["invites"] else "")
        return f"""<tr class='person{' inactive' if st.key == 'inactive' else ''}' id=account-{pid} {person_data(ctx, p)}>
<td class=c-name title='{escape(tip)}'><a href='{escape(href)}'>{escape(acct['name'])}</a>{dup_mark}{admin_pill}{reason}</td>
<td class=c-scopes>{scopes_html(acct['scopes'], known)}</td>
<td class=c-keys title='{escape(keys_tip)}'>{p['live_keys']}</td>
<td class=c-login title='{fmt_date(p['last_login'])}'>{stale_badge(p['stale_ref'])}{ago(p['last_login'])}</td>
<td class=c-sessions>{p['sessions']}</td>
{expires_cell(p)}
<td class=c-actions>{person_menu(ctx, p, back)}</td></tr>"""

    def new_invite_form(ctx: Ctx, fields: dict | None) -> str:
        f = fields or {}

        def val(k: str, default: str = "") -> str:
            return escape(str(f.get(k, default)))

        days = str(f.get("access_days", "")).strip()
        preview_text = f"Access ends {plural(float(days), 'day')} after first approval" \
            if days.replace(".", "", 1).isdigit() and float(days) > 0 else "No expiry"
        return form(ctx, "/accounts", f"""<div class='grid newgrid'>
  <div><label for=ni-name>Name</label><input id=ni-name name=name required placeholder="Alice" value='{val('name')}'></div>
  <fieldset class='field span2'><legend>Scopes</legend>{scope_chips('ni', str(f.get('scopes', '')))}</fieldset>
  <div><label for=ni-max>Passkey limit</label><input id=ni-max name=max_passkeys type=number min=1
    value='{val('max_passkeys', str(cfg.default_max_passkeys))}'></div>
  <div><label for=ni-link>Link valid (hours)</label><input id=ni-link name=link_hours type=number min=0.1
    step=any value='{val('link_hours', '24')}'></div>
  <div><label for=ni-days>Access after approval (days)</label><input id=ni-days name=access_days
    type=number min=0.01 step=any placeholder="blank = no expiry" value='{val('access_days')}'>
    <p class=preview data-preview-for=ni-days aria-live=polite>{escape(preview_text)}</p></div>
</div>
<label class=check><input type=checkbox name=admin value=1{' checked' if f.get('admin') else ''}> Admin
  <span class=muted>may open this panel (scopes, even <code>*</code>, do not grant it)</span></label>
<p class=muted>The link enrolls one passkey; once signed in, the person can add more up to the limit
from their own page.</p><button class='primary auto'>Create invite</button>""",
                    back="/", cls="", stepup="star")

    def dashboard(ctx: Ctx, qp, fields: dict | None = None) -> tuple[str, str]:
        key, direction, q = list_state(qp)
        list_q = list_query(key, direction, q)
        people = load_people()
        known = set(policies.get().scope_names)

        def th(k: str, label: str, cls: str) -> str:
            first = "desc" if k in DESC_FIRST else "asc"
            nxt = ("desc" if direction == "asc" else "asc") if k == key else first
            arrow = (" ▲" if direction == "asc" else " ▼") if k == key else ""
            sort = f" aria-sort={'ascending' if direction == 'asc' else 'descending'}" if k == key else ""
            href = "/?" + list_query(k, nxt, q) if list_query(k, nxt, q) else "/"
            return f"<th class={cls}{sort}><a href='{escape(href)}' data-sort>{label}{arrow}</a></th>"

        # Names are unique now, but older databases may hold duplicates: tell them apart.
        seen: dict[str, int] = {}
        for p in people:
            seen[p["name"].casefold()] = seen.get(p["name"].casefold(), 0) + 1
        by_section: dict[str, list] = {s: [] for s in SECTIONS}
        for p in people:
            by_section[p["state"].key].append(p)
        bodies = []
        for sec in SECTIONS:
            rows = sort_people(by_section[sec], key, direction)
            if not rows:
                continue
            label = f"{SECTION_LABEL[sec]} <span class=count>· {len(rows)}</span>"
            if sec == "inactive":
                label = (f"<button type=button class=sec-toggle aria-expanded=true "
                         f"aria-controls=sec-{sec}>{label}</button>")
            body = "".join(person_row(ctx, p, known, seen[p["name"].casefold()] > 1, list_q)
                           for p in rows)
            bodies.append(f"<tbody class=sec id=sec-{sec} data-section={sec}>"
                          f"<tr class=sec-head><th colspan=7 scope=rowgroup>{label}</th></tr>{body}</tbody>")

        pending = [(p, c) for p in people for c in p["creds"] if c["status"] == "pending"]
        waiting = ""
        if pending:
            items = "".join(f"""<tr><td><a href='/people/{p['id']}'>{escape(p['name'])}</a></td>
<td>{escape(c['label'] or '—')}</td><td><span class=pcode>{escape(c['pairing_code'])}</span></td>
<td class=acts><div class=row>{button(ctx, f"/credentials/{c['credential_id'].hex()}/approve", "Approve", back="/",
                      stepup=privileged(p['account']))}
{button(ctx, f"/credentials/{c['credential_id'].hex()}/reject", "Reject", back="/", danger=True,
        stepup=True)}</div></td></tr>""" for p, c in pending)
            waiting = (f"<section class='panel mb attention'><div class=panel-head>"
                       f"<strong>Waiting for approval</strong><span class='pill pending'>{len(pending)} pending</span></div>"
                       f"<table>{items}</table></section>")

        table = (f"""<div class=listbar id=filterbar hidden><input type=search id=filter
  placeholder='Filter by name or scope' aria-label='Filter by name or scope' value='{escape(q)}'
  autocomplete=off aria-keyshortcuts=/></div>
<div class='card flush'><table class=people><colgroup><col class=c-name><col class=c-scopes><col class=c-keys>
<col class=c-login><col class=c-sessions><col class=c-expires><col class=c-actions></colgroup>
<thead><tr>{th('name', 'Name', 'c-name')}{th('scopes', 'Scopes', 'c-scopes')}{th('passkeys', 'Passkeys', 'c-keys')}
{th('login', 'Last login', 'c-login')}{th('sessions', 'Sessions', 'c-sessions')}{th('expires', 'Expires', 'c-expires')}
<th class=c-actions><span class=sr>Actions</span></th></tr></thead>
{''.join(bodies)}</table><p id=nomatch class=muted hidden>No matches.</p></div>"""
                 if people else "<p class=muted>No people yet.</p>")
        revoke_all = button(ctx, "/sessions/revoke", "Revoke every session", back="/",
                            danger=True, stepup=True, confirm="Sign every device out, including this one?")
        head = ("<div class=tab-head><h1>People</h1>"
                "<p class='muted intro'>Everyone who can sign in, the scopes each one holds, "
                "and invites not yet used.</p></div>")
        return head, f"""{health_banner()}{waiting}
<details class='card mb newinvite'{' open' if fields else ''}><summary>New invite</summary>{new_invite_form(ctx, fields)}</details>
{table}
{edit_dialog(ctx, '/')}
<details class='card dangerzone'><summary>Danger zone</summary><div class='row between'><p>Sign every person out on every device,
including this browser. Passkeys stay valid; everyone signs in again.</p>{revoke_all}</div></details>"""

    def person_page(ctx: Ctx, qp, pid: int) -> tuple[str, str] | None:
        found = load_people(pid)
        if not found:
            return None
        p = found[0]
        acct, st, a, t = p["account"], p["state"], p["allowed"], now()
        bq = back_query(str(qp.get("back") or ""))
        here = f"/people/{pid}" + (f"?{urlencode({'back': bq})}" if bq else "")
        known = set(policies.get().scope_names)
        star = privileged(acct)
        name = escape(acct["name"])
        admin_pill = " <span class='pill admin'>admin</span>" if acct["admin"] else ""
        word = f"inactive · {st.reason}" if st.key == "inactive" else st.word
        tab_crumb = f"<div class='tab-head tab-crumb'><p class=backlink><a href='/{escape('?' + bq) if bq else ''}'>← People</a></p></div>"
        head = f"""<div class=person-head {person_data(ctx, p, here)}><h1>{name}</h1>{admin_pill}
<span class='state s-{st.key}'>{escape(word)}</span><span class=spacer></span>{person_menu(ctx, p, here)}</div>"""

        summary = f"""<dl class=summary>
<dt>Scopes</dt><dd>{scopes_html(acct['scopes'], known)}</dd>
<dt>Access</dt><dd>{escape(access_policy(acct, t))}</dd>
<dt>Passkeys</dt><dd>{p['live_keys']} of {acct['max_passkeys']}{
            f" <span class=muted>(+{len(p['invites'])} open invite{'s' if len(p['invites']) != 1 else ''})</span>"
            if p['invites'] else ''}</dd>
<dt>Created</dt><dd>{fmt_day(acct['created_at'])}</dd>
<dt>Last login</dt><dd title='{fmt_date(p['last_login'])}'>{ago(p['last_login'])}</dd></dl>"""

        blocked = blocked_reason(acct, t)
        rows = []
        for c in p["creds"]:
            cid = f"/credentials/{c['credential_id'].hex()}"
            label = c["label"] or "passkey"
            if c["status"] == "pending":
                status = (f"<span class=s-pending>pending</span> "
                          f"<span class=pcode>{escape(c['pairing_code'])}</span>")
                acts = (button(ctx, f"{cid}/approve", "Approve", back=here, stepup=star)
                        + button(ctx, f"{cid}/reject", "Reject", back=here, danger=True, stepup=True,
                                 confirm=f"Reject the passkey {label}?"))
            elif c["status"] == "approved":
                status = (f"<span class=s-blocked title='{escape(blocked)}'>blocked</span>" if blocked
                          else "<span class=s-active>active</span>")
                acts = (button(ctx, f"{cid}/sessions/revoke", "Sign out this device", back=here,
                               stepup=True, confirm=f"Sign out every session of {label}?",
                               disabled="" if c["sessions"] else "No sessions")
                        + button(ctx, f"{cid}/revoke", "Revoke passkey", back=here, danger=True,
                                 stepup=True, confirm=f"Revoke {label}? It cannot be re-enabled."))
            else:
                status = "<span class=s-revoked>revoked</span>"
                acts = button(ctx, f"{cid}/delete", "Delete", back=here, danger=True, stepup=True,
                              confirm=f"Delete the revoked passkey record {label}?")
            rows.append(f"""<tr><td>{escape(c['label'] or '—')}</td>
<td>{'synced' if c['backed_up'] else 'device-bound'}</td><td>{status}</td>
<td title='{fmt_date(c['last_used_at'])}'>{stale_badge(c['last_used_at'] or c['approved_at']) if c['status'] == 'approved' else ''}{ago(c['last_used_at'])}</td>
<td class=num>{c['sessions']}</td><td class=acts><div class=row>{acts}</div></td></tr>""")
        passkeys = (f"""<section class='panel mb'><div class=panel-head><h2>Passkeys</h2></div>
<div class='table-scroll'><table class=devices>
<thead><tr><th>Name</th><th>Type</th><th>Status</th><th>Last login</th><th class=num>Sessions</th>
<th class=acts>Actions</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>""" if rows else "")

        invite_rows = "".join(f"""<tr><td>{escape(i['created_by'])}</td>
<td title='{fmt_date(i['expires_at'])}' class='{'soon' if i['expires_at'] - t < SOON else ''}'>in {left(i['expires_at'] - t)}</td>
<td class=acts>{button(ctx, f"/invites/{i['id']}/cancel", "Cancel invite", back=here,
                       confirm="Cancel this invite link? It stops working at once.")}</td></tr>"""
                              for i in p["invites"])
        invites = (f"""<section class='panel mb'><div class=panel-head><h2>Open invites</h2></div>
<div class='table-scroll'><table class=devices>
<thead><tr><th>Created by</th><th>Expires</th><th class=acts>Actions</th></tr></thead><tbody>{invite_rows}</tbody></table></div></section>"""
                   if invite_rows else "")
        empty = ""
        if not p["live_keys"] and not p["invites"]:
            new = (button(ctx, f"/accounts/{pid}/invite", "New invite link", back=here, stepup=star,
                          disabled=a.invite_blocked) if a.invite else "")
            empty = f"<div class='card mb'><div class='row empty'><p class=instr>No passkeys and no open invite.</p>{new}</div></div>"

        entries = store.audit_log(person=pid, limit=20)
        arows = "".join(f"""<tr><td class=ts title='{fmt_date(e['at'])}'>{fmt_time(e['at'])}</td><td>{format_actor(e['actor'])}</td>
<td><code>{escape(e['action'])}</code></td><td>{format_diff(e['before'], e['after'])}</td></tr>"""
                        for e in entries)
        activity = (f"""<section class=panel><div class=panel-head><h2>Activity</h2><a class=head-link href='/audit?person={pid}'>Full audit log for {name}</a></div>
<div class='table-scroll'>{f"<table><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Change</th></tr></thead><tbody>{arows}</tbody></table>" if arows
                                 else "<p class=muted>No entries.</p>"}</div></section>""")
        return tab_crumb, (f"<div class=person-page>{head}<section class='panel mb'><div class=panel-head><h2>Account details</h2></div><div class=panel-body>{summary}</div></section>{passkeys}{invites}"
                           f"{empty}{activity}</div>{edit_dialog(ctx, here)}")

    # Services: one row per host, in sections by what it takes to get in. Problems first.
    HOST_SECTIONS = (  # key, heading, short form for the summary line, collapsed
        ("locked", "Locked: nobody can sign in", "locked", False),
        ("unscoped", "Unscoped: only all-access (*) people", "unscoped", False),
        ("protected", "Protected", "protected", False),
        ("public", "Public", "public", False),
        ("open", "Not behind the gateway", "not gated", True),
        ("gateway", "The gateway's own hosts", "gateway", True),
        ("unparsed", "Rules the gateway cannot read", "unreadable", False),
    )

    def scope_holders() -> list[set[str]]:
        """The scopes of each account that is not revoked."""
        return [set(a["scopes"].split()) for a in store.q("SELECT scopes FROM accounts WHERE revoked=0")]

    def host_status(h: dict, gated: bool, policy) -> str:
        if service_is_gateway_host([h], cfg):
            return "gateway"
        if not gated:
            return "open"
        if h["kind"] != "regex" and policy.is_public(h["value"]):
            return "public"
        found = (policy.scopes_for_regex(h["value"]) if h["kind"] == "regex"
                 else policy.scopes_for(h["value"]))
        if found:
            return "protected"
        if h["kind"] == "regex" or (cfg.in_zone(h["value"]) and not cfg.host_only):
            return "unscoped"
        return "locked"

    def router_cell(r, gated_host: bool) -> str:
        eps = ", ".join(json.loads(r["entrypoints"]))
        tip = (f"{r['rule']}\nentrypoints: {eps}\nfirst seen {fmt_time(r['first_seen'])}, "
               f"last seen {fmt_time(r['last_seen'])}")
        pills = ""
        if gated_host and not r["gated"]:
            pills += " <span class='pill ungated' title='Reaches the backend without the gateway'>ungated</span>"
        if r["stale"]:
            pills += " <span class='pill stale'>stale</span>"
        if r["name"].startswith(routes.PREFIX):
            pills += " <a class=muted href=/routes>on Routes</a>"
        return (f"<div title='{escape(tip)}'><code>{escape(r['name'])}</code> "
                f"<span class=muted>{escape(eps)}</span>{pills}</div>")

    def services(ctx: Ctx, qp, fields: dict | None = None) -> tuple[str, str]:
        show_stale = qp.get("stale") == "1"
        policy = policies.get()
        held = scope_holders()
        star = sum("*" in sc for sc in held)
        by_host: dict[tuple[str, str], list] = {}
        unparsed = []
        for r in store.q("SELECT * FROM services" + ("" if show_stale else " WHERE stale=0")
                         + " ORDER BY name"):
            if r["hosts"] is None:
                unparsed.append(r)
                continue
            for h in json.loads(r["hosts"]):
                by_host.setdefault((h["kind"], h["value"]), []).append(r)

        rows: dict[str, list[str]] = {key: [] for key, *_ in HOST_SECTIONS}
        for (kind, value), routers in sorted(by_host.items(), key=lambda kv: kv[0][1]):
            h = {"kind": kind, "value": value}
            gated = any(r["gated"] for r in routers)
            status = host_status(h, gated, policy)
            q = quote(value, safe="")
            give = f"<a class='btn small' href='/scopes?pattern={q}#add'>Give it a scope</a>"
            make_public = f"<a class='btn small' href='/public?pattern={q}#add'>Make public</a>"
            actions = ""
            if status == "protected":
                found = sorted(policy.scopes_for_regex(value) if kind == "regex"
                               else policy.scopes_for(value))
                people = sum(bool("*" in sc or sc & set(found)) for sc in held)
                detail = (", ".join(f"<a href='/?q={quote(sc)}'>{escape(sc)}</a>" for sc in found)
                          + f" <span class=muted>· {people} {'person' if people == 1 else 'people'}"
                          + (f" incl. {star} all-access" if star else "") + "</span>")
                actions = f"<a class='btn small' href='/scopes?pattern={q}#add'>Add a scope</a>"
            elif status == "public":
                detail = "Anyone, without signing in"
                actions = "<a class='btn small' href='/public'>Manage</a>"
            elif status == "unscoped":
                detail = ("No scope pattern matches it"
                          + (" (a regex rule: give a scope the same regex)" if kind == "regex" else ""))
                actions = "" if kind == "regex" else give + " " + make_public
            elif status == "locked":
                detail = ("<span class=error>Outside the zone with no scope</span>" if not cfg.in_zone(value)
                          else "<span class=error>No scope pattern matches it</span>")
                actions = give + " " + make_public
            elif status == "open":
                detail = "<span class=muted>Traefik sends it straight to the backend</span>"
            else:
                detail = "<span class=muted>Sign-in and admin</span>"
            if status in ("protected", "unscoped", "locked"):
                paths = policy.public_paths_for(value) if kind != "regex" else []
                if paths:
                    detail += (f" · <span class=public>{', '.join(escape(p) for p in paths)} public</span>")
            if gated and not all(r["gated"] for r in routers):
                detail += " · <span class=error>also reachable through an ungated router</span>"
            stale = " <span class='pill stale'>stale</span>" if all(r["stale"] for r in routers) else ""
            rows[status].append(
                f"<tr><td><code>{escape(value)}</code>{stale}</td><td>{detail}</td>"
                f"<td>{''.join(router_cell(r, gated) for r in routers)}</td>"
                f"<td class=acts>{actions}</td></tr>")
        for r in unparsed:
            rows["unparsed"].append(
                f"<tr><td><code>{escape(r['rule'])}</code></td>"
                f"<td class=muted>Treated as unscoped: check it yourself</td>"
                f"<td>{router_cell(r, bool(r['gated']))}</td><td></td></tr>")

        bodies, summary = [], []
        for key, label, short, collapsed in HOST_SECTIONS:
            if not rows[key]:
                continue
            n = len(rows[key])
            summary.append(f"<span class='hs-{key}'>{n} {short}</span>")
            head = f"{escape(label)} <span class=count>· {n}</span>"
            if collapsed:
                head = (f"<button type=button class=sec-toggle aria-expanded=false "
                        f"aria-controls=hs-{key}>{head}</button>")
            bodies.append(f"<tbody class='sec{' collapsed' if collapsed else ''}' id=hs-{key}>"
                          f"<tr class=sec-head><th colspan=4 scope=rowgroup>{head}</th></tr>"
                          f"{''.join(rows[key])}</tbody>")
        toggle = ("<a class='btn small' href='/services'>Hide stale</a>" if show_stale
                  else "<a class='btn small' href='/services?stale=1'>Show stale</a>")
        table = (f"""<div class=status-strip><span class=status-total>{len(by_host) + len(unparsed)} hosts</span>{''.join(summary)}</div>
<div class='card flush scroll'><table class=hosts><thead><tr><th>Host</th><th>Who gets in</th>
<th>Traefik routers</th><th class=acts><span class=sr>Actions</span></th></tr></thead>
{''.join(bodies)}</table></div>""" if bodies else
                 "<div class=card><p class=muted>Nothing discovered.</p></div>")
        head = f"""<div class=tab-head><h1>Services</h1><p class='muted intro'>Every host the Traefik API reports a router for, and who can reach it.
Hosts Traefik does not route are not listed. Hover a router for its rule.</p><div class=tab-acts>{toggle}</div></div>"""
        return head, f"""{table}
<div class='card flush mt diag-panel'><div class=diag-block>{discovery_section()}</div><div class=diag-block>{checks_section()}</div></div>"""

    def pattern_form(ctx: Ctx, back: str, action: str, fields: dict, with_scope: bool,
                     matches: str = "", cls: str = "card") -> str:
        scope_input = (f"<div><label>Scope</label><input name=scope required "
                       f"value='{escape(fields.get('scope', ''))}' placeholder=grafana></div>"
                       if with_scope else "")
        inner = f"""<div class=grid>{scope_input}
  <div><label>Pattern</label><input name=pattern required value='{escape(fields.get('pattern', ''))}'
    placeholder='app.example.com'></div></div>
<div class='row mt'><button name=op value=preview>Preview matches</button><button name=op value=save>Save</button></div>
{matches}"""
        return form(ctx, action, inner, back=back, cls=cls, stepup="save")

    def prefill(qp) -> dict:
        """A pattern or scope handed over in the query string, e.g. from the Services page."""
        return {k: qp[k] for k in ("pattern", "scope") if qp and qp.get(k)}

    PATTERN_HELP = """<details class=help><summary>Pattern syntax</summary><p class=muted>
<code>app.example.com</code> exact · <code>*.media.example.com</code> exactly one label ·
<code>**.media.example.com</code> one or more labels · <code>^regex$</code> anchored regex
(whole host, case-insensitive).</p></details>"""

    def scopes(ctx: Ctx, qp, fields: dict | None = None, matches: str = "") -> tuple[str, str]:
        zone_note = ("The session cookie stays on the sign-in host, so a gated host that "
                     "matches no pattern is closed to everyone, <code>*</code> included."
                     if cfg.host_only else
                     "A gated host that matches no pattern is unscoped: only <code>*</code> reaches it.")
        outside_note = (f"Every protected host signs in through <code>{escape(cfg.auth_host)}</code>"
                        if cfg.host_only else
                        f"A host outside <code>{escape(cfg.cookie_domain)}</code> signs in through "
                        f"<code>{escape(cfg.auth_host)}</code>")
        empty = ("nobody can sign in to any host." if cfg.host_only
                 else "every gated host is unscoped (only <code>*</code> reaches it).")
        held = scope_holders()
        routers = store.routers()

        def people_link(scope: str, n: int) -> str:
            return (f"<a href='/?q={quote(scope)}'>{n} {'person' if n == 1 else 'people'}</a>"
                    if n else "<span class=muted>nobody yet</span>")

        def hosts_now(pattern: str) -> str:
            try:
                found = sorted({h for h, _ in preview(compile_pattern(pattern), routers)})
            except ValueError:
                found = []
            return (" ".join(f"<code>{escape(h)}</code>" for h in found)
                    or "<span class=muted>no discovered host</span>")

        by_scope: dict[str, list] = {}
        for r in store.scope_patterns():
            by_scope.setdefault(r["scope"], []).append(r)
        star = sum("*" in sc for sc in held)
        star_reach = ("every gated host with a scope" if cfg.host_only
                      else "every gated host in the zone, and hosts outside it that have a scope")
        bodies = [f"""<tbody class=sec><tr class=sec-head><th colspan=4 scope=rowgroup>
<div class='row between'><span><code>*</code> all-access · {people_link('*', star)}</span></div></th></tr>
<tr><td colspan=4 class=muted>Built in, needs no patterns: reaches {star_reach}.</td></tr></tbody>"""]
        for scope, pats in by_scope.items():
            n = sum(scope in sc for sc in held)
            add = (f"<a class='btn small' href='/scopes?scope={quote(scope)}#add'>Add a pattern</a>")
            rows = "".join(f"""<tr><td><code>{escape(r['pattern'])}</code></td><td>{r['kind']}</td>
<td>{hosts_now(r['pattern'])}</td><td class=acts>{form(ctx, '/scopes/remove',
    f"<input type=hidden name=scope value='{escape(r['scope'])}'>"
    f"<input type=hidden name=pattern value='{escape(r['pattern'])}'>"
    "<button class='small danger'>Remove</button>", back='/scopes', stepup='1')}</td></tr>"""
                           for r in pats)
            bodies.append(f"""<tbody class=sec id='scope-{escape(scope)}'><tr class=sec-head>
<th colspan=4 scope=rowgroup><div class='row between'><span>{escape(scope)} · {people_link(scope, n)}</span>
{add}</div></th></tr>{rows}</tbody>""")
        rows = "".join(bodies)
        head = """<div class=tab-head><h1>Scopes</h1><p class='muted intro'>A scope is a named set of host patterns. A protected host lets in anyone
holding a scope that matches it; give people scopes on the People page.</p><div class=tab-acts><a class='btn small' href='#add'>New scope</a></div></div>"""
        return head, f"""<section class='panel mb'><div class=panel-head><h2>Scope patterns</h2></div>
<div class=panel-note><details class=help><summary>Hosts no pattern matches, and hosts outside the zone</summary>
<p class=muted>{zone_note} <code>*</code> itself is built in and needs no patterns. {outside_note},
and only once a pattern here matches it. A pattern also lets the auth host send signed-in people
on to every host it matches, so keep patterns for outside hosts narrow (a regex such as
<code>^.*$</code> would match any site).</p></details></div>
<div class=table-scroll><table class=scopes><thead><tr><th>Pattern</th><th>Kind</th>
<th>Matches now</th><th class=acts><span class=sr>Actions</span></th></tr></thead>
{rows}</table>{"" if by_scope else f"<p class=muted>No scope patterns yet: {empty}</p>"}</div></section>
<section class=panel id=add><div class=panel-head><h2>Add a scope or pattern</h2></div>
<div class=panel-body><p class=muted>A new scope name creates the scope; an existing one adds the pattern to it.</p>
{PATTERN_HELP}{pattern_form(ctx, '/scopes', '/scopes', fields or prefill(qp), True, matches, cls='')}</div></section>"""

    def public_list(ctx: Ctx, qp, fields: dict | None = None, matches: str = "") -> tuple[str, str]:
        rows = "".join(f"""<tr><td><code>{escape(r['pattern'])}</code></td><td>{public_kind(r['pattern'], r['kind'])}</td>
<td class=acts>{form(ctx, '/public/remove', f"<input type=hidden name=pattern value='{escape(r['pattern'])}'>"
          "<button class='small danger'>Remove</button>", back='/public', stepup='1')}</td></tr>"""
                       for r in store.public_patterns())
        head = """<div class=tab-head><h1>Public access</h1><p class='muted intro'>Hosts and paths anyone can reach without signing in. They still pass
through the gateway, which strips its cookies and spoofed identity headers before the backend.</p><div class=tab-acts><a class='btn small' href='#add'>Make a host public</a></div></div>"""
        return head, f"""<section class='panel mb'><div class=panel-head><h2>Public hosts &amp; paths</h2></div>
<div class=table-scroll><table class=public-rules><thead><tr><th>Pattern</th><th>Kind</th><th class=acts><span class=sr>Actions</span></th></tr></thead>
<tbody>{rows or "<tr><td colspan=3 class=muted>Nothing is public.</td></tr>"}</tbody></table></div></section>
<section class=panel id=add><div class=panel-head><h2>Add a public host or path</h2></div>
<div class=panel-body><p class=muted>A path on an exact or wildcard host leaves only that path open:
<code>app.example.com/healthz</code> (exact), <code>app.example.com/api/*</code> (under
<code>/api/</code>) or <code>n8n.example.com/webhook*</code> (prefix).</p>
{PATTERN_HELP}{pattern_form(ctx, '/public', '/public', fields or prefill(qp), False, matches, cls='')}</div></section>"""

    def audit_page(ctx: Ctx, qp, fields: dict | None = None) -> tuple[str, str]:
        hours = qp.get("hours", "")
        since = now() - int(float(hours) * 3600) if hours.replace(".", "", 1).isdigit() else None
        person = int(qp["person"]) if str(qp.get("person", "")).isdigit() else None
        arows = []
        for a in store.audit_log(since=since, actor=qp.get("actor", ""),
                                 action=qp.get("action", ""), person=person):
            raw_json = ""
            if a["before"] or a["after"]:
                raw_json = f"{a['before'] or ''}{' → ' if a['before'] and a['after'] else ''}{a['after'] or ''}"
            meta_rows = "".join([
                f"<dt>IP</dt><dd>{escape(a['ip'] or '—')}</dd>",
                f"<dt>Agent</dt><dd>{escape(a['user_agent'] or '—')}</dd>",
                f"<dt>Raw</dt><dd><pre class=diff>{escape(raw_json or '—')}</pre></dd>",
            ])
            client = (f"<span class=ua-short>{escape(short_ua(a['user_agent'] or ''))}</span>"
                      f"<details class=audit-more><summary>Details</summary><dl class=audit-meta>{meta_rows}</dl></details>")
            arows.append(f"""<tr><td class=ts>{fmt_time(a['at'])}</td><td>{format_actor(a['actor'])}</td>
<td><code>{escape(a['action'])}</code></td><td>{escape(a['target'] or '—')}</td>
<td>{format_diff(a['before'], a['after'])}</td><td>{client}</td></tr>""")
        rows = "".join(arows)
        scope_note = ""
        if person is not None:
            acct = store.account(person)
            who = (f"<a href='/people/{person}'>{escape(acct['name'])}</a>" if acct
                   else f"deleted person #{person}")
            scope_note = (f"<p class=muted>Entries about {who} · <a href='/audit'>all entries</a></p>"
                          f"<input type=hidden name=person value={person}>")
        head = """<div class=tab-head><h1>Audit log</h1><p class='muted intro'>Every change made here, on the LAN admin or with <code>gatewayctl</code>.</p></div>"""
        return head, f"""<form method=get action=/audit class=filters>{scope_note}
  <div><label>Actor contains</label><input name=actor value='{escape(qp.get('actor', ''))}'></div>
  <div><label>Action contains</label><input name=action value='{escape(qp.get('action', ''))}'></div>
  <div><label>Last N hours</label><input name=hours value='{escape(hours)}'></div>
  <button>Filter</button></form>
<div class='card flush scroll'><table class=audit><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Change</th>
<th>Client</th></tr></thead><tbody>{rows or "<tr><td colspan=6 class=muted>No entries.</td></tr>"}</tbody></table></div>"""

    def who_gets_in(host: str, policy, held) -> tuple[str, str]:
        """(who reaches a routed host, the action that changes it) for the Routes page."""
        q = quote(host, safe="")
        give = f"<a class='btn small' href='/scopes?pattern={q}#add'>Give it a scope</a>"
        status = host_status({"kind": "exact", "value": host}, True, policy)
        if status == "protected":
            found = sorted(policy.scopes_for(host))
            people = sum(bool("*" in sc or sc & set(found)) for sc in held)
            return (", ".join(f"<a href='/?q={quote(sc)}'>{escape(sc)}</a>" for sc in found)
                    + f" <span class=muted>· {people} {'person' if people == 1 else 'people'}</span>", "")
        if status == "public":
            return "Anyone, without signing in", ""
        if status == "unscoped":
            return "All-access (<code>*</code>) only", give
        return "<span class=error>Nobody yet</span>", give

    def routes_page(ctx: Ctx, qp, fields: dict | None = None) -> tuple[str, str]:
        head = """<div class=tab-head><h1>Routes</h1><p class='muted intro'>Send a host to a backend without
touching the Docker host: Traefik picks up a new route within seconds. Every route passes the gateway,
so nobody but all-access people get in until its host has a scope.</p></div>"""
        if not cfg.traefik_dynamic_dir:
            return head, ("<div class=card><p class=muted>Routes need Traefik's file provider "
                          "(TRAEFIK_DYNAMIC_DIR), which this gateway does not write to.</p></div>")
        policy, held = policies.get(), scope_holders()
        live = {r.name.split("@")[0]: r for r in store.routers()}
        rows = []
        for r in store.routes():
            who, act = who_gets_in(r["host"], policy, held)
            found = live.get(routes.router_name(r))
            traefik = ("" if not cfg.traefik_api_url else
                       "<span class=muted>waiting for Traefik</span>" if found is None else
                       f"<span class='pill {'ok' if found.status == 'enabled' else 'error'}'>"
                       f"{escape(found.status)}</span>")
            insecure = " <span class=muted>· certificate not checked</span>" if r["insecure"] else ""
            remove = form(ctx, "/routes/remove",
                          f"<input type=hidden name=host value='{escape(r['host'])}'>"
                          "<button class='small danger'>Remove</button>", back="/routes", stepup="1",
                          confirm=f"Remove the route for {r['host']}? Traefik stops serving it.")
            link = f"https://{r['host']}/"
            rows.append(f"""<tr><td><a href='{escape(link)}' rel=noreferrer><code>{escape(r['host'])}</code></a></td>
<td><code>{escape(r['target'])}</code>{insecure}</td><td>{who}</td><td>{traefik}</td>
<td class=acts>{act} {remove}</td></tr>""")
        if not cfg.routes_enabled:
            note = ("<div class='card mb attention'><strong>Routes are off.</strong> Set "
                    "<code>GATEWAY_ROUTE_TARGETS</code> on the gateway to the networks and names "
                    "routes may point to, e.g. <code>containers host.docker.internal</code>, then "
                    "<code>docker compose up -d</code>. Until then Traefik serves none of the routes "
                    "below. See <code>docs/admin.md</code>.</div>")
            add = ""
        else:
            note = ""
            f = fields or {}
            allowed = " ".join(f"<code>{escape(a)}</code>" for a in cfg.route_targets)
            add = form(ctx, "/routes", f"""<div class=grid>
  <div><label for=route-host>Host</label><input id=route-host name=host required
    value='{escape(f.get('host', ''))}' placeholder='app.{escape(cfg.service_domain)}'></div>
  <div><label for=route-target>Backend URL</label><input id=route-target name=target required
    value='{escape(f.get('target', ''))}' placeholder='http://app:8080'></div></div>
<label class='check mt'><input type=checkbox name=insecure value=1{' checked' if f.get('insecure') else ''}>
  <span>The backend is https with a self-signed certificate (Traefik will not check it)</span></label>
<div class='row mt'><button class=primary>Add route</button></div>""", back="/routes", cls="", stepup="1")
            add = f"""<section class=panel id=add><div class=panel-head><h2>Add a route</h2></div>
<div class=panel-body><p class=muted>Allowed backends (<code>GATEWAY_ROUTE_TARGETS</code>): {allowed}.
<code>containers</code> means a container name on Traefik's network, e.g. <code>http://grafana:3000</code>;
a port published on the Docker host is <code>http://host.docker.internal:PORT</code> when that name is allowed.
The host needs DNS pointing here{'' if cfg.cert_wildcard else ', and Traefik requests a certificate for it'}.</p>
{add}</div></section>"""
        table = (f"""<section class='panel mb'><div class=panel-head><h2>Routes</h2></div>
<div class=table-scroll><table class=routes><thead><tr><th>Host</th><th>Backend</th><th>Who gets in</th>
<th>Traefik</th><th class=acts><span class=sr>Actions</span></th></tr></thead>
<tbody>{''.join(rows) or "<tr><td colspan=5 class=muted>No routes yet.</td></tr>"}</tbody></table></div></section>""")
        return head, note + table + add

    RENDER = {"/": dashboard, "/services": services, "/routes": routes_page, "/scopes": scopes,
              "/public": public_list, "/audit": audit_page}

    def render(ctx: Ctx, path: str, qp, fields: dict | None = None, shown: str = "",
               status: int = 200) -> HTMLResponse:
        """A full admin page: one of PAGES, or a person page (the people list if that
        person no longer exists)."""
        m = PERSON_RE.match(path)
        if m:
            res = person_page(ctx, qp, int(m.group(1)))
            if res is not None:
                return chrome(ctx, "/", res[1], shown, status, head=res[0])
            path, qp = "/", {}
        head, body = RENDER[path](ctx, qp, fields)
        return chrome(ctx, path, body, shown, status, head=head)

    def view(path: str):
        async def handler(request: Request) -> Response:
            if not host_ok(request):
                return deny(404, "Not found")
            ctx = resolve(request)
            if isinstance(ctx, Response):
                return ctx
            return render(ctx, path, request.query_params)
        return handler

    async def person_view(request: Request) -> Response:
        if not host_ok(request):
            return deny(404, "Not found")
        ctx = resolve(request)
        if isinstance(ctx, Response):
            return ctx
        res = person_page(ctx, request.query_params, request.path_params["id"])
        if res is None:
            return chrome(ctx, "/", "<h1>Not found</h1><p>No such person.</p>", status=404,
                          head="<div class='tab-head tab-crumb'><p class=backlink><a href='/'>← People</a></p></div>")
        return chrome(ctx, "/", res[1], head=res[0])

    # ---- actions -------------------------------------------------------

    def action(fn, *, stepup=False):
        """POST handler: host, Origin, rate limit, admin session, CSRF, step-up.

        `fn` returns a Flash (kept for the page the browser is redirected to),
        Shown (rendered at once), a Response, or None (plain redirect)."""
        async def handler(request: Request) -> Response:
            if not host_ok(request):
                return deny(404, "Not found")
            if not origin_ok(request):
                return deny(403, "Cross-origin request refused")
            if not limiter.allow(ip(request)):
                return deny(429, "Too many admin requests. Wait a minute.")
            ctx = resolve(request)
            if isinstance(ctx, Response):
                return ctx
            form_data = await request.form()
            if not hmac.compare_digest(str(form_data.get("csrf", "")), ctx.csrf):
                return deny(403, "Invalid CSRF token")
            back = safe_back(str(form_data.get("back", "/")))
            parts = urlsplit(back)
            page_qp = dict(parse_qsl(parts.query, keep_blank_values=True))

            def refused(text: str, status: int) -> Response:
                kept = None
                if FORM_PAGES.get(request.url.path) == parts.path:
                    kept = {k: str(v) for k, v in form_data.items()
                            if k not in ("csrf", "back", "op", "scope", "scopes_other")}
                    if request.url.path == "/accounts":
                        kept["scopes"] = scopes_from(form_data)
                return render(ctx, parts.path, page_qp, kept, flash(text, error=True), status)

            need = stepup(request.path_params, form_data) if callable(stepup) else stepup
            if need and not ctx.fresh:
                return refused("This action needs a fresh passkey confirmation. Submit it again and "
                               "confirm when your browser asks.", 403)
            try:
                result = fn(ctx, request.path_params, form_data, request)
            except (ValueError, TypeError) as e:
                return refused(str(e), 400)
            if isinstance(result, Response):
                return result
            if isinstance(result, Shown):
                return render(ctx, parts.path, page_qp, shown=result.html)
            if isinstance(result, Flash):
                store.set_flash(ctx.token, {"text": result.text, "warn": result.warn,
                                            "account": result.account})
                return RedirectResponse(result.to or back, 303, headers=headers)
            return RedirectResponse(back, 303, headers=headers)
        return handler

    def list_url_from(back: str) -> str:
        """The people list a form's back target belongs to (with its sort and filter)."""
        parts = urlsplit(back)
        if PERSON_RE.match(parts.path):
            bq = back_query(dict(parse_qsl(parts.query)).get("back", ""))
            return "/" + (f"?{bq}" if bq else "")
        return "/" + (f"?{parts.query}" if parts.path == "/" and parts.query else "")

    def unknown_scopes(scopes: str) -> list[str]:
        known = set(policies.get().scope_names)
        return [s for s in scopes.split() if s != "*" and s not in known]

    def unknown_scope_text(unknown: list[str]) -> str:
        return (f"no host pattern uses {', '.join(unknown)} yet, so "
                f"{'it grants' if len(unknown) == 1 else 'they grant'} nothing. Add patterns "
                "on the Scopes page, or fix the spelling.")

    def link_flash(name: str, token: str, ttl: int, account: int) -> str:
        link = f"{cfg.auth_origin}/enroll#{token}"
        return f"""<div class='card flash' role=status data-account={account}>
<p>Invite link for <strong>{escape(name)}</strong>: it enrolls one passkey and works until
{fmt_date(now() + ttl)}. It is shown once, so copy it now:</p>
<div class=linkrow><div class=link id=newlink>{escape(link)}</div>
{pages.copy_button("newlink")}</div></div>"""

    def credential_or_fail(params):
        try:
            cid = bytes.fromhex(params["cid"])
        except ValueError:
            raise ValueError("Bad credential id.") from None
        cred = store.credential(cid)
        if cred is None:
            raise ValueError("No such passkey.")
        return cid, cred

    def cred_target(cred) -> str:
        return f"credential {cred['label'] or cred['credential_id'].hex()[:12]} of {cred['name']}"

    def cred_name(cred) -> str:
        return cred["label"] or "the unnamed passkey"

    def acct_target(acct) -> str:
        return f"account {acct['id']} ({acct['name']})"

    def editable(ctx_p: dict) -> dict:
        if not ctx_p["allowed"].edit:
            raise ValueError(f"{ctx_p['name']} is revoked; nothing about them can be changed.")
        return ctx_p

    def create_account(ctx, params, f, request):
        name = str(f.get("name", "")).strip()
        scopes = scopes_from(f)
        max_passkeys = int(f.get("max_passkeys") or cfg.default_max_passkeys)
        ttl = int(float(f.get("link_hours") or 24) * 3600)
        if ttl < 60:
            raise ValueError("The link must stay valid for at least a minute.")
        access_days = parse_days(f.get("access_days"))
        is_admin = bool(f.get("admin"))
        account_id = store.create_account(name, scopes, max_passkeys, access_days, is_admin)
        invite_id, token = store.create_invite(account_id, ttl, "admin")
        audit(ctx, "account.create", f"account {account_id} ({name})", after={
            "name": name, "scopes": scopes, "max_passkeys": max_passkeys, "access_days": access_days,
            "admin": is_admin})
        audit(ctx, "invite.create", f"invite {invite_id} for account {account_id}",
              after={"issued_by": "admin", "ttl_seconds": ttl})
        unknown = unknown_scopes(scopes)
        warning = (flash(f"Saved, but {unknown_scope_text(unknown)}", warn=True, account=account_id)
                   if unknown else "")
        return Shown(link_flash(name, token, ttl, account_id) + warning)

    def new_invite(ctx, params, f, request):
        p = person_or_fail(params["id"])
        if not p["allowed"].invite:
            raise ValueError(f"{p['name']} is revoked.")
        ttl = 24 * 3600
        invite_id, token = store.create_invite(p["id"], ttl, "admin")
        audit(ctx, "invite.create", f"invite {invite_id} for account {p['id']}",
              after={"issued_by": "admin", "ttl_seconds": ttl})
        return Shown(link_flash(p["name"], token, ttl, p["id"]))

    def cancel_invite(ctx, params, f, request):
        inv = store.invite(params["id"])
        if inv is None or not store.cancel_invite(inv["id"]):
            raise ValueError("That invite is no longer open.")
        audit(ctx, "invite.cancel", f"invite {inv['id']} for account {inv['account_id']}",
              {"status": "open"}, {"status": "cancelled"})
        return Flash(f"Cancelled an invite link for {inv['name']}.", account=inv["account_id"])

    def edit_person(ctx, params, f, request):
        """The Edit dialog. Everything is validated before anything is written, and only
        what differs from the stored values is applied (and audited)."""
        p = editable(person_or_fail(params["id"]))
        acct, name = p["account"], p["name"]
        scopes = scopes_from(f)
        if not scopes:
            raise ValueError("A person needs at least one scope; revoke them instead.")
        n = int(f.get("max_passkeys") or 0)
        if n < 1:
            raise ValueError("The passkey limit must be at least 1.")
        mode = str(f.get("mode", ""))
        access = bool(f.get("access_changed"))
        days = None
        if access:
            if mode not in Store.ACCESS_MODES:
                raise ValueError("Choose when access ends.")
            days = None if mode == "none" else parse_days(f.get("days"))
            if mode != "none" and days is None:
                raise ValueError("Enter a number of days.")
            if mode == "after_approval" and p["approved_ever"]:
                raise ValueError("Already approved, so access can no longer start at the first "
                                 "approval. Choose From now instead.")
        admin_on = f.get("admin") == "1"
        admin_change = bool(f.get("admin_shown")) and admin_on != bool(acct["admin"])
        if admin_change and admin_lock(ctx, p):
            raise ValueError(admin_lock(ctx, p))

        said = []
        if scopes != acct["scopes"]:
            store.set_scopes(p["id"], scopes)
            audit(ctx, "account.scopes", acct_target(acct), {"scopes": acct["scopes"]}, {"scopes": scopes})
            said.append(f"scopes {'all (*)' if scopes == '*' else scopes}")
        if access:
            store.set_access(p["id"], mode, days)
            after = store.account(p["id"])
            audit(ctx, "account.access", acct_target(acct),
                  {"access_days": acct["access_days"], "access_expires_at": acct["access_expires_at"]},
                  {"mode": mode, "access_days": days, "access_expires_at": after["access_expires_at"]})
            said.append(f"access {access_policy(after)}")
        if n != acct["max_passkeys"]:
            store.set_max_passkeys(p["id"], n)
            audit(ctx, "account.passkeys", acct_target(acct), {"max_passkeys": acct["max_passkeys"]},
                  {"max_passkeys": n})
            said.append(f"passkey limit {n}")
        if admin_change:
            store.set_admin(p["id"], admin_on)
            audit(ctx, "account.admin", acct_target(acct), {"admin": bool(acct["admin"])},
                  {"admin": admin_on})
            said.append("now an admin" if admin_on else "no longer an admin")
        if not said:
            return Flash(f"No changes to {name}.", account=p["id"])
        unknown = unknown_scopes(scopes) if scopes != acct["scopes"] else []
        text = f"Saved {name}: {'; '.join(said)}."
        if unknown:
            return Flash(f"{text} Note: {unknown_scope_text(unknown)}", warn=True, account=p["id"])
        return Flash(text, account=p["id"])

    def editing_needs_stepup(params, f) -> bool:
        """Scope and admin changes need a fresh passkey; access and the limit do not."""
        acct = store.account(params["id"])
        if acct is None:
            return True
        admin_change = bool(f.get("admin_shown")) and (f.get("admin") == "1") != bool(acct["admin"])
        return scopes_from(f) != acct["scopes"] or admin_change

    def set_scopes(ctx, params, f, request):
        p = editable(person_or_fail(params["id"]))
        scopes = scopes_from(f)
        if not scopes:
            raise ValueError("A person needs at least one scope; revoke them instead.")
        store.set_scopes(p["id"], scopes)
        audit(ctx, "account.scopes", acct_target(p["account"]), {"scopes": p["scopes"]},
              {"scopes": scopes})
        shown = "all (*)" if scopes == "*" else scopes
        unknown = unknown_scopes(scopes)
        if unknown:
            return Flash(f"Scopes of {p['name']}: {shown}. Note: " + unknown_scope_text(unknown),
                         warn=True, account=p["id"])
        return Flash(f"Scopes of {p['name']}: {shown}.", account=p["id"])

    def set_admin(ctx, params, f, request):
        p = person_or_fail(params["id"])
        acct, on = p["account"], f.get("admin") == "1"
        if not on and ctx.account_id == acct["id"]:
            raise ValueError("You cannot remove your own admin flag; another admin (or the LAN "
                             "admin, or gatewayctl) can.")
        if on and not p["allowed"].admin:
            raise ValueError(f"{p['name']} is {p['state'].word} ({p['state'].reason}); only active, "
                             "invited or waiting people can be made admin.")
        store.set_admin(acct["id"], on)
        audit(ctx, "account.admin", acct_target(acct), {"admin": bool(acct["admin"])}, {"admin": on})
        return Flash(f"{p['name']} {'is now an admin' if on else 'is no longer an admin'}.",
                     account=p["id"])

    def set_access(ctx, params, f, request):
        p = editable(person_or_fail(params["id"]))
        acct, mode = p["account"], str(f.get("mode", ""))
        days = None if mode == "none" else parse_days(f.get("days"))
        store.set_access(acct["id"], mode, days)
        after = store.account(acct["id"])
        audit(ctx, "account.access", acct_target(acct),
              {"access_days": acct["access_days"], "access_expires_at": acct["access_expires_at"]},
              {"mode": mode, "access_days": days, "access_expires_at": after["access_expires_at"]})
        return Flash(f"Access for {p['name']}: {access_policy(after)}.", account=p["id"])

    def set_passkeys(ctx, params, f, request):
        p = editable(person_or_fail(params["id"]))
        n = int(f.get("max_passkeys") or 0)
        store.set_max_passkeys(p["id"], n)
        audit(ctx, "account.passkeys", acct_target(p["account"]),
              {"max_passkeys": p["account"]["max_passkeys"]}, {"max_passkeys": n})
        return Flash(f"Passkey limit of {p['name']}: {n}.", account=p["id"])

    def revoke_account(ctx, params, f, request):
        p = person_or_fail(params["id"])
        if p["state"].revoked:
            raise ValueError(f"{p['name']} is already revoked.")
        if not p["allowed"].revoke_all:
            raise ValueError(f"{p['name']} has no passkey or open invite to revoke; delete them instead.")
        store.revoke_account(p["id"])
        audit(ctx, "account.revoke", acct_target(p["account"]))
        return Flash(f"Revoked {p['name']}, their passkeys and open invites.", account=p["id"])

    def revoke_account_sessions(ctx, params, f, request):
        p = person_or_fail(params["id"])
        n = store.revoke_sessions(account_id=p["id"])
        audit(ctx, "sessions.revoke", acct_target(p["account"]), after={"revoked": n})
        return Flash(f"Signed {p['name']} out of {plural(n, 'session')}.", account=p["id"])

    def revoke_all_sessions(ctx, params, f, request):
        n = store.revoke_sessions(everything=True)
        audit(ctx, "sessions.revoke", "all", after={"revoked": n})
        return Flash(f"Signed out {plural(n, 'session')} everywhere.")

    def approve(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        store.approve(cid)
        audit(ctx, "credential.approve", cred_target(cred), {"status": cred["status"]},
              {"status": "approved"}, account=cred["account_id"])
        return Flash(f"Approved {cred_name(cred)} of {cred['name']}.", account=cred["account_id"])

    def reject(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        if cred["status"] != "pending":
            raise ValueError("Only pending passkeys can be rejected; revoke approved ones.")
        store.delete_credential(cid)
        audit(ctx, "credential.reject", cred_target(cred), account=cred["account_id"])
        return Flash(f"Rejected {cred_name(cred)} of {cred['name']}.", account=cred["account_id"])

    def revoke_credential(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        store.revoke(cid)
        audit(ctx, "credential.revoke", cred_target(cred), {"status": cred["status"]},
              {"status": "revoked"}, account=cred["account_id"])
        return Flash(f"Revoked the passkey {cred_name(cred)} of {cred['name']}.",
                     account=cred["account_id"])

    def delete_account(ctx, params, f, request):
        p = person_or_fail(params["id"])
        if not p["allowed"].delete:
            raise ValueError(f"Only inactive people can be deleted; {p['name']} is "
                             f"{p['state'].word}. Revoke them first.")
        n = store.delete_account(p["id"])
        audit(ctx, "account.delete", acct_target(p["account"]),
              before={"name": p["name"], "scopes": p["scopes"], "passkeys": n})
        return Flash(f"Deleted {p['name']} and {plural(n, 'passkey record')}.",
                     to=list_url_from(safe_back(str(f.get("back", "/")))))

    def delete_credential(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        store.delete_revoked_credential(cid)
        audit(ctx, "credential.delete", cred_target(cred), before={"status": cred["status"]},
              account=cred["account_id"])
        return Flash(f"Deleted the revoked passkey {cred_name(cred)} of {cred['name']}.",
                     account=cred["account_id"])

    def revoke_credential_sessions(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        n = store.revoke_sessions(credential_id=cid)
        audit(ctx, "sessions.revoke", cred_target(cred), after={"revoked": n},
              account=cred["account_id"])
        return Flash(f"Signed {cred_name(cred)} of {cred['name']} out of {plural(n, 'session')}.",
                     account=cred["account_id"])

    def pattern_action(kind: str):
        render_form = scopes if kind == "scope" else public_list

        def fn(ctx, params, f, request):
            fields = {k: str(v) for k, v in f.items() if k in ("scope", "pattern")}
            pattern = compile_pattern(fields.get("pattern", ""), allow_path=kind == "public")
            if f.get("op") == "preview":
                hits = preview(pattern, store.routers())
                items = "".join(f"<li><code>{escape(h)}</code> <span class=muted>{escape(r)}</span></li>"
                                for h, r in hits) or "<li class=muted>No discovered host matches.</li>"
                matches = (f"<p class=mt>{pattern.kind} pattern <code>{escape(pattern.text)}</code>"
                           f" matches these discovered hosts:</p><ul>{items}</ul>")
                path = "/scopes" if kind == "scope" else "/public"
                head, body = render_form(ctx, {}, fields, matches)
                return chrome(ctx, path, body, head=head)
            if kind == "scope":
                scope, text = store.add_scope_pattern(fields.get("scope", ""), pattern.text)
                audit(ctx, "scope.add", scope, after={"scope": scope, "pattern": text})
                return Flash(f"Added {text} to scope {scope}.")
            text = store.add_public(pattern.text)
            audit(ctx, "public.add", text, after={"pattern": text})
            return Flash(f"Added {text} to the public list.")
        return fn

    def add_route(ctx, params, f, request):
        row = routes.add(cfg, store, str(f.get("host", "")), str(f.get("target", "")),
                         bool(f.get("insecure")))
        audit(ctx, "route.add", row["host"], after=routes.describe(row))
        if policies.get().scopes_for(row["host"]) or policies.get().is_public(row["host"]):
            return Flash(f"Added {row['host']} → {row['target']}. Traefik serves it within seconds.")
        return Flash(f"Added {row['host']} → {row['target']}. Only all-access people get in until "
                     "its host has a scope: add one below.", to=f"/scopes?pattern={quote(row['host'], safe='')}#add")

    def remove_route(ctx, params, f, request):
        row = routes.remove(cfg, store, str(f.get("host", "")))
        if row is None:
            raise ValueError("No such route.")
        audit(ctx, "route.remove", row["host"], before=routes.describe(row))
        return Flash(f"Removed the route for {row['host']}.")

    def remove_scope_pattern(ctx, params, f, request):
        scope, pattern = str(f.get("scope", "")), str(f.get("pattern", ""))
        if not store.remove_scope_pattern(scope, pattern):
            raise ValueError("No such pattern.")
        audit(ctx, "scope.remove", scope, before={"scope": scope, "pattern": pattern})
        return Flash(f"Removed {pattern} from scope {scope}.")

    def remove_public(ctx, params, f, request):
        pattern = str(f.get("pattern", ""))
        if not store.remove_public(pattern):
            raise ValueError("No such public entry.")
        audit(ctx, "public.remove", pattern, before={"pattern": pattern})
        return Flash(f"Removed {pattern} from the public list.")

    def star_account(params, f) -> bool:
        acct = store.account(params["id"])
        return acct is not None and privileged(acct)

    def star_credential(params, f) -> bool:
        try:
            cred = store.credential(bytes.fromhex(params["cid"]))
        except ValueError:
            return True
        return cred is None or privileged(cred)

    def saving(params, f) -> bool:
        return f.get("op") != "preview"

    # ---- sign in / out ---------------------------------------------------

    async def lan_login(request: Request) -> Response:
        if not origin_ok(request):
            return deny(403, "Cross-origin request refused")
        if not limiter.allow(ip(request)):
            return lan_login_form("Too many attempts. Wait a minute.")
        form_data = await request.form()
        ua = request.headers.get("user-agent", "")
        given = str(form_data.get("password", ""))
        if not (hmac.compare_digest(given.encode(), cfg.admin_password.encode())
                if cfg.admin_password else store.check_lan_password(given)):
            store.audit("lan", "lan.login_failed", None, ip=ip(request), user_agent=ua)
            return lan_login_form("Wrong password.")
        token, _ = store.create_admin_session("lan", LAN_TTL)
        store.audit("lan", "lan.login", None, ip=ip(request), user_agent=ua)
        resp = RedirectResponse("/", 303, headers=headers)
        resp.set_cookie(cookie_name, token, max_age=LAN_TTL, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https")
        return resp

    async def logout(request: Request) -> Response:
        if not host_ok(request):
            return deny(404, "Not found")
        if not origin_ok(request):
            return deny(403, "Cross-origin request refused")
        ctx = resolve(request)
        if isinstance(ctx, Ctx):
            form_data = await request.form()
            if not hmac.compare_digest(str(form_data.get("csrf", "")), ctx.csrf):
                return deny(403, "Invalid CSRF token")
            store.delete_admin_session(ctx.token)
            audit(ctx, "admin.logout", account=ctx.account_id or None)
        resp = RedirectResponse("/" if not web else cfg.auth_origin + "/", 303, headers=headers)
        resp.delete_cookie(cookie_name, path="/", secure=web and cfg.secure_cookies,
                           httponly=True, samesite="strict")
        return resp

    # ---- step-up (web) -------------------------------------------------

    def json_err(msg: str, status: int) -> JSONResponse:
        return JSONResponse({"error": msg}, status, headers=headers)

    def stepup_guard(request: Request):
        """(ident, parent token, admin row or None) or an error response."""
        if not host_ok(request):
            return json_err("Not found", 404)
        if not origin_ok(request):
            return json_err("Cross-origin request refused", 403)
        if not limiter.allow(ip(request)):
            return json_err("Too many attempts. Wait a minute.", 429)
        ident, parent = principal(request)
        if ident is None:
            return json_err("Your session has ended. Sign in again.", 401)
        if not ident.admin:
            return json_err("This passkey cannot open the admin panel.", 403)
        token = cookie_value(raw_cookies(request), cookie_name)
        adm = store.admin_session(token, "web", cfg.admin_idle, parent, ident.credential_id)
        if adm is not None and not hmac.compare_digest(
                request.headers.get("x-csrf-token", ""), adm["csrf"]):
            return json_err("Invalid CSRF token", 403)
        return ident, parent, adm, token

    async def stepup_options(request: Request) -> Response:
        g = stepup_guard(request)
        if isinstance(g, Response):
            return g
        ident, parent, _, _ = g
        opts = generate_authentication_options(
            rp_id=cfg.rp_id, user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=ident.credential_id)])
        key = store.put_challenge("stepup", opts.challenge, CHALLENGE_TTL, binding=parent)
        resp = Response(options_to_json(opts), media_type="application/json", headers=headers)
        resp.set_cookie(STEPUP_COOKIE, key, max_age=CHALLENGE_TTL, path="/api/stepup",
                        httponly=True, secure=cfg.secure_cookies, samesite="strict")
        return resp

    async def stepup_verify(request: Request) -> Response:
        g = stepup_guard(request)
        if isinstance(g, Response):
            return g
        ident, parent, adm, token = g
        state = store.pop_challenge(request.cookies.get(STEPUP_COOKIE), "stepup",
                                    binding=parent)
        if state is None:
            return json_err("Confirmation timed out. Try again.", 400)
        try:
            body = await request.json()
            cred_json = body.get("credential") or {}
            raw_id = base64url_to_bytes(cred_json.get("rawId", ""))
        except Exception:
            return json_err("Malformed request", 400)
        if raw_id != ident.credential_id:
            return json_err("Use the passkey you signed in with.", 403)
        cred = store.credential(raw_id)
        if cred is None or cred["status"] != "approved":
            return json_err("This passkey no longer has access.", 403)
        try:
            result = verify_authentication_response(
                credential=cred_json, expected_challenge=state[0], expected_rp_id=cfg.rp_id,
                expected_origin=cfg.admin_origin, credential_public_key=cred["public_key"],
                credential_current_sign_count=cred["sign_count"], require_user_verification=True)
        except Exception as e:
            return json_err(f"Passkey check failed: {e}", 403)
        store.record_login(raw_id, result.new_sign_count)
        ua = request.headers.get("user-agent", "")
        if adm is not None:
            store.admin_stepped_up(token)
            store.audit(actor_of(ident), "admin.stepup", None, ip=ip(request), user_agent=ua,
                        account_id=ident.account_id)
            return JSONResponse({"ok": True}, headers=headers)
        new_token, _ = store.create_admin_session("web", cfg.admin_max, parent, raw_id)
        store.audit(actor_of(ident), "admin.enter", None, ip=ip(request), user_agent=ua,
                    account_id=ident.account_id)
        resp = JSONResponse({"ok": True}, headers=headers)
        resp.set_cookie(cookie_name, new_token, max_age=cfg.admin_max, path="/", httponly=True,
                        secure=cfg.secure_cookies, samesite="strict")  # host-only: no Domain
        return resp

    async def static(request: Request) -> Response:
        return pages.static(request)

    async def handoff(request: Request) -> Response:
        """Step 3 of the handoff, for the admin host itself."""
        if not handed_off or not host_ok(request):
            return deny(404, "Not found")
        uri = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        made = redeem_code(cfg, store, raw_cookies(request), cfg.admin_host, uri)
        if made is None:
            return HTMLResponse(pages.message_page(*expired_text(cfg, cfg.admin_host, cfg.admin_host),
                                                   link_text="Try again"), 403, headers=headers)
        token, max_age, rd = made
        return set_host_session(cfg, RedirectResponse(rd, 302, headers=headers), token, max_age)

    async def old_invites(request: Request) -> Response:
        return RedirectResponse("/", 301, headers=headers)  # the people table moved to the dashboard

    endpoints = [Route(path, view(path)) for path in PAGES] + [
        Route("/people/{id:int}", person_view),
        Route("/invites", old_invites),
        Route("/favicon.ico", pages.favicon),
        Route("/static/{name}", static),
        Route(PROBE_PREFIX + "{key}", lambda request: probe_answer(store, request.path_params["key"])),
        Route("/logout", logout, methods=["POST"]),
        Route("/accounts", action(create_account, stepup=lambda p, f: has_star(scopes_from(f))
                                  or bool(f.get("admin"))),
              methods=["POST"]),
        Route("/accounts/{id:int}", action(edit_person, stepup=editing_needs_stepup), methods=["POST"]),
        Route("/accounts/{id:int}/invite", action(new_invite, stepup=star_account), methods=["POST"]),
        Route("/accounts/{id:int}/scopes", action(set_scopes, stepup=True), methods=["POST"]),
        Route("/accounts/{id:int}/admin", action(set_admin, stepup=True), methods=["POST"]),
        Route("/accounts/{id:int}/access", action(set_access), methods=["POST"]),
        Route("/accounts/{id:int}/passkeys", action(set_passkeys), methods=["POST"]),
        Route("/accounts/{id:int}/revoke", action(revoke_account, stepup=True), methods=["POST"]),
        Route("/accounts/{id:int}/delete", action(delete_account, stepup=True), methods=["POST"]),
        Route("/accounts/{id:int}/sessions/revoke", action(revoke_account_sessions, stepup=True),
              methods=["POST"]),
        Route("/invites/{id:int}/cancel", action(cancel_invite), methods=["POST"]),
        Route("/credentials/{cid}/delete", action(delete_credential, stepup=True), methods=["POST"]),
        Route("/sessions/revoke", action(revoke_all_sessions, stepup=True), methods=["POST"]),
        Route("/credentials/{cid}/approve", action(approve, stepup=star_credential), methods=["POST"]),
        Route("/credentials/{cid}/reject", action(reject, stepup=True), methods=["POST"]),
        Route("/credentials/{cid}/revoke", action(revoke_credential, stepup=True), methods=["POST"]),
        Route("/credentials/{cid}/sessions/revoke", action(revoke_credential_sessions, stepup=True),
              methods=["POST"]),
        Route("/scopes", action(pattern_action("scope"), stepup=saving), methods=["POST"]),
        Route("/scopes/remove", action(remove_scope_pattern, stepup=True), methods=["POST"]),
        Route("/public", action(pattern_action("public"), stepup=saving), methods=["POST"]),
        Route("/public/remove", action(remove_public, stepup=True), methods=["POST"]),
        Route("/routes", action(add_route, stepup=True), methods=["POST"]),
        Route("/routes/remove", action(remove_route, stepup=True), methods=["POST"]),
    ]
    if web:
        endpoints += [Route(HANDOFF_PATH, handoff),
                   Route("/api/stepup/options", stepup_options, methods=["POST"]),
                   Route("/api/stepup/verify", stepup_verify, methods=["POST"])]
    else:
        endpoints += [Route("/login", lan_login, methods=["POST"])]
    return Starlette(routes=endpoints)
