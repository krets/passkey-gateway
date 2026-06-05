"""Admin UI. Two transports share the same pages and actions:

web  GATEWAY_ADMIN_HOST over 443, through Traefik. Requires a valid normal
     session whose account carries the admin flag, then a fresh user-verifying assertion from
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
from urllib.parse import quote

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from webauthn import generate_authentication_options, options_to_json, verify_authentication_response
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from . import pages
from .config import Config
from .discovery import lint, service_is_gateway_host
from .policy import PolicyCache, compile_pattern, preview
from .public import CHALLENGE_TTL, RateLimit, client_ip, cookie_value, raw_cookies
from .store import Identity, Store, normalize_scopes, now, sha256

LAN_TTL = 12 * 3600
STEPUP_COOKIE = "pkg_stepup"
PAGES = ("/", "/services", "/scopes", "/public", "/audit")
DAY = 86400

# One face per 30 days without a login, from a month to "dead" at 12 months.
# Purely an indicator: staleness changes nothing about access.
STALE_FACES = "😑 😶 😐 😒 😕 😬 😟 😧 😩 😫 😵 💀".split()
STALE_AFTER_DAYS = 30

# Person status, in "needs attention first" order. "active" shows no flag.
STATUS_RANK = {"pending": 0, "invited": 1, "active": 2, "expired": 3, "lapsed": 4, "nokey": 5,
               "revoked": 6}
STATUS_LABEL = {"pending": "pending", "invited": "invited", "expired": "access expired",
                "lapsed": "invite expired", "nokey": "passkeys revoked", "revoked": "revoked"}
SORT_KEYS = ("status", "name", "scopes", "passkeys", "login", "sessions")
BACK_RE = re.compile(r"^/(\?sort=(" + "|".join(SORT_KEYS) + r")&dir=(asc|desc))?(#account-\d+)?$")
# POST paths whose form lives on a page: on an error that page is re-rendered with
# the submitted values, so nothing typed is lost.
FORM_PAGES = {"/accounts": "/", "/scopes": "/scopes", "/public": "/public"}


def fmt_time(ts: int | None) -> str:
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def fmt_access(acct) -> str:
    if acct["revoked"]:
        return "<span class='pill revoked'>revoked</span>"
    if acct["access_days"] is None:
        return "indefinite"
    if acct["access_expires_at"] is None:
        return f"{acct['access_days']:g} days after first approval"
    if acct["access_expires_at"] <= now():
        return f"<span class='pill expired'>expired {fmt_time(acct['access_expires_at'])}</span>"
    return f"until {fmt_time(acct['access_expires_at'])}"


def access_text(acct) -> str:
    """fmt_access as plain text, for tooltips and the edit dialog."""
    return re.sub(r"<[^>]+>", "", fmt_access(acct))


def access_prefill(acct) -> str:
    """The days to show in the Access dialog, so saving it untouched keeps the
    current expiry (to within a quarter hour) rather than clearing it."""
    days, exp = acct["access_days"], acct["access_expires_at"]
    if days is None:
        return ""
    if exp is not None and exp > now():
        return f"{math.ceil((exp - now()) / DAY * 100) / 100:g}"
    return f"{days:g}"  # not started yet, or expired (saving renews it)


def left(seconds: int) -> str:
    """Compact time remaining: 58m, 20h, 6d."""
    if seconds < 3600:
        return f"{max(1, seconds // 60)}m"
    if seconds < 2 * DAY:
        return f"{seconds // 3600}h"
    return f"{seconds // DAY}d"


def expiry_note(acct, invites) -> str:
    """The line under a person's status: when their invite link and access run out."""
    if acct["revoked"]:
        return ""
    t, notes = now(), []
    if invites:
        soonest = min(i["expires_at"] for i in invites)
        notes.append(f"<span title='Invite link expires {fmt_time(soonest)}'>link {left(soonest - t)}</span>")
    exp = acct["access_expires_at"]
    if exp is not None and exp > t:
        notes.append(f"<span title='Access ends {fmt_time(exp)}'>access {left(exp - t)} left</span>")
    elif exp is None and acct["access_days"] is not None:
        notes.append(f"<span title='Access runs {acct['access_days']:g} days from first approval'>"
                     f"access {acct['access_days']:g}d</span>")
    return f"<div class=sub>{' · '.join(notes)}</div>" if notes else ""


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


def stale_face(ts: int | None) -> str:
    """The emoji for a login `ts` long ago, or "" while it is under 30 days."""
    days = days_since(ts)
    if days is None or days < STALE_AFTER_DAYS:
        return ""
    return STALE_FACES[min(days // STALE_AFTER_DAYS, len(STALE_FACES)) - 1]


def stale_badge(ts: int | None) -> str:
    face = stale_face(ts)
    if not face:
        return ""
    return f"<span class=staleface title='No login for {days_since(ts)} days'>{face}</span>"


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
        return f"{days // 30} months ago"
    return f"{days // 365} years ago"


def person_status(acct, creds, open_invites=()) -> str:
    if acct["revoked"]:
        return "revoked"
    if any(c["status"] == "pending" for c in creds):
        return "pending"
    if acct["access_expires_at"] is not None and acct["access_expires_at"] <= now():
        return "expired"
    if any(c["status"] == "approved" for c in creds):
        return "active"
    if open_invites:
        return "invited"
    # Every passkey was revoked (the person was not), or the invite ran out unused.
    return "nokey" if creds else "lapsed"


def sort_people(people: list[dict], key: str, direction: str) -> list[dict]:
    """Sort rows; people who never logged in stay last when sorting by login."""
    name = lambda p: p["name"].lower()  # noqa: E731
    if key == "login":
        seen = [p for p in people if p["last_login"]]
        never = sorted((p for p in people if not p["last_login"]), key=name)
        return sorted(seen, key=lambda p: p["last_login"], reverse=direction == "desc") + never
    if key == "name":
        keyfn = name
    elif key == "sessions":
        keyfn = lambda p: (p["sessions"], name(p))  # noqa: E731
    elif key == "passkeys":
        keyfn = lambda p: (p["active_keys"], name(p))  # noqa: E731
    elif key == "scopes":  # "*" (all) sorts first
        keyfn = lambda p: (p["scopes"] != "*", p["scopes"], name(p))  # noqa: E731
    else:
        keyfn = lambda p: (STATUS_RANK[p["status"]], p["stale_days"], name(p))  # noqa: E731
    return sorted(people, key=keyfn, reverse=direction == "desc")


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

    def html(body: str, status: int = 200, title: str = "Gateway admin", *, narrow: bool = False,
             scripts: tuple[str, ...] = ("webauthn.js", "admin.js"), meta=None) -> HTMLResponse:
        return HTMLResponse(pages.page(title, body, narrow=narrow, scripts=scripts, meta=meta),
                            status, headers=headers)

    def deny(status: int, text: str) -> Response:
        return PlainTextResponse(text, status, headers=headers)

    def principal(request: Request) -> tuple[Identity | None, str | None]:
        """The normal session behind a web admin request."""
        parent = cookie_value(raw_cookies(request), cfg.cookie_name)
        ident = store.identity(parent, cfg.session_idle) if parent else None
        return ident, parent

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
                target = cfg.admin_origin + request.url.path
                return RedirectResponse(f"{cfg.auth_origin}/?rd={quote(target, safe='')}", 302,
                                        headers=headers)
            return deny(401, "Authentication required")
        if not ident.admin:
            return html(f"<div class=card><h1>No admin access</h1><p>{escape(ident.name)} is not "
                        "an admin account.</p></div>", 403, narrow=True, scripts=())
        adm = store.admin_session(token, "web", cfg.admin_idle, parent, ident.credential_id)
        if adm is None:
            return enter_page(ident) if is_get else deny(401, "Confirm with your passkey first")
        return Ctx("web", actor_of(ident), adm["csrf"], token, adm["stepup_at"], ip(request),
                   request.headers.get("user-agent", ""), cfg.stepup_window, ident.account_id)

    def audit(ctx: Ctx, action: str, target: str | None = None, before=None, after=None) -> None:
        store.audit(ctx.actor, action, target, before, after, ctx.ip, ctx.user_agent)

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
               stepup: bool = False, confirm: str | None = None) -> str:
        cls = "small danger" if danger else "small"
        return form(ctx, action, f"<button class='{cls}'>{escape(label)}</button>", back=back,
                    stepup="1" if stepup else None, confirm=confirm)

    def chrome(ctx: Ctx, current: str, body: str, flash: str = "", status: int = 200) -> HTMLResponse:
        links = [("/", "People"), ("/services", "Services"), ("/scopes", "Scopes"),
                 ("/public", "Public list"), ("/audit", "Audit log")]
        nav = "".join(f"<a href='{href}' class='{'on' if href == current else ''}'>{label}</a>"
                      for href, label in links)
        who = "LAN break-glass" if ctx.mode == "lan" else escape(ctx.actor)
        signout = form(ctx, "/logout", "<button class=small>Sign out</button>", back="/")
        return html(f"""<nav>{nav}<span class=spacer></span><span class=muted>{who}</span>{signout}</nav>
<div id=err class=err></div>{flash}{body}""", status,
                    meta={"csrf": ctx.csrf, "stepup-remaining": str(ctx.remaining)})

    def lan_login_form(error: str = "") -> HTMLResponse:
        return html(f"""
<div class=card><h1>Gateway admin</h1>
<form method=post action=/login>
  <label for=pw>Admin password</label><input id=pw type=password name=password autofocus>
  <br><br><button class=primary>Sign in</button>
</form><div class=err>{escape(error)}</div></div>""", 401 if error else 200, narrow=True, scripts=())

    def enter_page(ident: Identity) -> HTMLResponse:
        return html(f"""
<div class=card><h1>Gateway admin</h1>
<p>Signed in as <strong>{escape(ident.name)}</strong> ({escape(ident.label or 'passkey')}).
Confirm with your passkey to open the admin panel.</p>
<button id=enter class=primary>Confirm with passkey</button>
<div id=err class=err></div></div>""", narrow=True)

    # ---- pages ---------------------------------------------------------

    def findings_table(findings) -> str:
        rows = "".join(f"<tr><td><span class='pill {f.severity}'>{f.severity}</span></td>"
                       f"<td>{escape(f.kind)}</td><td>{escape(f.router)}</td><td>{escape(f.message)}</td></tr>"
                       for f in findings)
        return (f"<table><tr><th></th><th>Kind</th><th>Router</th><th>Finding</th></tr>{rows}</table>"
                if rows else "<p class=muted>No lint findings.</p>")

    def discovery_section() -> str:
        disc = store.get_meta("discovery")
        if not cfg.traefik_api_url:
            return "<p class=muted>Traefik discovery is off (TRAEFIK_API_URL is not set).</p>"
        if disc is None:
            return "<p class=muted>Waiting for the first poll of the Traefik API.</p>"
        state = ("<span class='pill ok'>ok</span>" if disc["ok"] else
                 f"<span class='pill error'>failing</span> <code>{escape(disc.get('error') or '')}</code>")
        findings = lint(store.routers(), policies.get(), cfg, store.get_meta("forwardauth_middlewares"))
        errors = sum(f.severity == "error" for f in findings)
        summary = (f"{len(findings)} lint finding{'s' if len(findings) != 1 else ''}"
                   + (f", <span class=error>{errors} error{'s' if errors != 1 else ''}</span>" if errors else ""))
        return (f"<p>Traefik API {state} · last success {fmt_time(disc.get('ok_at'))} · "
                f"{disc.get('routers', 0)} routers · <a href=/services>services</a></p>"
                + (f"<details><summary>{summary}</summary>{findings_table(findings)}</details>"
                   if findings else "<p class=muted>No lint findings.</p>"))

    def load_people() -> list[dict]:
        t = now()
        creds = store.q(
            "SELECT c.*, (SELECT COUNT(*) FROM sessions s WHERE s.credential_id=c.credential_id"
            " AND s.expires_at > ?) AS sessions FROM credentials c ORDER BY created_at", t)
        invites = store.q("SELECT * FROM invites WHERE used_at IS NULL AND cancelled=0"
                          " AND expires_at > ? ORDER BY created_at", t)
        by_account: dict[int, list] = {}
        for c in creds:
            by_account.setdefault(c["account_id"], []).append(c)
        open_by_account: dict[int, list] = {}
        for i in invites:
            open_by_account.setdefault(i["account_id"], []).append(i)
        people = []
        for acct in store.q("SELECT * FROM accounts"):
            cs, links = by_account.get(acct["id"], []), open_by_account.get(acct["id"], [])
            approved = [c for c in cs if c["status"] == "approved"]
            last_login = max((c["last_used_at"] or 0 for c in cs), default=0) or None
            # Never logged in since approval counts from the approval.
            stale_ref = last_login or max((c["approved_at"] or 0 for c in approved), default=0) or None
            status = person_status(acct, cs, links)
            people.append({
                "account": acct, "creds": cs, "invites": links, "id": acct["id"],
                "name": acct["name"], "scopes": acct["scopes"], "status": status, "last_login": last_login,
                "active_keys": sum(c["status"] != "revoked" for c in cs),
                "sessions": sum(c["sessions"] for c in cs),
                "stale_ref": stale_ref if status == "active" else None,
                "stale_days": (days_since(stale_ref) or 0) if status == "active" else 0})
        return people

    def passkey_rows(ctx: Ctx, p: dict) -> str:
        back = f"/#account-{p['id']}"
        star = privileged(p["account"])
        rows = []
        for c in p["creds"]:
            cid = f"/credentials/{c['credential_id'].hex()}"
            if c["status"] == "pending":
                flag = (f"<span class='pill pending'>pending</span> "
                        f"<span class=pcode>{escape(c['pairing_code'])}</span>")
                acts = (button(ctx, f"{cid}/approve", "Approve", back=back, stepup=star)
                        + button(ctx, f"{cid}/reject", "Reject", back=back, danger=True, stepup=True))
            elif c["status"] == "approved":
                flag = stale_badge(c["last_used_at"] or c["approved_at"]) or "<span class=muted>active</span>"
                acts = (button(ctx, f"{cid}/sessions/revoke", "Revoke sessions", back=back, stepup=True,
                               confirm="Sign out every session of this passkey?")
                        + button(ctx, f"{cid}/revoke", "Revoke passkey", back=back, danger=True,
                                 stepup=True, confirm="Revoke this passkey? It cannot be re-enabled."))
            else:
                flag = "<span class='pill revoked'>revoked</span>"
                acts = button(ctx, f"{cid}/delete", "Delete", back=back, danger=True, stepup=True,
                              confirm="Delete this revoked passkey record?")
            rows.append(f"""<tr><td>{escape(c['label'] or '—')}</td><td>{flag}</td>
<td>{'synced' if c['backed_up'] else 'device-bound'}</td>
<td title='{fmt_time(c['last_used_at'])}'>{ago(c['last_used_at'])}</td><td class=num>{c['sessions']}</td>
<td class=acts><div class=row>{acts}</div></td></tr>""")
        for i in p["invites"]:
            rows.append(f"""<tr><td class=muted>invite link</td>
<td><span class='pill invited'>open</span><div class=sub title='Expires {fmt_time(i['expires_at'])}'>link {left(i['expires_at'] - now())} left</div></td>
<td class=muted>by {escape(i['created_by'])}</td><td class=muted>—</td><td class='num muted'>—</td>
<td class=acts><div class=row>{button(ctx, f"/invites/{i['id']}/cancel", "Cancel invite", back=back)}</div></td></tr>""")
        if not rows:
            return "<p class=muted>No passkeys and no open invite.</p>"
        return ("<table class=devices><tr><th>Passkey</th><th>Status</th><th>Type</th><th>Last login</th>"
                f"<th class=num>Sessions</th><th class=acts>Actions</th></tr>{''.join(rows)}</table>")

    def person_detail(p: dict, known) -> str:
        acct, open_links = p["account"], p["invites"]
        meta = (f"<p class=muted>scopes {scopes_html(acct['scopes'], known)} · access {fmt_access(acct)} · "
                f"passkeys {p['active_keys']} of {acct['max_passkeys']}"
                f"{f' + {len(open_links)} open invite' if open_links else ''}"
                f" · since {fmt_time(acct['created_at'])}</p>")
        return meta

    def person_menu(ctx: Ctx, p: dict) -> str:
        """The ⋮ menu of person-level actions. The three "…" items open the shared
        edit dialog; the rest are plain POST forms."""
        acct, back, base = p["account"], f"/#account-{p['id']}", f"/accounts/{p['id']}"
        name = acct["name"]

        def item(action: str, label: str, *, danger: bool = False, stepup: bool = False,
                 confirm: str | None = None, extra: str = "") -> str:
            cls = " class=danger" if danger else ""
            return form(ctx, action, f"{extra}<button{cls}>{escape(label)}</button>", back=back, cls="",
                        stepup="1" if stepup else None, confirm=confirm)

        if acct["revoked"]:
            items = item(f"{base}/delete", "Delete person", danger=True, stepup=True,
                         confirm=f"Delete {name} and all their passkey records?")
        else:
            items = f"""<button type=button data-edit=scopes>Edit scopes…</button>
<button type=button data-edit=access>Access…</button>
<button type=button data-edit=max>Passkey limit…</button><hr>
{item(f"{base}/invite", "New invite link", stepup=privileged(acct))}
{item(f"{base}/admin", "Remove admin" if acct["admin"] else "Make admin", stepup=True,
      confirm=None if acct["admin"] else f"Let {name} open the admin panel?",
      extra=f"<input type=hidden name=admin value={'0' if acct['admin'] else '1'}>")}
{item(f"{base}/sessions/revoke", "Revoke sessions", stepup=True,
      confirm=f"Sign {name} out on every device?")}<hr>
{item(f"{base}/revoke", "Revoke all", danger=True, stepup=True,
      confirm=f"Revoke {name}, their passkeys and open invites?")}"""
        mid = f"menu-{p['id']}"
        return (f"<button type=button class=kebab popovertarget={mid} "
                f"aria-label='Actions for {escape(name)}'>⋮</button>"
                f"<div id={mid} popover class=menu>{items}</div>")

    def scope_picker(target: str) -> str:
        """Checkboxes for the known scopes, kept in sync with the text input `target`."""
        boxes = "".join(f"<label class=chip><input type=checkbox value='{escape(n)}'>{escape(n)}</label>"
                        for n in policies.get().scope_names)
        boxes += "<label class='chip all'><input type=checkbox value='*'>all (*)</label>"
        return f"<div class=scope-pick data-for={target}>{boxes}</div>"

    def edit_dialog(ctx: Ctx) -> str:
        return f"""<dialog id=edit aria-labelledby=edit-title><form method=post>{hidden(ctx, '/')}
<h2 id=edit-title></h2>
<label for=edit-input id=edit-label></label><input id=edit-input autocomplete=off>
<div id=edit-pick>{scope_picker('edit-input')}</div>
<p class=muted id=edit-hint></p>
<div class='row end'><button type=submit formmethod=dialog formnovalidate value=cancel>Cancel</button>
<button class='primary auto'>Save</button></div></form></dialog>"""

    def dashboard(ctx: Ctx, request: Request, fields: dict | None = None) -> str:
        qp = request.query_params
        key = qp.get("sort") if qp.get("sort") in SORT_KEYS else "status"
        direction = qp.get("dir") if qp.get("dir") in ("asc", "desc") else "asc"
        people = sort_people(load_people(), key, direction)
        known = set(policies.get().scope_names)

        def th(k: str, label: str, cls: str) -> str:
            first = "desc" if k in ("passkeys", "login", "sessions") else "asc"
            nxt = ("desc" if direction == "asc" else "asc") if k == key else first
            arrow = (" ▲" if direction == "asc" else " ▼") if k == key else ""
            sort = f" aria-sort={'ascending' if direction == 'asc' else 'descending'}" if k == key else ""
            return f"<th class={cls}{sort}><a href='/?sort={k}&dir={nxt}'>{label}{arrow}</a></th>"

        # Names are unique now, but older databases may hold duplicates: tell them apart.
        seen: dict[str, int] = {}
        for p in people:
            seen[p["name"].casefold()] = seen.get(p["name"].casefold(), 0) + 1
        rows = []
        for p in people:
            acct, pid = p["account"], p["id"]
            dup = f" <span class=muted>#{pid}</span>" if seen[p["name"].casefold()] > 1 else ""
            flag = (f"<span class='pill {p['status']}'>{STATUS_LABEL[p['status']]}</span>"
                    if p["status"] != "active" else stale_badge(p["stale_ref"]))
            links = (f" <span class=muted title='open invite links'>+{len(p['invites'])}</span>"
                     if p["invites"] and p["status"] != "invited" else "")
            admin_pill = " <span class='pill admin'>admin</span>" if acct["admin"] else ""
            data = {"id": pid, "name": acct["name"], "scopes": acct["scopes"],
                    "days": access_prefill(acct), "access": access_text(acct), "max": acct["max_passkeys"]}
            attrs = " ".join(f"data-{k}='{escape(str(v))}'" for k, v in data.items())
            rows.append(f"""<tr class=person id=account-{pid} data-expand=detail-{pid} {attrs}>
<td class=c-twisty><button type=button class=twisty aria-expanded=false aria-controls=detail-{pid}
 aria-label='Passkeys of {escape(acct['name'])}'>▸</button></td>
<td class=c-name title='{escape(acct['name'])}'><strong>{escape(p['name'])}</strong>{dup}{admin_pill}</td>
<td class=c-status>{flag}{expiry_note(acct, p['invites'])}</td>
<td class=c-scopes>{scopes_html(acct['scopes'], known)}</td>
<td class=c-keys>{p['active_keys']}/{acct['max_passkeys']}{links}</td>
<td class=c-login title='{fmt_time(p['last_login'])}'>{ago(p['last_login'])}</td>
<td class=c-sessions>{p['sessions']}</td>
<td class=c-actions>{person_menu(ctx, p)}</td></tr>
<tr class=detail id=detail-{pid} hidden><td colspan=8>{person_detail(p, known)}{passkey_rows(ctx, p)}</td></tr>""")

        pending = [(p, c) for p in people for c in p["creds"] if c["status"] == "pending"]
        waiting = ""
        if pending:
            items = "".join(f"""<tr><td><a href='#account-{p['id']}'>{escape(p['name'])}</a></td>
<td>{escape(c['label'] or '—')}</td><td><span class=pcode>{escape(c['pairing_code'])}</span></td>
<td class=row>{button(ctx, f"/credentials/{c['credential_id'].hex()}/approve", "Approve", back="/",
                      stepup=privileged(p['account']))}
{button(ctx, f"/credentials/{c['credential_id'].hex()}/reject", "Reject", back="/", danger=True,
        stepup=True)}</td></tr>""" for p, c in pending)
            waiting = (f"<div class='card mb attention'><strong>Waiting for approval</strong>"
                       f"<table>{items}</table></div>")

        f = fields or {}

        def val(k: str, default: str = "") -> str:
            return escape(str(f.get(k, default)))

        new = form(ctx, "/accounts", f"""<div class=grid>
  <div><label for=ni-name>Name</label><input id=ni-name name=name required placeholder="Alice" value='{val('name')}'></div>
  <div><label for=ni-scopes>Scopes</label><input id=ni-scopes name=scopes required placeholder="grafana n8n"
    value='{val('scopes')}' autocomplete=off></div>
  <div><label for=ni-max>Passkey limit</label><input id=ni-max name=max_passkeys type=number min=1
    value='{val('max_passkeys', str(cfg.default_max_passkeys))}'></div>
  <div><label for=ni-link>Link valid (hours)</label><input id=ni-link name=link_hours type=number min=0.1
    step=any value='{val('link_hours', '24')}'></div>
  <div><label for=ni-days>Access after approval (days)</label><input id=ni-days name=access_days
    type=number min=0.01 step=any placeholder="blank = indefinite" value='{val('access_days')}'></div>
</div>
{scope_picker('ni-scopes')}
<label class=check><input type=checkbox name=admin value=1{' checked' if f.get('admin') else ''}> Admin
  <span class=muted>may open this panel (scopes, even <code>*</code>, do not grant it)</span></label>
<p class=muted>The link enrolls one passkey; once signed in, the person can add more up to the limit
from their own page.</p><button class='primary auto'>Create invite</button>""",
                   back="/", cls="", stepup="star")
        table = (f"""<table class=people><colgroup><col class=c-twisty><col class=c-name><col class=c-status>
<col class=c-scopes><col class=c-keys><col class=c-login><col class=c-sessions><col class=c-actions></colgroup>
<thead><tr><th class=c-twisty></th>{th('name', 'Name', 'c-name')}{th('status', 'Status', 'c-status')}
{th('scopes', 'Scopes', 'c-scopes')}{th('passkeys', 'Passkeys', 'c-keys')}{th('login', 'Last login', 'c-login')}
{th('sessions', 'Sessions', 'c-sessions')}<th class=c-actions><span class=sr>Actions</span></th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>"""
                 if rows else "<p class=muted>No people yet.</p>")
        revoke_all = button(ctx, "/sessions/revoke", "Revoke every session", back="/",
                            danger=True, stepup=True, confirm="Sign every device out, including this one?")
        return f"""<h1>People</h1>
{waiting}
<details class='card mb newinvite'{' open' if fields else ''}><summary>New invite</summary>{new}</details>
<div class='card flush'>{table}</div>
{edit_dialog(ctx)}
<h2>Traefik</h2>
<div class=card>{discovery_section()}</div>
<h2>Danger zone</h2>
<div class='card dangerzone'><div class='row between'><p>Sign every person out on every device,
including this browser. Passkeys stay valid; everyone signs in again.</p>{revoke_all}</div></div>"""

    def services(ctx: Ctx, request: Request, fields: dict | None = None) -> str:
        show_stale = request.query_params.get("stale") == "1"
        policy = policies.get()
        rows = []
        for r in store.q("SELECT * FROM services" + ("" if show_stale else " WHERE stale=0")
                         + " ORDER BY name"):
            hosts = None if r["hosts"] is None else json.loads(r["hosts"])
            pills = [("gated", "gated") if r["gated"] else ("ungated", "ungated")]
            if hosts is None:
                pills.append(("unparsed", "unparsed · unscoped"))
            if r["stale"]:
                pills.append(("stale", "stale"))
            host_cells = []
            for h in hosts or []:
                if service_is_gateway_host([h], cfg):
                    note = "gateway"
                elif h["kind"] == "regex":
                    sc = policy.scopes_for_regex(h["value"])
                    note = ", ".join(sorted(sc)) or "unscoped"
                elif policy.is_public(h["value"]):
                    note = "<span class=public>public</span>"
                else:
                    note = ", ".join(sorted(policy.scopes_for(h["value"]))) or "unscoped"
                host_cells.append(f"<code>{escape(h['value'])}</code> → {note}")
            rows.append(f"""<tr><td>{escape(r['name'])}</td>
<td>{'<br>'.join(host_cells) or f"<code>{escape(r['rule'])}</code>"}</td>
<td>{escape(', '.join(json.loads(r['entrypoints'])))}</td>
<td>{' '.join(f"<span class='pill {c}'>{t}</span>" for c, t in pills)}</td>
<td>{fmt_time(r['first_seen'])}<br>{fmt_time(r['last_seen'])}</td></tr>""")
        toggle = ("<a href='/services'>Hide stale</a>" if show_stale
                  else "<a href='/services?stale=1'>Show stale</a>")
        return f"""<div class='row between'><h1>Services</h1>{toggle}</div>
<p class=muted>Routers discovered from the Traefik API, with the scopes each host maps to.</p>
<div class=card><table><tr><th>Router</th><th>Hosts → scopes</th><th>Entrypoints</th><th>State</th>
<th>First / last seen</th></tr>{''.join(rows) or "<tr><td colspan=5 class=muted>Nothing discovered.</td></tr>"}</table></div>"""

    def pattern_form(ctx: Ctx, back: str, action: str, fields: dict, with_scope: bool,
                     matches: str = "") -> str:
        scope_input = (f"<div><label>Scope</label><input name=scope required "
                       f"value='{escape(fields.get('scope', ''))}' placeholder=grafana></div>"
                       if with_scope else "")
        inner = f"""<div class=grid>{scope_input}
  <div><label>Pattern</label><input name=pattern required value='{escape(fields.get('pattern', ''))}'
    placeholder='app.example.com'></div></div><br>
<div class=row><button name=op value=preview>Preview matches</button><button name=op value=save>Save</button></div>
{matches}"""
        return form(ctx, action, inner, back=back, cls="card", stepup="save")

    PATTERN_HELP = """<p class=muted>Patterns: <code>app.example.com</code> exact ·
<code>*.media.example.com</code> exactly one label · <code>**.media.example.com</code> one or
more labels · <code>^regex$</code> anchored regex (whole host, case-insensitive).</p>"""

    def scopes(ctx: Ctx, request: Request, fields: dict | None = None, matches: str = "") -> str:
        rows = "".join(f"""<tr><td>{escape(r['scope'])}</td><td><code>{escape(r['pattern'])}</code></td>
<td>{r['kind']}</td><td>{form(ctx, '/scopes/remove',
    f"<input type=hidden name=scope value='{escape(r['scope'])}'>"
    f"<input type=hidden name=pattern value='{escape(r['pattern'])}'>"
    "<button class='small danger'>Remove</button>", back='/scopes', stepup='1')}</td></tr>"""
                       for r in store.scope_patterns())
        return f"""<h1>Scopes</h1>{PATTERN_HELP}
<p class=muted>A gated host that matches no pattern is unscoped: only <code>*</code> reaches it.
<code>*</code> itself is built in and needs no patterns.</p>
<div class=card><table><tr><th>Scope</th><th>Pattern</th><th>Kind</th><th></th></tr>
{rows or "<tr><td colspan=4 class=muted>No scope patterns yet: every gated host is unscoped (only <code>*</code> reaches it).</td></tr>"}</table></div>
<h2>Add a pattern</h2>{pattern_form(ctx, '/scopes', '/scopes', fields or {}, True, matches)}"""

    def public_list(ctx: Ctx, request: Request, fields: dict | None = None, matches: str = "") -> str:
        rows = "".join(f"""<tr><td><code>{escape(r['pattern'])}</code></td><td>{r['kind']}</td>
<td>{form(ctx, '/public/remove', f"<input type=hidden name=pattern value='{escape(r['pattern'])}'>"
          "<button class='small danger'>Remove</button>", back='/public', stepup='1')}</td></tr>"""
                       for r in store.public_patterns())
        return f"""<h1>Public list</h1>{PATTERN_HELP}
<p class=muted>Hosts here are not session-checked. Gateway cookies and spoofed identity headers
are still stripped before the backend.</p>
<div class=card><table><tr><th>Pattern</th><th>Kind</th><th></th></tr>
{rows or "<tr><td colspan=3 class=muted>Nothing is public.</td></tr>"}</table></div>
<h2>Add to the public list</h2>{pattern_form(ctx, '/public', '/public', fields or {}, False, matches)}"""

    def audit_page(ctx: Ctx, request: Request, fields: dict | None = None) -> str:
        qp = request.query_params
        hours = qp.get("hours", "")
        since = now() - int(float(hours) * 3600) if hours.replace(".", "", 1).isdigit() else None
        rows = "".join(f"""<tr><td>{fmt_time(a['at'])}</td><td>{escape(a['actor'])}</td>
<td>{escape(a['action'])}</td><td>{escape(a['target'] or '')}</td>
<td><pre class=diff>{escape(a['before'] or '')}{' → ' if a['before'] and a['after'] else ''}{escape(a['after'] or '')}</pre></td>
<td>{escape(a['ip'] or '')}</td><td class=muted>{escape((a['user_agent'] or '')[:60])}</td></tr>"""
                       for a in store.audit_log(since=since, actor=qp.get("actor", ""),
                                                action=qp.get("action", "")))
        return f"""<h1>Audit log</h1>
<form method=get action=/audit class=filters>
  <div><label>Actor contains</label><input name=actor value='{escape(qp.get('actor', ''))}'></div>
  <div><label>Action contains</label><input name=action value='{escape(qp.get('action', ''))}'></div>
  <div><label>Last N hours</label><input name=hours value='{escape(hours)}'></div>
  <button>Filter</button></form>
<div class=card><table><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Change</th>
<th>IP</th><th>Agent</th></tr>{rows or "<tr><td colspan=7 class=muted>No entries.</td></tr>"}</table></div>"""

    RENDER = {"/": dashboard, "/services": services, "/scopes": scopes,
              "/public": public_list, "/audit": audit_page}

    def view(path: str):
        async def handler(request: Request) -> Response:
            if not host_ok(request):
                return deny(404, "Not found")
            ctx = resolve(request)
            if isinstance(ctx, Response):
                return ctx
            return chrome(ctx, path, RENDER[path](ctx, request))
        return handler

    # ---- actions -------------------------------------------------------

    def action(fn, *, stepup=False):
        """POST handler: host, Origin, rate limit, admin session, CSRF, step-up."""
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
            back = str(form_data.get("back", "/"))
            back = back if back in PAGES or BACK_RE.match(back) else "/"
            page_path = back.split("#")[0].split("?")[0]

            def refused(text: str, status: int) -> Response:
                kept = None
                if FORM_PAGES.get(request.url.path) == page_path:
                    kept = {k: str(v) for k, v in form_data.items() if k not in ("csrf", "back", "op")}
                return chrome(ctx, page_path, RENDER[page_path](ctx, request, fields=kept),
                              flash(text, error=True), status)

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
            if isinstance(result, str):
                return chrome(ctx, page_path, RENDER[page_path](ctx, request), result)
            return RedirectResponse(back, 303, headers=headers)
        return handler

    def flash(text: str, error: bool = False, warn: bool = False, account: int | None = None) -> str:
        cls = "err" if error else "warnflash" if warn else ""
        mark = f" data-account={account}" if account else ""
        return f"<div class='card flash {cls}'{mark}>{escape(text)}</div>"

    def unknown_scope_warning(scopes: str, account: int) -> str:
        known = set(policies.get().scope_names)
        unknown = [s for s in scopes.split() if s != "*" and s not in known]
        if not unknown:
            return ""
        return flash(f"Saved, but no host pattern uses {', '.join(unknown)} yet, so "
                     f"{'it grants' if len(unknown) == 1 else 'they grant'} nothing. Add patterns "
                     "on the Scopes page, or fix the spelling.", warn=True, account=account)

    def link_flash(name: str, token: str, ttl: int, account: int) -> str:
        link = f"{cfg.auth_origin}/enroll#{token}"
        return f"""<div class='card flash' data-account={account}>
<p>Invite link for <strong>{escape(name)}</strong>: it enrolls one passkey and works until
{fmt_time(now() + ttl)}. It is shown once, so copy it now:</p>
<div class=linkrow><div class=link id=newlink>{escape(link)}</div>
<button class=small data-copy=newlink type=button>Copy</button></div></div>"""

    def account_or_fail(account_id: int):
        acct = store.account(account_id)
        if acct is None:
            raise ValueError("No such person.")
        return acct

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

    def acct_target(acct) -> str:
        return f"account {acct['id']} ({acct['name']})"

    def create_account(ctx, params, f, request):
        name = str(f.get("name", "")).strip()
        scopes = normalize_scopes(str(f.get("scopes", "")))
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
        return link_flash(name, token, ttl, account_id) + unknown_scope_warning(scopes, account_id)

    def new_invite(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        ttl = 24 * 3600
        invite_id, token = store.create_invite(acct["id"], ttl, "admin")
        audit(ctx, "invite.create", f"invite {invite_id} for account {acct['id']}",
              after={"issued_by": "admin", "ttl_seconds": ttl})
        return link_flash(acct["name"], token, ttl, acct["id"])

    def cancel_invite(ctx, params, f, request):
        inv = store.invite(params["id"])
        if inv is None or not store.cancel_invite(inv["id"]):
            raise ValueError("That invite is no longer open.")
        audit(ctx, "invite.cancel", f"invite {inv['id']} for account {inv['account_id']}")

    def set_scopes(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        scopes = normalize_scopes(str(f.get("scopes", "")))
        if not scopes:
            raise ValueError("A person needs at least one scope; revoke them instead.")
        store.set_scopes(acct["id"], scopes)
        audit(ctx, "account.scopes", acct_target(acct), {"scopes": acct["scopes"]}, {"scopes": scopes})
        return unknown_scope_warning(scopes, acct["id"]) or None

    def set_admin(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        on = f.get("admin") == "1"
        if not on and ctx.account_id == acct["id"]:
            raise ValueError("You cannot remove your own admin flag; another admin (or the LAN "
                             "admin, or gatewayctl) can.")
        store.set_admin(acct["id"], on)
        audit(ctx, "account.admin", acct_target(acct), {"admin": bool(acct["admin"])}, {"admin": on})

    def set_access(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        days = parse_days(f.get("days"))
        store.set_access(acct["id"], days)
        audit(ctx, "account.access", acct_target(acct),
              {"access_days": acct["access_days"], "access_expires_at": acct["access_expires_at"]},
              {"access_days": days})

    def set_passkeys(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        n = int(f.get("max_passkeys") or 0)
        store.set_max_passkeys(acct["id"], n)
        audit(ctx, "account.passkeys", acct_target(acct), {"max_passkeys": acct["max_passkeys"]},
              {"max_passkeys": n})

    def revoke_account(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        store.revoke_account(acct["id"])
        audit(ctx, "account.revoke", acct_target(acct))

    def revoke_account_sessions(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        n = store.revoke_sessions(account_id=acct["id"])
        audit(ctx, "sessions.revoke", acct_target(acct), after={"revoked": n})

    def revoke_all_sessions(ctx, params, f, request):
        n = store.revoke_sessions(everything=True)
        audit(ctx, "sessions.revoke", "all", after={"revoked": n})

    def approve(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        store.approve(cid)
        audit(ctx, "credential.approve", cred_target(cred), {"status": cred["status"]},
              {"status": "approved"})

    def reject(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        if cred["status"] != "pending":
            raise ValueError("Only pending passkeys can be rejected; revoke approved ones.")
        store.delete_credential(cid)
        audit(ctx, "credential.reject", cred_target(cred))

    def revoke_credential(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        store.revoke(cid)
        audit(ctx, "credential.revoke", cred_target(cred), {"status": cred["status"]},
              {"status": "revoked"})

    def delete_account(ctx, params, f, request):
        acct = account_or_fail(params["id"])
        n = store.delete_revoked_account(acct["id"])
        audit(ctx, "account.delete", acct_target(acct),
              before={"name": acct["name"], "scopes": acct["scopes"], "passkeys": n})

    def delete_credential(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        store.delete_revoked_credential(cid)
        audit(ctx, "credential.delete", cred_target(cred), before={"status": cred["status"]})

    def revoke_credential_sessions(ctx, params, f, request):
        cid, cred = credential_or_fail(params)
        n = store.revoke_sessions(credential_id=cid)
        audit(ctx, "sessions.revoke", cred_target(cred), after={"revoked": n})

    def pattern_action(kind: str):
        render = scopes if kind == "scope" else public_list

        def fn(ctx, params, f, request):
            fields = {k: str(v) for k, v in f.items() if k in ("scope", "pattern")}
            pattern = compile_pattern(fields.get("pattern", ""))
            if f.get("op") == "preview":
                hits = preview(pattern, store.routers())
                items = "".join(f"<li><code>{escape(h)}</code> <span class=muted>{escape(r)}</span></li>"
                                for h, r in hits) or "<li class=muted>No discovered host matches.</li>"
                matches = (f"<p class=mt>{pattern.kind} pattern <code>{escape(pattern.text)}</code>"
                           f" matches these discovered hosts:</p><ul>{items}</ul>")
                path = "/scopes" if kind == "scope" else "/public"
                return chrome(ctx, path, render(ctx, request, fields, matches))
            if kind == "scope":
                scope, text = store.add_scope_pattern(fields.get("scope", ""), pattern.text, cfg)
                audit(ctx, "scope.add", scope, after={"scope": scope, "pattern": text})
            else:
                text = store.add_public(pattern.text)
                audit(ctx, "public.add", text, after={"pattern": text})
        return fn

    def remove_scope_pattern(ctx, params, f, request):
        scope, pattern = str(f.get("scope", "")), str(f.get("pattern", ""))
        if not store.remove_scope_pattern(scope, pattern):
            raise ValueError("No such pattern.")
        audit(ctx, "scope.remove", scope, before={"scope": scope, "pattern": pattern})

    def remove_public(ctx, params, f, request):
        pattern = str(f.get("pattern", ""))
        if not store.remove_public(pattern):
            raise ValueError("No such public entry.")
        audit(ctx, "public.remove", pattern, before={"pattern": pattern})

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
        if not hmac.compare_digest(str(form_data.get("password", "")).encode(),
                                   cfg.admin_password.encode()):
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
            audit(ctx, "admin.logout")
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
        key = store.put_challenge("stepup", opts.challenge, CHALLENGE_TTL, binding=sha256(parent))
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
                                    binding=sha256(parent))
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
            store.audit(actor_of(ident), "admin.stepup", None, ip=ip(request), user_agent=ua)
            return JSONResponse({"ok": True}, headers=headers)
        new_token, _ = store.create_admin_session("web", cfg.admin_max, parent, raw_id)
        store.audit(actor_of(ident), "admin.enter", None, ip=ip(request), user_agent=ua)
        resp = JSONResponse({"ok": True}, headers=headers)
        resp.set_cookie(cookie_name, new_token, max_age=cfg.admin_max, path="/", httponly=True,
                        secure=cfg.secure_cookies, samesite="strict")  # host-only: no Domain
        return resp

    async def static(request: Request) -> Response:
        return pages.static(request)

    async def old_invites(request: Request) -> Response:
        return RedirectResponse("/", 301, headers=headers)  # the people table moved to the dashboard

    routes = [Route(path, view(path)) for path in PAGES] + [
        Route("/invites", old_invites),
        Route("/static/{name}", static),
        Route("/logout", logout, methods=["POST"]),
        Route("/accounts", action(create_account, stepup=lambda p, f: has_star(str(f.get("scopes", "")))
                                  or bool(f.get("admin"))),
              methods=["POST"]),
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
    ]
    if web:
        routes += [Route("/api/stepup/options", stepup_options, methods=["POST"]),
                   Route("/api/stepup/verify", stepup_verify, methods=["POST"])]
    else:
        routes += [Route("/login", lan_login, methods=["POST"])]
    return Starlette(routes=routes)
