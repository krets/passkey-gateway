"""Admin UI. Two transports share the same pages and actions:

web  GATEWAY_ADMIN_HOST over 443, through Traefik. Requires a valid normal
     session whose invite holds "*", then a fresh user-verifying assertion from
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
PAGES = ("/", "/services", "/scopes", "/invites", "/public", "/audit")


def fmt_time(ts: int | None) -> str:
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def fmt_access(inv) -> str:
    if inv["revoked"]:
        return "<span class='pill revoked'>revoked</span>"
    if inv["access_days"] is None:
        return "indefinite"
    if inv["access_expires_at"] is None:
        return f"{inv['access_days']:g} days after first approval"
    if inv["access_expires_at"] <= now():
        return f"<span class='pill expired'>expired {fmt_time(inv['access_expires_at'])}</span>"
    return f"until {fmt_time(inv['access_expires_at'])}"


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
        return f"{ident.name}/{ident.label or 'passkey'} (invite {ident.invite_id})"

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
        if "*" not in ident.scopes:
            return html(f"<div class=card><h1>No admin access</h1><p>{escape(ident.name)} does not "
                        "hold the <code>*</code> scope.</p></div>", 403, narrow=True, scripts=())
        adm = store.admin_session(token, "web", cfg.admin_idle, parent, ident.credential_id)
        if adm is None:
            return enter_page(ident) if is_get else deny(401, "Confirm with your passkey first")
        return Ctx("web", actor_of(ident), adm["csrf"], token, adm["stepup_at"], ip(request),
                   request.headers.get("user-agent", ""), cfg.stepup_window)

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
        links = [("/", "Dashboard"), ("/services", "Services"), ("/scopes", "Scopes"),
                 ("/invites", "Invites"), ("/public", "Public list"), ("/audit", "Audit log")]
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

    def discovery_card() -> str:
        disc = store.get_meta("discovery")
        if not cfg.traefik_api_url:
            return "<p class=muted>Discovery is off (TRAEFIK_API_URL is not set).</p>"
        if disc is None:
            return "<p class=muted>Waiting for the first poll of the Traefik API.</p>"
        state = ("<span class='pill ok'>ok</span>" if disc["ok"] else
                 f"<span class='pill error'>failing</span> <code>{escape(disc.get('error') or '')}</code>")
        findings = lint(store.routers(), policies.get(), cfg, store.get_meta("forwardauth_middlewares"))
        return (f"<p>Traefik API {state} · last success {fmt_time(disc.get('ok_at'))} · "
                f"{disc.get('routers', 0)} routers. Discovery never affects authorization.</p>"
                + findings_table(findings))

    def dashboard(ctx: Ctx, request: Request) -> str:
        pending = store.q("SELECT c.*, i.name, i.scopes FROM credentials c JOIN invites i"
                          " ON i.id=c.invite_id WHERE c.status='pending' ORDER BY c.created_at")
        rows = "".join(f"""
<tr><td>{escape(c['name'])}</td><td>{escape(c['label'] or '—')}</td>
<td><span class=pcode>{escape(c['pairing_code'])}</span></td><td>{fmt_time(c['created_at'])}</td>
<td class=row>{button(ctx, f"/credentials/{c['credential_id'].hex()}/approve", "Approve", back="/",
                      stepup=has_star(c['scopes']))}
{button(ctx, f"/credentials/{c['credential_id'].hex()}/reject", "Reject", back="/", danger=True,
        stepup=True)}</td></tr>""" for c in pending) or "<tr><td colspan=5 class=muted>Nothing waiting.</td></tr>"
        counts = store.one(
            "SELECT (SELECT COUNT(*) FROM invites WHERE revoked=0) AS invites,"
            " (SELECT COUNT(*) FROM credentials WHERE status='approved') AS creds,"
            " (SELECT COUNT(*) FROM sessions WHERE expires_at > ?) AS sessions", now())
        return f"""<h1>Dashboard</h1>
<p class=muted>{counts['invites']} active invites · {counts['creds']} approved passkeys ·
{counts['sessions']} live sessions</p>
<h2>Waiting for approval</h2>
<div class=card><table><tr><th>Person</th><th>Device</th><th>Pairing code</th><th>Created</th><th></th></tr>{rows}</table></div>
<h2>Traefik discovery and lint</h2>
<div class=card>{discovery_card()}</div>"""

    def services(ctx: Ctx, request: Request) -> str:
        show_stale = request.query_params.get("stale") == "1"
        policy = policies.get()
        rows = []
        for r in store.q("SELECT * FROM services" + ("" if show_stale else " WHERE stale=0")
                         + " ORDER BY name"):
            hosts = None if r["hosts"] is None else json.loads(r["hosts"])
            pills = [("gated", "gated") if r["gated"] else ("ungated", "ungated")]
            if hosts is None:
                pills.append(("unparsed", "unparsed · admin-only"))
            if r["stale"]:
                pills.append(("stale", "stale"))
            host_cells = []
            for h in hosts or []:
                if service_is_gateway_host([h], cfg):
                    note = "gateway"
                elif h["kind"] == "regex":
                    sc = policy.scopes_for_regex(h["value"])
                    note = ", ".join(sorted(sc)) or "admin-only"
                elif policy.is_public(h["value"]):
                    note = "<span class=public>public</span>"
                else:
                    note = ", ".join(sorted(policy.scopes_for(h["value"]))) or "admin-only"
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
<p class=muted>A gated host that matches no pattern is admin-only (<code>*</code>).
<code>*</code> itself is built in and needs no patterns.</p>
<div class=card><table><tr><th>Scope</th><th>Pattern</th><th>Kind</th><th></th></tr>
{rows or "<tr><td colspan=4 class=muted>No scope patterns yet: every gated host is admin-only.</td></tr>"}</table></div>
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

    def invites(ctx: Ctx, request: Request) -> str:
        all_invites = store.q("SELECT * FROM invites ORDER BY revoked, created_at DESC")
        creds = store.q(
            "SELECT c.*, (SELECT COUNT(*) FROM sessions s WHERE s.credential_id=c.credential_id"
            " AND s.expires_at > ?) AS sessions, (SELECT MAX(last_seen_at) FROM sessions s"
            " WHERE s.credential_id=c.credential_id) AS seen FROM credentials c ORDER BY created_at",
            now())
        by_invite: dict[int, list] = {}
        for c in creds:
            by_invite.setdefault(c["invite_id"], []).append(c)
        people = []
        for inv in all_invites:
            star = has_star(inv["scopes"])
            base = f"/invites/{inv['id']}"
            devices = []
            for c in by_invite.get(inv["id"], []):
                cid = f"/credentials/{c['credential_id'].hex()}"
                if c["status"] == "pending":
                    acts = (button(ctx, f"{cid}/approve", "Approve", back="/invites", stepup=star)
                            + button(ctx, f"{cid}/reject", "Reject", back="/invites", danger=True,
                                     stepup=True))
                elif c["status"] == "approved":
                    acts = (button(ctx, f"{cid}/sessions/revoke", "Revoke sessions", back="/invites",
                                   stepup=True)
                            + button(ctx, f"{cid}/revoke", "Revoke passkey", back="/invites",
                                     danger=True, stepup=True,
                                     confirm="Revoke this passkey? It cannot be re-enabled."))
                else:
                    acts = ""
                code = (f" <span class=pcode>{escape(c['pairing_code'])}</span>"
                        if c["status"] == "pending" else "")
                devices.append(f"""<tr><td>{escape(c['label'] or '—')}{code}</td>
<td><span class='pill {c['status']}'>{c['status']}</span></td>
<td>{'synced' if c['backed_up'] else 'device-bound'}</td><td>{fmt_time(c['last_used_at'])}</td>
<td>{c['sessions']} · {fmt_time(c['seen'])}</td><td class=row>{acts}</td></tr>""")
            link_state = ("expired" if inv["link_expires_at"] < now()
                          else f"open until {fmt_time(inv['link_expires_at'])}")
            controls = "" if inv["revoked"] else f"""<div class='row mt'>
{form(ctx, f"{base}/scopes", f"<input name=scopes value='{escape(inv['scopes'])}' size=22>"
      "<button class=small>Set scopes</button>", back="/invites", stepup="1")}
{form(ctx, f"{base}/access", "<input name=days placeholder='days (blank = forever)' size=16>"
      "<button class=small>Set access</button>", back="/invites")}
{form(ctx, f"{base}/devices", f"<input name=max_devices type=number min=1 value={inv['max_devices']}>"
      "<button class=small>Set device cap</button>", back="/invites")}
{button(ctx, f"{base}/relink", "New link", back="/invites", stepup=star)}
{button(ctx, f"{base}/sessions/revoke", "Revoke sessions", back="/invites", stepup=True)}
{button(ctx, f"{base}/revoke", "Revoke all", back="/invites", danger=True, stepup=True,
        confirm=f"Revoke {inv['name']} and all their passkeys?")}</div>"""
            table = (f"<table class=mt><tr><th>Device</th><th>Status</th><th>Type</th><th>Last login</th>"
                     f"<th>Sessions · last seen</th><th></th></tr>{''.join(devices)}</table>" if devices else "")
            people.append(f"""<div class='card mb'>
<div class='row between'><strong>{escape(inv['name'])}</strong>
<span class=muted>scopes: {escape(inv['scopes'])} · access: {fmt_access(inv)} ·
devices {inv['used_count']}/{inv['max_devices']} · link {link_state}
{'· pre-approved' if inv['preapproved'] else ''}</span></div>{table}{controls}</div>""")
        hint = ", ".join(policies.get().scope_names + ["* (everything)"])
        new = form(ctx, "/invites", f"""<div class=grid>
  <div><label>Name</label><input name=name required placeholder="Alice"></div>
  <div><label>Scopes</label><input name=scopes required placeholder="grafana n8n"></div>
  <div><label>Max devices</label><input name=max_devices type=number min=1 value=3></div>
  <div><label>Link valid (days)</label><input name=link_days type=number min=0.01 step=any value=7></div>
  <div><label>Access after approval (days)</label><input name=access_days type=number min=0.01 step=any placeholder="blank = indefinite"></div>
</div><p class=muted>Scopes: {escape(hint)}</p><button>Create invite</button>""",
                   back="/invites", cls="card", stepup="star")
        revoke_all = button(ctx, "/sessions/revoke", "Revoke every session", back="/invites",
                            danger=True, stepup=True,
                            confirm="Sign every device out, including this one?")
        return f"""<div class='row between'><h1>Invites</h1>{revoke_all}</div>
<h2>New invite</h2>{new}
<h2>People</h2>{''.join(people) or "<p class=muted>No invites yet.</p>"}"""

    def audit_page(ctx: Ctx, request: Request) -> str:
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

    RENDER = {"/": dashboard, "/services": services, "/scopes": scopes, "/invites": invites,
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
            back = back if back in PAGES else "/"
            need = stepup(request.path_params, form_data) if callable(stepup) else stepup
            if need and not ctx.fresh:
                return chrome(ctx, back, RENDER[back](ctx, request), flash(
                    "This action needs a fresh passkey confirmation. Submit it again and confirm "
                    "when your browser asks.", error=True), 403)
            try:
                result = fn(ctx, request.path_params, form_data, request)
            except (ValueError, TypeError) as e:
                return chrome(ctx, back, RENDER[back](ctx, request), flash(str(e), error=True), 400)
            if isinstance(result, Response):
                return result
            if isinstance(result, str):
                return chrome(ctx, back, RENDER[back](ctx, request), result)
            return RedirectResponse(back, 303, headers=headers)
        return handler

    def flash(text: str, error: bool = False) -> str:
        return f"<div class='card flash {'err' if error else ''}'>{escape(text)}</div>"

    def link_flash(name: str, token: str) -> str:
        link = f"{cfg.auth_origin}/enroll#{token}"
        return f"""<div class='card flash'>
<p>Enrollment link for <strong>{escape(name)}</strong>. It is shown once, so copy it now:</p>
<div class=link id=newlink>{escape(link)}</div><br>
<button class=small data-copy=newlink type=button>Copy</button></div>"""

    def invite_or_fail(invite_id: int):
        inv = store.invite(invite_id)
        if inv is None:
            raise ValueError("No such invite.")
        return inv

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

    def create_invite(ctx, params, f, request):
        name = str(f.get("name", "")).strip()
        scopes = normalize_scopes(str(f.get("scopes", "")))
        if not name or not scopes:
            raise ValueError("Name and scopes are required.")
        max_devices = max(1, int(f.get("max_devices") or 1))
        link_days = float(f.get("link_days") or 7)
        access_days = parse_days(f.get("access_days"))
        invite_id, token = store.create_invite(name, scopes, max_devices, link_days, access_days)
        audit(ctx, "invite.create", f"invite {invite_id}", after={
            "name": name, "scopes": scopes, "max_devices": max_devices, "link_days": link_days,
            "access_days": access_days})
        return link_flash(name, token)

    def relink(ctx, params, f, request):
        inv = invite_or_fail(params["id"])
        token = store.relink_invite(inv["id"], 7)
        audit(ctx, "invite.relink", f"invite {inv['id']}")
        return link_flash(inv["name"], token)

    def set_scopes(ctx, params, f, request):
        inv = invite_or_fail(params["id"])
        scopes = normalize_scopes(str(f.get("scopes", "")))
        if not scopes:
            raise ValueError("An invite needs at least one scope; revoke it instead.")
        store.set_scopes(inv["id"], scopes)
        audit(ctx, "invite.scopes", f"invite {inv['id']}", {"scopes": inv["scopes"]},
              {"scopes": scopes})

    def set_access(ctx, params, f, request):
        inv = invite_or_fail(params["id"])
        days = parse_days(f.get("days"))
        store.set_access(inv["id"], days)
        audit(ctx, "invite.access", f"invite {inv['id']}",
              {"access_days": inv["access_days"], "access_expires_at": inv["access_expires_at"]},
              {"access_days": days})

    def set_devices(ctx, params, f, request):
        inv = invite_or_fail(params["id"])
        n = int(f.get("max_devices") or 0)
        store.set_max_devices(inv["id"], n)
        audit(ctx, "invite.devices", f"invite {inv['id']}", {"max_devices": inv["max_devices"]},
              {"max_devices": n})

    def revoke_invite(ctx, params, f, request):
        inv = invite_or_fail(params["id"])
        store.revoke_invite(inv["id"])
        audit(ctx, "invite.revoke", f"invite {inv['id']} ({inv['name']})")

    def revoke_invite_sessions(ctx, params, f, request):
        inv = invite_or_fail(params["id"])
        n = store.revoke_sessions(invite_id=inv["id"])
        audit(ctx, "sessions.revoke", f"invite {inv['id']} ({inv['name']})", after={"revoked": n})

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

    def star_invite(params, f) -> bool:
        inv = store.invite(params["id"])
        return inv is not None and has_star(inv["scopes"])

    def star_credential(params, f) -> bool:
        try:
            cred = store.credential(bytes.fromhex(params["cid"]))
        except ValueError:
            return True
        return cred is None or has_star(cred["scopes"])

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
        if "*" not in ident.scopes:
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

    routes = [Route(path, view(path)) for path in PAGES] + [
        Route("/static/{name}", static),
        Route("/logout", logout, methods=["POST"]),
        Route("/invites", action(create_invite, stepup=lambda p, f: has_star(str(f.get("scopes", "")))),
              methods=["POST"]),
        Route("/invites/{id:int}/relink", action(relink, stepup=star_invite), methods=["POST"]),
        Route("/invites/{id:int}/scopes", action(set_scopes, stepup=True), methods=["POST"]),
        Route("/invites/{id:int}/access", action(set_access), methods=["POST"]),
        Route("/invites/{id:int}/devices", action(set_devices), methods=["POST"]),
        Route("/invites/{id:int}/revoke", action(revoke_invite, stepup=True), methods=["POST"]),
        Route("/invites/{id:int}/sessions/revoke", action(revoke_invite_sessions, stepup=True),
              methods=["POST"]),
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
