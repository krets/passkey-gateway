"""Admin UI on the LAN listener. Publish its port only on a LAN address."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from html import escape

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from . import pages
from .config import Config
from .discovery import lint
from .policy import PolicyCache, compile_pattern, preview
from .public import RateLimit, client_ip
from .store import Store, now

ADMIN_COOKIE = "pkg_admin"
ADMIN_TTL = 12 * 3600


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


def parse_days(value: str | None) -> float | None:
    value = (value or "").strip()
    return float(value) if value else None


def create_app(cfg: Config, store: Store) -> Starlette:
    key = secrets.token_bytes(32)
    limiter = RateLimit(per_minute=10)
    policies = PolicyCache(store, cfg)

    def sign(exp: int) -> str:
        return f"{exp}.{hmac.new(key, str(exp).encode(), hashlib.sha256).hexdigest()}"

    def authed(request: Request) -> bool:
        exp, _, _ = request.cookies.get(ADMIN_COOKIE, "").partition(".")
        return exp.isdigit() and int(exp) > now() and hmac.compare_digest(
            sign(int(exp)), request.cookies.get(ADMIN_COOKIE, ""))

    def enroll_link(token: str) -> str:
        return f"{cfg.auth_origin}/enroll#{token}"

    def login_form(error: str = "") -> HTMLResponse:
        return HTMLResponse(pages.page("Gateway admin", f"""
<div class=card><h1>Gateway admin</h1>
<form method=post action=/login>
  <label for=pw>Admin password</label><input id=pw type=password name=password autofocus>
  <br><br><button class=primary>Sign in</button>
</form><div class=err>{escape(error)}</div></div>""", narrow=True), 401 if error else 200)

    def dashboard(flash: str = "") -> HTMLResponse:
        invites = store.q("SELECT * FROM invites ORDER BY revoked, created_at DESC")
        creds = store.q(
            "SELECT c.*, (SELECT COUNT(*) FROM sessions s WHERE s.credential_id=c.credential_id"
            " AND s.expires_at > ?) AS sessions FROM credentials c ORDER BY created_at", now())
        by_invite: dict[int, list] = {}
        for c in creds:
            by_invite.setdefault(c["invite_id"], []).append(c)
        names = {i["id"]: i["name"] for i in invites}

        pending = [c for c in creds if c["status"] == "pending"]
        pending_rows = "".join(f"""
<tr><td>{escape(names.get(c['invite_id'], '?'))}</td><td>{escape(c['label'] or '—')}</td>
<td><span class=code style='font-size:20px;margin:0'>{escape(c['pairing_code'])}</span></td>
<td>{fmt_time(c['created_at'])}</td>
<td class=row>
  <form method=post action=/credentials/{c['credential_id'].hex()}/approve><button class=small>Approve</button></form>
  <form method=post action=/credentials/{c['credential_id'].hex()}/delete><button class='small danger'>Reject</button></form>
</td></tr>""" for c in pending) or "<tr><td colspan=5 class=muted>Nothing waiting.</td></tr>"

        people = []
        for inv in invites:
            devices = "".join(f"""
<tr><td>{escape(c['label'] or '—')}</td><td><span class='pill {c['status']}'>{c['status']}</span></td>
<td>{'synced' if c['backed_up'] else 'device-bound'}</td>
<td>{fmt_time(c['last_used_at'])}</td><td>{c['sessions']}</td>
<td>{'' if c['status'] != 'approved' else
     f"<form method=post action=/credentials/{c['credential_id'].hex()}/revoke><button class='small danger'>Revoke</button></form>"}</td></tr>"""
                              for c in by_invite.get(inv["id"], []))
            link_state = ("expired" if inv["link_expires_at"] < now()
                          else f"open until {fmt_time(inv['link_expires_at'])}")
            controls = "" if inv["revoked"] else f"""
<div class=row style='margin-top:10px'>
  <form method=post action=/invites/{inv['id']}/scopes><input name=scopes value='{escape(inv['scopes'])}' size=24><button class=small>Set scopes</button></form>
  <form method=post action=/invites/{inv['id']}/access><input name=days placeholder='days (blank = forever)' size=18><button class=small>Set access</button></form>
  <form method=post action=/invites/{inv['id']}/relink><button class=small>New link</button></form>
  <form method=post action=/invites/{inv['id']}/revoke onsubmit="return confirm('Revoke {escape(inv['name'])} and all their passkeys?')"><button class='small danger'>Revoke all</button></form>
</div>"""
            people.append(f"""
<div class=card style='margin-bottom:12px'>
  <div class=row style='justify-content:space-between'><strong>{escape(inv['name'])}</strong>
    <span class=muted>scopes: {escape(inv['scopes'])} · access: {fmt_access(inv)} ·
    devices {inv['used_count']}/{inv['max_devices']} · link {link_state}</span></div>
  {f"<table style='margin-top:8px'><tr><th>Device</th><th>Status</th><th>Type</th><th>Last login</th><th>Sessions</th><th></th></tr>{devices}</table>" if devices else ""}
  {controls}
</div>""")

        disc = store.get_meta("discovery")
        if not cfg.traefik_api_url:
            disc_html = "<p class=muted>Discovery is off (TRAEFIK_API_URL is not set).</p>"
        elif disc is None:
            disc_html = "<p class=muted>Waiting for the first poll.</p>"
        else:
            state = ("<span class='pill approved'>ok</span>" if disc["ok"] else
                     f"<span class='pill revoked'>failing</span> {escape(disc.get('error') or '')}")
            findings = lint(store.routers(), policies.get(), cfg,
                            store.get_meta("forwardauth_middlewares"))
            rows = "".join(f"<tr><td><span class='pill {'revoked' if f.severity == 'error' else 'pending'}'>"
                           f"{f.severity}</span></td><td>{escape(f.router)}</td><td>{escape(f.message)}</td></tr>"
                           for f in findings) or "<tr><td colspan=3 class=muted>No findings.</td></tr>"
            disc_html = (f"<p>Traefik API: {state} · last success {fmt_time(disc.get('ok_at'))}"
                         f" · {disc.get('routers', 0)} routers</p>"
                         f"<table><tr><th></th><th>Router</th><th>Finding</th></tr>{rows}</table>")

        scope_names = policies.get().scope_names
        hint = ", ".join(scope_names) + (", " if scope_names else "") + "* (everything)"
        body = f"""
<div class=row style='justify-content:space-between'><h1>Gateway admin</h1>
  <div class=row><a href=/scopes>Scopes &amp; public list</a>
  <form method=post action=/logout><button class=small>Sign out</button></form></div></div>
{flash}
<h2>Waiting for approval</h2>
<div class=card><table><tr><th>Person</th><th>Device</th><th>Pairing code</th><th>Created</th><th></th></tr>{pending_rows}</table></div>
<h2>Traefik</h2>
<div class=card>{disc_html}</div>
<h2>New invite</h2>
<form class=card method=post action=/invites>
  <div class=grid>
    <div><label>Name</label><input name=name required placeholder="Alice"></div>
    <div><label>Scopes</label><input name=scopes required placeholder="grafana n8n"></div>
    <div><label>Max devices</label><input name=max_devices type=number min=1 value=3></div>
    <div><label>Link valid (days)</label><input name=link_days type=number min=0.01 step=any value=7></div>
    <div><label>Access after approval (days)</label><input name=access_days type=number min=0.01 step=any placeholder="blank = indefinite"></div>
  </div>
  <p class=muted>Scopes: {escape(hint)}</p>
  <button>Create invite</button>
</form>
<h2>People</h2>
{''.join(people) or "<p class=muted>No invites yet.</p>"}"""
        return HTMLResponse(pages.page("Gateway admin", body))

    def scopes_page(flash: str = "", form: dict | None = None, matches_html: str = "") -> HTMLResponse:
        form = form or {}
        rows = "".join(f"""
<tr><td>{escape(r['scope'])}</td><td><code>{escape(r['pattern'])}</code></td><td>{r['kind']}</td>
<td><form method=post action=/scopes/remove><input type=hidden name=scope value='{escape(r['scope'])}'>
<input type=hidden name=pattern value='{escape(r['pattern'])}'><button class='small danger'>Remove</button></form></td></tr>"""
                       for r in store.scope_patterns()) or "<tr><td colspan=4 class=muted>No scope patterns: every gated host is admin-only.</td></tr>"
        pub = "".join(f"""
<tr><td><code>{escape(r['pattern'])}</code></td><td>{r['kind']}</td>
<td><form method=post action=/public/remove><input type=hidden name=pattern value='{escape(r['pattern'])}'>
<button class='small danger'>Remove</button></form></td></tr>"""
                      for r in store.public_patterns()) or "<tr><td colspan=3 class=muted>Nothing is public.</td></tr>"
        body = f"""
<div class=row style='justify-content:space-between'><h1>Scopes &amp; public list</h1><a href=/>Back</a></div>
{flash}
<p class=muted>Patterns: <code>host.example.com</code> exact · <code>*.x.example.com</code> one label ·
<code>**.x.example.com</code> one or more labels · <code>^regex$</code> anchored regex.
Gated hosts that match no pattern need the <code>*</code> scope.</p>
<h2>Scope patterns</h2>
<div class=card><table><tr><th>Scope</th><th>Pattern</th><th>Kind</th><th></th></tr>{rows}</table></div>
<h2>Add a pattern</h2>
<form class=card method=post action=/scopes>
  <div class=grid>
    <div><label>Scope</label><input name=scope required value='{escape(form.get('scope', ''))}' placeholder=grafana></div>
    <div><label>Pattern</label><input name=pattern required value='{escape(form.get('pattern', ''))}' placeholder='grafana.example.com'></div>
    <div><label>List</label><select name=list><option value=scope>scope</option>
      <option value=public {'selected' if form.get('list') == 'public' else ''}>public list</option></select></div>
  </div><br>
  <div class=row><button name=op value=preview>Preview matches</button><button name=op value=save>Save</button></div>
  {matches_html}
</form>
<h2>Public list</h2>
<p class=muted>Not session-checked. Gateway cookies and spoofed identity headers are still stripped.</p>
<div class=card><table><tr><th>Pattern</th><th>Kind</th><th></th></tr>{pub}</table></div>"""
        return HTMLResponse(pages.page("Scopes · Gateway admin", body))

    def link_flash(name: str, token: str) -> str:
        link = enroll_link(token)
        return f"""<div class=card style='margin-bottom:12px'>
<p>Enrollment link for <strong>{escape(name)}</strong>. It is shown once, so copy it now:</p>
<div class=link id=newlink>{escape(link)}</div><br>
<button class=small onclick="navigator.clipboard.writeText(document.getElementById('newlink').textContent)">Copy</button></div>"""

    # ---- routes --------------------------------------------------------

    async def index(request: Request) -> Response:
        return dashboard() if authed(request) else login_form()

    async def login(request: Request) -> Response:
        if not limiter.allow(client_ip(request, cfg.trusted_proxies)):
            return login_form("Too many attempts. Wait a minute.")
        form = await request.form()
        if not hmac.compare_digest(str(form.get("password", "")).encode(), cfg.admin_password.encode()):
            return login_form("Wrong password.")
        resp = RedirectResponse("/", 303)
        resp.set_cookie(ADMIN_COOKIE, sign(now() + ADMIN_TTL), max_age=ADMIN_TTL,
                        httponly=True, samesite="strict")
        return resp

    async def logout(request: Request) -> Response:
        resp = RedirectResponse("/", 303)
        resp.delete_cookie(ADMIN_COOKIE)
        return resp

    def admin_action(fn):
        async def handler(request: Request) -> Response:
            if not authed(request):
                return RedirectResponse("/", 303)
            form = await request.form()
            try:
                result = fn(request.path_params, form)
            except (ValueError, TypeError) as e:
                return dashboard(f"<p class=err>{escape(str(e))}</p>")
            return result if isinstance(result, Response) else RedirectResponse("/", 303)
        return handler

    def create_invite(params, form):
        name = str(form.get("name", "")).strip()
        scopes = str(form.get("scopes", "")).strip()
        if not name or not scopes:
            raise ValueError("Name and scopes are required.")
        _, token = store.create_invite(
            name, scopes, max(1, int(form.get("max_devices") or 1)),
            float(form.get("link_days") or 7), parse_days(form.get("access_days")))
        return dashboard(link_flash(name, token))

    def relink(params, form):
        inv = store.one("SELECT name FROM invites WHERE id=?", params["id"])
        token = store.relink_invite(params["id"], 7)
        return dashboard(link_flash(inv["name"], token))

    async def scopes_index(request: Request) -> Response:
        return scopes_page() if authed(request) else RedirectResponse("/", 303)

    async def scopes_add(request: Request) -> Response:
        if not authed(request):
            return RedirectResponse("/", 303)
        form = {k: str(v) for k, v in (await request.form()).items()}
        try:
            pattern = compile_pattern(form.get("pattern", ""))
            if form.get("op") == "preview":
                hits = preview(pattern, store.routers())
                items = "".join(f"<li><code>{escape(h)}</code> <span class=muted>{escape(r)}</span></li>"
                                for h, r in hits) or "<li class=muted>No discovered host matches.</li>"
                return scopes_page(form=form, matches_html=(
                    f"<p>{pattern.kind} pattern <code>{escape(pattern.text)}</code> matches:</p><ul>{items}</ul>"))
            if form.get("list") == "public":
                store.add_public(pattern.text)
            else:
                store.add_scope_pattern(form.get("scope", ""), pattern.text, cfg)
        except ValueError as e:
            return scopes_page(f"<p class=err>{escape(str(e))}</p>", form)
        return RedirectResponse("/scopes", 303)

    def cred_id(params) -> bytes:
        return bytes.fromhex(params["cid"])

    return Starlette(routes=[
        Route("/", index),
        Route("/login", login, methods=["POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/scopes", scopes_index),
        Route("/scopes", scopes_add, methods=["POST"]),
        Route("/scopes/remove", admin_action(lambda p, f: store.remove_scope_pattern(
            str(f.get("scope", "")), str(f.get("pattern", ""))) and RedirectResponse("/scopes", 303)),
            methods=["POST"]),
        Route("/public/remove", admin_action(lambda p, f: store.remove_public(
            str(f.get("pattern", ""))) and RedirectResponse("/scopes", 303)), methods=["POST"]),
        Route("/invites", admin_action(create_invite), methods=["POST"]),
        Route("/invites/{id:int}/relink", admin_action(relink), methods=["POST"]),
        Route("/invites/{id:int}/revoke", admin_action(
            lambda p, f: store.revoke_invite(p["id"])), methods=["POST"]),
        Route("/invites/{id:int}/scopes", admin_action(
            lambda p, f: store.set_scopes(p["id"], str(f.get("scopes", "")))), methods=["POST"]),
        Route("/invites/{id:int}/access", admin_action(
            lambda p, f: store.set_access(p["id"], parse_days(f.get("days")))), methods=["POST"]),
        Route("/credentials/{cid}/approve", admin_action(
            lambda p, f: store.approve(cred_id(p))), methods=["POST"]),
        Route("/credentials/{cid}/revoke", admin_action(
            lambda p, f: store.revoke(cred_id(p))), methods=["POST"]),
        Route("/credentials/{cid}/delete", admin_action(
            lambda p, f: store.delete_credential(cred_id(p))), methods=["POST"]),
    ])
