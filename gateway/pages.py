"""HTML for the auth host and admin UI. Deliberately dependency-free.

Every page is served under a strict CSP: styles and scripts come only from
/static, with no inline <script>, <style>, style= or on*= attributes."""

from __future__ import annotations

import pathlib
import time
from html import escape

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

STATIC_DIR = pathlib.Path(__file__).parent / "static"
STATIC_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}
STATIC_FILES = {p.name: p.read_bytes() for p in STATIC_DIR.iterdir() if p.suffix in STATIC_TYPES}

COPY_ICON = (
    "<svg class=ic-copy viewBox='0 0 24 24' fill=none stroke=currentColor stroke-width=2 "
    "stroke-linecap=round stroke-linejoin=round aria-hidden=true>"
    "<rect x=9 y=9 width=13 height=13 rx=2 />"
    "<path d='M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'/></svg>"
    "<svg class=ic-ok viewBox='0 0 24 24' fill=none stroke=currentColor stroke-width=2.2 "
    "stroke-linecap=round stroke-linejoin=round aria-hidden=true>"
    "<path d='M20 6 9 17l-5-5'/></svg>"
)


def copy_button(target_id: str, label: str = "Copy link") -> str:
    return (f"<button class=copybtn type=button data-copy={escape(target_id)} "
            f"aria-label='{escape(label)}' title='{escape(label)}'>{COPY_ICON}</button>")


def static(request: Request) -> Response:
    name = request.path_params["name"]
    if name not in STATIC_FILES:
        return PlainTextResponse("Not found", 404)
    headers = {"Cache-Control": "no-cache"}
    if name.endswith((".css", ".svg", ".woff2")):
        # Denial pages on hosts outside the zone load assets cross-site; a proxy-wide
        # Cross-Origin-Resource-Policy: same-site would otherwise block them there.
        headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    if name.endswith(".woff2"):
        headers["Access-Control-Allow-Origin"] = "*"
    if name.endswith(".svg"):
        headers["Content-Security-Policy"] = "default-src 'none'"
        headers["X-Content-Type-Options"] = "nosniff"
    return Response(STATIC_FILES[name], media_type=STATIC_TYPES[pathlib.Path(name).suffix],
                    headers=headers)


def favicon(request: Request) -> Response:
    return Response(STATIC_FILES["favicon.svg"], media_type="image/svg+xml", headers={
        "Cache-Control": "no-cache",
        "Cross-Origin-Resource-Policy": "cross-origin",
        "Content-Security-Policy": "default-src 'none'",
        "X-Content-Type-Options": "nosniff",
    })


def csp(style_origin: str = "") -> str:
    assets = f"'self' {style_origin}".strip()
    return (f"default-src 'none'; script-src 'self'; connect-src 'self'; img-src {assets};"
            f" style-src {assets}; font-src {assets}; form-action 'self';"
            " base-uri 'none'; frame-ancestors 'none'")


def security_headers(style_origin: str = "", *, no_store: bool = True) -> dict[str, str]:
    h = {"Content-Security-Policy": csp(style_origin), "X-Frame-Options": "DENY",
         "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}
    if no_store:
        h["Cache-Control"] = "no-store"
    return h


def page(title: str, body: str, *, narrow: bool = False, mid: bool = False,
         scripts: tuple[str, ...] = (), asset_base: str = "",
         meta: dict[str, str] | None = None, header: str = "") -> str:
    js = "".join(f"<script src='{asset_base}/static/{s}' defer></script>" for s in scripts)
    metas = "".join(f"<meta name={k} content='{escape(v)}'>" for k, v in (meta or {}).items())
    cls = "narrow" if narrow else "mid" if mid else ""
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=referrer content=no-referrer>{metas}"
            f"<title>{escape(title)}</title>"
            f"<link rel=icon href='{asset_base}/static/favicon.svg' type=image/svg+xml>"
            f"<link rel=stylesheet href='{asset_base}/static/app.css'>{js}</head>"
            f"<body>{header}<main class='{cls}'>{body}</main></body></html>")


def topbar(site: str, admin_url: str | None, current: str = "") -> str:
    """The bar across the top of the signed-in pages on the auth host."""
    def link(href: str, label: str) -> str:
        on = " class=on aria-current=page" if href == current else ""
        return f"<a href='{escape(href)}'{on}>{label}</a>"
    admin = link(admin_url, "Admin panel") if admin_url else ""
    return f"""<header class=topbar><a class=brand href=/><img src=/static/favicon.svg alt='' width=18 height=18> {escape(site)}</a><span class=spacer></span>
{link("/account", "Your passkeys")}{admin}
<form method=post action=/logout><button class=linkish>Sign out</button></form></header>"""


def card_bar(site: str, stamp: str, asset_base: str = "") -> str:
    """Equipment-label header for standalone auth, setup, and error cards."""
    return (f"<div class=card-bar><span class=card-brand>"
            f"<img src='{asset_base}/static/favicon.svg' alt='' width=18 height=18>"
            f"<span>{escape(site)}</span></span>"
            f"<span class=stamp>{escape(stamp)}</span></div>")


def login_page(site: str, signed_in_as: str | None, admin_url: str | None = None,
               switching_from: str | None = None) -> str:
    if signed_in_as:
        return page(site, f"""
<div class='card card-ok'>{card_bar(site, "SIGNED IN")}
  <h1>You're signed in</h1>
  <p>Signed in as <strong>{escape(signed_in_as)}</strong>. Your services will let you straight
  in from this browser.</p>
  <div class='row mt-lg'><a class='btn primary' href='/account'>Your passkeys</a>{f"<a class='btn' href='{escape(admin_url)}'>Admin panel</a>" if admin_url else ""}</div>
</div>""", narrow=True, header=topbar(site, admin_url))
    switch = (f"<p class=instr>Signed in as <strong>{escape(switching_from)}</strong>. "
              "Choose a different passkey to continue.</p>" if switching_from else "")
    return page(f"Sign in · {site}", f"""
<div class='card card-accent' id=login-card>{card_bar(site, "SIGN IN")}
  <h1>Sign in</h1>{switch}
  <button id=go class=primary>Sign in with passkey</button>
  <div id=pending class=pending-box hidden><p class=instr>This passkey is waiting for admin approval. Give them this code:</p>
    <div class=coderow><div class=code id=pcode></div>{copy_button("pcode", "Copy code")}</div></div>
  <div id=err class=err></div>
</div>""", narrow=True, scripts=("webauthn.js", "copy.js", "login.js"))


def enroll_page(site: str) -> str:
    return page(f"Set up passkey · {site}", f"""
<div class='card card-accent' id=enroll-card>{card_bar(site, "ENROLL")}
  <h1>Set up a passkey</h1>
  <div id=form>
    <p class=instr>Create a passkey for {escape(site)} on this device.
      This link works once.</p>
    <label for=label>Device name (optional)</label>
    <input id=label maxlength=60 placeholder="e.g. Pixel 9, MacBook">
    <button id=go class='primary mt-lg'>Create passkey</button>
  </div>
  <div id=done class=pending-box hidden>
    <p class=instr>Passkey created. Send the admin this pairing code so they can approve it:</p>
    <div class=coderow><div class=code id=pcode></div>{copy_button("pcode", "Copy code")}</div>
    <div class='row mt-lg'><a class='btn' href="/">Back to {escape(site)}</a></div>
  </div>
  <div id=ready hidden>
    <p>Passkey created. You are signed in and ready to go.</p>
    <div class='row mt-lg'><a class='btn primary' href="/">Continue to {escape(site)}</a><span id=ready-admin hidden><a class='btn' id=ready-admin-link href="">Open admin panel</a></span></div>
  </div>
  <div id=err class=err></div>
</div>""", narrow=True, scripts=("webauthn.js", "copy.js", "enroll.js"))


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "never"


def account_page(site: str, acct, ident, creds, invites, used: int, cap: int, blocked: str,
                 ttl_minutes: int, require_approval: bool, admin_url: str | None = None) -> str:
    rows = []
    for c in creds:
        if c["status"] == "revoked":
            continue
        current = c["credential_id"] == ident.credential_id
        here = " <span class='pill ok'>signed in with this one</span>" if current else ""
        state = "" if c["status"] == "approved" else " <span class='pill pending'>waiting for approval</span>"
        name = escape(c["label"] or "passkey")
        remove = ("" if current else f"<button class='small danger' data-revoke={c['credential_id'].hex()} "
                  f"data-name='{name}'>Revoke</button>")
        rows.append(f"<tr><td>{name}{here}{state}</td>"
                    f"<td data-label='Kind'>{'synced' if c['backed_up'] else 'this device only'}</td>"
                    f"<td data-label='Last sign-in'>{_when(c['last_used_at'])}</td><td class=acts>{remove}</td></tr>")
    open_rows = "".join(
        f"<tr><td>invite link</td><td data-label='Expires'>{_when(i['expires_at'])}</td><td data-label='Last sign-in'>—</td>"
        f"<td class=acts><button class='small danger' data-cancel={i['id']}>Cancel</button></td></tr>"
        for i in invites)
    approval = " The admin then approves it with the code it shows." if require_approval else ""
    add = (f"<p class=instr>{escape(blocked)}</p>" if blocked else f"""
<p class=instr>Adding a passkey makes a one-time link that works for {ttl_minutes} minutes.
Open it on the new device (or send it to yourself) and create the passkey there.{approval}</p>
<button id=add class=primary>Add a passkey</button>""")
    return page(f"Your passkeys · {site}", f"""
<div class='card mid'>
  <h1>Your passkeys</h1>
  <p class=muted>Signed in as <strong>{escape(acct['name'])}</strong> · {used} of {cap} passkey slots used</p>
  <p class=instr>Lost a device? Revoke its passkey here. The passkey you are signed in with
  can only be revoked from another one.</p>
  <div class=table-wrap><table class=account-keys><thead><tr><th>Passkey</th><th>Kind</th><th>Last sign-in</th><th class=acts><span class=sr>Actions</span></th></tr></thead><tbody>{''.join(rows)}{open_rows}</tbody></table></div>
  <div class=mt>{add}</div>
  <div id=newinvite hidden>
    <p>Open this link on the new device. It works once, for {ttl_minutes} minutes:</p>
    <div class=linkrow><div class=link id=newlink></div>
    {copy_button("newlink")}</div>
  </div>
  <div id=err class=err></div>
</div>""", scripts=("webauthn.js", "copy.js", "account.js"),
                header=topbar(site, admin_url, "/account"))


def message_page(title: str, text: str, link: str | None = None, asset_base: str = "",
                 link_text: str = "Sign in with a different passkey",
                 *, site: str = "Passkey gateway", stamp: str = "NOTICE", tone: str = "bad") -> str:
    a = f"<div class='row mt-lg'><a class='btn primary' href='{escape(link)}'>{escape(link_text)}</a></div>" if link else ""
    return page(title, f"<div class='card card-{tone}'>{card_bar(site, stamp, asset_base)}<h1>{escape(title)}</h1><p>{escape(text)}</p>{a}</div>",
                narrow=True, asset_base=asset_base)
