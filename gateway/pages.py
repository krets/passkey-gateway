"""HTML for the auth host and admin UI. Deliberately dependency-free.

Every page is served under a strict CSP: styles and scripts come only from
/static, with no inline <script>, <style>, style= or on*= attributes."""

from __future__ import annotations

import pathlib
from html import escape

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response

STATIC_DIR = pathlib.Path(__file__).parent / "static"
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8"}
STATIC_FILES = {p.name: p.read_bytes() for p in STATIC_DIR.iterdir() if p.suffix in STATIC_TYPES}


def static(request: Request) -> Response:
    name = request.path_params["name"]
    if name not in STATIC_FILES:
        return PlainTextResponse("Not found", 404)
    return Response(STATIC_FILES[name], media_type=STATIC_TYPES[pathlib.Path(name).suffix],
                    headers={"Cache-Control": "no-cache"})


def csp(style_origin: str = "") -> str:
    styles = f"'self' {style_origin}".strip()
    return ("default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self';"
            f" style-src {styles}; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def security_headers(style_origin: str = "", *, no_store: bool = True) -> dict[str, str]:
    h = {"Content-Security-Policy": csp(style_origin), "X-Frame-Options": "DENY",
         "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}
    if no_store:
        h["Cache-Control"] = "no-store"
    return h


def page(title: str, body: str, *, narrow: bool = False, scripts: tuple[str, ...] = (),
         asset_base: str = "", meta: dict[str, str] | None = None) -> str:
    js = "".join(f"<script src='{asset_base}/static/{s}' defer></script>" for s in scripts)
    metas = "".join(f"<meta name={k} content='{escape(v)}'>" for k, v in (meta or {}).items())
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=referrer content=no-referrer>{metas}"
            f"<title>{escape(title)}</title>"
            f"<link rel=stylesheet href='{asset_base}/static/app.css'>{js}</head>"
            f"<body><main class='{'narrow' if narrow else ''}'>{body}</main></body></html>")


def login_page(site: str, signed_in_as: str | None) -> str:
    who = ""
    if signed_in_as:
        who = (f"<p class=muted>Signed in as {escape(signed_in_as)}.</p>"
               "<form method=post action=/logout><button>Sign out</button></form><br>")
    return page(f"Sign in · {site}", f"""
<div class=card>
  <h1>{escape(site)}</h1>
  {who}
  <button id=go class=primary>Sign in with passkey</button>
  <div id=pending hidden><p class=muted>This passkey is waiting for approval. Give the admin this code:</p>
    <div class=code id=pcode></div></div>
  <div id=err class=err></div>
</div>""", narrow=True, scripts=("webauthn.js", "login.js"))


def enroll_page(site: str) -> str:
    return page(f"Set up passkey · {site}", f"""
<div class=card>
  <h1>Set up a passkey</h1>
  <div id=form>
    <p class=muted>Create a passkey for {escape(site)} on this device.
      It stays inactive until the admin approves it.</p>
    <label for=label>Device name (optional)</label>
    <input id=label maxlength=60 placeholder="e.g. Pixel 9, MacBook">
    <br><br><button id=go class=primary>Create passkey</button>
  </div>
  <div id=done hidden>
    <p>Passkey created. Send the admin this pairing code so they can approve it:</p>
    <div class=code id=pcode></div>
    <p class=muted>After approval, sign in at <a href="/">{escape(site)}</a>.</p>
  </div>
  <div id=ready hidden>
    <p>Passkey created and already approved.</p>
    <p><a href="/">Sign in to {escape(site)}</a></p>
  </div>
  <div id=err class=err></div>
</div>""", narrow=True, scripts=("webauthn.js", "enroll.js"))


def message_page(title: str, text: str, link: str | None = None, asset_base: str = "") -> str:
    a = f"<p><a href='{escape(link)}'>Sign in with a different passkey</a></p>" if link else ""
    return page(title, f"<div class=card><h1>{escape(title)}</h1><p>{escape(text)}</p>{a}</div>",
                narrow=True, asset_base=asset_base)
