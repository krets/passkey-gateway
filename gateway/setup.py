"""Setup mode: the gateway runs unconfigured until the wizard stores its identity.

The LAN listener serves only the wizard, reached with a one-time token from the
log (and the setup-token file next to the database). The auth listener fails
closed: /verify answers 503 and every page says the gateway is being set up.
Saving stores the identity settings, creates the first admin and shows its invite
link once, then asks the process to restart into normal mode.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from html import escape

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from . import checks, pages
from .config import Config, env_identity, from_env, merged_env
from .public import RateLimit
from .store import Store

log = logging.getLogger("gateway.setup")

SETUP_COOKIE = "pkg_setup"
INVITE_TTL = 7 * 86400
MIN_PASSWORD = 12
LABELS = {
    "GATEWAY_RP_ID": "Passkey domain (RP ID)",
    "GATEWAY_COOKIE_DOMAIN": "Cookie domain",
    "GATEWAY_AUTH_HOST": "Sign-in host",
    "GATEWAY_ADMIN_HOST": "Admin host",
    "GATEWAY_RP_NAME": "Site name",
}
ADVANCED = ("GATEWAY_AUTH_HOST", "GATEWAY_ADMIN_HOST", "GATEWAY_RP_ID", "GATEWAY_COOKIE_DOMAIN",
            "GATEWAY_RP_NAME")


def token_path(cfg: Config) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(cfg.db_path)), "setup-token")


def write_token(path: str, token: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")


def remove_token(cfg: Config) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(token_path(cfg))


def derive(zone: str, overrides: dict[str, str]) -> dict[str, str]:
    """The identity settings for a protected zone; non-blank overrides win."""
    zone = zone.strip().lower().strip(".")
    derived = {
        "GATEWAY_RP_ID": zone,
        "GATEWAY_COOKIE_DOMAIN": zone,
        "GATEWAY_AUTH_HOST": f"auth.{zone}" if zone else "",
        "GATEWAY_ADMIN_HOST": f"admin.{zone}" if zone else "",
        "GATEWAY_RP_NAME": zone,
    }
    for k, v in overrides.items():
        v = v.strip()
        if v:
            derived[k] = v if k == "GATEWAY_RP_NAME" else v.lower().strip(".")
    return derived


@dataclass
class Result:
    """What the wizard did, for the page shown once after saving."""
    cfg: Config
    invite: str | None
    admin_name: str


def apply(env: dict[str, str], store: Store, form: dict[str, str]) -> Result | list[str]:
    """Validate the wizard's form and, if it is consistent, store it. Returns the
    problems otherwise; nothing is written then."""
    locked = env_identity(env)
    zone = form.get("zone", "")
    values = derive(zone, {k: form.get(k, "") for k in ADVANCED})
    values = {k: v for k, v in values.items() if k not in locked}
    cfg = from_env(merged_env(env, values))
    problems = cfg.identity_problems()
    if any("must be set" in p for p in problems):
        problems = ["Enter the protected zone."]
    elif not cfg.admin_host:
        problems.append("The admin host is required.")
    if not problems:
        problems += store.policy_problems(cfg)
    admin_name = form.get("admin_name", "").strip()
    need_admin = not store.has_admin()
    if need_admin and not admin_name:
        problems.append("Enter a name for the first admin.")
    password, again = form.get("password", ""), form.get("password2", "")
    if password or again:
        if password != again:
            problems.append("The two break-glass passwords differ.")
        elif len(password) < MIN_PASSWORD:
            problems.append(f"The break-glass password needs at least {MIN_PASSWORD} characters.")
    if problems:
        return problems

    store.save_settings(values)
    store.audit("setup", "settings.save", None, None, values)
    if password:
        store.set_lan_password(password)
        store.audit("setup", "lan.password_set")
    invite = None
    if need_admin:
        account = store.create_account(admin_name, "*", max(cfg.default_max_passkeys, 2), None,
                                       admin=True)
        _, token = store.create_invite(account, INVITE_TTL, "setup", preapproved=True)
        invite = f"{cfg.auth_origin}/enroll#{token}"
        store.audit("setup", "account.create", admin_name, None,
                    {"scopes": "*", "admin": True}, account_id=account)
    return Result(cfg, invite, admin_name)


def traefik_steps(c: Config) -> str:
    """What is left outside the gateway for its hosts to answer over HTTPS."""
    hosts = [h for h in (c.auth_host, c.admin_host) if h]
    if not c.traefik_dynamic_dir:
        lines = "\n".join([f"GATEWAY_AUTH_HOST={c.auth_host}", f"GATEWAY_ADMIN_HOST={c.admin_host}"])
        return f"""<h2>Traefik</h2>
<p>The gateway's routes come from its Docker labels, which read <code>.env</code>. Make sure it
has these lines, then run <code>docker compose up -d</code>:</p><pre>{escape(lines)}</pre>
<p class=muted>The link only works once that host answers over HTTPS through Traefik.</p>"""
    if c.cert_wildcard:
        records = f"*.{c.cert_domain}"
        cert = (f"Traefik requests the wildcard certificate <code>*.{escape(c.cert_domain)}</code> "
                "with the DNS challenge.")
    else:
        records = " and ".join(hosts)
        cert = ("Traefik requests a certificate for each host with the TLS-ALPN challenge, so port "
                "443 must be reachable from the internet. For a wildcard certificate instead (no "
                "inbound port needed, host names stay out of certificate logs), set "
                "<code>TRAEFIK_DNS_PROVIDER</code> and its credentials in <code>.env</code>.")
    return f"""<h2>Traefik</h2>
<p>Traefik has the gateway's routes already: the gateway wrote them to its configuration
directory. What remains:</p>
<ul><li>DNS: <code>{escape(records)}</code> must point at this server. A wildcard record
<code>*.{escape(c.cookie_domain)}</code> covers every service you add later.</li>
<li>{cert}</li></ul>
<p class=muted>The link works once <code>{escape(c.auth_origin)}</code> answers.</p>"""


def dns_report(c: Config, found: list) -> str:
    """The DNS checks, run while saving, and what happens after the restart."""
    rows = "".join(f"<li><span class='pill {f.severity}'>{escape(f.severity)}</span> "
                   f"{escape(f.message)}</li>" for f in found)
    return f"""<h2>Checks</h2>{f"<ul class=checks>{rows}</ul>" if rows else ""}
<p class=muted>After the restart the gateway checks that <code>{escape(c.auth_origin)}</code> reaches
it, every minute until it does, and logs the outcome (<code>docker compose logs -f gateway</code>).
<code>docker compose exec gateway gatewayctl check</code> runs the checks at once.</p>"""


def setup_url(cfg: Config, token: str) -> str:
    return f"http://localhost:{cfg.admin_lan_listen[1]}/setup?token={token}"


def auth_app(cfg: Config) -> Starlette:
    """The auth listener in setup mode: nothing passes, nothing is served."""
    headers = pages.security_headers()

    async def verify(request: Request) -> Response:
        return PlainTextResponse("This gateway is being set up", 503, headers=headers)

    async def health(request: Request) -> Response:
        return PlainTextResponse("ok (setup mode)")

    async def other(request: Request) -> Response:
        return HTMLResponse(pages.page("Being set up", """<div class=card><h1>Being set up</h1>
<p>This gateway is not configured yet. Its administrator finishes setup on the server.</p></div>""",
                                       narrow=True), 503, headers=headers)

    return Starlette(routes=[
        Route("/verify", verify), Route("/healthz", health), Route("/static/{name}", pages.static),
        Route("/{path:path}", other, methods=["GET", "HEAD", "POST"]),
    ])


def wizard_app(env: dict[str, str], cfg: Config, store: Store, problems: list[str], token: str,
               on_done: Callable[[], None]) -> Starlette:
    """The setup wizard on the LAN listener."""
    headers = pages.security_headers()
    limiter = RateLimit(per_minute=cfg.admin_rate_limit_per_minute)
    sessions: dict[str, str] = {}   # setup cookie -> CSRF token, in memory: a restart ends them
    done = False

    def html(body: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(pages.page("Gateway setup", body, narrow=True), status, headers=headers)

    def csrf_of(request: Request) -> str | None:
        return sessions.get(request.cookies.get(SETUP_COOKIE, ""))

    def origin_ok(request: Request) -> bool:
        origin = request.headers.get("origin", "")
        if origin == "null":
            return request.headers.get("sec-fetch-site") == "same-origin"
        return bool(origin) and hmac.compare_digest(
            origin, f"{request.url.scheme}://{request.headers.get('host', '')}")

    def locked_note(var: str) -> str:
        return f"<span class=muted>set by {var}</span>"

    def field(var: str, value: str, locked: dict[str, str], placeholder: str = "") -> str:
        label = f"<label for={var}>{LABELS[var]}</label>"
        if var in locked:
            return (f"{label}<input id={var} value='{escape(locked[var])}' readonly disabled> "
                    f"{locked_note(var)}")
        ph = f" placeholder='{escape(placeholder)}'" if placeholder else ""
        return f"{label}<input id={var} name={var} value='{escape(value)}'{ph}>"

    def form_page(csrf: str, form: dict[str, str] | None = None, errors: list[str] | None = None,
                  status: int = 200) -> HTMLResponse:
        form = form or {}
        locked = env_identity(env)
        stored = store.settings()
        zone = form.get("zone") if form else (
            stored.get("GATEWAY_COOKIE_DOMAIN") or locked.get("GATEWAY_COOKIE_DOMAIN")
            or locked.get("GATEWAY_RP_ID") or "")
        shown = errors if errors is not None else [p for p in problems if "must be set" not in p]
        err = ("<div class='card flash err' role=alert><ul>"
               + "".join(f"<li>{escape(p)}</li>" for p in shown) + "</ul></div>") if shown else ""
        advanced = "".join(field(v, form.get(v, ""), locked, "derived from the zone")
                           for v in ADVANCED)
        open_adv = " open" if any(form.get(v) for v in ADVANCED) else ""
        if store.has_admin():
            admin = "<p class=muted>An admin account already exists, so no new one is created.</p>"
        else:
            admin = (f"<label for=admin_name>First admin's name</label><input id=admin_name "
                     f"name=admin_name value='{escape(form.get('admin_name', 'admin'))}'>"
                     "<p class=muted>Setup creates this account with access to every service "
                     "and the admin panel, and shows a link to create its passkey.</p>")
        return html(f"""{err}<div class=card><h1>Set up the gateway</h1>
<form method=post action=/setup>
<input type=hidden name=csrf value='{escape(csrf)}'>
<label for=zone>Protected zone</label>
<input id=zone name=zone value='{escape(zone)}' placeholder='h.example.com' autofocus>
<p class=muted>Every service under this domain is protected: sign in at
<code>auth.&lt;zone&gt;</code>, administer at <code>admin.&lt;zone&gt;</code>, and the session
cookie is scoped to the zone. Hosts outside it, such as other sites on the same Traefik,
are left alone. Use a subdomain you keep for protected services, not your whole domain.</p>
<details{open_adv}><summary>Advanced</summary>
<p class=muted>Leave blank to derive from the zone. Changing the passkey domain later
invalidates every passkey.</p>{advanced}</details>
<h2>People</h2>{admin}
<h2>Break-glass password</h2>
<p class=muted>Optional. Signs in to this LAN admin page (port {cfg.admin_lan_listen[1]}) when no
passkey works. Without one, the LAN admin is off after setup and
<code>docker compose exec gateway gatewayctl</code> is the way back in.
{"ADMIN_PASSWORD in the environment takes precedence." if cfg.admin_password else ""}</p>
<label for=password>Password</label><input id=password name=password type=password
autocomplete=new-password>
<label for=password2>Again</label><input id=password2 name=password2 type=password
autocomplete=new-password>
<br><br><button class=primary>Save and finish setup</button>
</form></div>""", status)

    def done_page(result: Result, found: list) -> HTMLResponse:
        c = result.cfg
        invite = (f"""<p>Create the passkey for <strong>{escape(result.admin_name)}</strong> with this
link. It works once, for 7 days, and is shown only now, so copy it:</p>
<div class=linkrow><div class=link>{escape(result.invite)}</div></div>
<p class=muted>Lost it? <code>gatewayctl list-accounts</code> shows the account's id, and
<code>gatewayctl issue-invite --account &lt;id&gt; --preapprove</code> issues another (run both
with <code>docker compose exec gateway</code>).</p>""" if result.invite else "")
        return html(f"""<div class=card><h1>Setup saved</h1>
<p>The gateway is restarting with these settings. Signing in happens at
<code>{escape(c.auth_origin)}</code>, the admin panel at <code>{escape(c.admin_origin)}</code>.</p>
{invite}{traefik_steps(c)}{dns_report(c, found)}</div>""")

    async def setup_get(request: Request) -> Response:
        given = request.query_params.get("token")
        if given is not None:
            if not limiter.allow(request.client.host if request.client else ""):
                return html("<div class=card><p>Too many attempts. Wait a minute.</p></div>", 429)
            if done or not hmac.compare_digest(given, token):
                log.warning("Setup: wrong or stale token")
                return html("""<div class=card><h1>Setup link expired</h1><p>This link is not the
current one. Run <code>docker compose logs gateway</code> for the current link.</p></div>""", 403)
            sid = secrets.token_urlsafe(32)
            sessions[sid] = secrets.token_urlsafe(24)
            resp = RedirectResponse("/setup", 303, headers=headers)
            resp.set_cookie(SETUP_COOKIE, sid, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https")
            return resp
        csrf = csrf_of(request)
        if csrf is None or done:
            return html("""<div class=card><h1>Gateway setup</h1><p>Open the setup link from the log:
<code>docker compose logs gateway</code>. It is also in the file <code>setup-token</code> next to the
database.</p></div>""", 401)
        return form_page(csrf)

    async def setup_post(request: Request) -> Response:
        nonlocal done
        if not origin_ok(request):
            return PlainTextResponse("Cross-origin request refused", 403, headers=headers)
        csrf = csrf_of(request)
        if csrf is None or done:
            return PlainTextResponse("Open the setup link first", 401, headers=headers)
        form = {k: str(v) for k, v in (await request.form()).items()}
        if not hmac.compare_digest(form.get("csrf", ""), csrf):
            return PlainTextResponse("Invalid CSRF token", 403, headers=headers)
        result = apply(env, store, form)
        if isinstance(result, list):
            kept = {k: v for k, v in form.items() if k not in ("password", "password2", "csrf")}
            return form_page(csrf, kept, result, 400)
        done = True
        sessions.clear()
        log.info("Setup saved: auth host %s, admin host %s; restarting", result.cfg.auth_host,
                 result.cfg.admin_host)
        try:
            found = await asyncio.to_thread(checks.run, result.cfg, store, reach=False)
        except Exception as e:  # noqa: BLE001 - advisory; never blocks finishing setup
            log.warning("DNS checks failed to run: %s", e)
            found = []
        resp = done_page(result, found)

        async def finish() -> None:
            await asyncio.sleep(0.5)  # let the response reach the browser first
            on_done()
        resp.background = BackgroundTask(finish)
        return resp

    async def root(request: Request) -> Response:
        return RedirectResponse("/setup", 303, headers=headers)

    return Starlette(routes=[
        Route("/", root), Route("/static/{name}", pages.static),
        Route("/setup", setup_get, methods=["GET", "HEAD"]),
        Route("/setup", setup_post, methods=["POST"]),
    ])


def announce(cfg: Config, problems: list[str], token: str) -> None:
    """Log why the gateway is in setup mode and how to reach the wizard."""
    path = token_path(cfg)
    try:
        write_token(path, token)
    except OSError as e:
        log.warning("Could not write %s: %s", path, e)
    missing = [p for p in problems if "must be set" not in p]
    log.warning("Setup mode: the gateway is not configured, and lets nothing through.")
    for p in missing:
        log.warning("  - %s", p)
    log.warning("Finish setup at %s", setup_url(cfg, token))
    log.warning("(port %s on the address ADMIN_LAN_BIND publishes; from another machine: "
                "ssh -L %s:localhost:%s <this server>)", cfg.admin_lan_listen[1],
                cfg.admin_lan_listen[1], cfg.admin_lan_listen[1])
