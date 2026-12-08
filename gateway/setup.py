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

from . import checks, detect, pages
from .config import Config, env_settings, from_env, merged_env
from .discovery import GATEWAY_ROUTERS, lint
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


def derive(zone: str, overrides: dict[str, str], host_only: bool = False) -> dict[str, str]:
    """The identity settings for a protected zone; non-blank overrides win. With
    `host_only` the session cookie stays on the auth host (no shared zone)."""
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
    if host_only and not overrides.get("GATEWAY_COOKIE_DOMAIN", "").strip():
        derived["GATEWAY_COOKIE_DOMAIN"] = derived["GATEWAY_AUTH_HOST"]
    return derived


@dataclass
class Result:
    """What the wizard did, for the page shown once after saving."""
    cfg: Config
    invite: str | None
    admin_name: str
    traefik: detect.Traefik | None = None   # an existing Traefik, as detected


def apply(env: dict[str, str], store: Store, form: dict[str, str],
          traefik: detect.Traefik | None = None) -> Result | list[str]:
    """Validate the wizard's form and, if it is consistent, store it. Returns the
    problems otherwise; nothing is written then. `traefik` is what detection found
    on an existing Traefik; its API address is stored for discovery."""
    locked = env_settings(env)
    zone = form.get("zone", "")
    values = derive(zone, {k: form.get(k, "") for k in ADVANCED}, form.get("cookie") == "host")
    if traefik is not None and traefik.found:
        values["TRAEFIK_API_URL"] = traefik.api_url
    values = {k: v for k, v in values.items() if k not in locked}
    cfg = from_env(merged_env(env, values))
    problems = cfg.identity_problems()
    if any("must be set" in p for p in problems):
        problems = ["Enter the protected zone."]
    elif not cfg.admin_host:
        problems.append("The admin host is required.")
    admin_name = form.get("admin_name", "").strip()
    existing = store.q("SELECT id, name FROM accounts WHERE admin=1 AND revoked=0 ORDER BY id LIMIT 1")
    existing_admin = existing[0] if existing else None
    need_admin = existing_admin is None
    reissue = not need_admin and form.get("reissue_invite") == "1"
    open_setup_invites: list[int] = []
    if need_admin and not admin_name:
        problems.append("Enter a name for the first admin.")
    elif reissue:
        open_setup_invites = [i["id"] for i in store.open_invites(existing_admin["id"])
                              if i["created_by"] == "setup"]
        used, cap = store.slots(existing_admin["id"])
        if used - len(open_setup_invites) >= cap:
            problems.append(f"{existing_admin['name']} is already at its passkey limit ({cap}); "
                            "leave the fresh invite unticked and use gatewayctl after setup.")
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
    elif reissue:
        for inv_id in open_setup_invites:
            store.cancel_invite(inv_id)
        inv_id, token = store.create_invite(existing_admin["id"], INVITE_TTL, "setup", preapproved=True)
        invite = f"{cfg.auth_origin}/enroll#{token}"
        admin_name = existing_admin["name"]
        store.audit("setup", "invite.create", f"invite {inv_id} for account {existing_admin['id']}",
                    after={"issued_by": "setup", "ttl_seconds": INVITE_TTL, "preapproved": True},
                    account_id=existing_admin["id"])
    return Result(cfg, invite, admin_name, traefik)


def traefik_summary(t: detect.Traefik | None) -> str:
    """What detection found on an existing Traefik, for the form page."""
    if t is None:
        return ""
    if not t.found:
        return f"""<p><span class='pill warning'>not found</span> No Traefik API answered at
<code>{escape(t.api_url)}</code> ({escape(t.error)}). Give its address below if it runs under
another name. Without it the gateway still works, but cannot read your entrypoint and
certificate resolver or check your routers. The API must be on an internal entrypoint
(<code>--api=true --api.insecure=true</code>, never published).</p>"""
    labels = ("" if t.reads_labels else "<p class=err>This Traefik does not read Docker labels "
              "(<code>providers.docker</code>), which the gateway's routes and middleware use.</p>")
    other = sum(r.base_name not in GATEWAY_ROUTERS for r in t.routers)
    return f"""<p><span class='pill ok'>found</span> Traefik {escape(t.version)} at
<code>{escape(t.api_url)}</code>: HTTPS entrypoint <code>{escape(t.entrypoint or "?")}</code>,
certificate resolver <code>{escape(t.resolver or "none in use")}</code>, {other} routers,
providers {escape(", ".join(t.providers) or "none")}.</p>{labels}"""


def env_snippet(c: Config, env: dict[str, str], t: detect.Traefik | None) -> list[str]:
    """The .env lines an existing Traefik's labels need, from what was detected."""
    lines = [f"GATEWAY_AUTH_HOST={c.auth_host}", f"GATEWAY_ADMIN_HOST={c.admin_host}"]
    if t is not None and t.found:
        if t.entrypoint and t.entrypoint != (env.get("TRAEFIK_ENTRYPOINT") or "websecure"):
            lines.append(f"TRAEFIK_ENTRYPOINT={t.entrypoint}")
        if t.resolver and t.resolver != env.get("TRAEFIK_CERT_RESOLVER"):
            lines.append(f"TRAEFIK_CERT_RESOLVER={t.resolver}")
        if (any(m.split("@")[0] == c.forwardauth_middleware.split("@")[0] for m in t.entrypoint_middlewares)
                and c.protect_mode != "entrypoint"):
            lines.append("PROTECT_MODE=entrypoint")
    return lines


def traefik_steps(c: Config, env: dict[str, str] | None = None, t: detect.Traefik | None = None,
                  store: Store | None = None, *, has_invite: bool = True, step: str = "01") -> str:
    """What is left outside the gateway for its hosts to answer over HTTPS."""
    hosts = [h for h in (c.auth_host, c.admin_host) if h]
    if not c.traefik_dynamic_dir:
        lines = "\n".join(env_snippet(c, env or {}, t))
        fixes = ""
        if t is not None and t.found and store is not None:
            found = [f for f in lint(t.routers, store.load_policy((c.auth_host, c.admin_host)), c)
                     if f.kind in ("ungated", "bypass", "outside-zone")]
            if found:
                fixes = ("<p>Routers on your Traefik that serve the zone without a login, or "
                         "carry it where it cannot work:</p><ul class=checks>"
                         + "".join(f"<li><code>{escape(f.router)}</code>: {escape(f.message)}</li>"
                                   for f in found) + "</ul>")
            elif c.protect_mode == "router":
                fixes = (f"<p class=muted>No router serves {escape(c.service_domain)} yet. To protect "
                         "a service, add <code>traefik.http.routers.&lt;name&gt;.middlewares="
                         f"{escape(c.forwardauth_middleware)}</code> to its labels. "
                         + ("Its host also needs a scope pattern in the admin panel before anyone "
                            "can sign in to it.</p>" if c.host_only else
                            f"A host outside {escape(c.cookie_domain)} also needs a scope pattern "
                            "in the admin panel before anyone can sign in to it.</p>"))
        stored_api = (f"<p class=muted>The gateway will read Traefik's API at "
                      f"<code>{escape(t.api_url)}</code> to check your routers.</p>"
                      if t is not None and t.found else "")
        link_note = ("<p class=muted>The passkey link below only works once the sign-in host "
                     "answers over HTTPS through Traefik.</p>" if has_invite else "")
        return f"""<section class=panel><div class=panel-head><span class=step-num>{step}</span><h2>Traefik</h2></div>
<div class=panel-body><p>The gateway's routes come from its Docker labels, which read <code>.env</code>. Add these
lines to it, then run <code>docker compose up -d</code>:</p><pre>{escape(lines)}</pre>
{stored_api}{fixes}{link_note}</div></section>"""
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
    link_note = (f"<p class=muted>The link works once <code>{escape(c.auth_origin)}</code> answers.</p>"
                 if has_invite else "")
    return f"""<section class=panel><div class=panel-head><span class=step-num>{step}</span><h2>Traefik</h2></div>
<div class=panel-body><p>Traefik has the gateway's routes already: the gateway wrote them to its configuration
directory. What remains:</p>
<ul><li>DNS: <code>{escape(records)}</code> must point at this server. A wildcard record
<code>*.{escape(c.service_domain)}</code> covers every service you add later.</li>
<li>{cert}</li></ul>
{link_note}</div></section>"""


def dns_report(c: Config, found: list) -> str:
    """The DNS checks, run while saving, and what happens after the restart."""
    rows = "".join(f"<li><span class='pill {f.severity}'>{escape(f.severity)}</span> "
                   f"{escape(f.message)}</li>" for f in found)
    return f"""<section class=panel><div class=panel-head><span class=step-num>03</span><h2>Checks</h2></div>
<div class=panel-body>{f"<ul class=checks>{rows}</ul>" if rows else ""}
<p class=muted>After the restart the gateway checks that <code>{escape(c.auth_origin)}</code> reaches
it, every minute until it does, and logs the outcome (<code>docker compose logs -f gateway</code>).
<code>docker compose exec gateway gatewayctl check</code> runs the checks at once.</p></div></section>"""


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
        return HTMLResponse(pages.page("Being set up", f"""<div class='card card-neutral'>{pages.card_bar('Passkey gateway', '503 SETUP')}<h1>Being set up</h1>
<p>This gateway is not configured yet. Its administrator finishes setup on the server.</p></div>""",
                                       narrow=True), 503, headers=headers)

    return Starlette(routes=[
        Route("/verify", verify), Route("/healthz", health),
        Route("/favicon.ico", pages.favicon), Route("/static/{name}", pages.static),
        Route("/{path:path}", other, methods=["GET", "HEAD", "POST"]),
    ])


def wizard_app(env: dict[str, str], cfg: Config, store: Store, problems: list[str], token: str,
               on_done: Callable[[], None]) -> Starlette:
    """The setup wizard on the LAN listener."""
    headers = pages.security_headers()
    limiter = RateLimit(per_minute=cfg.admin_rate_limit_per_minute)
    sessions: dict[str, str] = {}   # setup cookie -> CSRF token, in memory: a restart ends them
    done = False

    def html(body: str, status: int = 200, *, narrow: bool = False) -> HTMLResponse:
        return HTMLResponse(pages.page("Gateway setup", body, narrow=narrow, mid=not narrow,
                                       scripts=("copy.js",)),
                            status, headers=headers)

    def csrf_of(request: Request) -> str | None:
        return sessions.get(request.cookies.get(SETUP_COOKIE, ""))

    def origin_ok(request: Request) -> bool:
        origin = request.headers.get("origin", "")
        if origin == "null":
            return request.headers.get("sec-fetch-site") == "same-origin"
        return bool(origin) and hmac.compare_digest(
            origin, f"{request.url.scheme}://{request.headers.get('host', '')}")

    def locked_note(var: str) -> str:
        return f"<span class='muted field-hint'>set by {var}</span>"

    def error_map(shown: list[str], form: dict[str, str]) -> tuple[list[tuple[str, str]], dict[str, str]]:
        """Map each validation message to its controlling field id."""
        items: list[tuple[str, str]] = []
        by_field: dict[str, str] = {}
        for msg in shown:
            fid = ""
            if "protected zone" in msg.lower():
                fid = "zone"
            elif "first admin" in msg:
                fid = "admin_name"
            elif "passkey limit" in msg:
                fid = "reissue_invite"
            elif "passwords differ" in msg:
                fid = "password2"
            elif "break-glass password" in msg:
                fid = "password"
            elif "Traefik API" in msg or "starts with http://" in msg:
                fid = "TRAEFIK_API_URL"
            elif "admin host is required" in msg:
                fid = "GATEWAY_ADMIN_HOST" if form.get("GATEWAY_ADMIN_HOST", "").strip() else "zone"
            else:
                for var in ADVANCED:
                    if var in msg:
                        fid = var if form.get(var, "").strip() else "zone"
                        break
            items.append((fid, msg))
            if fid and fid not in by_field:
                by_field[fid] = msg
        return items, by_field

    def field_err_attrs(fid: str, by_field: dict[str, str]) -> str:
        return f" aria-invalid=true aria-describedby=err-{fid}" if fid in by_field else ""

    def field_err_html(fid: str, by_field: dict[str, str]) -> str:
        msg = by_field.get(fid)
        return f"<p class=field-err id=err-{fid}>{escape(msg)}</p>" if msg else ""

    def field(var: str, value: str, locked: dict[str, str], placeholder: str = "",
              by_field: dict[str, str] | None = None) -> str:
        by_field = by_field or {}
        label = f"<label for={var}>{LABELS[var]}</label>"
        span = " class=adv-full" if var == "GATEWAY_RP_NAME" else ""
        if var in locked:
            return (f"<div{span}>{label}<input id={var} value='{escape(locked[var])}' readonly disabled> "
                    f"{locked_note(var)}</div>")
        ph = f" placeholder='{escape(placeholder)}'" if placeholder else ""
        inv = field_err_attrs(var, by_field)
        ferr = field_err_html(var, by_field)
        return f"<div{span}>{label}<input id={var} name={var} value='{escape(value)}'{ph}{inv}>{ferr}</div>"

    external = not cfg.traefik_dynamic_dir

    def api_url_of(form: dict[str, str]) -> str:
        return (env_settings(env).get("TRAEFIK_API_URL") or form.get("TRAEFIK_API_URL", "").strip()
                or store.settings().get("TRAEFIK_API_URL", ""))

    def form_page(csrf: str, form: dict[str, str] | None = None, errors: list[str] | None = None,
                  status: int = 200, traefik: detect.Traefik | None = None) -> HTMLResponse:
        form = form or {}
        locked = env_settings(env)
        stored = store.settings()
        known = {**stored, **locked}
        was_host_only = bool(known.get("GATEWAY_COOKIE_DOMAIN")) and (
            known.get("GATEWAY_COOKIE_DOMAIN") == known.get("GATEWAY_AUTH_HOST"))
        zone = form.get("zone", "") if "zone" in form else (
            (known.get("GATEWAY_RP_ID") if was_host_only else known.get("GATEWAY_COOKIE_DOMAIN"))
            or known.get("GATEWAY_RP_ID") or "")
        host_only = form.get("cookie") == "host" if form else was_host_only
        cookie_choice = "".join(
            f"<label class=choice><input type=radio name=cookie value={v}"
            f"{' checked' if (v == 'host') == host_only else ''}> {text}</label>"
            for v, text in (
                ("zone", "<strong>Shared across the zone.</strong> One sign-in covers every "
                         "service under it. Best for a subdomain kept for protected services."),
                ("host", "<strong>Sign-in host only.</strong> For a domain that also holds sites "
                         "with logins of their own, such as <code>www</code> or a Nextcloud: they "
                         "never see the session cookie. Each protected host, the admin host too, "
                         "gets its own session from <code>auth.&lt;zone&gt;</code>, and needs a "
                         "scope before anyone can sign in to it.")))
        shown = errors if errors is not None else [p for p in problems if "must be set" not in p]
        err_items, by_field = error_map(shown, form)
        err = ("<div class='card flash err' role=alert><ul>"
               + "".join(f"<li><a href='#{fid}'>{escape(p)}</a></li>" if fid else f"<li>{escape(p)}</li>"
                         for fid, p in err_items)
               + "</ul></div>") if shown else ""
        advanced = "".join(field(v, form.get(v, ""), locked, "derived from the zone", by_field)
                           for v in ADVANCED)
        has_locked_adv = any(v in locked for v in ADVANCED)
        has_adv_err = any(v in by_field for v in ADVANCED)
        open_adv = " open" if (has_locked_adv or has_adv_err or any(form.get(v) for v in ADVANCED)) else ""
        locked_hint = ("<p class=muted>Fields marked <code>set by …</code> come from "
                       "<code>.env</code>; edit or remove them there to change them.</p>"
                       if has_locked_adv else "")
        existing = store.q("SELECT id, name FROM accounts WHERE admin=1 AND revoked=0 ORDER BY id LIMIT 1")
        if existing:
            reissue = " checked" if form.get("reissue_invite") == "1" else ""
            existing_name = escape(existing[0]["name"])
            admin = (f"<p class=muted>An admin account (<strong>{existing_name}</strong>) already "
                     "exists, so no new one is created.</p>"
                     f"<label class=check><input id=reissue_invite type=checkbox name=reissue_invite value=1{reissue}"
                     f"{field_err_attrs('reissue_invite', by_field)}> "
                     f"Issue a fresh passkey invite link for <strong>{existing_name}</strong> "
                     "<span class=muted>(useful if the domain changed or you lost the first link)</span>"
                     f"</label>{field_err_html('reissue_invite', by_field)}")
        else:
            admin = (f"<label for=admin_name>First admin's name</label><input id=admin_name "
                     f"name=admin_name value='{escape(form.get('admin_name', 'admin'))}'"
                     f"{field_err_attrs('admin_name', by_field)}>{field_err_html('admin_name', by_field)}"
                     "<p class=muted>Setup creates this account with access to every service "
                     "and the admin panel, and shows a link to create its passkey.</p>")
        outside_note = (
            "Hosts outside it, such as other sites on the same Traefik, are left alone unless "
            "you protect them too: give one a scope and it signs in through "
            "<code>auth.&lt;zone&gt;</code>." if external else
            "Every HTTPS router passes the gateway, so a host outside the zone needs a scope "
            "(it then signs in through <code>auth.&lt;zone&gt;</code>) or a place on the "
            "public list.")
        step_people = "03" if external else "02"
        step_pw = "04" if external else "03"
        return html(f"""<header class=setup-head>
<div class=kicker>Passkey gateway</div>
<h1>Initial setup</h1>
<p class='muted intro'>Configure your protected zone, proxy discovery, and initial administrator access.</p>
</header>{err}<form method=post action=/setup class=setup-stack>
<button class=sr tabindex=-1 aria-hidden=true>Save and finish setup</button>
<input type=hidden name=csrf value='{escape(csrf)}'>
<section class=panel>
<div class=panel-head><span class=step-num>01</span><h2>Domain &amp; session cookie</h2></div>
<div class=panel-body>
<label for=zone>Protected zone</label>
<input id=zone name=zone value='{escape(zone)}' placeholder='h.example.com' autofocus{field_err_attrs('zone', by_field)}>
{field_err_html('zone', by_field)}<p class=muted>Sign in at <code>auth.&lt;zone&gt;</code>, administer at
<code>admin.&lt;zone&gt;</code>; passkeys belong to the zone. {outside_note}</p>
<fieldset><legend>Session cookie</legend><div class=choice-grid>{cookie_choice}</div></fieldset>
<details{open_adv}><summary>Advanced</summary>
<p class=muted>Leave blank to derive from the zone. Changing the passkey domain later
invalidates every passkey.</p>{locked_hint}<div class='grid adv-grid'>{advanced}</div></details>
</div></section>
{traefik_section(form, traefik, by_field)}
<section class=panel>
<div class=panel-head><span class=step-num>{step_people}</span><h2>People</h2></div>
<div class=panel-body>{admin}</div></section>
<section class=panel>
<div class=panel-head><span class=step-num>{step_pw}</span><h2>Break-glass password</h2><span class=head-meta>Optional</span></div>
<div class=panel-body>
<p class=muted>Signs in to this LAN admin page (port {cfg.admin_lan_listen[1]}) when no
passkey works. Without one, the LAN admin is off after setup and
<code>docker compose exec gateway gatewayctl</code> is the way back in.
{"ADMIN_PASSWORD in the environment takes precedence." if cfg.admin_password else ""}</p>
<div class='grid pw-grid'>
<div><label for=password>Password</label><input id=password name=password type=password
autocomplete=new-password{field_err_attrs('password', by_field)}>{field_err_html('password', by_field)}</div>
<div><label for=password2>Again</label><input id=password2 name=password2 type=password
autocomplete=new-password{field_err_attrs('password2', by_field)}>{field_err_html('password2', by_field)}</div>
</div></div></section>
<div class=setup-footer>
<span class=muted>Settings are stored locally in the gateway database.</span>
<button class='primary auto'>Save and finish setup</button>
</div></form>""", status)

    def traefik_section(form: dict[str, str], traefik: detect.Traefik | None,
                        by_field: dict[str, str] | None = None) -> str:
        if not external:
            return ""
        by_field = by_field or {}
        locked = env_settings(env)
        if "TRAEFIK_API_URL" in locked:
            api = (f"<label>Traefik API</label><input value='{escape(locked['TRAEFIK_API_URL'])}' "
                   f"readonly disabled> {locked_note('TRAEFIK_API_URL')}")
            probe_ctrl = f"{api}<div class=mt><button name=op value=detect formnovalidate>Test Traefik API</button></div>"
        else:
            value = form.get("TRAEFIK_API_URL") or (traefik.api_url if traefik else "")
            probe_ctrl = (f"<label for=TRAEFIK_API_URL>Traefik API</label>"
                          f"<div class=input-action><input id=TRAEFIK_API_URL "
                          f"name=TRAEFIK_API_URL value='{escape(value)}' "
                          f"placeholder='{escape(detect.CANDIDATES[0])}'"
                          f"{field_err_attrs('TRAEFIK_API_URL', by_field)}>"
                          "<button name=op value=detect formnovalidate>Test Traefik API</button></div>"
                          f"{field_err_html('TRAEFIK_API_URL', by_field)}")
        return f"""<section class=panel>
<div class=panel-head><span class=step-num>02</span><h2>Your Traefik</h2></div>
<div class=panel-body><div class=probe-well>{traefik_summary(traefik)}</div>{probe_ctrl}</div>
</section>"""

    def done_page(result: Result, found: list) -> HTMLResponse:
        c = result.cfg
        first = "Once Traefik serves that host, create" if external else "Create"
        invite_step = "02" if external else "01"
        traefik_step = "01" if external else "02"
        invite = (f"""<section class=panel><div class=panel-head><span class=step-num>{invite_step}</span><h2>First passkey</h2></div>
<div class=panel-body><p>{first} the passkey for
<strong>{escape(result.admin_name)}</strong> with this link. It works once, for 7 days, and is
shown only now, so copy it:</p>
<div class=linkrow><div class=link id=newlink>{escape(result.invite)}</div>
{pages.copy_button("newlink")}</div>
<p class=muted>Lost it? <code>gatewayctl list-accounts</code> shows the account's id, and
<code>gatewayctl issue-invite --account &lt;id&gt; --preapprove</code> issues another (run both
with <code>docker compose exec gateway</code>).</p></div></section>""" if result.invite else
                  f"""<section class=panel><div class=panel-head><span class=step-num>{invite_step}</span><h2>Admin access</h2></div>
<div class=panel-body><p class=muted>The existing admin account was kept. If
the domain changed or you need a fresh passkey link, run
<code>docker compose exec gateway gatewayctl list-accounts</code> and
<code>docker compose exec gateway gatewayctl issue-invite --account &lt;id&gt; --preapprove</code>.</p></div></section>""")
        # With an existing Traefik the link is dead until .env has the hosts and the
        # gateway is recreated, so that comes first.
        steps = traefik_steps(c, env, result.traefik, store, has_invite=bool(result.invite),
                              step=traefik_step)
        return html(f"""<div class=setup-stack>
<section class='panel panel-ok'>
<div class=panel-head><span class=step-num>OK</span><h1>Setup saved</h1><span class='pill ok'>restarting</span></div>
<div class=panel-body><p>Configured endpoints:</p>
<div class=endpoint-grid>
<div class=endpoint-cell><span class=kicker>Sign-in host</span><code>{escape(c.auth_origin)}</code></div>
<div class=endpoint-cell><span class=kicker>Admin panel</span><code>{escape(c.admin_origin)}</code></div>
</div></div></section>
{steps if external else invite}{invite if external else steps}{dns_report(c, found)}</div>""")

    async def setup_get(request: Request) -> Response:
        given = request.query_params.get("token")
        if given is not None:
            if not limiter.allow(request.client.host if request.client else ""):
                return html(f"<div class='card card-bad'>{pages.card_bar('Passkey gateway', '429 LIMIT')}<h1>Too many attempts</h1><p>Wait a minute and try again.</p></div>", 429, narrow=True)
            if done or not hmac.compare_digest(given, token):
                log.warning("Setup: wrong or stale token")
                return html(f"""<div class='card card-bad'>{pages.card_bar('Passkey gateway', '403 EXPIRED')}<h1>Setup link expired</h1><p>This link is not the
current one. Run <code>docker compose logs gateway</code> for the current link.</p></div>""", 403, narrow=True)
            sid = secrets.token_urlsafe(32)
            sessions[sid] = secrets.token_urlsafe(24)
            resp = RedirectResponse("/setup", 303, headers=headers)
            resp.set_cookie(SETUP_COOKIE, sid, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https")
            return resp
        csrf = csrf_of(request)
        if csrf is None or done:
            return html(f"""<div class='card card-neutral'>{pages.card_bar('Passkey gateway', '401 LOCKED')}<h1>Gateway setup</h1><p>Open the setup link from the log:
<code>docker compose logs gateway</code>. It is also in the file <code>setup-token</code> next to the
database.</p></div>""", 401, narrow=True)
        traefik = await asyncio.to_thread(detect.detect, cfg, api_url_of({})) if external else None
        return form_page(csrf, traefik=traefik)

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
        api = api_url_of(form)
        problems = []
        if api and not api.startswith(("http://", "https://")):
            problems.append("The Traefik API address starts with http:// (or https://).")
        traefik = (await asyncio.to_thread(detect.detect, cfg, api)
                   if external and not problems else None)
        if external and form.get("op") == "detect":
            kept = {k: v for k, v in form.items() if k not in ("password", "password2", "csrf", "op")}
            return form_page(csrf, kept, problems or None, 400 if problems else 200, traefik)
        result = problems or apply(env, store, form, traefik)
        if isinstance(result, list):
            kept = {k: v for k, v in form.items() if k not in ("password", "password2", "csrf", "op")}
            return form_page(csrf, kept, result, 400, traefik)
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
        Route("/", root), Route("/favicon.ico", pages.favicon), Route("/static/{name}", pages.static),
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
    log.warning("(port %s as compose publishes it on ADMIN_LAN_BIND; use your own port if you "
                "mapped it elsewhere. From another machine: ssh -L %s:localhost:%s <this server>)",
                cfg.admin_lan_listen[1], cfg.admin_lan_listen[1], cfg.admin_lan_listen[1])
