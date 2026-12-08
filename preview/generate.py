"""Generate static HTML copies of every Passkey Gateway interface for CSS/style work.

All generated files live in this directory (preview/) and reference ../gateway/static/app.css
directly, so edits to gateway/static/app.css show up on reload without running a server.

Regenerate after HTML template changes in gateway/*.py:
    uv run --isolated --with starlette --with webauthn --with dnspython --with httpx python preview/generate.py
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import re
import secrets
import sys
import tempfile
import time

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from gateway import admin, checks, detect, discovery, pages, public, setup  # noqa: E402
from gateway.config import from_env  # noqa: E402
from gateway.discovery import Finding, Router, parse_rule  # noqa: E402
from gateway.store import Identity, Store, sha256  # noqa: E402

DAY = 86400


def make_router(name: str, rule: str, *, gated: bool = True, provider: str = "docker",
                entrypoints: list[str] | None = None, service: str = "", status: str = "enabled") -> Router:
    mws = ["passkey-auth@docker"] if gated else []
    return Router(
        name=name,
        provider=provider,
        rule=rule,
        hosts=parse_rule(rule),
        entrypoints=entrypoints or ["websecure"],
        middlewares=mws,
        status=status,
        gated=gated,
        service=service or f"{name.split('@')[0]}@{provider}",
        cert_resolver="letsencrypt",
    )


def rewrite_assets(html: str) -> str:
    """Point /static/... (and auth_origin/static/...) at ../gateway/static/... for file:// & static use."""
    html = re.sub(r"https?://[^/'\"]+/static/", "../gateway/static/", html)
    html = html.replace("'/static/", "'../gateway/static/")
    html = html.replace('"/static/', '"../gateway/static/')
    html = html.replace("src=/static/", "src=../gateway/static/")
    html = html.replace("href=/static/", "href=../gateway/static/")
    return html


def rewrite_admin_links(html: str, *, alice_id: int, inactive_id: int) -> str:
    """Wire admin nav tabs and links to sibling static .html files."""
    html = rewrite_assets(html)
    replacements = [
        ("href='/services?stale=1'", "href='admin-services.html'"),
        ("href='/services'", "href='admin-services.html'"),
        ("href='/scopes'", "href='admin-scopes.html'"),
        ("href='/public'", "href='admin-public.html'"),
        ("href='/audit'", "href='admin-audit.html'"),
        ("href='https://auth.h.example.com/'", "href='auth-signed-in.html'"),
        ("href='/'", "href='admin-people.html'"),
        ('href="/"', 'href="admin-people.html"'),
    ]
    for old, new in replacements:
        html = html.replace(old, new)

    # Unquoted href=/services and href=/
    html = re.sub(r"\bhref=/services(?=[\s>])", "href='admin-services.html'", html)
    html = re.sub(r"\bhref=/(?=[\s>])", "href='admin-people.html'", html)
    # Sort/filter links on people table
    html = re.sub(r"href='/\?([^']*)'", r"href='admin-people.html?\1'", html)
    # Scope/public prefill links
    html = re.sub(r"href='/scopes\?[^']*'", "href='admin-scopes.html#add'", html)
    html = re.sub(r"href='/public\?[^']*'", "href='admin-public.html#add'", html)
    html = re.sub(r"href='/audit\?[^']*'", "href='admin-audit.html'", html)
    # Person links
    html = re.sub(rf"href='/people/{inactive_id}(?:\?[^']*)?'", "href='admin-person-inactive.html'", html)
    html = re.sub(rf"href='/people/{alice_id}(?:\?[^']*)?'", "href='admin-person.html'", html)
    html = re.sub(r"href='/people/\d+(?:\?[^']*)?'", "href='admin-person.html'", html)
    return html


def rewrite_auth_links(html: str, *, home: str = "auth-signed-in.html") -> str:
    html = rewrite_assets(html)
    html = re.sub(r"\bhref=/account(?=[\s>])", "href='auth-account.html'", html)
    html = re.sub(r"\bhref=/(?=[\s>])", f"href='{home}'", html)
    html = html.replace("href='/'", f"href='{home}'")
    html = html.replace('href="/"', f'href="{home}"')
    html = html.replace("href='/account'", "href='auth-account.html'")
    html = html.replace("href='https://admin.h.example.com/'", "href='admin-people.html'")
    html = re.sub(r"href='https://admin\.h\.example\.com/scopes[^']*'", "href='admin-scopes.html#add'", html)
    html = re.sub(r"href='https://auth\.h\.example\.com/\?switch=1[^']*'", "href='auth-login-switching.html'", html)
    html = html.replace("href='https://metrics.ext.example.org/'", "href='auth-login.html'")
    return html


def populate_store(db_path: str):
    env = {
        "GATEWAY_RP_ID": "example.com",
        "GATEWAY_RP_NAME": "Example Homelab",
        "GATEWAY_AUTH_HOST": "auth.example.com",
        "GATEWAY_ADMIN_HOST": "admin.example.com",
        "GATEWAY_COOKIE_DOMAIN": "h.example.com",
        "ADMIN_PASSWORD": "correct-horse-battery-staple",
        "TRAEFIK_API_URL": "http://traefik:8080",
        "PROTECT_MODE": "router",
        "GATEWAY_REQUIRE_APPROVAL": "true",
        "GATEWAY_DEFAULT_MAX_PASSKEYS": "3",
        "GATEWAY_RATE_LIMIT_PER_MINUTE": "1000",
        "GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE": "1000",
    }
    # Note: auth_host and admin_host must be inside rp_id, and auth_host inside cookie_domain.
    env["GATEWAY_AUTH_HOST"] = "auth.h.example.com"
    env["GATEWAY_ADMIN_HOST"] = "admin.h.example.com"
    cfg = from_env({**env, "GATEWAY_DB": db_path})
    store = Store(cfg.db_path)
    t = int(time.time())

    # Scopes & public patterns
    store.add_scope_pattern("grafana", "grafana.h.example.com")
    store.add_scope_pattern("grafana", "metrics.ext.example.org")
    store.add_scope_pattern("media", "*.media.h.example.com")
    store.add_scope_pattern("media", "jellyfin.h.example.com")
    store.add_scope_pattern("ops", r"^(logs|traces)\.h\.example\.com$")
    store.add_public("status.h.example.com")
    store.add_public("grafana.h.example.com/api/health")
    store.add_public("hooks.h.example.com/webhook*")

    def add_cred(acct_id: int, label: str, *, status: str = "approved", backed_up: bool = True,
                 created_ago: int = 20 * DAY, last_used_ago: int | None = 2 * 3600,
                 pairing_code: str = "482 910") -> bytes:
        inv_id, _ = store.create_invite(acct_id, 7 * DAY, "admin")
        cid = secrets.token_bytes(16)
        store.add_credential(inv_id, cid, b"pk", 4, label, "", backed_up)
        store.q("UPDATE credentials SET pairing_code=?, created_at=? WHERE credential_id=?",
                pairing_code, t - created_ago, cid)
        if status in ("approved", "revoked"):
            store.approve(cid)
            store.q("UPDATE credentials SET approved_at=?, last_used_at=? WHERE credential_id=?",
                    t - created_ago, (t - last_used_ago) if last_used_ago is not None else None, cid)
        if status == "revoked":
            store.revoke(cid)
        return cid

    # 1. Alice (Admin, active, multiple passkeys incl. pending & revoked, open invite, sessions)
    alice_id = store.create_account("Alice Lindqvist", "*", 5, None, admin=True)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 180 * DAY, alice_id)
    alice_mac = add_cred(alice_id, "MacBook Pro", status="approved", backed_up=True,
                         created_ago=180 * DAY, last_used_ago=600)
    alice_yubi = add_cred(alice_id, "YubiKey 5C Nano", status="approved", backed_up=False,
                          created_ago=120 * DAY, last_used_ago=45 * DAY)
    alice_revoked = add_cred(alice_id, "Old Pixel 7", status="revoked", backed_up=True,
                             created_ago=160 * DAY, last_used_ago=95 * DAY)
    alice_pending = add_cred(alice_id, "iPad Air", status="pending", backed_up=True,
                             created_ago=900, pairing_code="731 049")
    # Put Alice back in "active" on the main list or keep pending? Having a separate pending person
    # puts them in "Needs approval" while Alice shows rich device states on her person page!
    # Let's keep iPad Air pending on Alice so Alice is in "Needs approval" AND shows all 3 cred states!
    _, alice_open_token = store.create_invite(alice_id, 18 * 3600, "self")
    alice_sess = store.create_session(alice_mac, cfg.session_max)
    store.create_session(alice_mac, cfg.session_max)
    store.create_session(alice_yubi, cfg.session_max)

    # 2. Bob (Needs approval: brand new enrollment waiting)
    bob_id = store.create_account("Bob Chen", "grafana ops", 2, 14.0, admin=False)
    add_cred(bob_id, "ThinkPad X1", status="pending", backed_up=False,
             created_ago=1800, pairing_code="204 815")

    # 3. Clara (Active, admin + specific scopes + unknown scope, expiring soon < 24h)
    clara_id = store.create_account("Clara Morales", "grafana media legacy-ci", 3, 7.0, admin=True)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 6 * DAY, clara_id)
    clara_key = add_cred(clara_id, "iPhone 16", status="approved", backed_up=True,
                         created_ago=6 * DAY, last_used_ago=3 * 3600)
    store.q("UPDATE accounts SET access_expires_at=? WHERE id=?", t + 5 * 3600, clara_id)
    store.create_session(clara_key, cfg.session_max)

    # 4. Jürgen (Active, stale login ~4 months ago -> amber stale marker, multi-day expiry)
    jurgen_id = store.create_account("Jürgen Weber", "media", 2, 30.0, admin=False)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 200 * DAY, jurgen_id)
    add_cred(jurgen_id, "Surface Laptop", status="approved", backed_up=False,
             created_ago=200 * DAY, last_used_ago=125 * DAY)
    store.q("UPDATE accounts SET access_expires_at=? WHERE id=?", t + 12 * DAY, jurgen_id)

    # 5. Mei (Active, very stale login > 1 year -> red dormant marker)
    mei_id = store.create_account("Mei Lin", "*", 2, None, admin=False)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 400 * DAY, mei_id)
    add_cred(mei_id, "Mac mini", status="approved", backed_up=True,
             created_ago=400 * DAY, last_used_ago=370 * DAY)

    # 6. Priya (Invited, link expiring soon)
    priya_id = store.create_account("Priya Nair", "grafana", 2, 30.0, admin=False)
    inv_p, _ = store.create_invite(priya_id, 3 * 3600, "admin")
    store.q("UPDATE invites SET expires_at=? WHERE id=?", t + 45 * 60, inv_p)

    # 7. Sam (Invited, 6d left)
    sam_id = store.create_account("Sam Okafor", "media ops", 2, None, admin=False)
    store.create_invite(sam_id, 6 * DAY + 4 * 3600, "admin")

    # 8. Dan (Inactive: access expired, has an approved passkey that is now blocked)
    dan_id = store.create_account("Dan Kowalski", "grafana", 2, 14.0, admin=False)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 30 * DAY, dan_id)
    add_cred(dan_id, "Pixel 8", status="approved", backed_up=True,
             created_ago=30 * DAY, last_used_ago=17 * DAY)
    store.q("UPDATE accounts SET access_expires_at=? WHERE id=?", t - 3 * DAY, dan_id)

    # 9. Eve (Inactive: revoked)
    eve_id = store.create_account("Eve Rossi", "ops", 2, None, admin=False)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 14 * DAY, eve_id)
    add_cred(eve_id, "Workstation", status="approved", backed_up=False)
    store.revoke_account(eve_id)

    # 10. Leo (Inactive: invite expired)
    leo_id = store.create_account("Leo Novak", "media", 2, None, admin=False)
    store.q("UPDATE accounts SET created_at=? WHERE id=?", t - 5 * DAY, leo_id)
    inv_l, _ = store.create_invite(leo_id, 3600, "admin")
    store.q("UPDATE invites SET created_at=?, expires_at=? WHERE id=?",
            t - 5 * DAY, t - 4 * DAY, inv_l)

    # Discovery routers covering all 7 HOST_SECTIONS + stale + bypass/ungated
    stale_router = make_router("old-wiki@docker", "Host(`wiki.h.example.com`)", gated=True)
    store.sync_services([stale_router], [])

    active_routers = [
        make_router("passkey-gateway-auth@docker", "Host(`auth.h.example.com`)", gated=False),
        make_router("passkey-gateway-admin@docker", "Host(`admin.h.example.com`)", gated=False),
        make_router("grafana@docker", "Host(`grafana.h.example.com`)", gated=True, service="grafana@docker"),
        make_router("grafana-local@file", "Host(`grafana.h.example.com`) && PathPrefix(`/metrics`)",
                    gated=False, provider="file", service="grafana@docker"),
        make_router("jellyfin@docker", "Host(`jellyfin.h.example.com`)", gated=True),
        make_router("sonarr@docker", "Host(`tv.media.h.example.com`)", gated=True),
        make_router("metrics-ext@docker", "Host(`metrics.ext.example.org`)", gated=True),
        make_router("unscoped-app@docker", "Host(`paperless.h.example.com`)", gated=True),
        make_router("locked-ext@docker", "Host(`Portainer.ext.example.org`)", gated=True),
        make_router("status@docker", "Host(`status.h.example.com`)", gated=True),
        make_router("hooks@docker", "Host(`hooks.h.example.com`)", gated=True),
        make_router("public-blog@docker", "Host(`blog.example.com`)", gated=False),
        make_router("raw-path@file", "PathPrefix(`/legacy-api`)", gated=True, provider="file"),
    ]
    middlewares = [{
        "name": "passkey-auth@docker",
        "type": "forwardauth",
        "forwardAuth": {
            "address": "http://gateway:8080/verify",
            "authResponseHeaders": ["Cookie", "X-Gateway-User", "X-Gateway-Scopes"],
        },
    }]
    store.sync_services(active_routers, middlewares)

    # DNS & reachability check findings
    checks.save(store, [
        Finding("ok", "reachable", "auth.h.example.com",
                "https://auth.h.example.com/ reaches this gateway"),
        Finding("ok", "reachable", "admin.h.example.com",
                "https://admin.h.example.com/ reaches this gateway"),
        Finding("ok", "dns-wildcard", "*.h.example.com",
                "wildcard record exists: new services need no DNS record of their own"),
        Finding("warning", "cdn", "metrics.ext.example.org",
                "metrics.ext.example.org is proxied by Cloudflare: add its ranges to TRUSTED_PROXIES"),
        Finding("info", "dns-wildcard", "*.example.com",
                "no wildcard record on parent zone: outside hosts need individual DNS records"),
    ])

    # Audit log entries with realistic diffs
    actor_alice = f"Alice Lindqvist/MacBook Pro (account {alice_id})"
    store.audit("setup", "settings.save", None, None,
                {"GATEWAY_RP_ID": "example.com", "GATEWAY_COOKIE_DOMAIN": "h.example.com"})
    store.audit(actor_alice, "scope.add", "grafana", None,
                {"scope": "grafana", "pattern": "grafana.h.example.com"},
                ip="192.0.2.14", user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15")
    store.audit(actor_alice, "account.create", f"account {clara_id} (Clara Morales)", None,
                {"name": "Clara Morales", "scopes": "grafana media", "admin": True},
                ip="192.0.2.14", user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15",
                account_id=clara_id)
    store.audit(actor_alice, "account.scopes", f"account {clara_id} (Clara Morales)",
                {"scopes": "grafana media"}, {"scopes": "grafana media legacy-ci"},
                ip="192.0.2.14", user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15",
                account_id=clara_id)
    store.audit(actor_alice, "credential.revoke", f"credential Old Pixel 7 of Alice Lindqvist",
                {"status": "approved"}, {"status": "revoked"},
                ip="192.0.2.14", user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15",
                account_id=alice_id)
    store.audit("cli", "invite.create", f"invite {inv_p} for account {priya_id}", None,
                {"issued_by": "cli", "ttl_seconds": 10800}, account_id=priya_id)
    store.audit("lan", "lan.login_failed", None, ip="192.168.1.42",
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")

    admin_token, admin_csrf = store.create_admin_session(
        "web", cfg.admin_max, sha256(alice_sess), alice_mac
    )

    return {
        "cfg": cfg,
        "store": store,
        "alice_id": alice_id,
        "alice_mac": alice_mac,
        "alice_sess": alice_sess,
        "alice_open_token": alice_open_token,
        "dan_id": dan_id,
        "clara_id": clara_id,
        "admin_token": admin_token,
        "admin_csrf": admin_csrf,
    }


def write_page(filename: str, content: str) -> None:
    (OUT / filename).write_text(content, encoding="utf-8")


async def generate_all() -> list[tuple[str, str, str]]:
    """Render every interface and return [(section, filename, description), ...]."""
    manifest: list[tuple[str, str, str]] = []

    with tempfile.TemporaryDirectory() as tmp:
        data = populate_store(os.path.join(tmp, "preview.db"))
        cfg: from_env = data["cfg"]
        store: Store = data["store"]
        alice_id = data["alice_id"]
        dan_id = data["dan_id"]
        site = cfg.rp_name

        # ---- 1. Auth host / public pages -----------------------------------
        pub_app = public.create_app(cfg, store)
        auth_cookies = {cfg.cookie_name: data["alice_sess"]}

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pub_app),
                                     base_url=cfg.auth_origin) as client:
            # Logged-out sign in
            r = await client.get("/")
            write_page("auth-login.html", rewrite_auth_links(r.text, home="auth-login.html"))
            manifest.append(("Auth host", "auth-login.html",
                             "Sign-in card (logged out)"))

            # Switching passkey + pending pairing code (amber state, merged once)
            r = await client.get("/?switch=1", cookies=auth_cookies)
            switching_html = rewrite_auth_links(r.text, home="auth-login.html")
            switching_html = switching_html.replace(
                "class='card card-accent' id=login-card",
                "class='card card-warn' id=login-card",
            ).replace(
                "<span class=stamp>SIGN IN</span>",
                "<span class=stamp>PENDING</span>",
            ).replace(
                "<div id=pending class=pending-box hidden>",
                "<div id=pending class=pending-box>",
            ).replace(
                "<div class=code id=pcode></div>",
                "<div class=code id=pcode>482 910</div>",
            )
            write_page("auth-login-switching.html", switching_html)
            manifest.append(("Auth host", "auth-login-switching.html",
                             "Sign-in card (switching passkey + unapproved pairing code)"))

            # Signed-in landing page
            r = await client.get("/", cookies=auth_cookies)
            write_page("auth-signed-in.html", rewrite_auth_links(r.text))
            manifest.append(("Auth host", "auth-signed-in.html",
                             "Signed-in landing page with top bar"))

            # Enroll form (initial)
            r = await client.get("/enroll")
            write_page("auth-enroll.html", rewrite_auth_links(r.text, home="auth-login.html"))
            manifest.append(("Auth host", "auth-enroll.html#demo-invite-token",
                             "Passkey enrollment form"))

            # Enroll waiting for approval (#done visible, enroll.js stripped so static state stays fixed)
            enroll_pending = rewrite_auth_links(r.text, home="auth-login.html")
            enroll_pending = re.sub(r"<script[^>]*enroll\.js[^>]*></script>", "", enroll_pending)
            enroll_pending = enroll_pending.replace(
                "class='card card-accent' id=enroll-card",
                "class='card card-warn' id=enroll-card",
            ).replace(
                "<span class=stamp>ENROLL</span>",
                "<span class=stamp>PENDING</span>",
            ).replace("<div id=form>", "<div id=form hidden>")
            enroll_pending = enroll_pending.replace("<div id=done class=pending-box hidden>", "<div id=done class=pending-box>")
            enroll_pending = enroll_pending.replace(
                "<div class=code id=pcode></div>",
                "<div class=code id=pcode>731 049</div>",
            )
            write_page("auth-enroll-pending.html", enroll_pending)
            manifest.append(("Auth host", "auth-enroll-pending.html",
                             "Passkey enrolled — pairing code waiting for admin approval"))

            # Enroll ready (#ready + #ready-admin visible)
            enroll_ready = rewrite_auth_links(r.text, home="auth-signed-in.html")
            enroll_ready = re.sub(r"<script[^>]*enroll\.js[^>]*></script>", "", enroll_ready)
            enroll_ready = enroll_ready.replace(
                "class='card card-accent' id=enroll-card",
                "class='card card-ok' id=enroll-card",
            ).replace(
                "<span class=stamp>ENROLL</span>",
                "<span class=stamp>READY</span>",
            ).replace("<div id=form>", "<div id=form hidden>")
            enroll_ready = enroll_ready.replace("<div id=ready hidden>", "<div id=ready>")
            enroll_ready = enroll_ready.replace("<span id=ready-admin hidden>", "<span id=ready-admin>")
            enroll_ready = enroll_ready.replace(
                "id=ready-admin-link href=\"\"",
                "id=ready-admin-link href='admin-people.html'",
            )
            write_page("auth-enroll-ready.html", enroll_ready)
            manifest.append(("Auth host", "auth-enroll-ready.html",
                             "Passkey enrolled & pre-approved — ready to continue"))

            # Self-service account page ("Your passkeys")
            r = await client.get("/account", cookies=auth_cookies)
            acct_html = rewrite_auth_links(r.text)
            write_page("auth-account.html", acct_html)
            manifest.append(("Auth host", "auth-account.html",
                             "Your passkeys — self-service passkeys & open invites"))

            # Self-service account page with generated invite link shown
            acct_link_html = acct_html.replace(
                '<button id=add class=primary>Add a passkey</button>',
                '<button id=add class=primary hidden>Add a passkey</button>',
            ).replace(
                "<div id=newinvite hidden>",
                "<div id=newinvite>",
            ).replace(
                "<div class=link id=newlink></div>",
                f"<div class=link id=newlink>{cfg.auth_origin}/enroll#{data['alice_open_token']}</div>",
            )
            write_page("auth-account-invite.html", acct_link_html)
            manifest.append(("Auth host", "auth-account-invite.html",
                             "Your passkeys — newly created one-time invite link with copy button"))

            # ForwardAuth 403 "No access" (Clara lacks 'ops' scope for logs.h.example.com)
            clara_cred = store.credentials_for(data["clara_id"])[0]["credential_id"]
            clara_sess = store.create_session(clara_cred, cfg.session_max)
            r = await client.get(
                "/verify",
                headers={
                    "x-forwarded-host": "logs.h.example.com",
                    "x-forwarded-uri": "/",
                    "x-forwarded-method": "GET",
                    "accept": "text/html",
                },
                cookies={cfg.cookie_name: clara_sess},
            )
            write_page("auth-denied.html", rewrite_auth_links(r.text, home="auth-login.html"))
            manifest.append(("Auth host", "auth-denied.html",
                             "ForwardAuth 403 — No access to host"))

            # ForwardAuth 403 "Not set up" (outside host without scope)
            r = await client.get(
                "/verify",
                headers={
                    "x-forwarded-host": "portainer.ext.example.org",
                    "x-forwarded-uri": "/",
                    "x-forwarded-method": "GET",
                    "accept": "text/html",
                },
            )
            write_page("auth-not-setup.html", rewrite_auth_links(r.text, home="auth-login.html"))
            manifest.append(("Auth host", "auth-not-setup.html",
                             "ForwardAuth 403 — Outside host has no scope yet"))

            # ForwardAuth 403 "Sign-in expired" (bad handoff code)
            r = await client.get(
                "/verify",
                headers={
                    "x-forwarded-host": "metrics.ext.example.org",
                    "x-forwarded-uri": "/.well-known/passkey-gateway/session?code=expired",
                    "x-forwarded-method": "GET",
                    "accept": "text/html",
                },
            )
            write_page("auth-expired.html", rewrite_auth_links(r.text, home="auth-login.html"))
            manifest.append(("Auth host", "auth-expired.html",
                             "ForwardAuth 403 — Handoff sign-in link expired"))

        # ---- 2. Admin panel pages ------------------------------------------
        web_admin_app = admin.create_app(cfg, store, mode="web")
        lan_admin_app = admin.create_app(cfg, store, mode="lan")
        admin_cookies = {
            cfg.cookie_name: data["alice_sess"],
            cfg.admin_cookie_name: data["admin_token"],
        }

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=lan_admin_app),
                                     base_url="http://localhost:8571") as lan_client:
            # LAN login form (clean + error)
            r = await lan_client.get("/")
            write_page("admin-lan-login.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin entry", "admin-lan-login.html",
                             "LAN break-glass password sign-in"))

            r_err = await lan_client.post(
                "/login",
                data={"password": "wrong"},
                headers={"origin": "http://localhost:8571"},
            )
            write_page("admin-lan-login-error.html", rewrite_admin_links(
                r_err.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin entry", "admin-lan-login-error.html",
                             "LAN break-glass password sign-in (wrong password error)"))

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=web_admin_app),
                                     base_url=cfg.admin_origin) as adm_client:
            # Web admin step-up entry prompt (parent cookie without admin session cookie)
            r = await adm_client.get("/", cookies={cfg.cookie_name: data["alice_sess"]})
            write_page("admin-enter.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin entry", "admin-enter.html",
                             "Web admin passkey confirmation prompt"))

            # Web admin 403 No admin access (non-admin session)
            jurgen_id = store.q("SELECT id FROM accounts WHERE name LIKE 'Jürgen%'")[0]["id"]
            jurgen_cred = store.credentials_for(jurgen_id)[0]["credential_id"]
            jurgen_sess = store.create_session(jurgen_cred, cfg.session_max)
            r = await adm_client.get("/", cookies={cfg.cookie_name: jurgen_sess})
            write_page("admin-no-access.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin entry", "admin-no-access.html",
                             "Web admin 403 — Signed-in user is not an admin"))

            # People dashboard
            r = await adm_client.get("/", cookies=admin_cookies)
            write_page("admin-people.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin panel", "admin-people.html",
                             "People tab — sections, badges, waiting approvals, filter, ⋮ menus & Edit… modal"))

            # People dashboard after creating an account with an unknown scope (invite link flash + warning flash + open form)
            r_inv = await adm_client.post(
                "/accounts",
                data={
                    "csrf": data["admin_csrf"],
                    "back": "/",
                    "name": "Nora Lind",
                    "scope": ["grafana"],
                    "scopes_other": "unmapped-app",
                    "max_passkeys": "3",
                    "link_hours": "24",
                    "access_days": "14",
                },
                headers={"origin": cfg.admin_origin},
                cookies=admin_cookies,
            )
            inv_html = rewrite_admin_links(r_inv.text, alice_id=alice_id, inactive_id=dan_id)
            inv_html = inv_html.replace(
                "<details class='card mb newinvite'>",
                "<details class='card mb newinvite' open>",
            )
            write_page("admin-people-invite.html", inv_html)
            manifest.append(("Admin panel", "admin-people-invite.html",
                             "People tab — one-time invite link flash, warning flash & open New invite form"))

            # Person detail page (Alice: active/pending/revoked passkeys, open invite, activity)
            r = await adm_client.get(f"/people/{alice_id}", cookies=admin_cookies)
            write_page("admin-person.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin panel", "admin-person.html",
                             "Person detail — active, pending & revoked passkeys, open invite & audit activity"))

            # Person detail page (Dan: inactive / access expired, blocked passkey)
            r = await adm_client.get(f"/people/{dan_id}", cookies=admin_cookies)
            write_page("admin-person-inactive.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin panel", "admin-person-inactive.html",
                             "Person detail — inactive account with expired access & blocked passkey"))

            # Services page (include stale=1 so stale pills and every host section appear)
            r = await adm_client.get("/services?stale=1", cookies=admin_cookies)
            services_html = rewrite_admin_links(r.text, alice_id=alice_id, inactive_id=dan_id)
            write_page("admin-services.html", services_html)
            manifest.append(("Admin panel", "admin-services.html",
                             "Services tab — host table first, errors open & passing checks collapsed"))

            # Scopes page (with pattern preview rendered)
            r = await adm_client.post(
                "/scopes",
                data={
                    "csrf": data["admin_csrf"],
                    "back": "/scopes",
                    "scope": "media",
                    "pattern": "*.media.h.example.com",
                    "op": "preview",
                },
                headers={"origin": cfg.admin_origin},
                cookies=admin_cookies,
            )
            write_page("admin-scopes.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin panel", "admin-scopes.html",
                             "Scopes tab — grouped scopes table, help details & pattern match preview"))

            # Public access page (with pattern preview rendered)
            r = await adm_client.post(
                "/public",
                data={
                    "csrf": data["admin_csrf"],
                    "back": "/public",
                    "pattern": "status.h.example.com",
                    "op": "preview",
                },
                headers={"origin": cfg.admin_origin},
                cookies=admin_cookies,
            )
            write_page("admin-public.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin panel", "admin-public.html",
                             "Public access tab — public hosts/paths & pattern match preview"))

            # Audit log page
            r = await adm_client.get("/audit", cookies=admin_cookies)
            write_page("admin-audit.html", rewrite_admin_links(
                r.text, alice_id=alice_id, inactive_id=dan_id))
            manifest.append(("Admin panel", "admin-audit.html",
                             "Audit log tab — filter bar & before/after JSON diffs"))

        store.db.close()

        # ---- 3. Setup mode pages -------------------------------------------
        setup_db = os.path.join(tmp, "setup.db")
        setup_env = {
            "GATEWAY_DB": setup_db,
            "GATEWAY_RP_NAME": "Example Homelab",
            "PROTECT_MODE": "router",
        }
        setup_cfg = from_env(setup_env)
        setup_store = Store(setup_db)
        problems = setup_cfg.identity_problems()
        setup_token = "preview-setup-token"

        # 503 "Being set up" on auth listener
        being_setup_app = setup.auth_app(setup_cfg)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=being_setup_app),
                                     base_url="http://localhost:8080") as s_auth:
            r = await s_auth.get("/")
            write_page("setup-being-set-up.html", rewrite_assets(r.text))
            manifest.append(("Setup mode", "setup-being-set-up.html",
                             "Auth listener 503 — Gateway is being set up"))

        fake_traefik_ok = detect.Traefik(
            api_url="http://traefik:8080",
            version="3.2.1",
            entrypoint="websecure",
            entrypoints=["web", "websecure"],
            resolver="letsencrypt",
            providers=["Docker", "File"],
            routers=[
                make_router("grafana@docker", "Host(`grafana.h.example.com`)", gated=False),
                make_router("blog@docker", "Host(`blog.example.com`)", gated=False),
            ],
        )
        fake_traefik_missing = detect.Traefik(
            api_url="http://traefik:8080",
            error="URLError: [Errno -2] Name or service not known",
        )

        orig_detect = detect.detect
        orig_checks_run = checks.run
        try:
            detect.detect = lambda c, api="": fake_traefik_ok
            checks.run = lambda c, s, reach=False: [
                Finding("ok", "dns-wildcard", "*.h.example.com",
                        "wildcard record exists: new services need no DNS record of their own"),
                Finding("warning", "dns", "admin.h.example.com",
                        "admin.h.example.com does not exist in DNS: create an A/AAAA or CNAME record"),
            ]
            wiz = setup.wizard_app(setup_env, setup_cfg, setup_store, problems, setup_token, lambda: None)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=wiz),
                                         base_url="http://localhost:8571") as w_client:
                # Token exchange -> session cookie
                r_tok = await w_client.get(f"/setup?token={setup_token}")
                wiz_cookies = dict(r_tok.cookies)

                # Clean setup wizard form (Traefik detected + locked env varGATEWAY_RP_NAME)
                r_form = await w_client.get("/setup", cookies=wiz_cookies)
                write_page("setup-wizard.html", rewrite_assets(r_form.text))
                manifest.append(("Setup mode", "setup-wizard.html",
                                 "Setup wizard — detected Traefik, session cookie options & advanced fields"))

                csrf_m = re.search(r"name=csrf value='([^']+)'", r_form.text)
                wiz_csrf = csrf_m.group(1)

                # Setup wizard with validation errors + Traefik not found
                detect.detect = lambda c, api="": fake_traefik_missing
                r_err = await w_client.post(
                    "/setup",
                    data={
                        "csrf": wiz_csrf,
                        "zone": "",
                        "cookie": "host",
                        "admin_name": "",
                        "password": "short",
                        "password2": "mismatch",
                    },
                    headers={"origin": "http://localhost:8571"},
                    cookies=wiz_cookies,
                )
                write_page("setup-wizard-errors.html", rewrite_assets(r_err.text))
                manifest.append(("Setup mode", "setup-wizard-errors.html",
                                 "Setup wizard — validation error flash & Traefik API not found warning"))

                # Expired/invalid setup token
                r_exp = await w_client.get("/setup?token=wrong")
                write_page("setup-expired.html", rewrite_assets(r_exp.text))
                manifest.append(("Setup mode", "setup-expired.html",
                                 "Setup link expired (403)"))

                # Setup saved / done page
                detect.detect = lambda c, api="": fake_traefik_ok
                r_done = await w_client.post(
                    "/setup",
                    data={
                        "csrf": wiz_csrf,
                        "zone": "h.example.com",
                        "cookie": "zone",
                        "admin_name": "Alice",
                    },
                    headers={"origin": "http://localhost:8571"},
                    cookies=wiz_cookies,
                )
                write_page("setup-saved.html", rewrite_assets(r_done.text))
                manifest.append(("Setup mode", "setup-saved.html",
                                 "Setup saved — first admin invite link, Traefik .env steps & DNS checks"))
        finally:
            detect.detect = orig_detect
            checks.run = orig_checks_run
            setup_store.db.close()

    return manifest


def write_index(manifest: list[tuple[str, str, str]]) -> None:
    sections: dict[str, list[tuple[str, str]]] = {}
    for sec, fname, desc in manifest:
        sections.setdefault(sec, []).append((fname, desc))

    groups = []
    for sec, items in sections.items():
        rows = "".join(
            f"<tr><td><a href='{fname}'><code>{fname.split('#')[0]}</code></a></td>"
            f"<td>{desc}</td></tr>"
            for fname, desc in items
        )
        groups.append(f"<h2>{sec}</h2><div class='card flush'><table>"
                      f"<thead><tr><th>File</th><th>Interface / state</th></tr></thead>"
                      f"<tbody>{rows}</tbody></table></div>")

    body = f"""<h1>Passkey Gateway — Static UI Previews</h1>
<p class='muted intro'>Every page links directly to <code>../gateway/static/app.css</code>, so edits to
<code>gateway/static/app.css</code> appear on refresh. Interactive UI elements in <code>admin.js</code>
and <code>copy.js</code> (filter bar, collapsible sections, <code>⋮</code> popover menus, the
<code>Edit…</code> dialog, scope chips, and copy buttons) work in-place.</p>
{''.join(groups)}"""

    html = rewrite_assets(pages.page("UI Previews · Passkey Gateway", body))
    write_page("index.html", html)


def verify_links() -> None:
    files = {f.name for f in OUT.glob("*.html")}
    for f in sorted(OUT.glob("*.html")):
        text = f.read_text(encoding="utf-8")
        for m in re.finditer(r"<a\s+[^>]*>", text):
            tag = m.group(0)
            hm = re.search(r"""href=(['"])(.*?)\1|href=([^\s>]+)""", tag)
            assert hm, f"{f.name}: malformed anchor {tag}"
            href = hm.group(2) if hm.group(2) is not None else hm.group(3)
            target = href.split("#")[0].split("?")[0]
            assert not target or target in files, f"{f.name}: broken link {href!r} in {tag}"
        for m in re.finditer(r"""(?:src|href)=(['"])(\.\./[^'"]+)\1|(?:src|href)=(\.\./[^\s>]+)""", text):
            rel = m.group(2) or m.group(3)
            assert (OUT / rel).exists(), f"{f.name}: missing asset {rel!r}"


def main() -> None:
    manifest = asyncio.run(generate_all())
    write_index(manifest)
    verify_links()
    print(f"Generated and verified {len(manifest) + 1} static HTML files in {OUT}")


if __name__ == "__main__":
    main()
