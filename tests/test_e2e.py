"""End-to-end test against the dev stack (deploy/dev). Start it first:

    docker compose -f deploy/dev/compose.yaml up -d --build
    uv run pytest tests/test_e2e.py

Chromium resolves *.pk.test to Traefik on 127.0.0.1:8573 and trusts the dev cert
by SPKI pin; a CDP virtual authenticator stands in for each device.
"""

from __future__ import annotations

import json
import pathlib
import re
import socket
import subprocess
import time

import pytest
from playwright.sync_api import Page, expect, sync_playwright

ADMIN = "http://127.0.0.1:8574"
RUN = f"{int(time.time()) % 100000}"


def uniq(name: str) -> str:
    """Names are unique per gateway and the dev stack keeps its DB between runs."""
    return f"{name}-{RUN}"
ROOT = pathlib.Path(__file__).parent.parent
CERTS = ROOT / "deploy/dev/certs"
COMPOSE = ["docker", "compose", "-f", str(ROOT / "deploy/dev/compose.yaml")]


def stack_up() -> bool:
    try:
        socket.create_connection(("127.0.0.1", 8573), timeout=1).close()
        return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not stack_up(), reason="dev stack not running")


@pytest.fixture(scope="module")
def browser():
    spki = (CERTS / "spki.txt").read_text().strip()
    with sync_playwright() as p:
        b = p.chromium.launch(args=[
            "--host-resolver-rules=MAP *.pk.test 127.0.0.1:8573, MAP *.other.test 127.0.0.1:8573",
            f"--ignore-certificate-errors-spki-list={spki}",
        ])
        yield b
        b.close()


def device(browser) -> Page:
    """A fresh browser profile with its own platform authenticator."""
    page = browser.new_context().new_page()
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
    return page


@pytest.fixture(scope="module")
def admin(browser) -> Page:
    page = browser.new_context().new_page()
    page.on("dialog", lambda d: d.accept())
    page.goto(ADMIN)
    page.fill("input[name=password]", "devpass")
    page.click("button")
    expect(page.get_by_role("heading", name="People")).to_be_visible()
    return page


def invite(admin: Page, name: str, scopes: str, is_admin: bool = False, **fields) -> str:
    admin.goto(ADMIN)
    admin.get_by_text("New invite", exact=True).click()
    form = admin.locator("form[action='/accounts']")
    form.locator("input[name=name]").fill(name)
    for scope in scopes.split():
        chip = form.locator(f"input[name=scope][value='{scope}']")
        if chip.count():
            chip.check()
        else:
            form.locator("details.other summary").click()
            form.locator("input[name=scopes_other]").fill(scope)
    for k, v in fields.items():
        field = form.locator(f"input[name={k}]")
        field.evaluate("el => el.removeAttribute('min')")  # allow sub-minute test periods
        field.fill(str(v))
    if is_admin:
        form.locator("input[name=admin]").check()
    form.get_by_role("button", name="Create invite").click()
    return admin.locator("#newlink").inner_text()


def enroll(page: Page, link: str, label: str) -> None:
    """Redeem an invite link. Approval is off by default, so the passkey is ready at once."""
    page.goto(link)
    page.fill("#label", label)
    page.click("#go")
    expect(page.locator("#ready")).to_be_visible()


def person_page(admin: Page, name: str) -> None:
    """Open a person's page from the people list (filtered to them)."""
    admin.goto(ADMIN)
    admin.locator("#filter").fill(name)
    admin.locator("td.c-name > a", has_text=re.compile(f"^{re.escape(name)}$")).click()
    expect(admin.get_by_role("heading", name=name, exact=True)).to_be_visible()


def menu_item(admin: Page, name: str, item: str) -> None:
    """Open a person's ⋮ menu and choose `item`."""
    admin.get_by_role("button", name=f"Actions for {name}").click()
    admin.locator(".menu:popover-open").get_by_role("button", name=item).click()


def sign_in(page: Page, url: str) -> None:
    page.goto(url)
    expect(page).to_have_url(re.compile(r"^https://auth\.pk\.test/\?rd="))
    page.click("#go")


def test_full_lifecycle(browser, admin):
    name = f"Alice-{id(browser) % 10000}"
    link = invite(admin, name, "grafana", max_passkeys=2)
    phone = device(browser)
    enroll(phone, link, "Alice phone")

    # Enrollment signs the browser straight in, with identity headers upstream.
    phone.goto("https://grafana.pk.test/dash?panel=3")
    expect(phone).to_have_url("https://grafana.pk.test/dash?panel=3")
    expect(phone.locator("body")).to_contain_text(f"X-Gateway-User: {name}")
    expect(phone.locator("body")).to_contain_text("X-Gateway-Scopes: grafana")

    # Out-of-scope and unmapped (unscoped) hosts are refused.
    assert phone.goto("https://n8n.pk.test/").status == 403
    assert phone.goto("https://secret.pk.test/").status == 403
    # Public host passes without a session check.
    assert phone.goto("https://www.pk.test/").status == 200

    # Self-service: from the phone, invite a laptop (a fresh passkey confirmation first).
    phone.goto("https://auth.pk.test/account")
    expect(phone.locator("body")).to_contain_text("1 of 2 passkey slots used")
    phone.click("#add")
    expect(phone.locator("#newinvite")).to_be_visible()
    laptop_link = phone.locator("#newlink").inner_text()
    laptop = device(browser)
    enroll(laptop, laptop_link, "Alice laptop")
    laptop.goto("https://grafana.pk.test/")
    expect(laptop).to_have_url("https://grafana.pk.test/")
    phone.goto("https://auth.pk.test/account")
    expect(phone.locator("body")).to_contain_text("2 of 2 passkey slots used")
    expect(phone.locator("#add")).to_have_count(0)

    # The landing page points a signed-in person at their passkeys (no admin link without *).
    phone.goto("https://auth.pk.test/")
    expect(phone.locator("main").get_by_role("link", name="Your passkeys")).to_be_visible()
    expect(phone.get_by_role("link", name="Admin panel")).to_have_count(0)

    # Self-revoke: the phone removes the laptop, but never itself.
    phone.goto("https://auth.pk.test/account")
    phone.once("dialog", lambda d: d.accept())
    expect(phone.locator("tr", has_text="Alice phone").get_by_role("button", name="Revoke")).to_have_count(0)
    phone.locator("tr", has_text="Alice laptop").get_by_role("button", name="Revoke").click()
    expect(phone.locator("body")).to_contain_text("1 of 2 passkey slots used")
    laptop.context.clear_cookies()
    sign_in(laptop, "https://grafana.pk.test/")
    expect(laptop.locator("#err")).to_contain_text("no longer has access")

    # Storage purge: one passkey tap restores access.
    phone.context.clear_cookies()
    sign_in(phone, "https://grafana.pk.test/")
    expect(phone).to_have_url("https://grafana.pk.test/")

    # Scope change applies to the live session.
    person_page(admin, name)
    expect(admin.locator("table.devices")).to_contain_text("Alice laptop")
    menu_item(admin, name, "Edit…")
    dialog = admin.locator("dialog#edit")
    expect(dialog.get_by_role("checkbox", name="grafana")).to_be_checked()   # starts from the current value
    dialog.get_by_role("checkbox", name="n8n").check()
    dialog.get_by_role("button", name="Save").click()
    # Back on the same person page, with a flash.
    expect(admin).to_have_url(re.compile(r"/people/\d+(\?|$)"))
    expect(admin.locator(".flash")).to_contain_text("Saved " + name + ": scopes grafana n8n.")
    expect(admin.locator("dl.summary")).to_contain_text("grafana n8n")
    assert phone.goto("https://n8n.pk.test/").status == 200

    # Revocation is immediate: the session dies and login is refused.
    admin.locator("tr", has_text="Alice phone").get_by_role("button", name="Revoke passkey").click()
    expect(admin.locator(".flash")).to_contain_text("Revoked the passkey Alice phone")
    sign_in(phone, "https://grafana.pk.test/")
    expect(phone.locator("#err")).to_contain_text("no longer has access")


def test_open_redirect_blocked(browser, admin):
    link = invite(admin, uniq("Bob"), "grafana")
    page = device(browser)
    enroll(page, link, "Bob laptop")
    page.context.clear_cookies()
    page.goto("https://auth.pk.test/?rd=https://evil.example/")
    page.click("#go")
    expect(page).to_have_url("https://auth.pk.test/")


def test_access_period_expires(browser, admin):
    link = invite(admin, uniq("Carol"), "grafana", access_days=0.00002)  # ~2 seconds
    page = device(browser)
    enroll(page, link, "Carol tablet")
    page.wait_for_timeout(2500)
    sign_in(page, "https://grafana.pk.test/")
    expect(page.locator("#err")).to_contain_text("no longer has access")


def test_invite_links_are_single_use(browser, admin):
    link = invite(admin, uniq("Dave"), "grafana", max_passkeys=3)
    enroll(device(browser), link, "Dave one")
    second = device(browser)
    second.goto(link)
    second.click("#go")
    expect(second.locator("#err")).to_contain_text("invalid, expired or already used")


def test_backends_never_see_gateway_cookies_or_spoofed_identity(browser, admin):
    link = invite(admin, uniq("Erin"), "grafana")
    page = device(browser)
    enroll(page, link, "Erin laptop")
    page.goto("https://grafana.pk.test/")
    expect(page).to_have_url("https://grafana.pk.test/")
    assert any(c["name"] == "pkg_session" for c in page.context.cookies())

    page.context.add_cookies([
        {"name": "keep", "value": "1", "domain": ".pk.test", "path": "/"},
        {"name": "pkg_admin", "value": "forged", "domain": ".pk.test", "path": "/"},
    ])
    page.set_extra_http_headers({"X-Gateway-User": "spoofed", "X-Gateway-Scopes": "*"})

    # Gated host: whoami echoes the request it received from Traefik.
    page.goto("https://grafana.pk.test/")
    body = page.locator("body").inner_text()
    assert "keep=1" in body
    assert "pkg_session" not in body and "pkg_admin" not in body
    assert f"X-Gateway-User: {uniq('Erin')}" in body and "X-Gateway-Scopes: grafana" in body
    assert "spoofed" not in body and "X-Gateway-Scopes: *" not in body

    # Public host: same stripping, and no identity headers at all.
    page.goto("https://www.pk.test/")
    body = page.locator("body").inner_text()
    assert "keep=1" in body
    assert "pkg_session" not in body and "pkg_admin" not in body
    assert "X-Gateway-" not in body


def restart_gateway(page: Page) -> None:
    subprocess.run([*COMPOSE, "restart", "gateway"], check=True, capture_output=True)
    deadline = time.time() + 30
    while time.time() < deadline:
        # In-page fetch: page.request would bypass Chromium's host-resolver rules.
        if page.evaluate("() => fetch('/healthz').then(r => r.ok, () => false)"):
            return
        time.sleep(0.5)
    raise AssertionError("gateway did not come back")


def test_login_survives_gateway_restart(browser, admin):
    link = invite(admin, uniq("Gina"), "grafana")
    page = device(browser)
    enroll(page, link, "Gina phone")
    page.context.clear_cookies()
    page.goto("https://auth.pk.test/")
    page.evaluate("async () => { window.pendingOpts = await post('/api/login/options'); }")

    restart_gateway(page)

    result = page.evaluate("""async () => {
        const o = window.pendingOpts;
        o.challenge = b64u.dec(o.challenge);
        const cred = await navigator.credentials.get({ publicKey: o });
        return await post('/api/login/verify', { credential: credJSON(cred), rd: 'https://grafana.pk.test/' });
    }""")
    assert result.get("redirect") == "https://grafana.pk.test/", result


def test_admin_over_443_with_passkey_step_up(browser, admin):
    root = f"Root-{int(time.time())}"
    link = invite(admin, root, "grafana", is_admin=True)   # admin without "*"
    page = device(browser)
    enroll(page, link, "Root laptop")
    page.context.clear_cookies()

    # No session: the admin host sends you to the passkey login and back.
    page.goto("https://admin.pk.test/audit")
    expect(page).to_have_url(re.compile(r"^https://auth\.pk\.test/\?rd="))
    page.click("#go")
    expect(page).to_have_url("https://admin.pk.test/audit")

    # A normal session alone is not admin: a fresh UV assertion is required.
    expect(page.locator("#enter")).to_be_visible()
    page.click("#enter")
    expect(page.get_by_role("heading", name="Audit log")).to_be_visible()

    cookie = next(c for c in page.context.cookies() if c["name"] == "pkg_admin")
    assert cookie["domain"] == "admin.pk.test"          # host-only, no Domain attribute
    assert cookie["secure"] and cookie["httpOnly"] and cookie["sameSite"] == "Strict"
    response = page.goto("https://admin.pk.test/")
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["cache-control"] == "no-store"

    # Within the step-up window a destructive change goes straight through.
    page.goto("https://admin.pk.test/public")
    blog = f"blog{int(time.time())}.pk.test"
    page.fill("input[name=pattern]:not([type=hidden])", blog)
    page.get_by_role("button", name="Save").click()
    expect(page.locator("td", has_text=blog)).to_be_visible()

    # After the window (20 s in the dev stack) the browser is asked for the passkey again.
    page.wait_for_timeout(21_000)
    page.goto("https://admin.pk.test/public")
    page.locator("tr", has_text=blog).get_by_role("button", name="Remove").click()
    expect(page.locator("td", has_text=blog)).to_have_count(0)
    page.goto(f"https://admin.pk.test/audit?action=admin&actor={root}")
    expect(page.locator("td", has_text="admin.stepup")).to_have_count(1)
    expect(page.locator("td", has_text="admin.enter")).to_have_count(1)


def test_admin_host_refuses_non_admin_sessions(browser, admin):
    link = invite(admin, uniq("Hal"), "*")                      # all services, but not an admin
    page = device(browser)
    enroll(page, link, "Hal phone")
    page.goto("https://admin.pk.test/")
    expect(page).to_have_url("https://admin.pk.test/")
    expect(page.get_by_role("heading", name="No admin access")).to_be_visible()


def gatewayctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([*COMPOSE, "exec", "-T", "gateway", "gatewayctl", *args],
                          capture_output=True, text=True)


def test_cli_recovery_invite(browser):
    """Lockout recovery: no admin UI needed, the passkey signs in straight after enrollment."""
    label = f"recovery-{int(time.time())}"
    r = gatewayctl("issue-invite", "--scope", "*", "--label", label, "--admin")
    assert r.returncode == 0, r.stderr
    link = r.stdout.strip()
    assert link.startswith("https://auth.pk.test/enroll#")

    page = device(browser)
    page.goto(link)
    page.click("#go")
    expect(page.locator("#ready")).to_be_visible()
    page.get_by_role("link", name="Open admin panel").click()
    expect(page).to_have_url("https://admin.pk.test/")
    page.click("#enter")
    expect(page.get_by_role("heading", name="People")).to_be_visible()

    audit = gatewayctl("audit", "--since", "10m", "--json")
    entries = [json.loads(line) for line in audit.stdout.splitlines()]
    assert any(e["actor"] == "cli" and e["action"] == "invite.create" for e in entries)
    assert any(e["action"] == "admin.enter" and e["actor"].startswith(label) for e in entries)


def test_cli_lint_flags_dev_stack():
    r = gatewayctl("lint")
    assert r.returncode == 1
    assert "leaky@docker" in r.stdout and "ungated" in r.stdout


def test_cli_check_reaches_the_gateway_through_traefik():
    """The probe goes DNS -> Traefik (TLS, forwardAuth) -> the gateway and back."""
    r = gatewayctl("check")
    assert "https://auth.pk.test/ reaches this gateway" in r.stdout, r.stdout + r.stderr
    assert "https://admin.pk.test/ reaches this gateway" in r.stdout
    assert "unreachable" not in r.stdout


def test_people_list_sections_filter_and_cancel(browser, admin):
    name = uniq("Jürgen-Lite")
    invite(admin, name, "grafana *", link_hours=1)       # ticking all (*) drops the rest
    admin.goto(ADMIN)
    admin.locator("#filter").fill("jurgen-lite")           # diacritic-insensitive
    row = admin.locator("tr.person:not([hidden])", has=admin.locator("td.c-name > a", has_text=name))
    expect(row).to_have_count(1)
    expect(row.locator("td.c-scopes")).to_have_text("all")
    expect(row.locator("td.c-expires")).to_have_class(re.compile(r"\bsoon\b"))
    expect(admin.locator("#sec-invited .count")).not_to_have_text("· 0")
    expect(admin).to_have_url(re.compile(r"\?q=jurgen-lite$"))
    admin.reload()
    expect(admin.locator("#filter")).to_have_value("jurgen-lite")
    expect(row).to_have_count(1)

    row.locator("td.c-name > a").click()
    expect(admin.get_by_role("heading", name=name)).to_be_visible()
    admin.get_by_role("button", name="Cancel invite").click()
    expect(admin.locator(".flash")).to_contain_text("Cancelled an invite link")
    expect(admin.locator(".state")).to_have_text("inactive · invite cancelled")
    admin.get_by_role("link", name="← People").click()
    expect(admin).to_have_url(re.compile(r"\?q=jurgen-lite$"))
    expect(row.locator(".reason")).to_have_text(" · invite cancelled")
    expect(admin.locator("#sec-inactive")).not_to_have_class(re.compile("collapsed"))  # match: opened


def test_outside_host_signs_in_by_handoff(browser, admin):
    """shop.other.test is outside the zone (pk.test): the session cookie never reaches
    it. Traefik must hand the gateway's 302 and its Set-Cookie to the browser as-is."""
    gatewayctl("scopes", "add", "shop", "shop.other.test")      # "already has" on a rerun: fine
    name = uniq("Olga")
    laptop = device(browser)
    enroll(laptop, invite(admin, name, "shop"), "Olga laptop")
    laptop.context.clear_cookies()

    sign_in(laptop, "https://shop.other.test/cart?x=1")
    expect(laptop).to_have_url("https://shop.other.test/cart?x=1")
    body = laptop.locator("body")
    expect(body).to_contain_text(f"X-Gateway-User: {name}")
    expect(body).to_contain_text("X-Gateway-Scopes: shop")
    expect(body).not_to_contain_text("pkg_session")             # no gateway cookie upstream
    jar = {c["name"]: c for c in laptop.context.cookies("https://shop.other.test")}
    assert "__Host-pkg_session" in jar
    assert jar["__Host-pkg_session"]["httpOnly"] and jar["__Host-pkg_session"]["secure"]

    # Signed in on the auth host already: a second visit hands off without a prompt.
    laptop.context.clear_cookies(name="__Host-pkg_session")
    laptop.goto("https://shop.other.test/again")
    expect(laptop).to_have_url("https://shop.other.test/again")

    # Signing out on the auth host ends the host session too.
    laptop.goto("https://auth.pk.test/")
    laptop.get_by_role("button", name="Sign out").click()
    laptop.goto("https://shop.other.test/")
    expect(laptop).to_have_url(re.compile(r"^https://auth\.pk\.test/\?rd="))


def test_public_path_leaves_webhook_open_and_rest_gated(browser):
    gatewayctl("public", "add", "n8n.pk.test/webhook*")
    try:
        anon = browser.new_context().new_page()
        anon.context.add_cookies([{"name": "pkg_session", "value": "forged",
                                   "domain": ".pk.test", "path": "/"}])
        anon.set_extra_http_headers({"X-Gateway-User": "spoofed"})

        assert anon.goto("https://n8n.pk.test/webhook/telegram-hook").status == 200
        body = anon.locator("body").inner_text()
        assert "GET /webhook/telegram-hook" in body
        assert "pkg_session" not in body and "X-Gateway-User" not in body

        # Root and encoded-traversal paths on the same host still require sign-in.
        anon.goto("https://n8n.pk.test/")
        expect(anon).to_have_url(re.compile(r"^https://auth\.pk\.test/\?rd="))
        anon.goto("https://n8n.pk.test/webhook/%2e%2e/rest/login")
        expect(anon).to_have_url(re.compile(r"^https://auth\.pk\.test/\?rd="))
    finally:
        gatewayctl("public", "remove", "n8n.pk.test/webhook*")



def test_route_from_the_admin_panel(browser, admin):
    """A container with no labels, routed from the Routes tab: gated, then scoped, then gone."""
    host, scope = f"r{RUN}.pk.test", f"routed{RUN}"
    admin.goto(f"{ADMIN}/routes")
    admin.fill("#route-host", host)
    admin.fill("#route-target", "http://traefik:8080")                    # never a target
    admin.get_by_role("button", name="Add route").click()
    expect(admin.locator(".flash.err")).to_contain_text("Traefik itself")
    admin.fill("#route-target", "http://unlabeled:80")
    admin.get_by_role("button", name="Add route").click()
    # Unscoped, so the panel goes on to Scopes with the host filled in.
    expect(admin).to_have_url(re.compile(r"/scopes\?pattern="))
    admin.locator("form[action='/scopes'] input[name=scope]").fill(scope)
    admin.locator("form[action='/scopes']").get_by_role("button", name="Save").click()
    try:
        anon = browser.new_context().new_page()
        anon.goto(f"https://{host}/")
        expect(anon).to_have_url(re.compile(r"^https://auth\.pk\.test/\?rd="))

        page = device(browser)
        enroll(page, invite(admin, uniq("Rita"), scope), "Rita phone")
        page.goto(f"https://{host}/")
        body = page.locator("body").inner_text()
        assert f"X-Gateway-User: {uniq('Rita')}" in body and "pkg_session" not in body
    finally:
        admin.goto(f"{ADMIN}/routes")
        admin.locator("tr", has_text=host).get_by_role("button", name="Remove").click()
        expect(admin.locator("td", has_text=host)).to_have_count(0)
        gatewayctl("scopes", "remove", scope)
    # Traefik drops the router: the host is no longer served at all.
    for _ in range(20):
        if page.goto(f"https://{host}/").status == 404:
            break
        page.wait_for_timeout(250)
    assert page.goto(f"https://{host}/").status == 404
