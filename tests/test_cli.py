from __future__ import annotations

import json
import pathlib

import pytest
from starlette.testclient import TestClient

from gateway import cli, public
from gateway.discovery import parse_routers

from .softauthn import SoftAuthenticator

AUTH = "https://auth.example.com"
FIXTURES = pathlib.Path(__file__).parent / "fixtures"


@pytest.fixture
def ctl(env, store, capsys):
    """Run gatewayctl against the test DB; returns (exit code, stdout, stderr)."""
    def run(*argv):
        code = cli.main(list(argv), env)
        out = capsys.readouterr()
        return code, out.out, out.err
    return run


def test_duration():
    assert cli.duration("90s") == 90 and cli.duration("15m") == 900
    assert cli.duration("2h") == 7200 and cli.duration("1.5d") == 129600
    assert cli.duration("1w") == 604800
    with pytest.raises(Exception):
        cli.duration("10")


def redeem(cfg, store, link: str):
    """Enroll a fresh soft authenticator through an invite link. Returns (device, response)."""
    token = link.strip().split("#", 1)[1]
    dev = SoftAuthenticator(cfg.rp_id)
    auth = TestClient(public.create_app(cfg, store), base_url=cfg.auth_origin)
    opts = auth.post("/api/enroll/options", json={"token": token})
    if opts.status_code != 200:
        return dev, opts
    return dev, auth.post("/api/enroll/verify",
                          json={"credential": dev.register(opts.json(), cfg.auth_origin)})


def test_recovery_invite_end_to_end(ctl, cfg, store):
    """The lockout recovery path: link from the CLI, enroll, sign in."""
    code, out, _ = ctl("issue-invite", "--scope", "*", "--label", "recovery", "--admin")
    assert code == 0 and out.startswith(f"{AUTH}/enroll#")
    dev, r = redeem(cfg, store, out)
    assert r.json() == {"approved": True, "admin_url": "https://admin.example.com/"}
    assert "pkg_session" in r.headers["set-cookie"]
    auth = TestClient(public.create_app(cfg, store), base_url=AUTH)
    opts = auth.post("/api/login/options").json()
    r = auth.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH), "rd": ""})
    assert r.status_code == 200 and "pkg_session" in r.headers["set-cookie"]
    assert store.q("SELECT admin FROM accounts WHERE name='recovery'")[0]["admin"] == 1
    actions = {(a["actor"], a["action"]) for a in store.audit_log()}
    assert {("cli", "account.create"), ("cli", "invite.create")} <= actions
    assert any(a["action"] == "credential.enroll" and '"status": "approved"' in a["after"]
               for a in store.audit_log())


def test_preapprove_matters_only_when_approval_is_required(ctl, env, store):
    from gateway.config import from_env
    strict = from_env({**env, "GATEWAY_REQUIRE_APPROVAL": "true"})
    _, out, _ = ctl("issue-invite", "--scope", "grafana", "--label", "Ann", "--expires", "2h",
                    "--access", "30d", "--max-passkeys", "3")
    assert "pairing_code" in redeem(strict, store, out)[1].json()
    acct = store.q("SELECT * FROM accounts WHERE name='Ann'")[0]
    assert acct["max_passkeys"] == 3 and acct["access_days"] == 30
    _, out, _ = ctl("issue-invite", "--account", str(acct["id"]), "--preapprove")
    assert redeem(strict, store, out)[1].json() == {"approved": True}


def test_invite_links_are_single_use(ctl, cfg, store):
    _, out, _ = ctl("issue-invite", "--scope", "grafana", "--label", "Bea")
    assert redeem(cfg, store, out)[1].json() == {"approved": True}
    _, r = redeem(cfg, store, out)
    assert r.status_code == 403 and "already used" in r.json()["error"]


def test_default_limit_and_more_invites(ctl, cfg, store):
    _, out, _ = ctl("issue-invite", "--scope", "grafana", "--label", "Cy")
    acct = store.q("SELECT * FROM accounts WHERE name='Cy'")[0]
    assert acct["max_passkeys"] == cfg.default_max_passkeys == 2
    redeem(cfg, store, out)
    code, out2, _ = ctl("issue-invite", "--account", str(acct["id"]))
    assert code == 0
    code, _, err = ctl("issue-invite", "--account", str(acct["id"]))   # 1 passkey + 1 open link
    assert code == 2 and "at the limit of 2" in err
    assert ctl("issue-invite", "--account", str(acct["id"]), "--scope", "x")[0] == 2
    inv = store.open_invites(acct["id"])[0]["id"]
    assert ctl("cancel-invite", str(inv))[0] == 0 and ctl("cancel-invite", str(inv))[0] == 2
    assert ctl("issue-invite", "--account", str(acct["id"]))[0] == 0


def test_set_admin(ctl, store):
    ctl("issue-invite", "--scope", "*", "--label", "Star")
    acct = store.q("SELECT * FROM accounts WHERE name='Star'")[0]
    assert acct["admin"] == 0                                    # "*" alone is not admin
    assert ctl("set-admin", str(acct["id"]), "on")[0] == 0
    assert store.account(acct["id"])["admin"] == 1
    assert "ADMIN" in ctl("list-accounts")[1] and "admin: yes" in ctl("show-account", str(acct["id"]))[1]
    assert ctl("set-admin", str(acct["id"]), "off")[0] == 0 and store.account(acct["id"])["admin"] == 0
    assert ctl("issue-invite", "--account", str(acct["id"]), "--admin")[0] == 2
    assert store.audit_log(action="account.admin")[0]["actor"] == "cli"


def test_list_show_revoke(ctl, store):
    ctl("issue-invite", "--scope", "grafana", "--scope", "n8n", "--label", "Bob")
    code, out, _ = ctl("list-accounts")
    assert code == 0 and "Bob" in out and "grafana n8n" in out and "0/2" in out
    acct = store.q("SELECT id FROM accounts WHERE name='Bob'")[0]["id"]
    code, out, _ = ctl("show-account", str(acct))
    assert code == 0 and "scopes: grafana n8n" in out and "open" in out
    assert ctl("show-account", "999")[0] == 2
    assert ctl("revoke-account", str(acct))[0] == 0
    assert store.account(acct)["revoked"] == 1 and store.open_invites(acct) == []
    assert store.audit_log(action="account.revoke")[0]["actor"] == "cli"


def test_revoke_sessions(ctl, cfg, store):
    from .conftest import account_of, approved_session
    approved_session(store, cfg, "A")
    approved_session(store, cfg, "B")
    acct = account_of(store, "A")
    assert ctl("revoke-sessions", "--account", str(acct))[1].strip() == "revoked 1 session(s)"
    assert ctl("revoke-sessions", "--all")[1].strip() == "revoked 1 session(s)"
    with pytest.raises(SystemExit):
        ctl("revoke-sessions")                                   # one of --account/--all


def test_scopes_and_public(ctl, store):
    assert ctl("scopes", "add", "n8n", "n8n.example.com")[0] == 0
    code, out, _ = ctl("scopes", "list")
    assert "n8n.example.com" in out and "grafana.example.com" in out
    code, _, err = ctl("scopes", "add", "bad", "^unanchored")
    assert code == 2 and "anchored" in err
    assert ctl("scopes", "add", "x", "app.example.org")[0] == 0   # outside the zone: handoff
    assert ctl("scopes", "remove", "n8n")[0] == 0
    assert "n8n" not in ctl("scopes", "list")[1]
    assert ctl("scopes", "remove", "n8n")[0] == 2
    assert ctl("public", "add", "*.static.example.com")[0] == 0
    assert "*.static.example.com" in ctl("public", "list")[1]
    assert ctl("public", "remove", "*.static.example.com")[0] == 0
    kinds = {a["action"] for a in store.audit_log() if a["actor"] == "cli"}
    assert {"scope.add", "scope.remove", "public.add", "public.remove"} <= kinds


def test_lint_exit_codes(ctl, env, store, cfg):
    assert ctl("lint")[0] == 2                                   # no discovery data
    routers = json.loads((FIXTURES / "traefik_routers.json").read_text())
    middlewares = json.loads((FIXTURES / "traefik_middlewares.json").read_text())
    store.sync_services(parse_routers(routers, cfg.forwardauth_middleware),
                        [m for m in middlewares if m["type"] == "forwardauth"])
    code, out, _ = ctl("lint")                                   # pk.test hosts: all unscoped
    assert code == 1 and "unscoped" in out
    clean = [{**r, "rule": "Host(`grafana.example.com`)"} for r in routers
             if r["name"] == "websecure-grafana@docker"]
    store.sync_services(parse_routers(clean, cfg.forwardauth_middleware),
                        [m for m in middlewares if m["type"] == "forwardauth"])
    code, out, _ = ctl("lint")
    assert code == 0 and "no findings" in out, out


def test_audit_output(ctl):
    ctl("public", "add", "blog.example.com")
    code, out, _ = ctl("audit", "--since", "1h", "--json")
    entry = json.loads(out.strip().splitlines()[-1])
    assert entry["actor"] == "cli" and entry["action"] == "public.add"
    assert entry["after"] == {"pattern": "blog.example.com"}
    assert "public.add" in ctl("audit")[1]


def test_cli_opens_no_listener():
    src = pathlib.Path(cli.__file__).read_text()
    assert "uvicorn" not in src and "socket" not in src and "serve" not in src
