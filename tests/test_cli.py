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


def test_preapproved_invite_end_to_end(ctl, cfg, store):
    """The lockout recovery path: link from the CLI, enroll, sign in, no approval step."""
    code, out, _ = ctl("issue-invite", "--scope", "*", "--label", "recovery", "--preapprove")
    assert code == 0
    link = out.strip()
    assert link.startswith(f"{AUTH}/enroll#")
    token = link.split("#", 1)[1]

    dev = SoftAuthenticator(cfg.rp_id)
    auth = TestClient(public.create_app(cfg, store), base_url=AUTH)
    opts = auth.post("/api/enroll/options", json={"token": token}).json()
    r = auth.post("/api/enroll/verify", json={"credential": dev.register(opts, AUTH)})
    assert r.json() == {"approved": True}
    opts = auth.post("/api/login/options").json()
    r = auth.post("/api/login/verify", json={"credential": dev.assertion(opts, AUTH), "rd": ""})
    assert r.status_code == 200 and "pkg_session" in r.headers["set-cookie"]

    actions = [(a["actor"], a["action"]) for a in store.audit_log()]
    assert ("cli", "invite.create") in actions and ("cli", "credential.approve") in actions


def test_normal_invite_still_needs_approval(ctl, cfg, store):
    _, out, _ = ctl("issue-invite", "--scope", "grafana", "--label", "Ann", "--max-devices", "2",
                    "--expires", "2h", "--access", "30d")
    token = out.strip().split("#", 1)[1]
    dev = SoftAuthenticator(cfg.rp_id)
    auth = TestClient(public.create_app(cfg, store), base_url=AUTH)
    opts = auth.post("/api/enroll/options", json={"token": token}).json()
    assert "pairing_code" in auth.post("/api/enroll/verify",
                                       json={"credential": dev.register(opts, AUTH)}).json()
    inv = store.q("SELECT * FROM invites WHERE name='Ann'")[0]
    assert inv["max_devices"] == 2 and inv["access_days"] == 30 and not inv["preapproved"]


def test_list_show_revoke(ctl, store):
    ctl("issue-invite", "--scope", "grafana", "--scope", "n8n", "--label", "Bob")
    code, out, _ = ctl("list-invites")
    assert code == 0 and "Bob" in out and "grafana n8n" in out
    inv = store.q("SELECT id FROM invites WHERE name='Bob'")[0]["id"]
    code, out, _ = ctl("show-invite", str(inv))
    assert code == 0 and "scopes: grafana n8n" in out
    assert ctl("show-invite", "999")[0] == 2
    assert ctl("revoke-invite", str(inv))[0] == 0
    assert store.invite(inv)["revoked"] == 1
    assert store.audit_log(action="invite.revoke")[0]["actor"] == "cli"


def test_revoke_sessions(ctl, cfg, store):
    from .conftest import approved_session
    approved_session(store, cfg, "A")
    approved_session(store, cfg, "B")
    inv = store.q("SELECT id FROM invites WHERE name='A'")[0]["id"]
    assert ctl("revoke-sessions", "--invite", str(inv))[1].strip() == "revoked 1 session(s)"
    assert ctl("revoke-sessions", "--all")[1].strip() == "revoked 1 session(s)"
    with pytest.raises(SystemExit):
        ctl("revoke-sessions")                                   # one of --invite/--all


def test_scopes_and_public(ctl, store):
    assert ctl("scopes", "add", "n8n", "n8n.example.com")[0] == 0
    code, out, _ = ctl("scopes", "list")
    assert "n8n.example.com" in out and "grafana.example.com" in out
    code, _, err = ctl("scopes", "add", "bad", "^unanchored")
    assert code == 2 and "anchored" in err
    code, _, err = ctl("scopes", "add", "x", "app.example.org")
    assert code == 2 and "outside GATEWAY_COOKIE_DOMAIN" in err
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
    code, out, _ = ctl("lint")                                   # pk.test hosts: all admin-only
    assert code == 1 and "admin-only" in out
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
