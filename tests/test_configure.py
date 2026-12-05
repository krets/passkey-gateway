"""configure.py: the deployment wizard, driven by scripted answers."""

from __future__ import annotations

import io
import json
import shutil
import stat
import subprocess

import pytest

import configure
from gateway.config import from_env

ROOT = configure.ROOT


class Script(configure.Prompter):
    """Answers questions in order; each answer names a fragment of the question it expects."""

    def __init__(self, answers: list[tuple[str, str]]):
        super().__init__(io.StringIO())
        self.answers = list(answers)

    def _next(self, prompt: str) -> str:
        assert self.answers, f"unexpected question: {prompt!r}"
        expect, answer = self.answers.pop(0)
        assert expect in prompt, f"expected a question about {expect!r}, got {prompt!r}"
        return answer

    ask_raw = secret_raw = _next


FIRST_RUN = [
    ("Domain", "home.example.com"), ("Name shown", ""), ("Email", "me@example.com"),
    ("Choice", "1"), ("CF_DNS_API_TOKEN", "cf-token"), ("staging", ""),
    ("Enable it?", "y"), ("Publish it on", "192.168.1.10"), ("Generate", ""),
    ("Add a service", "y"), ("Its address", "grafana"), ("Choice", "1"),
    ("Docker image", "grafana/grafana"), ("Port", "3000"), ("Public", ""), ("Scope", ""),
    ("Add a service", "y"), ("Its address", "homeassistant"), ("Choice", "2"),
    ("URL", "https://192.168.1.20:8123"), ("self-signed", ""), ("Public", "n"), ("Scope", "home"),
    ("Add a service", "y"), ("Its address", "blog"), ("Choice", "3"), ("Public", "y"),
    ("Add a service", ""), ("Your name", "Pat"), ("advanced", ""), ("Write these files?", ""),
]


@pytest.fixture
def site(tmp_path, monkeypatch):
    """A scratch copy of the deployment files, with network lookups stubbed out."""
    shutil.copy(ROOT / "docker-compose.yml", tmp_path)
    (tmp_path / "deploy/traefik").mkdir(parents=True)
    shutil.copy(ROOT / "deploy/traefik/dynamic.yml", tmp_path / "deploy/traefik")
    monkeypatch.setattr(configure, "ROOT", tmp_path)
    monkeypatch.setattr(configure, "dns_report", lambda a: [])
    monkeypatch.setattr(configure, "docker", lambda *a: None)
    monkeypatch.setattr(configure, "cloudflare_check", lambda token, domain: (True, "it can manage DNS"))
    return tmp_path


def run(monkeypatch, answers, *args) -> tuple[int, Script]:
    script = Script(answers)
    monkeypatch.setattr(configure, "Prompter", lambda: script)
    code = configure.main(list(args))
    assert not script.answers, f"unused answers: {script.answers}"
    return code, script


def test_first_run_writes_a_consistent_site(site, monkeypatch):
    code, script = run(monkeypatch, FIRST_RUN)
    assert code == 0, script.out.getvalue()
    env = configure.read_env(site / ".env")
    assert env["GATEWAY_RP_ID"] == env["GATEWAY_COOKIE_DOMAIN"] == env["TRAEFIK_CERT_DOMAIN"] == "home.example.com"
    assert env["GATEWAY_AUTH_HOST"] == "auth.home.example.com"
    assert env["GATEWAY_ADMIN_HOST"] == "admin.home.example.com"
    assert env["CF_DNS_API_TOKEN"] == "cf-token" and env["ADMIN_LAN_BIND"] == "192.168.1.10"
    assert len(env["ADMIN_PASSWORD"]) >= 20 and "staging" in env["TRAEFIK_ACME_CA_SERVER"]
    assert from_env(env).problems() == []
    assert stat.S_IMODE((site / ".env").stat().st_mode) == 0o600
    assert env["ADMIN_PASSWORD"] in script.out.getvalue()          # generated: shown once

    override = (site / "docker-compose.override.yml").read_text()
    assert '"traefik.http.routers.grafana.rule=Host(`grafana.home.example.com`)"' in override
    assert "loadbalancer.server.port=3000" in override and "networks: [edge]" in override
    assert "./traefik-services.yml:/etc/traefik/dynamic/services.yml:ro" in override
    assert "./config.toml:/config/config.toml:ro" in override
    assert "CF_DNS_API_TOKEN" not in override                     # the base file passes it already

    routes = (site / "traefik-services.yml").read_text()
    assert 'rule: "Host(`homeassistant.home.example.com`)"' in routes
    assert 'url: "https://192.168.1.20:8123"' in routes and "insecureSkipVerify: true" in routes

    seed = (site / "config.toml").read_text()
    assert 'hosts = ["blog.home.example.com"]' in seed
    assert '"grafana.home.example.com" = "grafana"' in seed and '"homeassistant.home.example.com" = "home"' in seed

    state = json.loads((site / ".configure.json").read_text())
    assert "cf-token" not in json.dumps(state) and env["ADMIN_PASSWORD"] not in json.dumps(state)
    out = script.out.getvalue()
    assert "gatewayctl issue-invite --scope '*' --label \"Pat\" --admin" in out
    assert "traefik.http.routers.blog.rule=Host(`blog.home.example.com`)" in out   # labels to add


def test_rerun_keeps_answers_and_secrets(site, monkeypatch):
    run(monkeypatch, FIRST_RUN)
    before = configure.read_env(site / ".env")
    code, script = run(monkeypatch, [
        ("Domain", ""), ("Name shown", ""), ("Email", ""), ("Choice", ""), ("CF_DNS_API_TOKEN", ""),
        ("staging", "n"), ("Enable it?", ""), ("Publish it on", ""), ("Keep the current", ""),
        ("Keep grafana", ""), ("Keep homeassistant", "n"), ("Keep blog", ""), ("Add a service", ""),
        ("Your name", ""), ("advanced", ""), ("Write these files?", "")])
    assert code == 0, script.out.getvalue()
    after = configure.read_env(site / ".env")
    assert after["CF_DNS_API_TOKEN"] == "cf-token" and after["ADMIN_PASSWORD"] == before["ADMIN_PASSWORD"]
    assert "TRAEFIK_ACME_CA_SERVER" not in after                    # production now
    assert "docker volume rm edge_letsencrypt" in script.out.getvalue()
    assert not (site / "traefik-services.yml").exists()             # no remote services left
    assert "traefik-services" not in (site / "docker-compose.override.yml").read_text()
    assert list(site.glob(".env.bak-*")) and list(site.glob("traefik-services.yml.bak-*"))
    assert stat.S_IMODE(next(site.glob(".env.bak-*")).stat().st_mode) == 0o600


def test_other_provider_and_advanced(site, monkeypatch):
    answers = [a for a in FIRST_RUN if a[0] not in ("CF_DNS_API_TOKEN",)]
    i = answers.index(("Choice", "1"))
    answers[i:i + 1] = [("Choice", "other"), ("lego provider", "hetzner"), ("variables", "HETZNER_API_TOKEN"),
                        ("HETZNER_API_TOKEN", "h-token")]
    i = answers.index(("advanced", ""))
    answers[i:i + 1] = [("advanced", "y"), ("Login host", "login"), ("Admin host", "manage"),
                        ("approves", "y"), ("passkey limit", "3"), ("their own passkeys", "y"),
                        ("Minutes", "30"), ("idle days", "14"), ("at most", "60"),
                        ("Proxy networks", "172.16.0.0/12 10.0.0.0/8"), ("suffix", "home")]
    code, script = run(monkeypatch, answers)
    assert code == 0, script.out.getvalue()
    env = configure.read_env(site / ".env")
    assert env["TRAEFIK_DNS_PROVIDER"] == "hetzner" and env["HETZNER_API_TOKEN"] == "h-token"
    assert "HETZNER_API_TOKEN: ${HETZNER_API_TOKEN}" in (site / "docker-compose.override.yml").read_text()
    assert env["GATEWAY_AUTH_HOST"] == "login.home.example.com" and env["GATEWAY_REQUIRE_APPROVAL"] == "true"
    assert env["GATEWAY_COOKIE_NAME"] == "pkg_session_home" and env["TRUSTED_PROXIES"] == "172.16.0.0/12,10.0.0.0/8"
    assert from_env(env).problems() == []


def test_bad_answers_are_asked_again(site, monkeypatch):
    answers = list(FIRST_RUN)
    answers[0:1] = [("Domain", "https://home.example.com"), ("Domain", "home.example.com")]
    i = answers.index(("Its address", "homeassistant"))
    answers[i:i + 1] = [("Its address", "a.b"), ("Its address", "grafana"), ("Its address", "homeassistant")]
    code, script = run(monkeypatch, answers)
    out = script.out.getvalue()
    assert code == 0 and "no scheme" in out and "does not cover deeper names" in out and "already used" in out


def test_dry_run_hides_secrets_and_writes_nothing(site, monkeypatch):
    code, script = run(monkeypatch, FIRST_RUN[:-1], "--dry-run")
    out = script.out.getvalue()
    assert code == 0 and "CF_DNS_API_TOKEN=<hidden>" in out and "ADMIN_PASSWORD=<hidden>" in out
    assert "cf-token" not in out and not (site / ".env").exists()


def test_existing_hand_written_env_seeds_defaults():
    a = configure.answers_from_env({"GATEWAY_COOKIE_DOMAIN": "lab.example.org", "TRAEFIK_DNS_PROVIDER": "route53",
                                    "TRAEFIK_ACME_EMAIL": "me@example.org", "ADMIN_LAN_BIND": "10.0.0.5"})
    assert (a.domain, a.dns_provider, a.acme_email, a.lan_bind, a.staging) == \
        ("lab.example.org", "route53", "me@example.org", "10.0.0.5", False)
    blank = configure.answers_from_env(configure.read_env(ROOT / ".env.example"))
    assert blank.domain == "" and blank.acme_email == "" and blank.staging


def test_env_values_are_quoted_for_compose():
    assert configure.env_value("abc-123_./:") == "abc-123_./:"
    assert configure.env_value("has space#and$") == "'has space#and$'"


@pytest.mark.skipif(not shutil.which("docker"), reason="docker not installed")
def test_docker_compose_accepts_the_result(site, monkeypatch):
    run(monkeypatch, FIRST_RUN)
    r = subprocess.run(["docker", "compose", "config", "--quiet"], cwd=site, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=site, capture_output=True, text=True)
    services = json.loads(r.stdout)["services"]
    assert "--providers.file.directory=/etc/traefik/dynamic" in services["traefik"]["command"]
    targets = {v["target"] for v in services["traefik"]["volumes"]}
    assert {"/etc/traefik/dynamic/00-tls.yml", "/etc/traefik/dynamic/services.yml"} <= targets
    assert services["grafana"]["image"] == "grafana/grafana"


def test_secrets_are_echoed_masked(site, monkeypatch):
    answers = FIRST_RUN[:-1]
    i = answers.index(("CF_DNS_API_TOKEN", "cf-token"))
    token = "abcd" + "x" * 32 + "wxyz"
    answers[i:i + 1] = [("CF_DNS_API_TOKEN", ""), ("CF_DNS_API_TOKEN", token)]
    code, script = run(monkeypatch, answers, "--dry-run")
    out = script.out.getvalue()
    assert code == 0 and "Nothing received" in out and "Received 40 characters (abcd...wxyz)." in out
    assert token not in out and "dash.cloudflare.com/profile/api-tokens" in out


def test_a_rejected_token_is_asked_again(site, monkeypatch):
    calls = []

    def check(token, domain):
        calls.append((token, domain))
        return (False, "Cloudflare rejected the token: Invalid API Token (code 1000)") if token == "bad" \
            else (True, "it can manage DNS records in zone example.com")
    monkeypatch.setattr(configure, "cloudflare_check", check)
    answers = list(FIRST_RUN)
    i = answers.index(("CF_DNS_API_TOKEN", "cf-token"))
    answers[i:i + 1] = [("CF_DNS_API_TOKEN", "bad"), ("again", ""), ("CF_DNS_API_TOKEN", "cf-token")]
    code, script = run(monkeypatch, answers)
    out = script.out.getvalue()
    assert code == 0 and "Invalid API Token" in out and "OK: it can manage DNS records" in out
    assert calls == [("bad", "home.example.com"), ("cf-token", "home.example.com")]
    assert configure.read_env(site / ".env")["CF_DNS_API_TOKEN"] == "cf-token"


def test_an_unreachable_cloudflare_keeps_the_token_by_default(site, monkeypatch):
    monkeypatch.setattr(configure, "cloudflare_check", lambda t, d: (None, "could not reach Cloudflare"))
    answers = list(FIRST_RUN)
    answers.insert(answers.index(("CF_DNS_API_TOKEN", "cf-token")) + 1, ("again", ""))
    code, _ = run(monkeypatch, answers)
    assert code == 0 and configure.read_env(site / ".env")["CF_DNS_API_TOKEN"] == "cf-token"


def test_cloudflare_check_walks_up_to_the_zone(monkeypatch):
    seen = []

    def fake(token, path):
        seen.append(path)
        if path == "/zones?name=home.example.com":
            return {"success": True, "result": []}
        if path == "/zones?name=example.com":
            return {"success": True, "result": [{"id": "z1"}]}
        return {"success": True, "result": []} if path.startswith("/zones/z1/dns_records") else {}
    monkeypatch.setattr(configure, "cloudflare_get", fake)
    assert configure.cloudflare_check("t", "home.example.com") == \
        (True, "it can manage DNS records in zone example.com")
    assert seen[-1] == "/zones/z1/dns_records?per_page=1"

    monkeypatch.setattr(configure, "cloudflare_get", lambda t, p: {
        "success": False, "errors": [{"code": 1000, "message": "Invalid API Token"}]})
    ok, msg = configure.cloudflare_check("t", "home.example.com")
    assert ok is False and "Invalid API Token (code 1000)" in msg

    monkeypatch.setattr(configure, "cloudflare_get", lambda t, p: {"success": True, "result": []})
    ok, msg = configure.cloudflare_check("t", "home.example.com")
    assert ok is False and "Zone / Zone / Read" in msg

    def down(t, p):
        raise OSError("no route")
    monkeypatch.setattr(configure, "cloudflare_get", down)
    assert configure.cloudflare_check("t", "home.example.com")[0] is None


def test_services_can_be_skipped_and_reserved_names_renamed(site, monkeypatch):
    start = FIRST_RUN.index(("Add a service", "y"))
    end = FIRST_RUN.index(("Your name", "Pat"))
    code, script = run(monkeypatch, FIRST_RUN[:start] + [("Add a service", "")] + FIRST_RUN[end:])
    assert code == 0 and "access group" in script.out.getvalue()
    assert 'hosts = []' in (site / "config.toml").read_text()

    code, _ = run(monkeypatch, [
        ("Domain", ""), ("Name shown", ""), ("Email", ""), ("Choice", ""), ("CF_DNS_API_TOKEN", ""),
        ("staging", ""), ("Enable it?", ""), ("Publish it on", ""), ("Keep the current", ""),
        ("Add a service", "y"), ("Its address", "gateway"), ("reserved", "gw"), ("Choice", "1"),
        ("Docker image", "traefik/whoami"), ("Port", ""), ("Public", "y"), ("Add a service", ""),
        ("Your name", ""), ("advanced", ""), ("Write these files?", "")])
    assert code == 0
    override = (site / "docker-compose.override.yml").read_text()
    assert "  gw:  # public" in override and "Host(`gateway.home.example.com`)" in override
