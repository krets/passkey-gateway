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
    ("Domain", "home.example.com"), ("Name shown", ""), ("already run", ""), ("Email", "me@example.com"),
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
    shutil.copy(ROOT / "docker-compose.external.yml", tmp_path)
    monkeypatch.setattr(configure, "ROOT", tmp_path)
    monkeypatch.setattr(configure, "dns_report", lambda a: [])
    monkeypatch.setattr(configure, "docker", lambda *a: None)
    monkeypatch.setattr(configure, "cloudflare_check", lambda token, domain: (True, "it can manage DNS"))
    monkeypatch.setattr(configure, "find_traefik", lambda: None)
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
        ("Domain", ""), ("Name shown", ""), ("already run", ""), ("Email", ""), ("Choice", ""), ("CF_DNS_API_TOKEN", ""),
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
    assert {"/etc/traefik/dynamic", "/etc/traefik/dynamic/services.yml"} <= targets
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
        ("Domain", ""), ("Name shown", ""), ("already run", ""), ("Email", ""), ("Choice", ""), ("CF_DNS_API_TOKEN", ""),
        ("staging", ""), ("Enable it?", ""), ("Publish it on", ""), ("Keep the current", ""),
        ("Add a service", "y"), ("Its address", "gateway"), ("reserved", "gw"), ("Choice", "1"),
        ("Docker image", "traefik/whoami"), ("Port", ""), ("Public", "y"), ("Add a service", ""),
        ("Your name", ""), ("advanced", ""), ("Write these files?", "")])
    assert code == 0
    override = (site / "docker-compose.override.yml").read_text()
    assert "  gw:  # public" in override and "Host(`gateway.home.example.com`)" in override


EXTERNAL_RUN = [
    ("Domain", "home.example.com"), ("Name shown", ""), ("already run", "y"),
    ("Docker network", "proxy"), ("HTTPS entrypoint", "https"), ("resolver", "le"),
    ("API URL", "http://traefik:8080"), ("Choice", ""),
] + FIRST_RUN[FIRST_RUN.index(("Enable it?", "y")):]


def test_existing_traefik_runs_the_gateway_alone(site, monkeypatch):
    code, script = run(monkeypatch, EXTERNAL_RUN)
    out = script.out.getvalue()
    assert code == 0, out
    env = configure.read_env(site / ".env")
    assert env["COMPOSE_FILE"] == "docker-compose.external.yml:docker-compose.override.yml"
    assert (env["TRAEFIK_NETWORK"], env["TRAEFIK_ENTRYPOINT"], env["TRAEFIK_API_URL"], env["PROTECT_MODE"]) == \
        ("proxy", "https", "http://traefik:8080", "router")
    assert not any(k.startswith(("TRAEFIK_ACME", "TRAEFIK_CERT", "TRAEFIK_DNS", "CF_")) for k in env)
    assert from_env(env).problems() == []

    override = (site / "docker-compose.override.yml").read_text()
    assert "  traefik:" not in override and "traefik-services.yml" not in override
    assert '"traefik.http.routers.passkey-gateway-auth.tls.certresolver=le"' in override
    assert '"traefik.http.routers.passkey-gateway-admin.tls.certresolver=le"' in override
    for label in ("routers.grafana.entrypoints=https", "routers.grafana.tls=true",
                  "routers.grafana.tls.certresolver=le", "traefik.docker.network=proxy"):
        assert label in override
    assert '"traefik.http.routers.grafana.middlewares=passkey-auth@docker"' in override
    routes = (site / "traefik-services.yml").read_text()
    assert "entryPoints: [https]" in routes and "tls: {certResolver: le}" in routes
    assert "middlewares: [passkey-auth@docker]" in routes

    steps = out.split("== Your Traefik ==")[1]
    assert "traefik.http.routers.<name>.middlewares=passkey-auth@docker" in steps
    assert "append passkey-auth@docker" in steps
    assert "--entrypoints" not in steps and "entryPoints:" not in steps
    assert "protection   routers labelled with the middleware" in out
    assert "Copy traefik-services.yml" in out and "--api.insecure=true" in out
    assert "routers.blog.middlewares=passkey-auth@docker" in out                     # labels snippet
    assert "networks: [proxy]" in out and "routers.blog.entrypoints=https" in out   # labels snippet
    assert "staging" not in out.split("== Summary ==")[1] and "--remove-orphans" not in out


def test_existing_traefik_defaults_come_from_the_running_container(site, monkeypatch):
    found = configure.FoundTraefik(name="proxy-traefik-1", networks=["proxy", "bridge"], configured_by_flags=True,
                                   entrypoint="https", resolver="cf", docker_provider=True, api=True,
                                   middlewares={"https": ["passkey-auth@docker"]})
    monkeypatch.setattr(configure, "find_traefik", lambda: found)
    answers = [("Domain", "home.example.com"), ("Name shown", ""), ("already run", ""),
               ("Docker network", ""), ("HTTPS entrypoint", ""), ("resolver", ""), ("API URL", ""),
               ("Choice", "entrypoint")]
    answers += FIRST_RUN[FIRST_RUN.index(("Enable it?", "y")):FIRST_RUN.index(("Add a service", "y"))]
    answers += [("Add a service", ""), ("Your name", ""), ("advanced", ""), ("Write these files?", "")]
    code, script = run(monkeypatch, answers)
    out = script.out.getvalue()
    assert code == 0, out
    env = configure.read_env(site / ".env")
    assert (env["TRAEFIK_NETWORK"], env["TRAEFIK_ENTRYPOINT"], env["TRAEFIK_API_URL"]) == \
        ("proxy", "https", "http://proxy-traefik-1:8080")
    assert "Found a running Traefik container: proxy-traefik-1." in out
    assert "already puts every router on https behind passkey-auth@docker" in out
    steps = out.split("== Your Traefik ==")[1]
    assert "--entrypoints.https.http.middlewares" not in steps and "--api.insecure" not in steps


def test_switching_to_an_existing_traefik_removes_the_bundled_one(site, monkeypatch):
    run(monkeypatch, FIRST_RUN)
    code, script = run(monkeypatch, [
        ("Domain", ""), ("Name shown", ""), ("already run", "y"), ("Docker network", "proxy"),
        ("HTTPS entrypoint", ""), ("resolver", ""), ("API URL", ""), ("Choice", ""), ("Enable it?", ""),
        ("Publish it on", ""),
        ("Keep the current", ""), ("Keep grafana", ""), ("Keep homeassistant", "n"), ("Keep blog", ""),
        ("Add a service", ""), ("Your name", ""), ("advanced", ""), ("Write these files?", "")])
    out = script.out.getvalue()
    assert code == 0, out
    assert "docker compose up -d --build --remove-orphans" in out
    assert "certresolver" not in (site / "docker-compose.override.yml").read_text()
    assert not (site / "traefik-services.yml").exists()
    assert "tls: {}" not in out and "routers.blog.tls=true" in out


def test_traefik_flags_are_read_from_the_container(monkeypatch):
    t = configure.parse_traefik_args("edge-proxy", ["proxy", "bridge"], [
        "--providers.docker=true", "--entrypoints.web.address=:80", "--entrypoints.https.address=:443",
        "--entrypoints.https.http.middlewares=a@file,passkey-auth@docker", "--api.insecure=true",
        "--certificatesresolvers.cf.acme.dnschallenge.provider=cloudflare", "--providers.docker.network=proxy",
        "--providers.docker.constraints=Label(`proxy`,`on`)"])
    assert t.constraints == "Label(`proxy`,`on`)"
    assert (t.entrypoint, t.resolver, t.docker_provider, t.api, t.network) == ("https", "cf", True, True, "proxy")
    assert t.middlewares == {"https": ["a@file", "passkey-auth@docker"]}
    assert configure.parse_traefik_args("x", ["a", "b"], []).network == ""   # ambiguous: ask

    calls = []

    class R:
        def __init__(self, out):
            self.returncode, self.stdout = 0, out

    def fake(*args):
        calls.append(args)
        if args[0] == "ps":
            rows = [("aaa", "traefik:v3", "edge", "traefik"),
                    ("bbb", "docker.io/library/traefik:v3.1", "proxy", "traefik")]
            return R("".join("\t".join(row) + "\n" for row in rows))
        return R(json.dumps([{"Name": "/proxy-traefik-1", "Path": "/entrypoint.sh",
                              "Args": ["--providers.docker", "--entrypoints.https.address=:443"],
                              "NetworkSettings": {"Networks": {"proxy": {}}}}]))
    monkeypatch.setattr(configure, "docker", fake)
    t = configure.find_traefik()
    assert (t.name, t.network, t.entrypoint, t.docker_provider) == ("proxy-traefik-1", "proxy", "https", True)
    assert ("inspect", "bbb") in calls and ("inspect", "aaa") not in calls   # our own Traefik is skipped


def test_both_compose_files_give_the_gateway_the_same_settings():
    import re
    def gateway_env(name):
        text = (ROOT / name).read_text()
        block = text[text.index("  gateway:"):]
        block = block[block.index("    environment:"):block.index("    volumes:")]
        return set(re.findall(r"^      ([A-Z_]+):", block, re.M))
    base, external = gateway_env("docker-compose.yml"), gateway_env("docker-compose.external.yml")
    assert external - base == {"TRAEFIK_PUBLIC_ENTRYPOINTS"}
    # Only the bundled gateway writes Traefik's file; the external one uses labels.
    assert base - external == {"TRAEFIK_DYNAMIC_DIR", "TRAEFIK_CERT_RESOLVER",
                               "TRAEFIK_CERT_WILDCARD", "TRAEFIK_CERT_DOMAIN"}


@pytest.mark.skipif(not shutil.which("docker"), reason="docker not installed")
def test_docker_compose_accepts_the_external_result(site, monkeypatch):
    run(monkeypatch, EXTERNAL_RUN)
    r = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=site, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    cfg = json.loads(r.stdout)
    assert set(cfg["services"]) == {"gateway", "grafana"}
    assert cfg["networks"]["edge"]["name"] == "proxy" and cfg["networks"]["edge"]["external"]
    labels = cfg["services"]["gateway"]["labels"]
    assert labels["traefik.http.routers.passkey-gateway-auth.entrypoints"] == "https"
    assert labels["traefik.http.routers.passkey-gateway-auth.tls.certresolver"] == "le"
    assert labels["traefik.docker.network"] == "proxy"
    assert cfg["services"]["gateway"]["environment"]["TRAEFIK_PUBLIC_ENTRYPOINTS"] == "https"
    assert cfg["services"]["gateway"]["environment"]["PROTECT_MODE"] == "router"


def test_protect_mode_entrypoint_keeps_the_entrypoint_instruction(site, monkeypatch):
    answers = list(EXTERNAL_RUN)
    answers[answers.index(("Choice", ""))] = ("Choice", "2")
    code, script = run(monkeypatch, answers)
    out = script.out.getvalue()
    assert code == 0, out
    assert configure.read_env(site / ".env")["PROTECT_MODE"] == "entrypoint"
    steps = out.split("== Your Traefik ==")[1]
    assert "--entrypoints.https.http.middlewares=passkey-auth@docker" in steps
    assert "middlewares=passkey-auth@docker" not in (site / "docker-compose.override.yml").read_text()
    assert "middlewares:" not in (site / "traefik-services.yml").read_text()


def test_saved_protect_mode_beats_the_default(site, monkeypatch):
    answers = list(EXTERNAL_RUN)
    answers[answers.index(("Choice", ""))] = ("Choice", "entrypoint")
    run(monkeypatch, answers)
    code, _ = run(monkeypatch, [
        ("Domain", ""), ("Name shown", ""), ("already run", ""), ("Docker network", ""),
        ("HTTPS entrypoint", ""), ("resolver", ""), ("API URL", ""), ("Choice", ""), ("Enable it?", ""),
        ("Publish it on", ""), ("Keep the current", ""), ("Keep grafana", ""), ("Keep homeassistant", ""),
        ("Keep blog", ""), ("Add a service", ""), ("Your name", ""), ("advanced", ""), ("Write these files?", "")])
    assert code == 0 and configure.read_env(site / ".env")["PROTECT_MODE"] == "entrypoint"
    # A hand-written .env is read the same way.
    a = configure.answers_from_env({"COMPOSE_FILE": configure.EXTERNAL_COMPOSE_FILE, "TRAEFIK_NETWORK": "proxy",
                                    "PROTECT_MODE": "entrypoint"})
    assert (a.traefik, a.ext_network, a.protect_mode) == ("external", "proxy", "entrypoint")
    assert configure.answers_from_env({"COMPOSE_FILE": configure.EXTERNAL_COMPOSE_FILE}).protect_mode == "router"


def test_bundled_stack_does_not_ask_or_write_protect_mode(site, monkeypatch):
    code, script = run(monkeypatch, FIRST_RUN)
    assert code == 0 and "Which routes should need a login" not in script.out.getvalue()
    assert "PROTECT_MODE" not in configure.read_env(site / ".env")
    assert "middlewares" not in (site / "docker-compose.override.yml").read_text()


def test_compose_files_default_protect_mode():
    def default(name):
        import re
        return re.search(r"PROTECT_MODE: \$\{PROTECT_MODE:-(\w+)\}", (ROOT / name).read_text()).group(1)
    assert default("docker-compose.yml") == "entrypoint"
    assert default("docker-compose.external.yml") == "router"
