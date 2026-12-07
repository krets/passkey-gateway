"""The two compose files, as docker compose renders them."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
needs_docker = pytest.mark.skipif(not shutil.which("docker"), reason="docker not installed")


def rendered(name: str, **env) -> dict:
    clean = {k: v for k, v in os.environ.items()
             if not k.startswith(("TRAEFIK_", "GATEWAY_", "ADMIN_", "COMPOSE_"))}
    r = subprocess.run(["docker", "compose", "-f", name, "config", "--format", "json"], cwd=ROOT,
                       capture_output=True, text=True, env={**clean, **env})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def gateway_env(name: str) -> set[str]:
    text = (ROOT / name).read_text()
    block = text[text.index("  gateway:"):]
    block = block[block.index("    environment:"):block.index("    volumes:")]
    return set(re.findall(r"^      ([A-Z_]+):", block, re.M))


def test_both_compose_files_give_the_gateway_the_same_settings():
    base, external = gateway_env("docker-compose.yml"), gateway_env("docker-compose.external.yml")
    assert base == external
    # Never expose Traefik DNS credentials to the gateway.
    assert "CF_DNS_API_TOKEN" not in base


def test_documented_gateway_env_vars_are_forwarded():
    """Every gateway setting in docs/configuration.md reaches the container."""
    doc = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
    section = doc[doc.index("## Environment reference"):]
    section = section[:section.index("\n## ")]
    documented = set(re.findall(r"`([A-Z][A-Z0-9_]+)`", section))
    # Host/Traefik-only settings, or internal container path fixed by volume mounts.
    non_gateway = {"ADMIN_LAN_BIND", "ADMIN_LAN_PORT", "GATEWAY_DB", "TRAEFIK_ACME_EMAIL", "TRAEFIK_DNS_PROVIDER",
                   "TRAEFIK_ACME_CA_SERVER", "CF_DNS_API_TOKEN"}
    forwarded = gateway_env("docker-compose.yml")
    assert (documented - non_gateway) <= forwarded


@needs_docker
def test_optional_env_settings_pass_through():
    cfg = rendered("docker-compose.yml", GATEWAY_SESSION_IDLE_DAYS="14",
                   ADMIN_STEPUP_SECONDS="600", GATEWAY_CHECK_SECONDS="0")
    env = cfg["services"]["gateway"]["environment"]
    assert env["GATEWAY_SESSION_IDLE_DAYS"] == "14"
    assert env["ADMIN_STEPUP_SECONDS"] == "600"
    assert env["GATEWAY_CHECK_SECONDS"] == "0"
    ext = rendered("docker-compose.external.yml", TRAEFIK_NETWORK="proxy",
                   TRAEFIK_DYNAMIC_DIR="/traefik-dynamic", TRAEFIK_CERT_RESOLVER="cf",
                   TRAEFIK_PUBLIC_ENTRYPOINTS="websecure,extra")
    eenv = ext["services"]["gateway"]["environment"]
    assert eenv["TRAEFIK_DYNAMIC_DIR"] == "/traefik-dynamic"
    assert eenv["TRAEFIK_CERT_RESOLVER"] == "cf"
    assert eenv["TRAEFIK_PUBLIC_ENTRYPOINTS"] == "websecure,extra"


@needs_docker
def test_bundled_stack_needs_no_settings():
    cfg = rendered("docker-compose.yml")
    traefik, gateway = cfg["services"]["traefik"], cfg["services"]["gateway"]
    assert "--entrypoints.websecure.http.middlewares=passkey-auth@file" in traefik["command"]
    assert "--entrypoints.websecure.http.tls.certresolver=le" in traefik["command"]
    assert "labels" not in gateway
    assert gateway["environment"]["TRAEFIK_DYNAMIC_DIR"] == "/traefik-dynamic"
    assert gateway["environment"]["GATEWAY_FORWARDAUTH_MIDDLEWARE"] == "passkey-auth@file"


@needs_docker
def test_a_dns_provider_switches_to_the_wildcard():
    cfg = rendered("docker-compose.yml", TRAEFIK_DNS_PROVIDER="cloudflare")
    assert "--entrypoints.websecure.http.tls.certresolver=le-dns" in cfg["services"]["traefik"]["command"]
    env = cfg["services"]["gateway"]["environment"]
    assert env["TRAEFIK_CERT_RESOLVER"] == "le-dns" and env["TRAEFIK_CERT_WILDCARD"] == "true"


@needs_docker
def test_external_stack_needs_only_the_network():
    clean = {k: v for k, v in os.environ.items() if not k.startswith("TRAEFIK_")}
    r = subprocess.run(["docker", "compose", "-f", "docker-compose.external.yml", "config"],
                       cwd=ROOT, capture_output=True, text=True, env=clean)
    assert r.returncode != 0 and "TRAEFIK_NETWORK" in r.stderr
    cfg = rendered("docker-compose.external.yml", TRAEFIK_NETWORK="proxy",
                   TRAEFIK_ENTRYPOINT="https", TRAEFIK_CERT_RESOLVER="cf")
    labels = cfg["services"]["gateway"]["labels"]
    assert labels["traefik.http.routers.passkey-gateway-auth.entrypoints"] == "https"
    assert labels["traefik.http.routers.passkey-gateway-auth.tls.certresolver"] == "cf"
    assert labels["traefik.docker.network"] == "proxy"
    assert cfg["networks"]["edge"]["name"] == "proxy" and cfg["networks"]["edge"]["external"]
    assert cfg["services"]["gateway"]["environment"]["PROTECT_MODE"] == "router"
