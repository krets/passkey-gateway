from __future__ import annotations

import pytest

from gateway import detect
from gateway.config import from_env

from .conftest import ENV

API = "http://proxy:8080"


@pytest.fixture
def traefik_api(monkeypatch):
    """A fake Traefik API: path -> JSON."""
    answers = {
        "/api/version": {"Version": "3.7.19"},
        "/api/entrypoints": [
            {"name": "traefik", "address": ":8080", "http": {}},
            {"name": "web", "address": ":80", "http": {}},
            {"name": "https", "address": ":443", "http": {}},
        ],
        "/api/overview": {"providers": ["Docker", "File"]},
        "/api/http/routers": [
            {"name": "a@docker", "rule": "Host(`a.example.com`)", "entryPoints": ["https"],
             "tls": {"certResolver": "cf"}, "provider": "docker", "status": "enabled"},
            {"name": "b@docker", "rule": "Host(`b.example.com`)", "entryPoints": ["https"],
             "tls": {"certResolver": "cf"}, "provider": "docker", "status": "enabled"},
            {"name": "c@file", "rule": "Host(`c.example.com`)", "entryPoints": ["https"],
             "tls": {"certResolver": "other"}, "provider": "file", "status": "enabled"},
        ],
    }

    def get(url):
        path = url.split(API, 1)[1]
        if path not in answers:
            raise OSError("not found")
        return answers[path]
    monkeypatch.setattr(detect, "get", get)
    monkeypatch.setattr(detect, "fetch_all", lambda url, timeout: get(url))
    return answers


def test_reads_entrypoint_resolver_and_providers(traefik_api):
    t = detect.detect(from_env(ENV), API)
    assert t.found and t.version == "3.7.19" and t.entrypoint == "https"
    assert t.resolver == "cf"                         # what most routers there use
    assert t.reads_labels and len(t.routers) == 3


def test_entrypoint_settings_win(traefik_api):
    traefik_api["/api/entrypoints"][2]["http"] = {
        "tls": {"certResolver": "le"}, "middlewares": ["passkey-auth@docker"]}
    t = detect.detect(from_env(ENV), API)
    assert t.resolver == "le" and t.entrypoint_middlewares == ["passkey-auth@docker"]


def test_https_entrypoint_by_name_or_tls():
    assert detect.https_entrypoint([{"name": "x", "address": ":8443", "http": {"tls": {}}}],
                                   "websecure")["name"] == "x"
    assert detect.https_entrypoint([{"name": "websecure", "address": ":8443"}], "websecure")
    assert detect.https_entrypoint([{"name": "web", "address": ":80"}], "websecure") is None


def test_unreachable_api_is_reported(traefik_api):
    t = detect.detect(from_env(ENV), "http://nowhere:8080")
    assert not t.found and t.error
