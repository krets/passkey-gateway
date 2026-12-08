"""The repo is public and deployment-agnostic: no tracked file may name a real
domain. Site-specific values belong in .env and docker-compose.override.yml."""

from __future__ import annotations

import io
import pathlib
import re
import subprocess
import tokenize

ROOT = pathlib.Path(__file__).resolve().parent.parent

TLDS = ("com|net|org|io|dev|app|ai|co|me|us|uk|de|nl|fr|ca|au|ch|eu|biz|xyz|cloud|"
        "tech|site|online|lan|home|local|internal|cc|tv|gg")
DOMAIN_RE = re.compile(
    rf"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{TLDS}))(?![\w-])", re.I)

# Reserved/documentation names and third-party infrastructure the project
# legitimately references (image registries, ACME directories, package index,
# the font licence's publisher), and Docker's reserved name for the host.
ALLOWED = re.compile(r"""^(
    (.+\.)?example\.(com|net|org)
  | localhost | host\.docker\.internal
  | (.+\.)?sil\.org
  | (.+\.)?letsencrypt\.org
  | ghcr\.io | docker\.io | (.+\.)?traefik\.io
  | (.+\.)?pythonhosted\.org | pypi\.org
  | claude\.ai
  | (.+\.)?cloudflare\.com | go-acme\.github\.io
  | (www\.)?w3\.org
)$""", re.X | re.I)

SKIP = {"tests/test_no_domains.py"}


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True,
                         capture_output=True).stdout.decode()
    return [f for f in out.split("\0") if f and f not in SKIP]


def find_domains(text: str) -> set[str]:
    return {m.group(1).lower() for m in DOMAIN_RE.finditer(text)
            if not ALLOWED.match(m.group(1))}


def scannable_text(name: str, text: str) -> str:
    """For Python, only strings and comments: `boss.dev` is attribute access, not a host."""
    if not name.endswith(".py"):
        return text
    keep = (tokenize.STRING, tokenize.COMMENT) + ((tokenize.FSTRING_MIDDLE,)
                                                   if hasattr(tokenize, "FSTRING_MIDDLE") else ())
    return "\n".join(t.string for t in tokenize.generate_tokens(io.StringIO(text).readline)
                     if t.type in keep)


def test_python_scan_ignores_attributes_but_not_strings():
    code = 'x = boss.dev + entered.app\nhost = "grafana.mysite.dev"  # see docs.mysite.app\n'
    assert find_domains(scannable_text("a.py", code)) == {"grafana.mysite.dev", "docs.mysite.app"}


def test_detector_catches_real_domains():
    assert find_domains("rule=Host(`grafana.mysite.com`)") == {"grafana.mysite.com"}
    assert find_domains("rp_id = 'corp.io'; auth.home.lan") == {"corp.io", "auth.home.lan"}
    assert find_domains("auth.example.com localhost www.pk.test gateway.db spec.md") == set()
    assert find_domains("admin@example.com acme-v02.api.letsencrypt.org") == set()
    assert find_domains("email you@mysite.net") == {"mysite.net"}


def test_no_real_domains_in_tracked_files():
    found: dict[str, set[str]] = {}
    for name in tracked_files():
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        hits = find_domains(scannable_text(name, text))
        if hits:
            found[name] = hits
    assert not found, f"real domain names in tracked files: {found}"
