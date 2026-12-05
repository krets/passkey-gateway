#!/usr/bin/env python3
"""Interactive setup for a passkey-gateway deployment.

    python3 configure.py            # ask, show a summary, write the files
    python3 configure.py --dry-run  # ask and show what would be written

It asks for the few things only you know (your domain, whether to run Traefik here
or use one you already run, DNS provider, services) and derives everything else. It writes the gitignored site files next to it:

    .env                          identity, ACME and admin settings (mode 600)
    docker-compose.override.yml   your services, plus extra Traefik settings
    traefik-services.yml          routes to services on other machines, if any
    config.toml                   first-start seed: which hosts are public or scoped
    .configure.json               your answers (no secrets), so a re-run edits them

Existing files are backed up before they are overwritten. Standard library only:
it runs with the system python3 on the server, no venv needed.
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE_FILE = ".configure.json"
CF_API = "https://api.cloudflare.com/client/v4"
MIDDLEWARE = "passkey-auth@docker"
EXTERNAL_COMPOSE_FILE = "docker-compose.external.yml:docker-compose.override.yml"
STAGING_CA = "https://acme-staging-v02.api.letsencrypt.org/directory"
HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
COOKIE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# lego DNS providers people commonly use, and the variables each one reads.
# Anything else: choose "other" and name the variables yourself.
DNS_PROVIDERS = {
    "cloudflare": ["CF_DNS_API_TOKEN"],
    "route53": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"],
    "digitalocean": ["DO_AUTH_TOKEN"],
    "porkbun": ["PORKBUN_API_KEY", "PORKBUN_SECRET_API_KEY"],
    "gandiv5": ["GANDIV5_PERSONAL_ACCESS_TOKEN"],
    "ovh": ["OVH_ENDPOINT", "OVH_APPLICATION_KEY", "OVH_APPLICATION_SECRET", "OVH_CONSUMER_KEY"],
}
# The base docker-compose.yml already passes these to Traefik.
BASE_TRAEFIK_ENV = {"CF_DNS_API_TOKEN"}
# Credentials that are not secret enough to hide while typing.
PLAIN_VARS = {"AWS_REGION", "OVH_ENDPOINT", "AWS_ACCESS_KEY_ID"}


# ---- answers --------------------------------------------------------------------

@dataclass
class Service:
    name: str                 # router / container name
    host: str                 # full hostname
    kind: str                 # "container": defined in the override; "url": another machine;
                              # "labels": an existing container you add labels to yourself
    access: str = "gated"     # "gated" (needs `scope`) or "public"
    scope: str = ""
    image: str = ""           # container
    port: str = ""            # container: the port the app listens on (optional)
    url: str = ""             # url: e.g. http://192.168.1.20:8123
    insecure_tls: bool = False  # url is https with a self-signed certificate


@dataclass
class Answers:
    traefik: str = "bundled"  # "bundled": this stack runs Traefik; "external": one you already run
    ext_network: str = ""     # external: the Docker network it reaches containers on
    ext_entrypoint: str = "websecure"  # external: its HTTPS entrypoint
    ext_resolver: str = ""    # external: certificate resolver for our routers, if it needs one
    ext_api_url: str = ""     # external: its API, for discovery (optional)
    protect_mode: str = "router"  # external: "router" (opt-in label) or "entrypoint" (all routers)
    domain: str = ""
    site_name: str = ""
    auth_label: str = "auth"
    admin_label: str = "admin"
    acme_email: str = ""
    dns_provider: str = "cloudflare"
    dns_vars: list = field(default_factory=list)
    staging: bool = True
    lan_admin: bool = True
    lan_bind: str = ""
    first_admin: str = ""
    services: list = field(default_factory=list)
    # advanced
    require_approval: bool = False
    self_invites: bool = True
    self_invite_minutes: int = 15
    default_max_passkeys: int = 2
    cookie_suffix: str = ""
    trusted_proxies: str = "172.16.0.0/12"
    session_idle_days: int = 7
    session_max_days: int = 30

    @property
    def external(self) -> bool:
        return self.traefik == "external"

    @property
    def per_router(self) -> bool:
        """Routers opt in with the middleware label (an existing Traefik's default)."""
        return self.external and self.protect_mode == "router"

    @property
    def entrypoint(self) -> str:
        return self.ext_entrypoint if self.external else "websecure"

    @property
    def network(self) -> str:
        """The Docker network name Traefik reaches containers on."""
        return self.ext_network if self.external else "edge"

    @property
    def auth_host(self) -> str:
        return f"{self.auth_label}.{self.domain}"

    @property
    def admin_host(self) -> str:
        return f"{self.admin_label}.{self.domain}"

    @classmethod
    def load(cls, data: dict) -> Answers:
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        a = cls(**known)
        a.services = [Service(**s) for s in a.services]
        return a

    def dump(self) -> dict:
        return asdict(self)


# ---- prompting ------------------------------------------------------------------

class Prompter:
    """Terminal questions. Tests replace `ask_raw`/`secret_raw` with scripted answers."""

    def __init__(self, out=sys.stdout):
        self.out = out

    def say(self, text: str = "") -> None:
        print(text, file=self.out)

    def ask_raw(self, prompt: str) -> str:
        return input(prompt)

    def secret_raw(self, prompt: str) -> str:
        return getpass.getpass(prompt)

    def ask(self, question: str, default: str = "", check=None, help: str = "") -> str:
        if help:
            self.say(f"  {help}")
        while True:
            shown = f" [{default}]" if default else ""
            value = self.ask_raw(f"{question}{shown}: ").strip() or default
            problem = check(value) if check else None
            if problem:
                self.say(f"  ! {problem}")
                continue
            return value

    def yes(self, question: str, default: bool) -> bool:
        while True:
            value = self.ask_raw(f"{question} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
            if not value:
                return default
            if value in ("y", "yes", "n", "no"):
                return value.startswith("y")
            self.say("  ! Answer y or n.")

    def number(self, question: str, default: int, low: int, high: int) -> int:
        def check(v: str):
            if not v.isdigit() or not low <= int(v) <= high:
                return f"Enter a whole number from {low} to {high}."
        return int(self.ask(question, str(default), check))

    def choose(self, question: str, options: list[str], default: str) -> str:
        self.say(f"{question}")
        for i, o in enumerate(options, 1):
            self.say(f"  {i}) {o}")
        def check(v: str):
            if v not in options and not (v.isdigit() and 1 <= int(v) <= len(options)):
                return f"Pick 1-{len(options)} or type a name from the list."
        shown = str(options.index(default) + 1) if default in options else default
        v = self.ask("Choice", shown, check)
        return options[int(v) - 1] if v.isdigit() else v

    def secret(self, question: str, existing: str = "") -> str:
        """Hidden input, then a masked echo so a paste that did not land is obvious."""
        hint = " (Enter keeps the current value)" if existing else " (input is hidden; paste and press Enter)"
        while True:
            value = self.secret_raw(f"{question}{hint}: ").strip()
            if "'" in value:
                self.say("  ! Values containing ' cannot be stored in .env; regenerate it without one.")
            elif value:
                self.say(f"  Received {masked(value)}.")
                return value
            elif existing:
                self.say(f"  Keeping the current value, {masked(existing)}.")
                return existing
            else:
                self.say("  ! Nothing received. If you pasted, try right-click or Ctrl-Shift-V.")


def masked(v: str) -> str:
    """Length, plus the ends of long values: enough to recognise, not to reuse."""
    return f"{len(v)} characters" + (f" ({v[:4]}...{v[-4:]})" if len(v) >= 20 else "")


# ---- checks ---------------------------------------------------------------------

def check_domain(v: str):
    v = v.lower()
    if not HOST_RE.match(v):
        return "Enter a domain like home.example.com (no scheme, port or path)."


def check_email(v: str):
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
        return "Enter an email address."


def check_label(v: str):
    if not LABEL_RE.match(v):
        return "One DNS label: lowercase letters, digits and dashes."


def check_scope(v: str):
    if v == "*" or not SCOPE_RE.match(v):
        return "Lowercase letters, digits, '.', '_' or '-' (and not '*')."


def check_ip(v: str):
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return "Enter an IP address of this machine, e.g. 192.168.1.10 (or 127.0.0.1)."


def check_url(v: str):
    if not re.match(r"^https?://[^/\s]+(:\d+)?(/\S*)?$", v):
        return "Enter a URL like http://192.168.1.20:8123"


def check_cidrs(v: str):
    for item in v.replace(",", " ").split():
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as e:
            return str(e)


def service_host(label_or_host: str, domain: str) -> str:
    v = label_or_host.strip().lower()
    return v if v.endswith("." + domain) else f"{v}.{domain}"


def check_service_host(domain: str, taken: set[str]):
    def check(v: str):
        host = service_host(v, domain)
        if not HOST_RE.match(host):
            return "Enter a label (grafana) or a full host name."
        if not host.endswith("." + domain):
            return f"Must be inside {domain}."
        if "." in host[: -len(domain) - 1]:
            return (f"Use one label under {domain}: the wildcard certificate *.{domain} "
                    "does not cover deeper names.")
        if host in taken:
            return f"{host} is already used."
    return check


@dataclass
class FoundTraefik:
    """A running Traefik container that is not this stack's own, as its command line
    describes it. Settings made in a traefik.yml instead leave these empty."""
    name: str
    networks: list = field(default_factory=list)
    configured_by_flags: bool = False
    entrypoint: str = ""       # the one listening on :443
    resolver: str = ""
    docker_provider: bool = False
    docker_network: str = ""
    constraints: str = ""      # providers.docker.constraints: it ignores containers not matching
    api: bool = False
    middlewares: dict = field(default_factory=dict)  # entrypoint -> its default middlewares

    @property
    def network(self) -> str:
        own = [n for n in self.networks if n not in ("bridge", "host", "none")]
        return self.docker_network or (own[0] if len(own) == 1 else "")


def parse_traefik_args(name: str, networks: list, args: list) -> FoundTraefik:
    t = FoundTraefik(name=name, networks=networks)
    for arg in args:
        if not arg.startswith("--"):
            continue
        t.configured_by_flags = True
        key, _, value = arg[2:].partition("=")
        key_l, value_l = key.lower(), value.lower()
        parts = key.split(".")
        if key_l == "providers.docker" and value_l in ("", "true"):
            t.docker_provider = True
        elif key_l == "providers.docker.network":
            t.docker_network = value
        elif key_l == "providers.docker.constraints":
            t.constraints = value
        elif key_l in ("api", "api.insecure") and value_l in ("", "true"):
            t.api = True
        elif parts[0].lower() == "entrypoints" and len(parts) == 3 and parts[2].lower() == "address" \
                and value.endswith(":443") and not t.entrypoint:
            t.entrypoint = parts[1]
        elif parts[0].lower() == "entrypoints" and key_l.endswith(".http.middlewares") and len(parts) == 4:
            t.middlewares[parts[1]] = [m.strip() for m in value.split(",") if m.strip()]
        elif parts[0].lower() == "certificatesresolvers" and len(parts) > 2 and not t.resolver:
            t.resolver = parts[1]
    return t


def find_traefik() -> FoundTraefik | None:
    ps = docker("ps", "--format", '{{.ID}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}\t'
                                  '{{.Label "com.docker.compose.service"}}')
    if ps is None or ps.returncode != 0:
        return None
    for line in ps.stdout.splitlines():
        cid, image, project, service = (line.split("\t") + ["", "", "", ""])[:4]
        if image.split("@")[0].rsplit("/", 1)[-1].split(":")[0] != "traefik" \
                or (project, service) == ("edge", "traefik"):
            continue
        insp = docker("inspect", cid)
        if insp is None or insp.returncode != 0:
            continue
        try:
            c = json.loads(insp.stdout)[0]
        except (ValueError, IndexError):
            continue
        args = list(c.get("Args") or [])
        if c.get("Path", "").startswith("--"):   # entrypoint image: the flags are the "command"
            args.insert(0, c["Path"])
        return parse_traefik_args(c.get("Name", cid).lstrip("/"),
                                  list((c.get("NetworkSettings") or {}).get("Networks") or {}), args)
    return None


def network_exists(name: str) -> bool | None:
    r = docker("network", "inspect", name)
    return None if r is None else r.returncode == 0


def lan_ip() -> str:
    """This machine's address on its default route (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def cloudflare_get(token: str, path: str) -> dict:
    req = urllib.request.Request(CF_API + path, headers={"Authorization": f"Bearer {token}",
                                                         "User-Agent": "passkey-gateway-configure"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:   # Cloudflare explains refusals in a JSON body
        try:
            return json.load(e)
        except ValueError:
            return {"success": False, "errors": [{"code": e.code, "message": e.reason}]}


def cloudflare_errors(data: dict) -> str:
    """Cloudflare's own words, most specific first (6003 'Invalid request headers' hides
    6111 'Invalid format for Authorization header' in its error_chain)."""
    errs = data.get("errors") or [{"message": "unknown error"}]
    return "; ".join(f"{c.get('message', '?')} (code {c.get('code', '?')})"
                     for e in errs for c in (e.get("error_chain") or [e]))


# Errors that mean "this string is not a usable API token".
CF_BAD_TOKEN = {1000, 6003, 6111, 9106, 9109, 10000}


def cloudflare_check(token: str, domain: str) -> tuple[bool | None, str]:
    """Does what lego does for the DNS challenge: find the zone holding `domain`, then
    touch its DNS records. True: usable; False: Cloudflare refused; None: no answer."""
    labels = domain.split(".")
    try:
        for i in range(len(labels) - 1):
            zone = ".".join(labels[i:])
            data = cloudflare_get(token, "/zones?" + urllib.parse.urlencode({"name": zone}))
            if not data.get("success"):
                codes = {c.get("code") for e in data.get("errors") or [] for c in [e, *(e.get("error_chain") or [])]}
                hint = (" Check that you copied the whole token, the long secret shown once after "
                        "Create Token (not its ID, and not the Global API Key)." if codes & CF_BAD_TOKEN else "")
                return False, f"Cloudflare rejected the token: {cloudflare_errors(data)}.{hint}"
            if data.get("result"):
                rec = cloudflare_get(token, f"/zones/{data['result'][0]['id']}/dns_records?per_page=1")
                if not rec.get("success"):
                    return False, (f"the token sees zone {zone} but not its DNS records: "
                                   f"{cloudflare_errors(rec)}. Give it Zone / DNS / Edit.")
                return True, f"it can manage DNS records in zone {zone}"
    except (OSError, ValueError) as e:
        return None, f"could not reach Cloudflare to check the token ({e})"
    return False, (f"the token is valid but sees no zone holding {domain}. Check that it has "
                   "Zone / Zone / Read and that Zone Resources include your zone.")


# ---- the questions ----------------------------------------------------------------

def interview(p: Prompter, a: Answers, env: dict[str, str]) -> tuple[Answers, dict[str, str]]:
    """Fill `a` (and secrets, returned separately and never saved to the state file)."""
    secrets_out: dict[str, str] = {}
    fresh = not a.domain
    p.say("\n== Your domain ==")
    p.say("The gateway lives under one domain of its own. Login is auth.<domain>, the admin")
    p.say("panel admin.<domain>, and your services <name>.<domain>. Using a subdomain such as")
    p.say("home.example.com keeps it apart from anything else under example.com.")
    a.domain = p.ask("Domain", a.domain, check_domain).lower()
    a.site_name = p.ask("Name shown in passkey prompts", a.site_name or a.domain)

    found = traefik_section(p, a, fresh)
    if a.traefik == "bundled":
        certificates(p, a, env, secrets_out)

    p.say("\n== Break-glass admin on your LAN ==")
    p.say("A password-protected admin page on port 8081, for when no admin passkey works.")
    a.lan_admin = p.yes("Enable it?", a.lan_admin)
    if a.lan_admin:
        a.lan_bind = p.ask("Publish it on which address of this machine", a.lan_bind or lan_ip(), check_ip,
                           help="Docker-published ports bypass the host firewall, so pick a LAN "
                                "address (or 127.0.0.1 for SSH tunnelling only).")
        existing = env.get("ADMIN_PASSWORD", "")
        if existing and p.yes("Keep the current LAN admin password?", True):
            secrets_out["ADMIN_PASSWORD"] = existing
        elif p.yes("Generate a strong password?", True):
            secrets_out["ADMIN_PASSWORD"] = secrets.token_urlsafe(18)
            secrets_out["_show_password"] = "1"
        else:
            secrets_out["ADMIN_PASSWORD"] = p.secret("LAN admin password")

    p.say("\n== Services ==")
    a.services = services_interview(p, a)

    p.say("\n== You ==")
    a.first_admin = p.ask("Your name, for the first admin invite", a.first_admin or "admin",
                          lambda v: None if v.strip() else "Required.")

    if p.yes("\nChange advanced settings (approval, passkey limits, sessions, proxies)?", False):
        advanced(p, a)
    return a, secrets_out


def certificates(p: Prompter, a: Answers, env: dict[str, str], secrets_out: dict[str, str]) -> None:
    p.say("\n== Certificates (Let's Encrypt, DNS challenge) ==")
    p.say(f"Traefik requests one wildcard certificate for {a.domain} and *.{a.domain}.")
    a.acme_email = p.ask("Email for Let's Encrypt notices", a.acme_email, check_email)
    options = list(DNS_PROVIDERS) + ["other"]
    current = a.dns_provider if a.dns_provider in DNS_PROVIDERS else ("other" if a.dns_provider else "cloudflare")
    choice = p.choose("Who hosts the DNS for this domain?", options, current)
    if choice == "other":
        p.say("  Any lego provider works: see https://go-acme.github.io/lego/dns/ for its name")
        p.say("  and the environment variables it reads.")
        a.dns_provider = p.ask("lego provider name", a.dns_provider if current == "other" else "",
                               lambda v: None if re.match(r"^[a-z0-9]+$", v) else "Lowercase name.")
        a.dns_vars = p.ask("Its variables, space-separated", " ".join(a.dns_vars),
                           lambda v: None if v and all(re.match(r"^[A-Z][A-Z0-9_]*$", x) for x in v.split())
                           else "Uppercase variable names.").split()
    else:
        a.dns_provider, a.dns_vars = choice, DNS_PROVIDERS[choice]
    for var in a.dns_vars:
        if a.dns_provider == "cloudflare" and var == "CF_DNS_API_TOKEN":
            secrets_out[var] = cloudflare_token(p, a.domain, env.get(var, ""))
        elif var in PLAIN_VARS:
            secrets_out[var] = p.ask(var, env.get(var, ""), lambda v: None if v else "Required.")
        else:
            secrets_out[var] = p.secret(var, env.get(var, ""))
    was_staging = a.staging
    a.staging = p.yes("Use Let's Encrypt staging first (recommended until a certificate is issued)?",
                      a.staging)
    if was_staging and not a.staging and env.get("TRAEFIK_ACME_CA_SERVER"):
        p.say("  Switching to production: delete the staging certificate store once, with")
        p.say("  docker compose down && docker volume rm edge_letsencrypt")


def traefik_section(p: Prompter, a: Answers, fresh: bool) -> FoundTraefik | None:
    found = find_traefik()
    p.say("\n== Traefik ==")
    p.say("Traefik is the reverse proxy in front of everything: it receives the HTTPS traffic and")
    p.say("asks the gateway about each request. This setup can run its own Traefik, or plug into")
    p.say("one you already run on this machine.")
    if found:
        p.say(f"Found a running Traefik container: {found.name}.")
    default = a.traefik == "external" or bool(found and fresh)
    a.traefik = "external" if p.yes("Use a Traefik you already run?", default) else "bundled"
    if a.traefik == "bundled":
        p.say("  This stack will run Traefik on ports 80 and 443 and get the certificate itself.")
        if found:
            p.say(f"  ! {found.name} is running and probably holds ports 80 and 443; this stack's")
            p.say("    Traefik cannot start until it is stopped.")
        return found
    found = found or FoundTraefik(name="")
    p.say("  The gateway will run alone and join that Traefik's Docker network. Your Traefik must")
    p.say("  read Docker labels (providers.docker), and its certificates must cover")
    p.say(f"  {a.auth_host} and {a.admin_host}.")
    if found.configured_by_flags and not found.docker_provider:
        p.say(f"  ! {found.name}'s command line has no --providers.docker. If it reads Docker labels")
        p.say("    through a configuration file, that is fine; otherwise turn the provider on.")
    if found.constraints:
        p.say(f"  ! {found.name} only reads containers matching {found.constraints}.")
        p.say("    Give the gateway matching labels in docker-compose.override.yml, or it is ignored.")

    def check_network(v: str):
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", v):
            return "A Docker network name (see docker network ls)."
        if network_exists(v) is False:
            return f"No Docker network named {v} (see docker network ls)."
    a.ext_network = p.ask("Docker network it reaches containers on", a.ext_network or found.network,
                          check_network,
                          help=(f"{found.name} is on: {', '.join(found.networks)}." if found.networks else ""))
    a.ext_entrypoint = p.ask("Its HTTPS entrypoint", a.ext_entrypoint if a.ext_entrypoint != "websecure"
                             else found.entrypoint or "websecure",
                             lambda v: None if re.match(r"^[A-Za-z0-9_-]+$", v) else "An entrypoint name.")
    a.ext_resolver = p.ask("Certificate resolver for the login and admin routers (Enter: none needed)",
                           a.ext_resolver or found.resolver,
                           lambda v: None if not v or re.match(r"^[A-Za-z0-9_-]+$", v) else "A resolver name.",
                           help="Leave empty if that entrypoint already gives every router a certificate.")
    api_default = a.ext_api_url or (f"http://{found.name}:8080" if found.api else "")
    a.ext_api_url = p.ask("Its API URL, for discovery (Enter: skip)", api_default,
                          lambda v: None if not v else check_url(v),
                          help="Optional. Lets the admin panel list your routers and flag any that skip "
                               "the login. Needs --api.insecure=true, which serves the API on Traefik's "
                               "internal port 8080; never publish that port.")

    p.say("\n  Which routes should need a login?")
    p.say("    router:     only the routers you give the label")
    p.say(f"                traefik.http.routers.<name>.middlewares={MIDDLEWARE}. Everything")
    p.say("                already on this Traefik keeps working exactly as it does now.")
    p.say(f"    entrypoint: every router on {a.ext_entrypoint}, including ones you add later. You add")
    p.say("                one line to Traefik's static configuration; anything that must stay")
    p.say("                open then needs to go on the gateway's public list.")
    a.protect_mode = p.choose("Protect", ["router", "entrypoint"],
                              a.protect_mode if a.protect_mode in ("router", "entrypoint") else "router")
    return found


def cloudflare_token(p: Prompter, domain: str, existing: str) -> str:
    if not existing:
        zone = ".".join(domain.split(".")[-2:])
        p.say("  Traefik needs a Cloudflare API token to prove you control the domain (it adds a")
        p.say("  temporary DNS record). To create one:")
        p.say("    1. Open https://dash.cloudflare.com/profile/api-tokens and click Create Token.")
        p.say('    2. Next to "Edit zone DNS", click Use template.')
        p.say("    3. Permissions: keep Zone / DNS / Edit; click + Add more and add Zone / Zone / Read.")
        p.say(f"    4. Zone Resources: Include / Specific zone / {zone} (the zone that holds {domain}).")
        p.say("    5. Continue to summary, Create Token, and copy the token. Cloudflare shows it only once.")
        p.say("  Use an API token, not the Global API Key.")
    while True:
        token = p.secret("Cloudflare API token (CF_DNS_API_TOKEN)", existing)
        p.say("  Checking it with Cloudflare...")
        ok, message = cloudflare_check(token, domain)
        if ok:
            p.say(f"  OK: {message}.")
            return token
        p.say(f"  ! {message}")
        if not p.yes("Enter the token again?", ok is False):
            return token
        existing = ""


def services_interview(p: Prompter, a: Answers) -> list[Service]:
    kept: list[Service] = []
    for s in a.services:
        if not s.host.endswith("." + a.domain):
            p.say(f"  Dropping {s.name} ({s.host}): it is outside {a.domain}.")
            continue
        where = s.image if s.kind == "container" else s.url if s.kind == "url" else "existing container"
        if p.yes(f"Keep {s.name}: {s.host} → {where} ({describe_access(s)})?", True):
            kept.append(s)
    if not kept:
        p.say(f"Services are the apps you want behind the login, each at its own <name>.{a.domain}.")
        p.say("Every one of them is locked by default: only admins get in. To let others in, you")
        p.say("give a service a scope, a name for an access group such as \"family\" or \"media\".")
        p.say("Several services can share a scope, and you give people scopes when you invite them.")
        p.say("A service can also be public: anyone gets in without signing in (e.g. a blog).")
        p.say("")
        p.say("You can skip this now. Re-run configure.py later to add services, or route them")
        p.say("yourself and set their access in the admin panel.")
    kinds = {"container": "Start it here: a Docker image this stack runs (e.g. grafana/grafana)",
             "url": "Forward to an address: another machine, or a port on this one "
                    "(e.g. http://192.168.1.20:8123)",
             "labels": "A container you already run here from another compose file "
                       "(you add a few labels to it)"}
    while p.yes("Add a service now?", False):
        taken = {s.host for s in kept} | {a.auth_host, a.admin_host}
        host = service_host(p.ask(f"Its address: a name such as grafana, giving grafana.{a.domain}", "",
                                  check_service_host(a.domain, taken)), a.domain)
        name = host[: -len(a.domain) - 1]
        if name in {s.name for s in kept} | {"traefik", "gateway"}:
            names = {s.name for s in kept} | {"traefik", "gateway"}
            name = p.ask(f"\"{name}\" is reserved; a short name for its router and container", "",
                         lambda v: "Lowercase letters, digits, dashes." if not LABEL_RE.match(v)
                         else f"{v} is taken." if v in names else None)
        label = {v: k for k, v in kinds.items()}[p.choose("How should Traefik reach it?", list(kinds.values()),
                                                          kinds["container"])]
        s = Service(name=name, host=host, kind=label)
        if label == "container":
            s.image = p.ask("Docker image", "", lambda v: None if v and " " not in v else "e.g. grafana/grafana")
            s.port = p.ask("Port the app listens on inside the container (Enter: let Traefik guess)", "",
                           lambda v: None if not v or v.isdigit() else "A port number.")
        elif label == "url":
            s.url = p.ask("URL Traefik should forward to", "", check_url).rstrip("/")
            if s.url.startswith("https://"):
                s.insecure_tls = p.yes("Does it use a self-signed certificate (Proxmox, UniFi, a NAS)?", True)
        public = p.yes("Public: open to anyone, no sign-in?", False)
        s.access = "public" if public else "gated"
        if not public:
            s.scope = p.ask("Scope: the access group that may use it", name, check_scope)
        kept.append(s)
        p.say(f"  Added {host} ({describe_access(s)}).")
    return kept


def describe_access(s: Service) -> str:
    return "public" if s.access == "public" else f"scope {s.scope}"


def advanced(p: Prompter, a: Answers) -> None:
    a.auth_label = p.ask("Login host label", a.auth_label, check_label)
    a.admin_label = p.ask("Admin host label", a.admin_label,
                          lambda v: check_label(v) or ("Must differ from the login label." if v == a.auth_label
                                                       else None))
    a.require_approval = p.yes("Hold new passkeys until an admin approves them by pairing code?",
                               a.require_approval)
    a.default_max_passkeys = p.number("Default passkey limit for new people", a.default_max_passkeys, 1, 50)
    a.self_invites = p.yes("Let signed-in people add their own passkeys (up to their limit)?", a.self_invites)
    if a.self_invites:
        a.self_invite_minutes = p.number("Minutes a self-service invite link works", a.self_invite_minutes,
                                         1, 1440)
    a.session_idle_days = p.number("Sign people out after how many idle days", a.session_idle_days, 1, 365)
    a.session_max_days = p.number("...and after how many days at most", max(a.session_max_days,
                                                                              a.session_idle_days),
                                  a.session_idle_days, 365)
    a.trusted_proxies = p.ask("Proxy networks whose X-Forwarded-For is trusted", a.trusted_proxies, check_cidrs,
                              help="Docker's networks by default. Add your CDN or tunnel ranges if one "
                                   "sits in front of Traefik (see README: Client IPs).")
    a.cookie_suffix = p.ask("Cookie name suffix (only for several gateways under one parent domain)",
                            a.cookie_suffix, lambda v: None if not v or COOKIE_RE.match(v) else
                            "Letters, digits, '_' or '-'.")


# ---- rendering --------------------------------------------------------------------

def env_value(v: str) -> str:
    """A value for compose's .env parser: bare when safe, else single-quoted (literal)."""
    if re.match(r"^[A-Za-z0-9_./:@,*+=-]*$", v):
        return v
    if "'" in v:
        raise ValueError("values containing a single quote are not supported in .env")
    return f"'{v}'"


def render_env(a: Answers, sec: dict[str, str]) -> str:
    suffix = f"_{a.cookie_suffix}" if a.cookie_suffix else ""
    groups = [
        ("Gateway identity", [
            ("GATEWAY_RP_ID", a.domain), ("GATEWAY_RP_NAME", a.site_name),
            ("GATEWAY_AUTH_HOST", a.auth_host), ("GATEWAY_ADMIN_HOST", a.admin_host),
            ("GATEWAY_COOKIE_DOMAIN", a.domain),
            ("GATEWAY_COOKIE_NAME", f"pkg_session{suffix}"),
            ("GATEWAY_ADMIN_COOKIE_NAME", f"pkg_admin{suffix}"),
            # The bundled stack's gateway defines the middleware in Traefik's file provider.
            ("GATEWAY_FORWARDAUTH_MIDDLEWARE", MIDDLEWARE if a.external else "passkey-auth@file")]),
        ("People and passkeys", [
            ("GATEWAY_DEFAULT_MAX_PASSKEYS", str(a.default_max_passkeys)),
            ("GATEWAY_SELF_INVITES", str(a.self_invites).lower()),
            ("GATEWAY_SELF_INVITE_MINUTES", str(a.self_invite_minutes)),
            ("GATEWAY_REQUIRE_APPROVAL", str(a.require_approval).lower()),
            ("GATEWAY_SESSION_IDLE_DAYS", str(a.session_idle_days)),
            ("GATEWAY_SESSION_MAX_DAYS", str(a.session_max_days)),
            ("TRUSTED_PROXIES", ",".join(a.trusted_proxies.replace(",", " ").split()))]),
        ("Break-glass LAN admin (port 8081)", [
            ("ADMIN_LAN_ENABLED", str(a.lan_admin).lower())]
            + ([("ADMIN_LAN_BIND", a.lan_bind), ("ADMIN_PASSWORD", sec.get("ADMIN_PASSWORD", ""))]
               if a.lan_admin else [])),
    ]
    if a.external:
        groups.append(("Your existing Traefik (docker-compose.external.yml)", [
            ("COMPOSE_FILE", EXTERNAL_COMPOSE_FILE), ("TRAEFIK_NETWORK", a.ext_network),
            ("TRAEFIK_ENTRYPOINT", a.ext_entrypoint), ("TRAEFIK_API_URL", a.ext_api_url),
            ("PROTECT_MODE", a.protect_mode)]))
    else:
        groups.append(("Traefik / ACME", [
            ("TRAEFIK_ACME_EMAIL", a.acme_email), ("TRAEFIK_CERT_DOMAIN", a.domain),
            ("TRAEFIK_DNS_PROVIDER", a.dns_provider)]
            + [(v, sec.get(v, "")) for v in a.dns_vars]
            + ([("TRAEFIK_ACME_CA_SERVER", STAGING_CA)] if a.staging else [])))
    lines = ["# Written by configure.py; re-run it to change these. Keep this file private.", ""]
    for title, items in groups:
        lines.append(f"# --- {title} " + "-" * max(3, 72 - len(title)))
        lines += [f"{k}={env_value(v)}" for k, v in items]
        lines.append("")
    if not a.staging and not a.external:
        lines.append("# Production Let's Encrypt (TRAEFIK_ACME_CA_SERVER unset).")
    return "\n".join(lines).rstrip() + "\n"


def q(v) -> str:
    """A YAML scalar: JSON strings are valid YAML. "$" doubled for compose interpolation."""
    return json.dumps(str(v)).replace("$", "$$")


def router_labels(a: Answers, name: str, host: str) -> list[str]:
    """Labels that route `host` to a container. On the bundled Traefik the entrypoint supplies
    TLS; an existing one may not, so its routers ask for TLS (and a resolver) themselves."""
    labels = ["traefik.enable=true", f"traefik.http.routers.{name}.rule=Host(`{host}`)",
              f"traefik.http.routers.{name}.entrypoints={a.entrypoint}"]
    if a.external:
        labels += [f"traefik.docker.network={a.network}", f"traefik.http.routers.{name}.tls=true"]
        labels += tls_resolver_labels(a, name)
    if a.per_router:
        labels.append(f"traefik.http.routers.{name}.middlewares={MIDDLEWARE}")
    return labels


def tls_resolver_labels(a: Answers, *routers: str) -> list[str]:
    return [f"traefik.http.routers.{r}.tls.certresolver={a.ext_resolver}"
            for r in routers] if a.external and a.ext_resolver else []


def render_override(a: Answers) -> str:
    base = "docker-compose.external.yml" if a.external else "docker-compose.yml"
    lines = ["# Written by configure.py; re-run it to change this file (manual edits are lost).",
             f"# Compose merges it with {base} automatically.", "services:"]
    extra_env = [] if a.external else [v for v in a.dns_vars if v not in BASE_TRAEFIK_ENV]
    remote = [] if a.external else [s for s in a.services if s.kind == "url"]
    if extra_env or remote:
        lines.append("  traefik:")
        if extra_env:
            lines.append("    environment:  # DNS challenge credentials, from .env")
            lines += [f"      {v}: ${{{v}}}" for v in extra_env]
        if remote:
            lines += ["    volumes:  # routes to services on other machines",
                      "      - ./traefik-services.yml:/etc/traefik/dynamic/services.yml:ro"]
    lines += ["  gateway:", "    volumes:  # first-start seed: public hosts and scopes",
              "      - ./config.toml:/config/config.toml:ro"]
    resolver = tls_resolver_labels(a, "passkey-gateway-auth", "passkey-gateway-admin")
    if resolver:
        lines += ["    labels:  # certificates for the login and admin hosts"]
        lines += [f"      - {q(l)}" for l in resolver]
    for s in (s for s in a.services if s.kind == "container"):
        labels = router_labels(a, s.name, s.host)
        if s.port:
            labels.append(f"traefik.http.services.{s.name}.loadbalancer.server.port={s.port}")
        lines += ["", f"  {s.name}:  # {describe_access(s)}", f"    image: {q(s.image)}",
                  "    restart: unless-stopped", "    networks: [edge]", "    labels:"]
        lines += [f"      - {q(l)}" for l in labels]
    return "\n".join(lines) + "\n"


def render_traefik_services(a: Answers) -> str | None:
    remote = [s for s in a.services if s.kind == "url"]
    if not remote:
        return None
    where = ("# Copy it into your Traefik's file provider directory (providers.file.directory)."
             if a.external else "# docker-compose.override.yml mounts it into this stack's Traefik.")
    lines = ["# Written by configure.py. Routes to services outside Docker; they pass through",
             f"# the gateway like every router on {a.entrypoint}.", where, "http:", "  routers:"]
    for s in remote:
        lines += [f"    {s.name}:  # {describe_access(s)}", f"      rule: {json.dumps(f'Host(`{s.host}`)')}",
                  f"      entryPoints: [{a.entrypoint}]", f"      service: {s.name}"]
        if a.per_router:
            lines.append(f"      middlewares: [{MIDDLEWARE}]")
        if a.external:
            lines.append(f"      tls: {{certResolver: {a.ext_resolver}}}" if a.ext_resolver else "      tls: {}")
    lines.append("  services:")
    for s in remote:
        lines += [f"    {s.name}:", "      loadBalancer:", "        servers:",
                  f"          - url: {json.dumps(s.url)}"]
        if s.insecure_tls:
            lines.append("        serversTransport: selfsigned")
    if any(s.insecure_tls for s in remote):
        lines += ["  serversTransports:", "    selfsigned:", "      insecureSkipVerify: true"]
    return "\n".join(lines) + "\n"


def render_seed(a: Answers) -> str:
    public = [s.host for s in a.services if s.access == "public"]
    gated = [(s.host, s.scope) for s in a.services if s.access == "gated"]
    lines = ["# Written by configure.py. Applied ONCE, on the gateway's first start with an empty",
             "# database; after that, change scopes in the admin panel or with gatewayctl.", "",
             "[public]", f"hosts = [{', '.join(json.dumps(h) for h in public)}]", "", "[hosts]"]
    lines += [f"{json.dumps(h)} = {json.dumps(sc)}" for h, sc in gated]
    return "\n".join(lines) + "\n"


def label_snippet(a: Answers, s: Service) -> str:
    net = a.network
    return "\n".join([f"    # {s.name}: add to that service, and attach it to the `{net}` network",
                      "    labels:"] + [f"      - {l}" for l in router_labels(a, s.name, s.host)]
                     + [f"    networks: [{net}]", "", "# and at the top level of that compose file:",
                        "networks:", f"  {net}:", "    external: true"])


def files_for(a: Answers, sec: dict[str, str]) -> dict[str, str | None]:
    """Every file the wizard manages; None means "should not exist"."""
    return {".env": render_env(a, sec), "docker-compose.override.yml": render_override(a),
            "traefik-services.yml": render_traefik_services(a), "config.toml": render_seed(a)}


def validate(a: Answers, sec: dict[str, str]) -> list[str]:
    """The gateway's own startup checks, when its code is importable (Python 3.11+)."""
    env = {}
    for line in render_env(a, sec).splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v[1:-1] if v.startswith("'") else v
    try:
        sys.path.insert(0, str(ROOT))
        from gateway.config import from_env
    except ImportError:
        return []
    finally:
        sys.path.pop(0)
    return from_env(env).problems()


# ---- files and the environment ----------------------------------------------------------

def read_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if v[:1] in ("'", '"') and v[-1:] == v[:1]:
            v = v[1:-1]
        else:
            v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
        out[k.strip()] = v
    return out


def answers_from_env(env: dict[str, str]) -> Answers:
    """Best-effort defaults from an existing .env written by hand from .env.example."""
    a = Answers()
    dom = env.get("GATEWAY_COOKIE_DOMAIN") or env.get("GATEWAY_RP_ID") or ""
    if dom and "example.com" not in dom:
        a.domain, a.site_name = dom, env.get("GATEWAY_RP_NAME", dom)
    email = env.get("TRAEFIK_ACME_EMAIL", "")
    if email and not email.endswith("@example.com"):
        a.acme_email = email
    if env.get("TRAEFIK_DNS_PROVIDER"):
        a.dns_provider = env["TRAEFIK_DNS_PROVIDER"]
        a.dns_vars = DNS_PROVIDERS.get(a.dns_provider, [])
    if env:  # a hand-written .env without a staging CA is already on production
        a.staging = "staging" in env.get("TRAEFIK_ACME_CA_SERVER", "")
    if env.get("ADMIN_LAN_BIND") and not check_ip(env["ADMIN_LAN_BIND"]):
        a.lan_bind = env["ADMIN_LAN_BIND"]
    if "docker-compose.external.yml" in env.get("COMPOSE_FILE", ""):
        a.traefik = "external"
        a.ext_network = env.get("TRAEFIK_NETWORK", "")
        a.ext_entrypoint = env.get("TRAEFIK_ENTRYPOINT") or a.ext_entrypoint
        a.ext_api_url = env.get("TRAEFIK_API_URL", "")
    if env.get("PROTECT_MODE") in ("router", "entrypoint"):
        a.protect_mode = env["PROTECT_MODE"]
    return a


def write_files(files: dict[str, str | None], root: Path, out) -> list[str]:
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    done = []
    for name, content in files.items():
        path = root / name
        old = path.read_text() if path.exists() else None
        if content == old:
            continue
        if old is not None:
            backup = root / f"{name}.bak-{stamp}"
            shutil.copy2(path, backup)
            if name == ".env":
                os.chmod(backup, 0o600)
        if content is None:
            if old is not None:
                path.unlink()
                done.append(f"removed {name} (backup {name}.bak-{stamp})")
            continue
        path.write_text(content)
        if name == ".env":
            os.chmod(path, 0o600)
        done.append(f"wrote {name}" + (f" (backup {name}.bak-{stamp})" if old is not None else ""))
    for line in done:
        print(f"  {line}", file=out)
    return done


def docker(*args: str) -> subprocess.CompletedProcess | None:
    if not shutil.which("docker"):
        return None
    try:
        return subprocess.run(["docker", *args], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None


def dns_report(a: Answers) -> list[str]:
    socket.setdefaulttimeout(3)
    hosts = [a.auth_host, a.admin_host] + [s.host for s in a.services]
    missing = []
    for h in hosts:
        try:
            socket.getaddrinfo(h, 443)
        except OSError:
            missing.append(h)
    return missing


def external_steps(p: Prompter, a: Answers, found: FoundTraefik | None) -> None:
    ep, mw = a.ext_entrypoint, MIDDLEWARE
    p.say("\n== Your Traefik ==")
    if a.per_router:
        p.say("Your existing routers are left alone. To put a login in front of one, give its")
        p.say("router this label (in that service's compose file), and recreate the container:")
        p.say(f"  traefik.http.routers.<name>.middlewares={mw}")
        p.say(f"If the router already has middlewares, append {mw} to its comma-separated list.")
        p.say(f"In a file-provider route, add {mw} to its middlewares list.")
        p.say(f"gatewayctl lint requires the label on every router serving a host in {a.domain},")
        p.say("and flags a service that another, unlabelled router still reaches.")
    elif found and mw in found.middlewares.get(ep, []):
        p.say(f"{found.name} already puts every router on {ep} behind {mw}.")
    else:
        p.say(f"Add this to its static configuration and restart it, so every router on {ep}")
        p.say("(including ones you add later) needs a login:")
        p.say(f"  command line:  --entrypoints.{ep}.http.middlewares={mw}")
        p.say(f"  traefik.yml:   entryPoints: {{{ep}: {{http: {{middlewares: [{mw}]}}}}}}")
        p.say("Until then only routers labelled traefik.http.routers.<name>.middlewares="
              f"{mw} are protected; every other router skips the login.")
    if a.ext_api_url and not (found and found.api):
        p.say(f"Discovery reads {a.ext_api_url}: start Traefik with --api=true --api.insecure=true")
        p.say("and keep its port 8080 unpublished.")
    if any(s.kind == "url" for s in a.services):
        p.say("Copy traefik-services.yml into its file provider directory (providers.file.directory).")
    names = [a.auth_host, a.admin_host] + [s.host for s in a.services]
    p.say("Its certificates must cover " + ", ".join(names) + ".")


# ---- main -------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="show the files instead of writing them")
    args = ap.parse_args(argv)
    p = Prompter()
    if sys.version_info < (3, 8):
        p.say("configure.py needs Python 3.8 or newer.")
        return 1

    env = read_env(ROOT / ".env")
    state = ROOT / STATE_FILE
    a = Answers.load(json.loads(state.read_text())) if state.exists() else answers_from_env(env)
    p.say("passkey-gateway setup. The gateway puts a passkey login in front of every service")
    p.say("that Traefik routes for your domain.")
    p.say("Press Enter to accept the value in [brackets]; Ctrl-C quits without writing anything."
          + (" Your previous answers are the defaults." if state.exists() else ""))
    was_bundled = state.exists() and not a.external
    try:
        a, sec = interview(p, a, env)
    except (KeyboardInterrupt, EOFError):
        p.say("\nNothing written.")
        return 1

    problems = validate(a, sec)
    files = files_for(a, sec)
    p.say("\n== Summary ==")
    p.say(f"  login        https://{a.auth_host}")
    p.say(f"  admin        https://{a.admin_host}" + (f"  (and http://{a.lan_bind}:8081 on your LAN)"
                                                    if a.lan_admin else ""))
    if a.external:
        p.say(f"  traefik      your own, on network {a.ext_network}, entrypoint {a.ext_entrypoint}"
              + (f", resolver {a.ext_resolver}" if a.ext_resolver else ""))
        p.say(f"  discovery    {a.ext_api_url or 'off'}")
        p.say("  protection   " + ("routers labelled with the middleware" if a.per_router
                                 else f"every router on {a.ext_entrypoint}"))
    else:
        p.say(f"  certificate  {a.domain} + *.{a.domain} via {a.dns_provider}"
              f" ({'staging' if a.staging else 'production'})")
    for s in a.services:
        where = s.image if s.kind == "container" else s.url if s.kind == "url" else "labels on an existing container"
        p.say(f"  service      https://{s.host} → {where} ({describe_access(s)})")
    if problems:
        p.say("\nThe gateway would refuse to start with these settings:")
        for x in problems:
            p.say(f"  ! {x}")
        return 1

    if args.dry_run:
        for name, content in files.items():
            if content is not None:
                shown = re.sub(r"^((?:ADMIN_PASSWORD|[A-Z_]*(?:TOKEN|KEY|SECRET)[A-Z_]*)=).+$", r"\1<hidden>",
                               content, flags=re.M)
                p.say(f"\n--- {name} ---\n{shown}")
        return 0
    try:
        if not p.yes("\nWrite these files?", True):
            p.say("Nothing written.")
            return 1
    except (KeyboardInterrupt, EOFError):
        p.say("\nNothing written.")
        return 1
    write_files(files, ROOT, p.out)
    state.write_text(json.dumps(a.dump(), indent=2) + "\n")

    if sec.get("_show_password"):
        p.say(f"\nLAN admin password (also in .env): {sec['ADMIN_PASSWORD']}")
    checked = docker("compose", "config", "--quiet")
    if checked is not None and checked.returncode != 0:
        p.say(f"\n! docker compose rejects the result:\n{checked.stderr.strip()}")
    missing = dns_report(a)
    if missing:
        p.say("\nThese names do not resolve yet; point them (or a *." + a.domain + " record) at this machine:")
        p.say("  " + " ".join(missing))
    vol = docker("volume", "inspect", "edge_gateway-data")
    if vol is not None and vol.returncode == 0 and a.services:
        p.say("\nThe gateway already has a database, so config.toml will not be applied again.")
        p.say("Apply new scopes and public hosts with:")
        for s in a.services:
            p.say(f"  docker compose exec gateway gatewayctl "
                  + (f"public add {s.host}" if s.access == "public" else f"scopes add {s.scope} {s.host}"))
    for s in (s for s in a.services if s.kind == "labels"):
        p.say(f"\n{s.name} runs in another compose project. Add this there:\n{label_snippet(a, s)}")

    switched = was_bundled and a.external
    if a.external:
        external_steps(p, a, find_traefik())
    p.say("\n== Next ==")
    if a.external:
        p.say("  docker compose up -d --build" + (" --remove-orphans   # also stops this stack's own Traefik"
                                               if switched else ""))
    else:
        p.say("  docker compose up -d --build")
        p.say("  docker compose logs -f traefik      # wait for the certificate")
    p.say(f"  docker compose exec gateway gatewayctl issue-invite --scope '*' --label {json.dumps(a.first_admin)} --admin")
    p.say("Open the printed link on your phone or laptop, create the passkey, then sign in at")
    p.say(f"https://{a.admin_host}/. Add a second admin passkey (another device) soon after.")
    if a.staging and not a.external:
        p.say("\nStaging certificates are not trusted by browsers. Once Traefik obtains one, re-run")
        p.say("this and answer No to staging, then: docker compose down && docker volume rm edge_letsencrypt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
