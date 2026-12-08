"""Gateway configuration. The identity settings (IDENTITY_VARS) come from the
environment if set there, else from the database, where the setup wizard stores
them; everything else comes from the environment. Invalid non-identity settings
refuse to start; an incomplete or inconsistent identity starts setup mode, unless
the environment alone configures it (see load)."""

from __future__ import annotations

import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass, field

DAY = 86400
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
PROTECT_MODES = ("entrypoint", "router")
COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
# Settable in the setup wizard; a non-blank environment value always wins.
IDENTITY_VARS = ("GATEWAY_RP_ID", "GATEWAY_RP_NAME", "GATEWAY_AUTH_HOST", "GATEWAY_ADMIN_HOST",
                 "GATEWAY_COOKIE_DOMAIN")
# Everything the setup wizard can store: the identity, plus where Traefik's API is
# (detected by the wizard on an existing Traefik).
SETTINGS_VARS = IDENTITY_VARS + ("TRAEFIK_API_URL",)
# Set together in the environment, these mean a deployment configured by hand.
HAND_CONFIGURED = {"GATEWAY_RP_ID", "GATEWAY_AUTH_HOST", "GATEWAY_COOKIE_DOMAIN"}


def within(host: str, domain: str) -> bool:
    """True if `host` is `domain` or a subdomain of it."""
    return host == domain or host.endswith("." + domain)


@dataclass
class Config:
    rp_id: str
    auth_host: str
    cookie_domain: str
    rp_name: str = ""
    admin_host: str = ""
    cookie_name: str = "pkg_session"
    admin_cookie_name: str = "pkg_admin"
    forwardauth_middleware: str = "passkey-auth@docker"
    scheme: str = "https"
    redirect_domains: list[str] = field(default_factory=list)
    session_idle: int = 7 * DAY
    session_max: int = 30 * DAY
    db_path: str = "/data/gateway.db"
    seed_path: str = "/config/config.toml"
    listen: tuple[str, int] = ("0.0.0.0", 8080)
    admin_listen: tuple[str, int] = ("0.0.0.0", 8082)
    rate_limit_per_minute: int = 20
    admin_rate_limit_per_minute: int = 10
    admin_idle: int = 15 * 60
    admin_max: int = 3600
    stepup_window: int = 300
    admin_lan_enabled: bool = True
    admin_lan_listen: tuple[str, int] = ("0.0.0.0", 8571)
    admin_password: str = ""
    trusted_proxies: list = field(default_factory=list)
    traefik_api_url: str = ""
    traefik_poll_seconds: int = 60
    public_entrypoints: list[str] = field(default_factory=lambda: ["websecure"])
    # "entrypoint": the middleware sits on the HTTPS entrypoint, every router passes it
    # (the bundled stack). "router": routers opt in with the middleware label, and lint
    # requires it only for hosts inside the cookie domain (an existing Traefik).
    protect_mode: str = "entrypoint"
    # The bundled stack: the gateway writes its routes and middleware for Traefik's
    # file provider into this directory (see traefik.py). Empty: labels do it.
    traefik_dynamic_dir: str = ""
    internal_host: str = "gateway"      # how Traefik reaches the gateway
    traefik_entrypoint: str = "websecure"
    cert_resolver: str = ""             # on the gateway's routers; empty: none
    cert_wildcard: bool = False         # request <cert domain> and *.<cert domain>
    cert_domain: str = ""               # default: the cookie domain
    check_seconds: int = 900            # reachability/DNS checks; 0 turns them off
    check_ca_file: str = ""             # extra CA bundle for the reachability probe
    require_approval: bool = False      # new passkeys wait for the admin and a pairing code
    self_invites: bool = True           # signed-in people may invite another passkey of their own
    self_invite_ttl: int = 15 * 60
    default_max_passkeys: int = 2
    # Routes from the admin panel (see routes.py): what their targets may be. Empty: off.
    route_targets: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.rp_name = self.rp_name or self.rp_id
        self.redirect_domains = self.redirect_domains or [self.cookie_domain]
        self.cert_domain = self.cert_domain or (self.rp_id if self.host_only else self.cookie_domain)

    @property
    def routes_enabled(self) -> bool:
        return bool(self.route_targets and self.traefik_dynamic_dir)

    @property
    def auth_origin(self) -> str:
        return f"{self.scheme}://{self.auth_host}"

    @property
    def admin_origin(self) -> str:
        return f"{self.scheme}://{self.admin_host}"

    @property
    def secure_cookies(self) -> bool:
        return self.scheme == "https"

    @property
    def host_cookie_name(self) -> str:
        """The per-host session cookie on hosts outside the cookie domain (see
        public.py, handoff). __Host- keeps sibling subdomains from planting one."""
        return f"__Host-{self.cookie_name}" if self.secure_cookies else f"{self.cookie_name}_host"

    @property
    def state_cookie_name(self) -> str:
        """Binds a handoff to the browser that started it (login CSRF)."""
        return (f"__Host-{self.cookie_name}_state" if self.secure_cookies
                else f"{self.cookie_name}_state")

    @property
    def gateway_cookies(self) -> tuple[str, ...]:
        return (self.cookie_name, self.admin_cookie_name, self.host_cookie_name,
                self.state_cookie_name)

    @property
    def host_only(self) -> bool:
        """No shared zone: the cookie domain is the auth host itself, the session
        cookie is host-only there, and every other host (the admin host included)
        gets its session by handoff. For a domain that also holds services with
        logins of their own, which must not receive the session cookie."""
        return self.cookie_domain == self.auth_host

    @property
    def service_domain(self) -> str:
        """Where services are expected to live, for DNS hints: the zone, or with a
        host-only cookie the RP ID."""
        return self.rp_id if self.host_only else self.cookie_domain

    @property
    def session_cookie_domain(self) -> str | None:
        """The session cookie's Domain attribute; None: host-only on the auth host."""
        return None if self.host_only else self.cookie_domain

    def in_zone(self, host: str) -> bool:
        """Inside the cookie domain: the session cookie reaches the host itself.
        Hosts outside it get their own session through a handoff."""
        return within(host.split(":")[0].lower(), self.cookie_domain)

    def redirect_allowed(self, host: str) -> bool:
        host = host.split(":")[0].lower()
        if host == self.auth_host or (host == self.admin_host and self.in_zone(host)):
            return True
        return any(within(host, d) for d in self.redirect_domains)

    def problems(self) -> list[str]:
        """Every configuration mismatch, as human-readable lines. Empty means valid."""
        return self.identity_problems() + self.other_problems()

    def identity_problems(self) -> list[str]:
        """Mismatches among the identity settings (and the redirect domains, which
        must lie inside the cookie domain)."""
        out = []
        names = {"GATEWAY_RP_ID": self.rp_id, "GATEWAY_AUTH_HOST": self.auth_host,
                 "GATEWAY_COOKIE_DOMAIN": self.cookie_domain}
        if self.admin_host:
            names["GATEWAY_ADMIN_HOST"] = self.admin_host
        for var, value in names.items():
            if not value:
                out.append(f"{var} must be set")
            elif not HOSTNAME_RE.match(value):
                out.append(f"{var}={value!r} is not a lowercase hostname (no scheme, port or path)")
        if out:
            return out
        for var, value in (("GATEWAY_RP_ID", self.rp_id), ("GATEWAY_COOKIE_DOMAIN", self.cookie_domain)):
            if "." not in value:
                out.append(f"{var}={value} needs at least two labels: browsers refuse passkeys "
                           "and cookies for a top-level domain")
        if not within(self.auth_host, self.rp_id):
            out.append(f"GATEWAY_RP_ID={self.rp_id} must equal or be a suffix of "
                       f"GATEWAY_AUTH_HOST={self.auth_host}")
        if not within(self.auth_host, self.cookie_domain):
            out.append(f"GATEWAY_COOKIE_DOMAIN={self.cookie_domain} does not cover "
                       f"GATEWAY_AUTH_HOST={self.auth_host}")
        if self.admin_host:
            if not within(self.admin_host, self.rp_id):
                out.append(f"GATEWAY_ADMIN_HOST={self.admin_host} is not inside "
                           f"GATEWAY_RP_ID={self.rp_id}")
            if self.admin_host == self.auth_host:
                out.append("GATEWAY_ADMIN_HOST must differ from GATEWAY_AUTH_HOST")
        if self.cert_wildcard:
            for var, host in (("GATEWAY_AUTH_HOST", self.auth_host),
                              ("GATEWAY_ADMIN_HOST", self.admin_host)):
                label = host[:-len(self.cert_domain) - 1] if within(host, self.cert_domain) else None
                if host and host != self.cert_domain and (not label or "." in label):
                    out.append(f"the wildcard certificate *.{self.cert_domain} does not cover "
                               f"{var}={host}; a wildcard covers exactly one label (set "
                               "TRAEFIK_CERT_DOMAIN to its parent)")
        for d in self.redirect_domains:
            if not within(d, self.cookie_domain):
                out.append(f"redirect domain {d} is outside GATEWAY_COOKIE_DOMAIN="
                           f"{self.cookie_domain}; a login there could never carry a session")
        return out

    def other_problems(self) -> list[str]:
        out = []
        for var, value in (("GATEWAY_COOKIE_NAME", self.cookie_name),
                           ("GATEWAY_ADMIN_COOKIE_NAME", self.admin_cookie_name)):
            if not COOKIE_NAME_RE.match(value):
                out.append(f"{var}={value!r} is not a valid cookie name")
        if self.cookie_name == self.admin_cookie_name:
            out.append("GATEWAY_COOKIE_NAME and GATEWAY_ADMIN_COOKIE_NAME must differ")
        if self.protect_mode not in PROTECT_MODES:
            out.append(f"PROTECT_MODE={self.protect_mode!r} must be one of: {', '.join(PROTECT_MODES)}")
        if self.scheme not in ("https", "http"):
            out.append("GATEWAY_SCHEME must be https (or http for local testing only)")
        if self.check_seconds < 0:
            out.append("GATEWAY_CHECK_SECONDS must be 0 (off) or more")
        if self.cert_wildcard and not self.cert_resolver:
            out.append("TRAEFIK_CERT_WILDCARD needs TRAEFIK_CERT_RESOLVER")
        if self.traefik_dynamic_dir and not HOSTNAME_RE.match(self.internal_host):
            out.append(f"GATEWAY_INTERNAL_HOST={self.internal_host!r} is not a hostname")
        if self.self_invite_ttl < 60 or self.self_invite_ttl > DAY:
            out.append("GATEWAY_SELF_INVITE_MINUTES must be between 1 and 1440")
        if self.default_max_passkeys < 1:
            out.append("GATEWAY_DEFAULT_MAX_PASSKEYS must be at least 1")
        if self.route_targets and not self.traefik_dynamic_dir:
            out.append("GATEWAY_ROUTE_TARGETS needs TRAEFIK_DYNAMIC_DIR: routes are written "
                       "for Traefik's file provider")
        from .routes import target_problems
        out += target_problems(self.route_targets)
        if self.admin_rate_limit_per_minute > self.rate_limit_per_minute:
            out.append("GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE must not exceed "
                       "GATEWAY_RATE_LIMIT_PER_MINUTE")
        return out


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _listen(value: str | None, default: tuple[str, int]) -> tuple[str, int]:
    if not value:
        return default
    host, _, port = value.rpartition(":")
    return (host or default[0], int(port))


def _list(value: str | None) -> list[str]:
    return [v.strip().lower() for v in (value or "").replace(",", " ").split() if v.strip()]


def parse_networks(value: str | None) -> list:
    nets = []
    for item in _list(value):
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError as e:
            raise SystemExit(f"TRUSTED_PROXIES: {e}") from None
    return nets


def from_env(env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ if env is None else env)
    g = lambda k, d="": (env.get(k) or d).strip()  # noqa: E731
    return Config(
        rp_id=g("GATEWAY_RP_ID").lower(),
        rp_name=g("GATEWAY_RP_NAME"),
        auth_host=g("GATEWAY_AUTH_HOST").lower(),
        admin_host=g("GATEWAY_ADMIN_HOST").lower(),
        cookie_domain=g("GATEWAY_COOKIE_DOMAIN").lower().lstrip("."),
        cookie_name=g("GATEWAY_COOKIE_NAME", "pkg_session"),
        admin_cookie_name=g("GATEWAY_ADMIN_COOKIE_NAME", "pkg_admin"),
        forwardauth_middleware=g("GATEWAY_FORWARDAUTH_MIDDLEWARE", "passkey-auth@docker"),
        scheme=g("GATEWAY_SCHEME", "https").lower(),
        redirect_domains=_list(g("GATEWAY_REDIRECT_DOMAINS")),
        session_idle=int(float(g("GATEWAY_SESSION_IDLE_DAYS", "7")) * DAY),
        session_max=int(float(g("GATEWAY_SESSION_MAX_DAYS", "30")) * DAY),
        db_path=g("GATEWAY_DB", "/data/gateway.db"),
        seed_path=g("GATEWAY_SEED_CONFIG", "/config/config.toml"),
        listen=_listen(g("GATEWAY_LISTEN"), ("0.0.0.0", 8080)),
        admin_listen=_listen(g("GATEWAY_ADMIN_LISTEN"), ("0.0.0.0", 8082)),
        rate_limit_per_minute=int(g("GATEWAY_RATE_LIMIT_PER_MINUTE", "20")),
        admin_rate_limit_per_minute=int(g("GATEWAY_ADMIN_RATE_LIMIT_PER_MINUTE", "10")),
        admin_idle=int(float(g("ADMIN_IDLE_MINUTES", "15")) * 60),
        admin_max=int(float(g("ADMIN_MAX_MINUTES", "60")) * 60),
        stepup_window=int(g("ADMIN_STEPUP_SECONDS", "300")),
        admin_lan_enabled=_bool(env.get("ADMIN_LAN_ENABLED"), True),
        admin_lan_listen=_listen(g("ADMIN_LAN_LISTEN"), ("0.0.0.0", 8571)),
        admin_password=env.get("ADMIN_PASSWORD", ""),
        trusted_proxies=parse_networks(g("TRUSTED_PROXIES")),
        traefik_api_url=g("TRAEFIK_API_URL").rstrip("/"),
        traefik_poll_seconds=int(g("TRAEFIK_POLL_SECONDS", "60")),
        public_entrypoints=_list(g("TRAEFIK_PUBLIC_ENTRYPOINTS", "websecure")),
        protect_mode=g("PROTECT_MODE", "entrypoint").lower(),
        require_approval=_bool(env.get("GATEWAY_REQUIRE_APPROVAL"), False),
        self_invites=_bool(env.get("GATEWAY_SELF_INVITES"), True),
        self_invite_ttl=int(float(g("GATEWAY_SELF_INVITE_MINUTES", "15")) * 60),
        default_max_passkeys=int(g("GATEWAY_DEFAULT_MAX_PASSKEYS", "2")),
        traefik_dynamic_dir=g("TRAEFIK_DYNAMIC_DIR"),
        internal_host=g("GATEWAY_INTERNAL_HOST", "gateway").lower(),
        traefik_entrypoint=g("TRAEFIK_ENTRYPOINT", "websecure"),
        cert_resolver=g("TRAEFIK_CERT_RESOLVER"),
        cert_wildcard=_bool(env.get("TRAEFIK_CERT_WILDCARD"), False),
        cert_domain=g("TRAEFIK_CERT_DOMAIN").lower().lstrip("*."),
        check_seconds=int(g("GATEWAY_CHECK_SECONDS", "900")),
        check_ca_file=g("GATEWAY_CHECK_CA_FILE"),
        route_targets=_list(g("GATEWAY_ROUTE_TARGETS")),
    )


def refuse(problems: list[str]) -> None:
    if problems:
        raise SystemExit("Refusing to start, configuration is inconsistent:\n  - "
                         + "\n  - ".join(problems))


def read_seed(path: str) -> dict:
    """The optional bootstrap seed file, or {} if it does not exist."""
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (FileNotFoundError, IsADirectoryError):
        return {}


def env_settings(env: dict[str, str]) -> dict[str, str]:
    """The wizard's settings that the environment sets (non-blank), which lock them."""
    return {k: env[k].strip() for k in SETTINGS_VARS if (env.get(k) or "").strip()}


def merged_env(env: dict[str, str], settings: dict[str, str]) -> dict[str, str]:
    """The environment, with wizard settings it leaves blank taken from the database."""
    out = dict(env)
    for k in SETTINGS_VARS:
        if not (env.get(k) or "").strip() and settings.get(k):
            out[k] = settings[k]
    return out


def load(env: dict[str, str] | None = None,
         settings: dict[str, str] | None = None) -> tuple[Config, list[str]]:
    """(config, identity problems). Problems mean setup mode. Refuses to start on
    invalid non-identity settings, and on identity problems when the environment
    alone configures the identity (nothing a wizard could fix)."""
    env = dict(os.environ if env is None else env)
    cfg = from_env(merged_env(env, settings or {}))
    refuse(cfg.other_problems())
    problems = cfg.identity_problems()
    if problems and HAND_CONFIGURED <= env_settings(env).keys():
        refuse(problems)
    return cfg, problems
