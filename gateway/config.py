"""Gateway configuration: a TOML file for structure, environment for secrets."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field

DAY = 86400


@dataclass
class Config:
    rp_id: str
    rp_name: str
    auth_host: str
    auth_scheme: str = "https"
    cookie_domain: str | None = None
    cookie_name: str = "pkg_session"
    redirect_domains: list[str] = field(default_factory=list)
    host_scopes: dict[str, str] = field(default_factory=dict)
    public_hosts: list[str] = field(default_factory=list)
    session_idle: int = 7 * DAY
    session_max: int = 30 * DAY
    db_path: str = "/data/gateway.db"
    admin_password: str = ""
    public_bind: str = "0.0.0.0"
    public_port: int = 8080
    admin_bind: str = "0.0.0.0"
    admin_port: int = 8081
    rate_limit_per_minute: int = 20

    @property
    def auth_origin(self) -> str:
        return f"{self.auth_scheme}://{self.auth_host}"

    @property
    def secure_cookies(self) -> bool:
        return self.auth_scheme == "https"

    def scope_for(self, host: str) -> str:
        """Scope required for a host. Unmapped hosts need the '*' (admin) scope."""
        if host in self.host_scopes:
            return self.host_scopes[host]
        for pattern, scope in self.host_scopes.items():
            if pattern.startswith("*.") and host.endswith(pattern[1:]):
                return scope
        return "*"

    def is_public(self, host: str) -> bool:
        return host == self.auth_host or host in self.public_hosts

    def redirect_allowed(self, host: str) -> bool:
        host = host.split(":")[0].lower()
        if host == self.auth_host.split(":")[0]:
            return True
        return any(host == d or host.endswith("." + d) for d in self.redirect_domains)


def load(path: str | None = None) -> Config:
    path = path or os.environ.get("GATEWAY_CONFIG", "/config/config.toml")
    with open(path, "rb") as f:
        raw = tomllib.load(f)

    cfg = Config(
        rp_id=raw["rp_id"],
        rp_name=raw.get("rp_name", raw["rp_id"]),
        auth_host=raw["auth_host"],
        auth_scheme=raw.get("auth_scheme", "https"),
        cookie_domain=raw.get("cookie_domain") or None,
        cookie_name=raw.get("cookie_name", "pkg_session"),
        redirect_domains=raw.get("redirect_domains", [raw["rp_id"]]),
        host_scopes=dict(raw.get("hosts", {})),
        public_hosts=list(raw.get("public", {}).get("hosts", [])),
        session_idle=int(raw.get("session_idle_days", 7) * DAY),
        session_max=int(raw.get("session_max_days", 30) * DAY),
        db_path=os.environ.get("GATEWAY_DB", raw.get("db_path", "/data/gateway.db")),
        admin_password=os.environ.get("ADMIN_PASSWORD", ""),
        public_bind=raw.get("public_bind", "0.0.0.0"),
        public_port=int(raw.get("public_port", 8080)),
        admin_bind=raw.get("admin_bind", "0.0.0.0"),
        admin_port=int(raw.get("admin_port", 8081)),
        rate_limit_per_minute=int(raw.get("rate_limit_per_minute", 20)),
    )
    if not cfg.admin_password:
        raise SystemExit("ADMIN_PASSWORD must be set")
    return cfg
