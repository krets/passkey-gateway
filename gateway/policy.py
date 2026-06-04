"""Host policy: which hosts are public and which scopes a host belongs to.

Patterns (scope patterns and public-list entries share the syntax):

  grafana.example.com     exact host
  *.media.example.com     wildcard, exactly ONE label: a.media.example.com,
                          not a.b.media.example.com and not media.example.com
  **.media.example.com    wildcard, ONE OR MORE labels: a.media..., a.b.media...
  ^[a-z]+\\.example\\.com$ regex; must be anchored with ^ and $, matched
                          case-insensitively against the whole host

The `*` scope is all-access and is not a pattern. A gated host that matches no
scope pattern is default-deny for everyone except holders of `*`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .config import HOSTNAME_RE, Config

SCOPE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


@dataclass(frozen=True)
class Pattern:
    text: str
    kind: str  # exact | wildcard | regex
    regex: re.Pattern | None = field(default=None, compare=False)
    suffix: str = ""      # wildcard: the part after "*." / "**."
    multi: bool = False   # wildcard: "**." spans several labels

    def matches(self, host: str) -> bool:
        if self.kind == "exact":
            return host == self.text
        if self.kind == "wildcard":
            if not host.endswith("." + self.suffix):
                return False
            head = host[: -len(self.suffix) - 1]
            return bool(head) and (self.multi or "." not in head)
        return bool(self.regex.fullmatch(host))


def compile_pattern(text: str) -> Pattern:
    """Validate and compile a pattern, or raise ValueError saying why not."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("pattern is empty")
    if raw.startswith("^") or raw.endswith("$"):
        if not (raw.startswith("^") and raw.endswith("$") and not raw.endswith("\\$")):
            raise ValueError(f"regex {raw!r} must be anchored with ^ at the start and $ at the end")
        try:
            rx = re.compile(raw, re.IGNORECASE)
        except re.error as e:
            raise ValueError(f"invalid regex {raw!r}: {e}") from None
        return Pattern(raw, "regex", rx)
    host = raw.lower().rstrip(".")
    if "*" in host:
        multi = host.startswith("**.")
        suffix = host[3:] if multi else host[2:] if host.startswith("*.") else ""
        if not suffix or "*" in suffix or not HOSTNAME_RE.match(suffix) or "." not in suffix:
            raise ValueError(f"wildcard {raw!r} must look like *.example.com or **.example.com")
        return Pattern(host, "wildcard", suffix=suffix, multi=multi)
    if not HOSTNAME_RE.match(host):
        raise ValueError(f"{raw!r} is not a valid hostname")
    return Pattern(host, "exact")


def validate_scope_name(name: str) -> str:
    name = (name or "").strip().lower()
    if name == "*":
        raise ValueError("'*' is the built-in all-access scope and has no patterns")
    if not SCOPE_NAME_RE.match(name):
        raise ValueError(f"scope name {name!r} must be lowercase letters, digits, '.', '_' or '-'")
    return name


def protected_pattern_problem(p: Pattern, cfg: Config) -> str | None:
    """A scope pattern that the session cookie could never reach is a misconfiguration."""
    if p.kind == "regex":
        return None
    return cfg.host_problem(p.suffix if p.kind == "wildcard" else p.text)


class Policy:
    """Compiled, immutable snapshot of scope patterns and the public list."""

    def __init__(self, scopes: dict[str, list[Pattern]], public: list[Pattern],
                 own_hosts: tuple[str, ...] = ()):
        self.scopes = scopes
        self.public = public
        self.own_hosts = set(own_hosts)
        self._exact: dict[str, set[str]] = {}
        self._one: dict[str, set[str]] = {}     # "*.suffix" keyed by suffix
        self._multi: dict[str, set[str]] = {}   # "**.suffix" keyed by suffix
        self._regex: list[tuple[Pattern, str]] = []
        for scope, patterns in scopes.items():
            for p in patterns:
                if p.kind == "exact":
                    self._exact.setdefault(p.text, set()).add(scope)
                elif p.kind == "wildcard":
                    (self._multi if p.multi else self._one).setdefault(p.suffix, set()).add(scope)
                else:
                    self._regex.append((p, scope))
        self._public_exact = {p.text for p in public if p.kind == "exact"}
        self._public_other = [p for p in public if p.kind != "exact"]

    def is_public(self, host: str) -> bool:
        return (host in self._public_exact or host in self.own_hosts
                or any(p.matches(host) for p in self._public_other))

    def scopes_for(self, host: str) -> set[str]:
        """Every scope with a pattern matching `host` (empty: admin-only)."""
        found = set(self._exact.get(host, ()))
        _, _, parent = host.partition(".")
        if parent:
            found |= self._one.get(parent, set())
        while parent:
            found |= self._multi.get(parent, set())
            _, _, parent = parent.partition(".")
        for p, scope in self._regex:
            if scope not in found and p.regex.fullmatch(host):
                found.add(scope)
        return found

    def allows(self, held: set[str], host: str) -> bool:
        if "*" in held:
            return True
        return bool(held & self.scopes_for(host))

    def scopes_for_regex(self, regex: str) -> set[str]:
        """Scopes holding a regex pattern identical to a router's HostRegexp."""
        return {scope for p, scope in self._regex if p.text == regex}

    @property
    def scope_names(self) -> list[str]:
        return sorted(self.scopes)


def preview(pattern: Pattern, routers) -> list[tuple[str, str]]:
    """(host, router) pairs among discovered routers that `pattern` would match.
    A HostRegexp router only counts if the pattern is the identical regex."""
    out = []
    for r in routers:
        for h in r.hosts or []:
            if h["kind"] == "exact" and pattern.matches(h["value"]):
                out.append((h["value"], r.name))
            elif h["kind"] == "regex" and pattern.kind == "regex" and pattern.text == h["value"]:
                out.append((h["value"], r.name))
    return sorted(set(out))


class PolicyCache:
    """Recompiles the policy only when it changed: locally (store.policy_local_rev)
    or from another process such as gatewayctl (PRAGMA data_version, then the
    policy_rev counter that every policy write bumps)."""

    def __init__(self, store, cfg: Config):
        self.store, self.cfg = store, cfg
        self.policy: Policy | None = None
        self._seen: tuple | None = None
        self._rev = None

    def get(self) -> Policy:
        seen = (self.store.data_version(), self.store.policy_local_rev)
        if self.policy is not None and seen == self._seen:
            return self.policy
        rev = self.store.get_meta("policy_rev", 0)
        if self.policy is None or rev != self._rev:
            self.policy = self.store.load_policy((self.cfg.auth_host, self.cfg.admin_host))
            self._rev = rev
        self._seen = seen
        return self.policy
