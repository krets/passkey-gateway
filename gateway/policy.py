"""Host policy: which hosts (or paths on them) are public and which scopes a host belongs to.

Patterns:

  grafana.example.com         exact host
  *.media.example.com         wildcard, exactly ONE label: a.media.example.com,
                              not a.b.media.example.com and not media.example.com
  **.media.example.com        wildcard, ONE OR MORE labels: a.media..., a.b.media...
  ^[a-z]+\\.example\\.com$     regex; must be anchored with ^ and $, matched
                              case-insensitively against the whole host

Public-list entries may also carry a URL path on an exact or wildcard host:

  app.example.com/healthz     that exact path only
  app.example.com/api/*       /api and anything under /api/...
  n8n.example.com/webhook*    any path starting with /webhook (e.g. /webhook-test/...)

The `*` scope is all-access and is not a pattern. A gated host that matches no
scope pattern is default-deny for everyone except holders of `*`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from .config import HOSTNAME_RE, Config

SCOPE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def safe_request_path(uri: str) -> str | None:
    """Normalized URL path of a forwardAuth URI for public-path matching, or None if
    ambiguous (traversal segments, backslashes, encoded slashes or control bytes) so
    path-level public rules fail closed when upstream parsers might disagree."""
    if not uri or not uri.startswith("/"):
        return None
    raw_path = uri.split("?", 1)[0].split("#", 1)[0]
    if raw_path.startswith("//") or "\\" in raw_path:
        return None
    low = raw_path.lower()
    if "%2f" in low or "%5c" in low or "%00" in low:
        return None
    decoded = unquote(raw_path)
    if "\\" in decoded or any(ord(c) < 32 or ord(c) == 127 for c in decoded):
        return None
    for candidate in (decoded, unquote(decoded)):
        if "\\" in candidate:
            return None
        for seg in candidate.split("/")[1:]:
            if seg.split(";", 1)[0] in (".", ".."):
                return None
    return decoded


@dataclass(frozen=True)
class Pattern:
    text: str
    kind: str  # exact | wildcard | regex
    regex: re.Pattern | None = field(default=None, compare=False)
    host: str = ""        # exact: the hostname
    suffix: str = ""      # wildcard: the part after "*." / "**."
    multi: bool = False   # wildcard: "**." spans several labels
    path: str = ""        # public list only: "/healthz", "/api/*", "/webhook*"

    def matches(self, host: str) -> bool:
        if self.kind == "exact":
            return host == (self.host or self.text)
        if self.kind == "wildcard":
            if not host.endswith("." + self.suffix):
                return False
            head = host[: -len(self.suffix) - 1]
            return bool(head) and (self.multi or "." not in head)
        return bool(self.regex.fullmatch(host))

    def matches_path(self, req_path: str) -> bool:
        if not self.path:
            return True
        if self.path.endswith("/*"):
            base = self.path[:-2]
            return req_path == base or req_path.startswith(base + "/")
        if self.path.endswith("*"):
            return req_path.startswith(self.path[:-1])
        return req_path == self.path


def compile_pattern(text: str, *, allow_path: bool = False) -> Pattern:
    """Validate and compile a pattern, or raise ValueError saying why not."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("pattern is empty")
    if raw.startswith("^") or raw.endswith("$"):
        if not (raw.startswith("^") and raw.endswith("$") and not raw.endswith("\\$")):
            raise ValueError(f"regex {raw!r} must be anchored with ^ at the start and $ at the end")
        if "/" in raw:
            raise ValueError(f"regex {raw!r} matches hostnames only, not paths")
        try:
            rx = re.compile(raw, re.IGNORECASE)
        except re.error as e:
            raise ValueError(f"invalid regex {raw!r}: {e}") from None
        return Pattern(raw, "regex", rx)
    path = ""
    host_raw = raw
    if "/" in raw and "://" not in raw:
        if not allow_path:
            raise ValueError(f"{raw!r}: scope patterns match whole hosts only; "
                             "paths are only supported on the public list")
        host_raw, _, rest = raw.partition("/")
        path = "/" + rest
        if path in ("/", "/*"):
            raise ValueError(f"{raw!r}: omit {path!r} to make the whole host public")
        if any(c in path for c in ("?", "#", "\\")) or any(ord(c) <= 32 or ord(c) == 127 for c in path):
            raise ValueError(f"path in {raw!r} must be a URL path without spaces, '?' or '#'")
        if "//" in path:
            raise ValueError(f"path in {raw!r} must not contain '//'")
        if "*" in path[:-1]:
            raise ValueError(f"wildcard '*' in {raw!r} may only appear at the end of the path")
        probe = (path[:-1] if path.endswith("*") else path) or "/"
        if safe_request_path(probe) is None:
            raise ValueError(f"path in {raw!r} must not contain '.' or '..' segments or encoded slashes")
    host = host_raw.lower().rstrip(".")
    if "*" in host:
        multi = host.startswith("**.")
        suffix = host[3:] if multi else host[2:] if host.startswith("*.") else ""
        if not suffix or "*" in suffix or not HOSTNAME_RE.match(suffix) or "." not in suffix:
            raise ValueError(f"wildcard {raw!r} must look like *.example.com or **.example.com")
        return Pattern(f"{host}{path}", "wildcard", suffix=suffix, multi=multi, path=path)
    if not HOSTNAME_RE.match(host):
        raise ValueError(f"{raw!r} is not a valid hostname")
    return Pattern(f"{host}{path}", "exact", host=host, path=path)


def validate_scope_name(name: str) -> str:
    name = (name or "").strip().lower()
    if name == "*":
        raise ValueError("'*' is the built-in all-access scope and has no patterns")
    if not SCOPE_NAME_RE.match(name):
        raise ValueError(f"scope name {name!r} must be lowercase letters, digits, '.', '_' or '-'")
    return name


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
        self._public_exact = {p.host or p.text for p in public if p.kind == "exact" and not p.path}
        self._public_other = [p for p in public if p.kind != "exact" and not p.path]
        self._public_paths_exact: dict[str, list[Pattern]] = {}
        self._public_paths_other: list[Pattern] = []
        for p in public:
            if not p.path:
                continue
            if p.kind == "exact":
                self._public_paths_exact.setdefault(p.host or p.text, []).append(p)
            else:
                self._public_paths_other.append(p)

    def is_public(self, host: str, uri: str | None = None) -> bool:
        """True if `host` is wholly public, or (when `uri` is given) `uri` matches a
        public path rule on `host`."""
        if (host in self._public_exact or host in self.own_hosts
                or any(p.matches(host) for p in self._public_other)):
            return True
        if uri is None:
            return False
        exact = self._public_paths_exact.get(host, ())
        other = [p for p in self._public_paths_other if p.matches(host)]
        if not exact and not other:
            return False
        req_path = safe_request_path(uri)
        if req_path is None:
            return False
        return any(p.matches_path(req_path) for p in (*exact, *other))

    def public_paths_for(self, host: str) -> list[str]:
        """Public path patterns that apply to `host`, sorted (for the admin UI)."""
        paths = [p.path for p in self._public_paths_exact.get(host, ())]
        paths += [p.path for p in self._public_paths_other if p.matches(host)]
        return sorted(set(paths))

    def scopes_for(self, host: str) -> set[str]:
        """Every scope with a pattern matching `host` (empty: unscoped)."""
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

    def named_exactly(self, host: str) -> bool:
        """True if an exact scope pattern names `host` (not only a wildcard or regex)."""
        return host in self._exact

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
