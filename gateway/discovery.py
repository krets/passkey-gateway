"""Traefik discovery and lint.

A background task polls the Traefik API (internal entrypoint only) and records
every router in the store. Nothing here is on the forwardAuth hot path: a dead
or misconfigured Traefik API is logged and shown in the admin UI, and has no
effect on authorization.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import urllib.request
from dataclasses import dataclass, field

from .config import Config, within

log = logging.getLogger("gateway.discovery")

HOST_MATCHERS = {"Host", "HostHeader"}
# The gateway's own routers in docker-compose.external.yml (router protection mode).
GATEWAY_ROUTERS = ("passkey-gateway-auth", "passkey-gateway-admin")
REQUIRED_AUTH_RESPONSE_HEADERS = ("Cookie", "X-Gateway-User", "X-Gateway-Scopes")


# ---- rule parsing ------------------------------------------------------------

class Unparsed(Exception):
    pass


ANY = "any"  # the rule places no constraint on the host


TOKEN_RE = re.compile(r"""\s*(?:
    (?P<op>&&|\|\||!|\(|\)|,)
  | (?P<ident>[A-Za-z][A-Za-z0-9]*)
  | `(?P<bt>[^`]*)`
  | "(?P<dq>(?:[^"\\]|\\.)*)"
)""", re.X)


def _tokens(rule: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    rule = rule.strip()
    while pos < len(rule):
        m = TOKEN_RE.match(rule, pos)
        if not m or m.end() == pos:
            raise Unparsed(f"unexpected input at {pos}")
        pos = m.end()
        if m.group("op"):
            out.append(("op", m.group("op")))
        elif m.group("ident"):
            out.append(("ident", m.group("ident")))
        elif m.group("bt") is not None:
            out.append(("str", m.group("bt")))
        elif m.group("dq") is not None:
            out.append(("str", json.loads(f'"{m.group("dq")}"')))
        else:  # trailing whitespace
            break
    return out


class _Parser:
    """expr := and ('||' and)* ; and := unary ('&&' unary)* ;
    unary := '!' unary | '(' expr ')' | Matcher '(' [str (',' str)*] ')'

    Each node evaluates to ANY or a frozenset of (kind, value) host specs."""

    def __init__(self, tokens):
        self.t, self.i = tokens, 0

    def peek(self, value=None):
        if self.i >= len(self.t):
            return None
        tok = self.t[self.i]
        return tok if value is None or tok[1] == value else None

    def take(self, value=None):
        tok = self.peek(value)
        if tok is None:
            raise Unparsed(f"expected {value or 'token'}")
        self.i += 1
        return tok

    def parse(self):
        result = self.expr()
        if self.i != len(self.t):
            raise Unparsed("trailing tokens")
        return result

    def expr(self):
        left = self.and_()
        while self.peek("||"):
            self.take()
            right = self.and_()
            left = ANY if ANY in (left, right) else left | right
        return left

    def and_(self):
        left = self.unary()
        while self.peek("&&"):
            self.take()
            right = self.unary()
            if left == ANY:
                left = right
            elif right != ANY:
                if any(k != "exact" for k, _ in left | right):
                    raise Unparsed("HostRegexp combined with && cannot be resolved")
                left = left & right
        return left

    def unary(self):
        if self.peek("!"):
            self.take()
            inner = self.unary()
            if inner != ANY:
                raise Unparsed("negated host matcher")
            return ANY
        if self.peek("("):
            self.take()
            inner = self.expr()
            self.take(")")
            return inner
        kind, name = self.take()
        if kind != "ident":
            raise Unparsed("expected matcher")
        self.take("(")
        args = []
        while not self.peek(")"):
            k, v = self.take()
            if k != "str":
                raise Unparsed("expected string argument")
            args.append(v)
            if self.peek(","):
                self.take()
        self.take(")")
        if name in HOST_MATCHERS:
            if not args:
                raise Unparsed("empty Host()")
            return frozenset(("exact", a.lower()) for a in args)
        if name == "HostRegexp":
            if len(args) != 1 or "{" in args[0]:
                raise Unparsed("v2-style HostRegexp")
            try:
                re.compile(args[0])
            except re.error as e:
                raise Unparsed(f"bad regex: {e}") from None
            return frozenset({("regex", args[0])})
        if name == "HostSNI":
            raise Unparsed("TCP matcher")
        return ANY


def parse_rule(rule: str) -> list[dict] | None:
    """Hostnames a router rule can match, or None if that cannot be determined
    (no host constraint, negated hosts, unknown syntax). None means unscoped."""
    try:
        result = _Parser(_tokens(rule or "")).parse()
    except Unparsed:
        return None
    if result == ANY:
        return None
    return [{"kind": k, "value": v} for k, v in sorted(result)]


# ---- routers -----------------------------------------------------------------

def middleware_matches(name: str, wanted: str) -> bool:
    if name == wanted:
        return True
    return "@" not in wanted and name.split("@")[0] == wanted


@dataclass
class Router:
    name: str
    provider: str
    rule: str
    hosts: list[dict] | None
    entrypoints: list[str] = field(default_factory=list)
    middlewares: list[str] = field(default_factory=list)
    status: str = "enabled"
    gated: bool = False
    service: str = ""  # provider-qualified, e.g. grafana-edge@docker
    cert_resolver: str = ""

    @property
    def base_name(self) -> str:
        return self.name.split("@")[0]

    @property
    def unparsed(self) -> bool:
        return self.hosts is None


def parse_router(raw: dict, forwardauth: str) -> Router:
    mws = list(raw.get("middlewares") or [])
    service, provider = raw.get("service", ""), raw.get("provider", "")
    if service and "@" not in service and provider:
        service = f"{service}@{provider}"  # the API leaves same-provider services unqualified
    return Router(
        service=service,
        name=raw.get("name", "?"), provider=raw.get("provider", ""), rule=raw.get("rule", ""),
        hosts=parse_rule(raw.get("rule", "")), entrypoints=list(raw.get("entryPoints") or []),
        middlewares=mws, status=raw.get("status", ""),
        gated=any(middleware_matches(m, forwardauth) for m in mws),
        cert_resolver=(raw.get("tls") or {}).get("certResolver", ""))


def parse_routers(raw: list[dict], forwardauth: str) -> list[Router]:
    return [parse_router(r, forwardauth) for r in raw if r.get("provider") != "internal"]


# ---- lint --------------------------------------------------------------------

@dataclass
class Finding:
    severity: str  # "error" | "warning"
    kind: str
    router: str
    message: str


def lint(routers: list[Router], policy, cfg: Config,
         middlewares: list[dict] | None = None) -> list[Finding]:
    """A forwardAuth middleware missing the headers that strip cookies, then, by
    PROTECT_MODE, the routers that skip the gateway (see lint_entrypoint_mode and
    lint_router_mode). Errors are misconfigurations; warnings need a look.

    `policy` needs is_public(host) -> bool and scopes_for(host) -> set[str]."""
    findings: list[Finding] = []

    if middlewares is not None:
        mw = next((m for m in middlewares
                   if middleware_matches(m.get("name", ""), cfg.forwardauth_middleware)), None)
        if mw is None:
            findings.append(Finding("error", "middleware-missing", cfg.forwardauth_middleware,
                                    "the forwardAuth middleware is not defined in Traefik"))
        else:
            have = {h.lower() for h in (mw.get("forwardAuth") or {}).get("authResponseHeaders") or []}
            missing = [h for h in REQUIRED_AUTH_RESPONSE_HEADERS if h.lower() not in have]
            if missing:
                findings.append(Finding(
                    "error", "middleware-headers", mw["name"],
                    f"authResponseHeaders lacks {', '.join(missing)}: backends would receive "
                    "gateway cookies or spoofable identity headers"))
    if cfg.protect_mode == "router":
        return findings + lint_router_mode(routers, policy, cfg)
    return findings + lint_entrypoint_mode(routers, policy, cfg)


def lint_entrypoint_mode(routers: list[Router], policy, cfg: Config) -> list[Finding]:
    """Routers on public entrypoints that are neither gated nor public, and gated
    routers whose hosts match no scope (effectively unscoped)."""
    findings: list[Finding] = []
    public_eps = set(cfg.public_entrypoints)
    for r in routers:
        if r.status == "disabled" or not public_eps.intersection(r.entrypoints):
            continue
        if service_is_gateway_host(r.hosts, cfg):
            continue
        all_public = (r.hosts is not None and bool(r.hosts)
                      and all(h["kind"] == "exact" and policy.is_public(h["value"]) for h in r.hosts))
        if not r.gated:
            if not all_public:
                findings.append(Finding(
                    "error", "ungated", r.name,
                    f"on public entrypoint(s) {', '.join(sorted(public_eps & set(r.entrypoints)))} "
                    "without the gateway middleware and not on the public list"))
            continue
        if r.hosts is None:
            findings.append(Finding("warning", "unparsed", r.name,
                                    f"rule {r.rule!r} has no resolvable host; treated as unscoped"))
            continue
        findings += outside_zone(r, policy, cfg, "give it a scope, or put it on the public list")
        findings += unscoped_findings(r, r.hosts, policy, cfg)
    return findings


def outside_zone(r: Router, policy, cfg: Config, fix: str) -> list[Finding]:
    """Gated exact hosts outside the cookie domain without a scope. A scoped one gets
    its session by handoff from the auth host; an unscoped one cannot, so nobody,
    not even '*', can sign in to it."""
    where = "" if cfg.host_only else f"is outside {cfg.cookie_domain} and "
    return [Finding("error", "outside-zone", r.name,
                    f"{h['value']} {where}matches no scope pattern, "
                    f"so nobody can sign in to it; {fix}")
            for h in r.hosts or [] if h["kind"] == "exact" and not within(h["value"], cfg.cookie_domain)
            and not policy.is_public(h["value"]) and not policy.scopes_for(h["value"])]


def unscoped_findings(r: Router, hosts: list[dict], policy, cfg: Config) -> list[Finding]:
    own = {cfg.auth_host, cfg.admin_host} - {""}
    out = []
    for h in hosts:
        if h["kind"] == "exact" and not within(h["value"], cfg.cookie_domain):
            continue  # reported by outside_zone
        if h["kind"] == "regex":
            if not policy.scopes_for_regex(h["value"]):
                out.append(Finding(
                    "warning", "unscoped", r.name,
                    f"HostRegexp {h['value']} matches no scope's identical regex pattern; "
                    "hosts it serves may be unscoped"))
        elif h["value"] not in own and not policy.is_public(h["value"]) \
                and not policy.scopes_for(h["value"]):
            out.append(Finding("warning", "unscoped", r.name,
                               f"{h['value']} matches no scope pattern; only '*' reaches it"))
    return out


def lint_router_mode(routers: list[Router], policy, cfg: Config) -> list[Finding]:
    """Opt-in protection on an existing Traefik. Only hosts inside the cookie domain
    (the private zone) must carry the middleware; anything else is not the gateway's
    business. Also: the gateway's own routers must exist, and no Traefik service may be
    reachable through both a protected and an unprotected router."""
    zone, mw = cfg.cookie_domain, cfg.forwardauth_middleware.split("@")[0]
    label = f"traefik.http.routers.<name>.middlewares={cfg.forwardauth_middleware}"
    findings: list[Finding] = []
    live = [r for r in routers if r.status != "disabled"]

    for want in GATEWAY_ROUTERS:
        found = [r for r in routers if r.base_name == want]
        if not found:
            findings.append(Finding("error", "gateway-router-missing", want,
                                    "the gateway's router is not in Traefik; is the gateway container "
                                    "running with the labels from docker-compose.external.yml?"))
        elif all(r.status == "disabled" for r in found):
            findings.append(Finding("error", "gateway-router-broken", found[0].name,
                                    "the gateway's router is disabled in Traefik (see its error "
                                    "in the Traefik API or logs)"))

    protected_in_zone = 0
    for r in live:
        if r.base_name in GATEWAY_ROUTERS or service_is_gateway_host(r.hosts, cfg):
            continue
        if r.hosts is None or any(h["kind"] == "regex" for h in r.hosts):
            findings.append(Finding(
                "warning", "unparsed", r.name,
                f"cannot tell from rule {r.rule!r} whether it serves hosts in {zone}; "
                f"if it does, give it {label}"))
        in_zone = [h for h in r.hosts or [] if h["kind"] == "exact" and within(h["value"], zone)]
        # An outside host with a scope is meant to be protected (by handoff) too.
        scoped_outside = [h for h in r.hosts or [] if h["kind"] == "exact"
                          and not within(h["value"], zone) and not policy.is_public(h["value"])
                          and policy.scopes_for(h["value"])]
        if r.gated:
            findings += outside_zone(r, policy, cfg, f"give it a scope, or remove {mw} from "
                                     "this router")
        if not in_zone and not scoped_outside:
            continue
        if not r.gated:
            fix = (f"add the label {label.replace('<name>', r.base_name)}" if r.provider == "docker"
                   else f"add {cfg.forwardauth_middleware} to its middlewares")
            why = (f"{', '.join(h['value'] for h in in_zone)} is in {zone}" if in_zone else
                   f"{', '.join(h['value'] for h in scoped_outside)} has a scope")
            # Only a wildcard or regex reaches this outside router: on an existing Traefik
            # that likely sweeps in siblings nobody meant to protect.
            swept = not in_zone and not any(policy.named_exactly(h["value"]) for h in scoped_outside)
            if swept:
                fix += (", or add it to the public list (a wildcard or regex scope pattern "
                        "matches it)")
            findings.append(Finding(
                "warning" if swept else "error", "ungated", r.name,
                f"{why} but the router lacks {mw}; {fix} (append it if the router has middlewares)"))
            continue
        protected_in_zone += 1
        findings += unscoped_findings(r, in_zone, policy, cfg)

    by_service: dict[str, list[Router]] = {}
    for r in live:
        if r.service:
            by_service.setdefault(r.service, []).append(r)
    for service, rs in sorted(by_service.items()):
        open_ = sorted(r.name for r in rs if not r.gated)
        if open_ and any(r.gated for r in rs) \
                and not all(r.base_name in GATEWAY_ROUTERS for r in rs):
            findings.append(Finding(
                "error", "bypass", ", ".join(open_),
                f"service {service} is protected on {', '.join(sorted(r.name for r in rs if r.gated))} "
                f"but reachable without {mw} through {', '.join(open_)}; protect or remove "
                "the open router"))

    if not protected_in_zone:
        findings.append(Finding("warning", "nothing-protected", cfg.forwardauth_middleware,
                                f"no router serving {cfg.service_domain} uses {mw} yet; "
                                "label the routers to protect"
                                + (" and give their hosts a scope" if cfg.host_only else "")))
    return findings


# ---- polling -----------------------------------------------------------------

def fetch_all(url: str, timeout: float = 5.0) -> list[dict]:
    """GET a Traefik API list endpoint, following X-Next-Page pagination."""
    items, page = [], 1
    while True:
        sep = "&" if "?" in url else "?"
        with urllib.request.urlopen(f"{url}{sep}page={page}&per_page=100", timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
            nxt = resp.headers.get("X-Next-Page", "")
        if not isinstance(data, list):
            raise ValueError("unexpected Traefik API response")
        items.extend(data)
        if not nxt.isdigit() or int(nxt) <= page:
            return items
        page = int(nxt)


class Discovery:
    def __init__(self, cfg: Config, store):
        self.cfg, self.store = cfg, store

    def poll_once(self) -> bool:
        base = self.cfg.traefik_api_url
        try:
            routers = fetch_all(f"{base}/api/http/routers")
            middlewares = fetch_all(f"{base}/api/http/middlewares")
        except Exception as e:  # noqa: BLE001 - any failure is reported, never raised
            log.warning("Traefik discovery failed: %s", e)
            self.store.discovery_failed(str(e))
            return False
        parsed = parse_routers(routers, self.cfg.forwardauth_middleware)
        self.store.sync_services(parsed, [m for m in middlewares
                                          if m.get("type") == "forwardauth"])
        return True

    async def run(self) -> None:
        while True:
            await asyncio.to_thread(self.poll_once)
            await asyncio.sleep(self.cfg.traefik_poll_seconds)


def service_is_gateway_host(hosts: list[dict] | None, cfg: Config) -> bool:
    own = {cfg.auth_host, cfg.admin_host} - {""}
    return bool(hosts) and all(h["kind"] == "exact" and h["value"] in own for h in hosts)
