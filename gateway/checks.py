"""Reachability and DNS checks. Advisory only: authorization never reads them.

- Reachability: the gateway asks for https://<own host>/.well-known/passkey-gateway/
  probe/<key> and checks the answer carries the secret it stored under that key.
  Only a gateway on this database can answer, so a pass proves DNS, TLS and
  Traefik's routing from this server at once, behind NAT, CDN proxies and tunnels.
- DNS, by plain lookups through the system resolver (no provider API): the own
  hosts resolve, a wildcard record under the zone exists, discovered routers in
  the zone resolve, CDN-proxied hosts have their ranges in TRUSTED_PROXIES, and
  CAA records let Let's Encrypt issue.

The gateway never creates or changes DNS records.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import secrets
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass

import dns.exception
import dns.resolver

from .config import Config, within
from .discovery import Finding
from .store import now

log = logging.getLogger("gateway.checks")

PROBE_PREFIX = "/.well-known/passkey-gateway/probe/"
PROBE_TTL = 120
DNS_TIMEOUT = 3.0
MAX_ROUTER_HOSTS = 50
RETRY_SECONDS = 60          # while something fails, look again soon (DNS being set up)
ACME_CA = "letsencrypt.org"  # the CA the bundled resolvers use

# Cloudflare's published proxy ranges. A host that resolves into them is proxied:
# client IPs then arrive in X-Forwarded-For from these addresses.
CLOUDFLARE = [ipaddress.ip_network(n) for n in """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32
2a06:98c0::/29 2c0f:f248::/32""".split()]


@dataclass
class Lookup:
    addresses: list[str]
    error: str | None = None


def resolve(host: str) -> Lookup:
    """A and AAAA records of `host`, or why there are none."""
    addresses, errors = [], []
    for rtype in ("A", "AAAA"):
        try:
            addresses += [r.to_text() for r in dns.resolver.resolve(host, rtype, lifetime=DNS_TIMEOUT)]
        except dns.resolver.NXDOMAIN:
            return Lookup([], "does not exist in DNS")
        except dns.resolver.NoAnswer:
            pass
        except (dns.exception.DNSException, OSError) as e:
            errors.append(f"{rtype} lookup failed: {e.__class__.__name__}")
    if addresses:
        return Lookup(addresses)
    return Lookup([], "; ".join(errors) or "has no A or AAAA record")


def caa_problem(domain: str, wildcard: bool) -> str | None:
    """Why CAA records would stop Let's Encrypt from issuing for `domain`, if they do.
    The nearest name with CAA records decides (RFC 8659 tree climbing)."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        try:
            answer = dns.resolver.resolve(name, "CAA", lifetime=DNS_TIMEOUT)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except (dns.exception.DNSException, OSError):
            return None  # cannot tell; issuance will say
        records = [(r.tag.decode().lower(), r.value.decode()) for r in answer]
        tag = "issuewild" if wildcard and any(t == "issuewild" for t, _ in records) else "issue"
        issuers = [v.split(";")[0].strip().lower() for t, v in records if t == tag]
        if ACME_CA in issuers:
            return None
        allowed = ", ".join(i for i in issuers if i) or "no certificate authority"
        return (f"CAA records on {name} allow {allowed} to issue{' wildcards' if tag == 'issuewild' else ''};"
                f" add {name}. CAA 0 {tag} \"{ACME_CA}\"")
    return None


def proxied_by_cdn(addresses: list[str]) -> bool:
    ips = [ipaddress.ip_address(a) for a in addresses]
    return bool(ips) and all(any(ip in n for n in CLOUDFLARE) for ip in ips)


def cdn_trusted(cfg: Config) -> bool:
    return all(any(n.subnet_of(t) for t in cfg.trusted_proxies if t.version == n.version)
               for n in CLOUDFLARE)


def probe(cfg: Config, store, host: str) -> str | None:
    """None if https://<host>/ reaches this gateway, else why not."""
    secret = secrets.token_hex(16)
    key = store.put_challenge("probe", secret.encode(), PROBE_TTL)
    url = f"{cfg.scheme}://{host}{PROBE_PREFIX}{key}"
    ctx = ssl.create_default_context(cafile=cfg.check_ca_file or None)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "passkey-gateway-check"})
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            body = resp.read(200).decode(errors="replace").strip()
    except urllib.error.HTTPError as e:
        return (f"answers HTTP {e.code}, but not from this gateway: another server has the name, "
                "or Traefik has no route for it (yet)")
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            return (f"certificate not trusted ({reason.verify_message}): Traefik may still be "
                    "getting it, or it comes from the Let's Encrypt staging CA")
        return (f"no answer over HTTPS ({reason}). Check that the name points at this server and "
                "port 443 is open. If it works from outside, this network may not let a machine "
                "reach its own public address (hairpin NAT), and this check cannot confirm it")
    except (OSError, ValueError) as e:
        return f"no answer over HTTPS ({e})"
    finally:
        with contextlib.suppress(Exception):
            store.pop_challenge(key, "probe")  # usually already consumed by the answer
    if body != secret:
        return "answers, but not from this gateway: another server has the name"
    return None


def run(cfg: Config, store, *, reach: bool = True) -> list[Finding]:
    """Every check. Findings with severity "ok" record what passed."""
    out: list[Finding] = []
    own = [h for h in (cfg.auth_host, cfg.admin_host) if h]
    lookups = {h: resolve(h) for h in own}
    for host, lk in lookups.items():
        if lk.error:
            out.append(Finding("error", "dns", host, f"{host} {lk.error}: create an A/AAAA or "
                               "CNAME record pointing at this server"))
        elif proxied_by_cdn(lk.addresses) and not cdn_trusted(cfg):
            out.append(Finding("warning", "cdn", host, f"{host} is proxied by Cloudflare: add "
                               "its ranges to TRUSTED_PROXIES and Traefik's forwardedHeaders."
                               "trustedIPs, or rate limits see Cloudflare instead of visitors"))

    wildcard = resolve(f"pkg-check-{secrets.token_hex(4)}.{cfg.cookie_domain}")
    if wildcard.addresses:
        out.append(Finding("ok", "dns-wildcard", f"*.{cfg.cookie_domain}",
                           "wildcard record exists: new services need no DNS record of their own"))
    else:
        out.append(Finding("info", "dns-wildcard", f"*.{cfg.cookie_domain}",
                           f"no wildcard record: each service under {cfg.cookie_domain} needs its "
                           "own DNS record"))

    if cfg.cert_resolver:
        problem = caa_problem(cfg.cert_domain if cfg.cert_wildcard else cfg.auth_host, cfg.cert_wildcard)
        if problem:
            out.append(Finding("error", "caa", cfg.cert_domain, problem))

    seen = set(own)
    policy = store.load_policy((cfg.auth_host, cfg.admin_host))
    for r in store.routers():
        if r.status == "disabled" or not r.gated:
            continue
        for h in r.hosts or []:
            host = h["value"]
            ours = within(host, cfg.cookie_domain) or bool(policy.scopes_for(host))
            if h["kind"] != "exact" or host in seen or not ours or len(seen) >= MAX_ROUTER_HOSTS:
                continue
            seen.add(host)
            lk = resolve(host)
            if lk.error:
                out.append(Finding("warning", "dns-missing", r.name,
                                   f"{host} {lk.error} (as seen from this server): "
                                   "visitors cannot reach this service unless their DNS differs"))

    if reach:
        for host in own:
            if lookups[host].error:
                continue
            why = probe(cfg, store, host)
            out.append(Finding("error", "unreachable", host, f"{cfg.scheme}://{host}/ {why}") if why
                       else Finding("ok", "reachable", host,
                                    f"{cfg.scheme}://{host}/ reaches this gateway"))
    return out


def save(store, findings: list[Finding]) -> None:
    store.set_meta("checks", {"at": now(), "findings": [asdict(f) for f in findings]})


def stored(store) -> tuple[int | None, list[Finding]]:
    data = store.get_meta("checks") or {}
    return data.get("at"), [Finding(**f) for f in data.get("findings", [])]


def problems(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.severity in ("error", "warning")]


class Checker:
    """Runs the checks in the background and logs whenever the outcome changes."""

    def __init__(self, cfg: Config, store):
        self.cfg, self.store = cfg, store
        self.last: set[tuple[str, str, str]] | None = None

    def once(self) -> list[Finding]:
        findings = run(self.cfg, self.store)
        save(self.store, findings)
        current = {(f.kind, f.router, f.message) for f in problems(findings)}
        if current != self.last:
            for f in findings:
                if f.kind == "reachable":
                    log.info("Check: %s", f.message)
            for f in problems(findings):
                log.warning("Check %s: %s", f.kind, f.message)
            self.last = current
        return findings

    async def run(self) -> None:
        await asyncio.sleep(5)  # let Traefik load the gateway's routes first
        while True:
            try:
                findings = await asyncio.to_thread(self.once)
            except Exception as e:  # noqa: BLE001 - checks must never take the gateway down
                log.warning("Checks failed to run: %s", e)
                findings = []
            failing = any(f.severity == "error" for f in findings)
            await asyncio.sleep(RETRY_SECONDS if failing else self.cfg.check_seconds)
