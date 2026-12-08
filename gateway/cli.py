"""gatewayctl: administer the gateway from a shell.

    docker compose exec gateway gatewayctl <command> ...

Talks to the database directly and opens no network listener (the `lint`
command makes one outbound request to the Traefik API when it is configured).
Every change is written to the audit log with actor "cli".

Lockout recovery: if no working passkey belongs to an admin account, run

    gatewayctl issue-invite --scope '*' --label recovery --admin --preapprove

and open the printed link on a device. --preapprove only matters when
GATEWAY_REQUIRE_APPROVAL is on: the new passkey then skips the pairing-code step.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

from . import __version__, checks, routes
from .config import SETTINGS_VARS, env_settings, from_env, load
from .discovery import Discovery, lint
from .store import Store, normalize_scopes, now

DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)([smhdw])$")
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}


def duration(text: str) -> int:
    """'90s', '15m', '2h', '7d', '1w' -> seconds."""
    m = DURATION_RE.match(text.strip().lower())
    if not m:
        raise argparse.ArgumentTypeError(f"{text!r} is not a duration like 15m, 2h, 7d or 1w")
    return int(float(m.group(1)) * UNITS[m.group(2)])


def fmt(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def table(rows: list[list], headers: list[str]) -> str:
    cells = [headers] + [[str(c) for c in r] for r in rows]
    widths = [max(len(r[i]) for r in cells) for i in range(len(headers))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in cells)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gatewayctl", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__.split("\n\n", 1)[1])
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("issue-invite",
                       help="a single-use enrollment link: for a new person, or another passkey "
                            "for an existing account")
    who = s.add_mutually_exclusive_group(required=True)
    who.add_argument("--label", help="create a new person with this name")
    who.add_argument("--account", type=int, help="invite one more passkey for this account")
    s.add_argument("--scope", action="append", help="new person only; repeatable; '*' is all-access")
    s.add_argument("--max-passkeys", type=int, default=None,
                   help="new person only: passkeys they may hold (default GATEWAY_DEFAULT_MAX_PASSKEYS)")
    s.add_argument("--expires", type=duration, default=duration("1d"),
                   help="how long the link stays usable (default 1d)")
    s.add_argument("--access", type=duration, default=None,
                   help="new person only: access period after first approval (default: indefinite)")
    s.add_argument("--admin", action="store_true",
                   help="new person only: may open the admin panel (scopes never grant it)")
    s.add_argument("--preapprove", action="store_true",
                   help="skip pairing approval even when GATEWAY_REQUIRE_APPROVAL is on (lockout recovery)")

    sub.add_parser("list-accounts", help="list people")
    s = sub.add_parser("show-account", help="a person with their passkeys, invites and sessions")
    s.add_argument("id", type=int)
    s = sub.add_parser("revoke-account", help="revoke a person, their passkeys, invites and sessions")
    s.add_argument("id", type=int)
    s = sub.add_parser("set-admin", help="grant or remove the admin flag")
    s.add_argument("id", type=int)
    s.add_argument("state", choices=["on", "off"])
    s = sub.add_parser("cancel-invite", help="cancel an unused invite link")
    s.add_argument("id", type=int)
    s = sub.add_parser("revoke-sessions", help="sign devices out")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--account", type=int)
    g.add_argument("--all", action="store_true")

    s = sub.add_parser("scopes", help="host patterns per scope")
    ss = s.add_subparsers(dest="op", required=True)
    ss.add_parser("list")
    a = ss.add_parser("add")
    a.add_argument("scope")
    a.add_argument("pattern")
    a = ss.add_parser("remove", help="one pattern, or the whole scope if PATTERN is omitted")
    a.add_argument("scope")
    a.add_argument("pattern", nargs="?")

    s = sub.add_parser("public", help="hosts that are not session-checked")
    ss = s.add_subparsers(dest="op", required=True)
    ss.add_parser("list")
    ss.add_parser("add").add_argument("pattern")
    ss.add_parser("remove").add_argument("pattern")

    s = sub.add_parser("routes", help="routes Traefik sends to a backend, as the admin panel "
                                      "adds them (needs GATEWAY_ROUTE_TARGETS)")
    ss = s.add_subparsers(dest="op", required=True)
    ss.add_parser("list")
    a = ss.add_parser("add")
    a.add_argument("host", help="e.g. app.h.example.com")
    a.add_argument("target", help="the backend, e.g. http://app:8080")
    a.add_argument("--insecure", action="store_true",
                   help="an https target with a self-signed certificate")
    ss.add_parser("remove").add_argument("host")

    sub.add_parser("lint", help="check Traefik routers against the gateway; exit 1 on findings "
                   "(PROTECT_MODE=router: on errors only)")

    sub.add_parser("check", help="reachability of the gateway's hosts over HTTPS, and DNS; "
                   "exit 1 on errors")

    s = sub.add_parser("settings", help="the identity settings and where each comes from; "
                       "--clear forgets the ones the setup wizard stored")
    s.add_argument("--clear", action="store_true",
                   help="the next start runs setup mode (unless the environment sets them)")

    s = sub.add_parser("audit", help="show the audit log")
    s.add_argument("--since", type=duration, default=None, help="e.g. 24h")
    s.add_argument("--json", action="store_true")
    return p


def main(argv: list[str] | None = None, env: dict[str, str] | None = None) -> int:
    args = parser().parse_args(argv)
    env = dict(os.environ if env is None else env)
    store = Store(from_env(env).db_path)
    cfg, problems = load(env, store.settings())
    out = sys.stdout

    def audit(action: str, target: str | None = None, before=None, after=None) -> None:
        store.audit("cli", action, target, before, after, None, "gatewayctl")

    def fail(msg: str) -> int:
        print(f"gatewayctl: {msg}", file=sys.stderr)
        return 2

    try:
        if args.cmd == "settings":
            locked, stored = env_settings(env), store.settings()
            if args.clear:
                if not stored:
                    return fail("no settings stored by setup")
                store.clear_settings()
                audit("settings.clear", None, before=stored)
                print("cleared; the next start runs setup mode unless the environment sets "
                      "the identity", file=out)
                return 0
            rows = [[k, locked.get(k) or stored.get(k) or "-",
                     "environment" if k in locked else "setup" if k in stored else "unset"]
                    for k in SETTINGS_VARS]
            print(table(rows, ["SETTING", "VALUE", "FROM"]), file=out)
            for p in problems:
                print(f"problem: {p}", file=out)
            return 0
        if problems:
            return fail("the gateway is not set up yet; finish setup in the wizard "
                        "(docker compose logs gateway shows its link)")
        if args.cmd == "issue-invite":
            if args.account is not None:
                if args.scope or args.max_passkeys or args.access or args.admin:
                    return fail("--scope, --max-passkeys, --access and --admin are for a new person "
                                "(--label); use set-admin for an existing account")
                acct = store.account(args.account)
                if acct is None:
                    return fail(f"no account {args.account}")
            else:
                if not args.scope:
                    return fail("a new person needs at least one --scope")
                scopes = normalize_scopes(" ".join(args.scope))
                cap = cfg.default_max_passkeys if args.max_passkeys is None else args.max_passkeys
                access_days = None if args.access is None else args.access / 86400
                account_id = store.create_account(args.label, scopes, cap, access_days, args.admin)
                audit("account.create", f"account {account_id} ({args.label})", after={
                    "name": args.label, "scopes": scopes, "max_passkeys": cap,
                    "access_days": access_days, "admin": args.admin})
                acct = store.account(account_id)
            invite_id, token = store.create_invite(acct["id"], args.expires, "cli", args.preapprove)
            audit("invite.create", f"invite {invite_id} for account {acct['id']}", after={
                "issued_by": "cli", "ttl_seconds": args.expires, "preapproved": args.preapprove})
            print(f"{cfg.auth_origin}/enroll#{token}", file=out)
            print(f"invite {invite_id} for account {acct['id']} ({acct['name']}) [{acct['scopes']}]"
                  f"{' admin' if acct['admin'] else ''},"
                  f" one passkey, valid until {fmt(now() + args.expires)}"
                  + (", pre-approved" if args.preapprove else ""), file=sys.stderr)

        elif args.cmd == "list-accounts":
            rows = []
            for a in store.q("SELECT * FROM accounts ORDER BY id"):
                active = sum(c["status"] != "revoked" for c in store.credentials_for(a["id"]))
                rows.append([a["id"], a["name"], a["scopes"], f"{active}/{a['max_passkeys']}",
                             len(store.open_invites(a["id"])), "yes" if a["admin"] else "",
                             "revoked" if a["revoked"] else "active"])
            print(table(rows, ["ID", "NAME", "SCOPES", "PASSKEYS", "OPEN INVITES", "ADMIN", "STATE"]),
                  file=out)

        elif args.cmd == "show-account":
            a = store.account(args.id)
            if a is None:
                return fail(f"no account {args.id}")
            used, cap = store.slots(a["id"])
            access = ("indefinite" if a["access_days"] is None else fmt(a["access_expires_at"])
                      if a["access_expires_at"] else f"{a['access_days']:g} days after approval")
            print(f"account {a['id']}: {a['name']}\n  scopes: {a['scopes']}\n"
                  f"  admin: {'yes' if a['admin'] else 'no'}\n"
                  f"  state: {'revoked' if a['revoked'] else 'active'}\n"
                  f"  passkey slots: {used}/{cap} (open invites count)\n  access: {access}", file=out)
            rows = [[c["credential_id"].hex()[:16], c["label"] or "-", c["status"],
                     fmt(c["created_at"]), fmt(c["last_used_at"]),
                     len(store.sessions_for(c["credential_id"]))] for c in store.credentials_for(a["id"])]
            print("\n" + table(rows, ["CREDENTIAL", "PASSKEY", "STATUS", "CREATED", "LAST LOGIN",
                                      "SESSIONS"]), file=out)
            invites = store.q("SELECT * FROM invites WHERE account_id=? ORDER BY id", a["id"])
            rows = [[i["id"], i["created_by"], fmt(i["created_at"]), fmt(i["expires_at"]),
                     "used " + fmt(i["used_at"]) if i["used_at"] else "cancelled" if i["cancelled"]
                     else "expired" if i["expires_at"] <= now() else "open"] for i in invites]
            print("\n" + table(rows, ["INVITE", "BY", "CREATED", "EXPIRES", "STATE"]), file=out)

        elif args.cmd == "revoke-account":
            a = store.account(args.id)
            if a is None:
                return fail(f"no account {args.id}")
            store.revoke_account(a["id"])
            audit("account.revoke", f"account {a['id']} ({a['name']})")
            print(f"revoked account {a['id']} ({a['name']})", file=out)

        elif args.cmd == "set-admin":
            a = store.account(args.id)
            if a is None:
                return fail(f"no account {args.id}")
            on = args.state == "on"
            store.set_admin(a["id"], on)
            audit("account.admin", f"account {a['id']} ({a['name']})", {"admin": bool(a["admin"])},
                  {"admin": on})
            print(f"account {a['id']} ({a['name']}): admin {args.state}", file=out)

        elif args.cmd == "cancel-invite":
            inv = store.invite(args.id)
            if inv is None or not store.cancel_invite(inv["id"]):
                return fail(f"invite {args.id} is not open")
            audit("invite.cancel", f"invite {inv['id']} for account {inv['account_id']}",
                  {"status": "open"}, {"status": "cancelled"})
            print(f"cancelled invite {inv['id']}", file=out)

        elif args.cmd == "revoke-sessions":
            if args.all:
                n = store.revoke_sessions(everything=True)
                audit("sessions.revoke", "all", after={"revoked": n})
            else:
                a = store.account(args.account)
                if a is None:
                    return fail(f"no account {args.account}")
                n = store.revoke_sessions(account_id=a["id"])
                audit("sessions.revoke", f"account {a['id']} ({a['name']})", after={"revoked": n})
            print(f"revoked {n} session(s)", file=out)

        elif args.cmd == "scopes":
            if args.op == "list":
                rows = [[r["scope"], r["pattern"], r["kind"]] for r in store.scope_patterns()]
                print(table(rows, ["SCOPE", "PATTERN", "KIND"]), file=out)
            elif args.op == "add":
                scope, text = store.add_scope_pattern(args.scope, args.pattern)
                audit("scope.add", scope, after={"scope": scope, "pattern": text})
                print(f"{scope}: added {text}", file=out)
            else:
                before = [r["pattern"] for r in store.scope_patterns() if r["scope"] == args.scope]
                n = store.remove_scope_pattern(args.scope, args.pattern)
                if not n:
                    return fail("nothing matched")
                audit("scope.remove", args.scope, before={
                    "scope": args.scope, "pattern": args.pattern or before})
                print(f"{args.scope}: removed {n} pattern(s)", file=out)

        elif args.cmd == "public":
            if args.op == "list":
                rows = [[r["pattern"], r["kind"]] for r in store.public_patterns()]
                print(table(rows, ["PATTERN", "KIND"]), file=out)
            elif args.op == "add":
                text = store.add_public(args.pattern)
                audit("public.add", text, after={"pattern": text})
                print(f"public: added {text}", file=out)
            else:
                if not store.remove_public(args.pattern):
                    return fail("nothing matched")
                audit("public.remove", args.pattern, before={"pattern": args.pattern})
                print(f"public: removed {args.pattern}", file=out)

        elif args.cmd == "routes":
            if args.op == "list":
                rows = [[r["host"], r["target"], "yes" if r["insecure"] else ""]
                        for r in store.routes()]
                print(table(rows, ["HOST", "TARGET", "INSECURE TLS"]), file=out)
                if not cfg.routes_enabled:
                    print("routes are off (GATEWAY_ROUTE_TARGETS is not set), "
                          "so Traefik has none of these", file=sys.stderr)
            elif args.op == "add":
                row = routes.add(cfg, store, args.host, args.target, args.insecure)
                audit("route.add", row["host"], after=routes.describe(row))
                print(f"route: {row['host']} -> {row['target']}", file=out)
            else:
                row = routes.remove(cfg, store, args.host)
                if row is None:
                    return fail("no such route")
                audit("route.remove", row["host"], before=routes.describe(row))
                print(f"route: removed {row['host']}", file=out)

        elif args.cmd == "lint":
            if cfg.traefik_api_url and not Discovery(cfg, store).poll_once():
                print("warning: Traefik API unreachable, linting the last discovered state",
                      file=sys.stderr)
            if store.get_meta("discovery", {}).get("ok_at") is None:
                return fail("no discovery data yet; set TRAEFIK_API_URL")
            findings = lint(store.routers(), store.load_policy((cfg.auth_host, cfg.admin_host)),
                            cfg, store.get_meta("forwardauth_middlewares"))
            for f in findings:
                print(f"{f.severity:7}  {f.kind:18}  {f.router}: {f.message}", file=out)
            if not findings:
                print("no findings", file=out)
            # Router mode warns about what it cannot judge (unparsed rules) without failing.
            failing = [f for f in findings if cfg.protect_mode != "router" or f.severity == "error"]
            return 1 if failing else 0

        elif args.cmd == "check":
            findings = checks.run(cfg, store)
            checks.save(store, findings)
            for f in findings:
                print(f"{f.severity:7}  {f.kind:12}  {f.message}", file=out)
            return 1 if any(f.severity == "error" for f in findings) else 0

        elif args.cmd == "audit":
            entries = store.audit_log(since=now() - args.since if args.since else None, limit=10_000)
            entries = list(reversed(entries))
            if args.json:
                for a in entries:
                    print(json.dumps({**dict(a), "before": json.loads(a["before"]) if a["before"] else None,
                                      "after": json.loads(a["after"]) if a["after"] else None}),
                          file=out)
            else:
                print(table([[fmt(a["at"]), a["actor"], a["action"], a["target"] or "",
                              (a["before"] or "") + (" -> " if a["before"] and a["after"] else "")
                              + (a["after"] or ""), a["ip"] or ""] for a in entries],
                            ["WHEN", "ACTOR", "ACTION", "TARGET", "CHANGE", "IP"]), file=out)
    except ValueError as e:
        return fail(str(e))
    finally:
        store.db.close()
    return 0


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
