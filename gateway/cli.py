"""gatewayctl: administer the gateway from a shell.

    docker compose exec gateway gatewayctl <command> ...

Talks to the database directly and opens no network listener (the `lint`
command makes one outbound request to the Traefik API when it is configured).
Every change is written to the audit log with actor "cli".

Lockout recovery: if no working passkey holds "*", run

    gatewayctl issue-invite --scope '*' --label recovery --preapprove

and open the printed link on a device: the new passkey is approved on
enrollment, without the pairing-code step.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

from .config import from_env, refuse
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
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("issue-invite", help="create an invite and print its enrollment link")
    s.add_argument("--scope", action="append", required=True, help="repeatable; '*' is all-access")
    s.add_argument("--label", required=True, help="who the invite is for")
    s.add_argument("--max-devices", type=int, default=1)
    s.add_argument("--expires", type=duration, default=duration("1d"),
                   help="how long the link stays usable (default 1d)")
    s.add_argument("--access", type=duration, default=None,
                   help="access period after first approval (default: indefinite)")
    s.add_argument("--preapprove", action="store_true",
                   help="approve passkeys on enrollment, skipping the pairing code (lockout recovery)")

    sub.add_parser("list-invites", help="list invites")
    s = sub.add_parser("show-invite", help="an invite with its passkeys and sessions")
    s.add_argument("id", type=int)
    s = sub.add_parser("revoke-invite", help="revoke an invite, its passkeys and sessions")
    s.add_argument("id", type=int)
    s = sub.add_parser("revoke-sessions", help="sign devices out")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--invite", type=int)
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

    sub.add_parser("lint", help="check Traefik routers against the gateway; exit 1 on findings")

    s = sub.add_parser("audit", help="show the audit log")
    s.add_argument("--since", type=duration, default=None, help="e.g. 24h")
    s.add_argument("--json", action="store_true")
    return p


def main(argv: list[str] | None = None, env: dict[str, str] | None = None) -> int:
    args = parser().parse_args(argv)
    cfg = from_env(os.environ if env is None else env)
    refuse(cfg.problems())
    store = Store(cfg.db_path)
    out = sys.stdout

    def audit(action: str, target: str | None = None, before=None, after=None) -> None:
        store.audit("cli", action, target, before, after, None, "gatewayctl")

    def fail(msg: str) -> int:
        print(f"gatewayctl: {msg}", file=sys.stderr)
        return 2

    try:
        if args.cmd == "issue-invite":
            scopes = normalize_scopes(" ".join(args.scope))
            if args.max_devices < 1:
                return fail("--max-devices must be at least 1")
            access_days = None if args.access is None else args.access / 86400
            invite_id, token = store.create_invite(args.label, scopes, args.max_devices,
                                                   args.expires / 86400, access_days, args.preapprove)
            audit("invite.create", f"invite {invite_id}", after={
                "name": args.label, "scopes": scopes, "max_devices": args.max_devices,
                "link_seconds": args.expires, "access_days": access_days,
                "preapproved": args.preapprove})
            print(f"{cfg.auth_origin}/enroll#{token}", file=out)
            print(f"invite {invite_id}: {args.label} [{scopes}], link valid {fmt(now() + args.expires)}"
                  + (", passkeys approved on enrollment" if args.preapprove else ""), file=sys.stderr)

        elif args.cmd == "list-invites":
            rows = [[i["id"], i["name"], i["scopes"], f"{i['used_count']}/{i['max_devices']}",
                     "revoked" if i["revoked"] else "active",
                     fmt(i["link_expires_at"]), "yes" if i["preapproved"] else ""]
                    for i in store.q("SELECT * FROM invites ORDER BY id")]
            print(table(rows, ["ID", "NAME", "SCOPES", "DEVICES", "STATE", "LINK UNTIL",
                               "PREAPPROVED"]), file=out)

        elif args.cmd == "show-invite":
            inv = store.invite(args.id)
            if inv is None:
                return fail(f"no invite {args.id}")
            print(f"invite {inv['id']}: {inv['name']}\n  scopes: {inv['scopes']}\n"
                  f"  state: {'revoked' if inv['revoked'] else 'active'}"
                  f"{' (pre-approved)' if inv['preapproved'] else ''}\n"
                  f"  devices: {inv['used_count']}/{inv['max_devices']}\n"
                  f"  link until: {fmt(inv['link_expires_at'])}\n"
                  f"  access: {'indefinite' if inv['access_days'] is None else fmt(inv['access_expires_at']) if inv['access_expires_at'] else str(inv['access_days']) + ' days after approval'}",
                  file=out)
            creds = store.q("SELECT * FROM credentials WHERE invite_id=? ORDER BY created_at", inv["id"])
            rows = [[c["credential_id"].hex()[:16], c["label"] or "-", c["status"],
                     fmt(c["created_at"]), fmt(c["last_used_at"]),
                     len(store.sessions_for(c["credential_id"]))] for c in creds]
            print("\n" + table(rows, ["CREDENTIAL", "DEVICE", "STATUS", "CREATED", "LAST LOGIN",
                                      "SESSIONS"]), file=out)

        elif args.cmd == "revoke-invite":
            inv = store.invite(args.id)
            if inv is None:
                return fail(f"no invite {args.id}")
            store.revoke_invite(inv["id"])
            audit("invite.revoke", f"invite {inv['id']} ({inv['name']})")
            print(f"revoked invite {inv['id']} ({inv['name']})", file=out)

        elif args.cmd == "revoke-sessions":
            if args.all:
                n = store.revoke_sessions(everything=True)
                audit("sessions.revoke", "all", after={"revoked": n})
            else:
                if store.invite(args.invite) is None:
                    return fail(f"no invite {args.invite}")
                n = store.revoke_sessions(invite_id=args.invite)
                audit("sessions.revoke", f"invite {args.invite}", after={"revoked": n})
            print(f"revoked {n} session(s)", file=out)

        elif args.cmd == "scopes":
            if args.op == "list":
                rows = [[r["scope"], r["pattern"], r["kind"]] for r in store.scope_patterns()]
                print(table(rows, ["SCOPE", "PATTERN", "KIND"]), file=out)
            elif args.op == "add":
                scope, text = store.add_scope_pattern(args.scope, args.pattern, cfg)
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
            return 1 if findings else 0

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
