"""SQLite store. The gateway process is the only writer."""

from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE IF NOT EXISTS invites (
    id                INTEGER PRIMARY KEY,
    name              TEXT NOT NULL,
    token_hash        TEXT NOT NULL UNIQUE,
    user_handle       BLOB NOT NULL,
    scopes            TEXT NOT NULL,
    max_devices       INTEGER NOT NULL,
    used_count        INTEGER NOT NULL DEFAULT 0,
    link_expires_at   INTEGER NOT NULL,
    access_days       REAL,             -- NULL = indefinite
    access_expires_at INTEGER,          -- set on first approval
    revoked           INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
    credential_id BLOB PRIMARY KEY,
    public_key    BLOB NOT NULL,
    sign_count    INTEGER NOT NULL,
    invite_id     INTEGER NOT NULL REFERENCES invites(id),
    label         TEXT NOT NULL DEFAULT '',
    pairing_code  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'revoked')),
    aaguid        TEXT,
    backed_up     INTEGER,
    created_at    INTEGER NOT NULL,
    approved_at   INTEGER,
    last_used_at  INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
    id_hash       TEXT PRIMARY KEY,
    credential_id BLOB NOT NULL REFERENCES credentials(credential_id) ON DELETE CASCADE,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_cred ON sessions(credential_id);
-- In-flight WebAuthn ceremonies. Single use: deleted when consumed.
CREATE TABLE IF NOT EXISTS challenges (
    id_hash    TEXT PRIMARY KEY,
    purpose    TEXT NOT NULL,
    challenge  BLOB NOT NULL,
    invite_id  INTEGER,
    binding    TEXT,                 -- e.g. the session a step-up belongs to
    expires_at INTEGER NOT NULL
);
-- Host -> scope mapping and the public list. The DB is authoritative; the
-- optional config.toml seed is applied once, on first start.
CREATE TABLE IF NOT EXISTS scope_patterns (
    id         INTEGER PRIMARY KEY,
    scope      TEXT NOT NULL,
    pattern    TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('exact', 'wildcard', 'regex')),
    created_at INTEGER NOT NULL,
    UNIQUE (scope, pattern)
);
CREATE TABLE IF NOT EXISTS public_patterns (
    id         INTEGER PRIMARY KEY,
    pattern    TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('exact', 'wildcard', 'regex')),
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Routers discovered from the Traefik API. Never consulted by forwardAuth.
CREATE TABLE IF NOT EXISTS services (
    name        TEXT PRIMARY KEY,
    provider    TEXT NOT NULL,
    rule        TEXT NOT NULL,
    hosts       TEXT,                 -- JSON [{kind, value}], NULL = unparsed
    entrypoints TEXT NOT NULL,        -- JSON list
    middlewares TEXT NOT NULL,        -- JSON list
    status      TEXT NOT NULL,        -- Traefik's router status
    gated       INTEGER NOT NULL,     -- the gateway forwardAuth middleware is attached
    stale       INTEGER NOT NULL DEFAULT 0,   -- gone from Traefik since last_seen
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);
"""


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def now() -> int:
    return int(time.time())


@dataclass
class Identity:
    name: str
    label: str
    credential_id: bytes
    scopes: set[str]


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        self.policy_local_rev = 0

    def q(self, sql: str, *args) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def one(self, sql: str, *args) -> sqlite3.Row | None:
        rows = self.q(sql, *args)
        return rows[0] if rows else None

    # ---- invites -------------------------------------------------------

    def create_invite(self, name: str, scopes: str, max_devices: int,
                      link_days: float, access_days: float | None) -> tuple[int, str]:
        token = secrets.token_urlsafe(24)
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO invites (name, token_hash, user_handle, scopes, max_devices,"
                " link_expires_at, access_days, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (name, sha256(token), secrets.token_bytes(16), normalize_scopes(scopes),
                 max_devices, now() + int(link_days * 86400), access_days, now()))
        return cur.lastrowid, token

    def relink_invite(self, invite_id: int, link_days: float) -> str:
        token = secrets.token_urlsafe(24)
        self.q("UPDATE invites SET token_hash=?, link_expires_at=? WHERE id=?",
               sha256(token), now() + int(link_days * 86400), invite_id)
        return token

    def invite_for_token(self, token: str) -> sqlite3.Row | None:
        """An invite that can still enroll a device, or None."""
        inv = self.one("SELECT * FROM invites WHERE token_hash=?", sha256(token))
        if (inv is None or inv["revoked"] or inv["link_expires_at"] < now()
                or inv["used_count"] >= inv["max_devices"]):
            return None
        return inv

    def set_scopes(self, invite_id: int, scopes: str) -> None:
        self.q("UPDATE invites SET scopes=? WHERE id=?", normalize_scopes(scopes), invite_id)

    def set_access(self, invite_id: int, days: float | None) -> None:
        """Reset access to `days` from now, or indefinite."""
        expires = None if days is None else now() + int(days * 86400)
        self.q("UPDATE invites SET access_days=?, access_expires_at=? WHERE id=?",
               days, expires, invite_id)

    def revoke_invite(self, invite_id: int) -> None:
        with self.lock:
            self.db.execute("UPDATE invites SET revoked=1 WHERE id=?", (invite_id,))
            self.db.execute("UPDATE credentials SET status='revoked' WHERE invite_id=?", (invite_id,))
            self.db.execute("DELETE FROM sessions WHERE credential_id IN"
                            " (SELECT credential_id FROM credentials WHERE invite_id=?)", (invite_id,))

    # ---- credentials ---------------------------------------------------

    def add_credential(self, invite_id: int, credential_id: bytes, public_key: bytes,
                       sign_count: int, label: str, aaguid: str, backed_up: bool) -> str:
        code = f"{secrets.randbelow(10**6):06d}"
        code = f"{code[:3]} {code[3:]}"
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                inv = self.db.execute("SELECT used_count, max_devices FROM invites WHERE id=?",
                                      (invite_id,)).fetchone()
                if inv["used_count"] >= inv["max_devices"]:
                    raise ValueError("This invite has no device slots left.")
                self.db.execute(
                    "INSERT INTO credentials (credential_id, public_key, sign_count, invite_id,"
                    " label, pairing_code, status, aaguid, backed_up, created_at)"
                    " VALUES (?,?,?,?,?,?, 'pending', ?,?,?)",
                    (credential_id, public_key, sign_count, invite_id, label[:60], code,
                     aaguid, int(backed_up), now()))
                self.db.execute("UPDATE invites SET used_count=used_count+1 WHERE id=?", (invite_id,))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return code

    def credential(self, credential_id: bytes) -> sqlite3.Row | None:
        return self.one(
            "SELECT c.*, i.name, i.scopes, i.revoked AS invite_revoked, i.access_expires_at"
            " FROM credentials c JOIN invites i ON i.id=c.invite_id WHERE c.credential_id=?",
            credential_id)

    def approve(self, credential_id: bytes) -> None:
        with self.lock:
            self.db.execute("UPDATE credentials SET status='approved', approved_at=?"
                            " WHERE credential_id=? AND status='pending'", (now(), credential_id))
            # Access period starts at the invite's first approval.
            self.db.execute(
                "UPDATE invites SET access_expires_at = ? + CAST(access_days * 86400 AS INTEGER)"
                " WHERE id=(SELECT invite_id FROM credentials WHERE credential_id=?)"
                " AND access_days IS NOT NULL AND access_expires_at IS NULL",
                (now(), credential_id))

    def revoke(self, credential_id: bytes) -> None:
        with self.lock:
            self.db.execute("UPDATE credentials SET status='revoked' WHERE credential_id=?",
                            (credential_id,))
            self.db.execute("DELETE FROM sessions WHERE credential_id=?", (credential_id,))

    def delete_credential(self, credential_id: bytes) -> None:
        """Reject a pending credential and give its device slot back to the invite."""
        with self.lock:
            row = self.db.execute("SELECT invite_id FROM credentials WHERE credential_id=?",
                                  (credential_id,)).fetchone()
            if row is None:
                return
            self.db.execute("DELETE FROM credentials WHERE credential_id=?", (credential_id,))
            self.db.execute("UPDATE invites SET used_count=MAX(used_count-1, 0) WHERE id=?",
                            (row["invite_id"],))

    def record_login(self, credential_id: bytes, sign_count: int) -> None:
        self.q("UPDATE credentials SET sign_count=?, last_used_at=? WHERE credential_id=?",
               sign_count, now(), credential_id)

    # ---- sessions ------------------------------------------------------

    def create_session(self, credential_id: bytes, max_age: int) -> str:
        token = secrets.token_urlsafe(32)
        t = now()
        self.q("INSERT INTO sessions VALUES (?,?,?,?,?)",
               sha256(token), credential_id, t, t, t + max_age)
        return token

    def delete_session(self, token: str) -> None:
        self.q("DELETE FROM sessions WHERE id_hash=?", sha256(token))

    def identity(self, token: str, idle: int) -> Identity | None:
        """Validate a session token; re-checks credential and invite status every time."""
        row = self.one(
            "SELECT s.*, c.status, c.label, i.name, i.scopes, i.revoked, i.access_expires_at"
            " FROM sessions s JOIN credentials c ON c.credential_id=s.credential_id"
            " JOIN invites i ON i.id=c.invite_id WHERE s.id_hash=?", sha256(token))
        t = now()
        if row is None:
            return None
        if (row["expires_at"] <= t or row["last_seen_at"] + idle <= t
                or row["status"] != "approved" or row["revoked"]
                or (row["access_expires_at"] is not None and row["access_expires_at"] <= t)):
            self.q("DELETE FROM sessions WHERE id_hash=?", row["id_hash"])
            return None
        if t - row["last_seen_at"] > 60:
            self.q("UPDATE sessions SET last_seen_at=? WHERE id_hash=?", t, row["id_hash"])
        return Identity(row["name"], row["label"], row["credential_id"],
                        set(row["scopes"].split()))

    # ---- WebAuthn challenges ---------------------------------------------

    def put_challenge(self, purpose: str, challenge: bytes, ttl: int,
                      invite_id: int | None = None, binding: str | None = None) -> str:
        key = secrets.token_urlsafe(18)
        self.q("INSERT INTO challenges VALUES (?,?,?,?,?,?)",
               sha256(key), purpose, challenge, invite_id, binding, now() + ttl)
        return key

    def pop_challenge(self, key: str | None, purpose: str,
                      binding: str | None = None) -> tuple[bytes, int | None] | None:
        """Consume a challenge. It is deleted whether or not it matches."""
        if not key:
            return None
        rows = self.q("DELETE FROM challenges WHERE id_hash=? RETURNING *", sha256(key))
        if not rows:
            return None
        row = rows[0]
        if row["purpose"] != purpose or row["expires_at"] <= now() or row["binding"] != binding:
            return None
        return row["challenge"], row["invite_id"]

    # ---- host policy -----------------------------------------------------

    def data_version(self) -> int:
        """Changes whenever another connection (e.g. gatewayctl) commits."""
        with self.lock:
            return self.db.execute("PRAGMA data_version").fetchone()[0]

    def _policy_write(self, sql: str, args: tuple) -> int:
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                n = self.db.execute(sql, args).rowcount
                self.db.execute(
                    "INSERT INTO meta (key, value) VALUES ('policy_rev', '1') ON CONFLICT(key)"
                    " DO UPDATE SET value=CAST(CAST(value AS INTEGER) + 1 AS TEXT)")
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
            self.policy_local_rev += 1
        return n

    def scope_patterns(self) -> list[sqlite3.Row]:
        return self.q("SELECT * FROM scope_patterns ORDER BY scope, pattern")

    def public_patterns(self) -> list[sqlite3.Row]:
        return self.q("SELECT * FROM public_patterns ORDER BY pattern")

    def add_scope_pattern(self, scope: str, pattern: str, cfg) -> tuple[str, str]:
        from .policy import compile_pattern, protected_pattern_problem, validate_scope_name
        scope = validate_scope_name(scope)
        p = compile_pattern(pattern)
        problem = protected_pattern_problem(p, cfg)
        if problem:
            raise ValueError(problem)
        try:
            self._policy_write("INSERT INTO scope_patterns (scope, pattern, kind, created_at)"
                               " VALUES (?,?,?,?)", (scope, p.text, p.kind, now()))
        except sqlite3.IntegrityError:
            raise ValueError(f"{scope} already has {p.text}") from None
        return scope, p.text

    def remove_scope_pattern(self, scope: str, pattern: str | None = None) -> int:
        """Remove one pattern, or the whole scope when pattern is None."""
        if pattern is None:
            return self._policy_write("DELETE FROM scope_patterns WHERE scope=?", (scope,))
        return self._policy_write("DELETE FROM scope_patterns WHERE scope=? AND pattern=?",
                                  (scope, pattern))

    def add_public(self, pattern: str) -> str:
        from .policy import compile_pattern
        p = compile_pattern(pattern)
        try:
            self._policy_write("INSERT INTO public_patterns (pattern, kind, created_at)"
                               " VALUES (?,?,?)", (p.text, p.kind, now()))
        except sqlite3.IntegrityError:
            raise ValueError(f"{p.text} is already public") from None
        return p.text

    def remove_public(self, pattern: str) -> int:
        return self._policy_write("DELETE FROM public_patterns WHERE pattern=?", (pattern,))

    def load_policy(self, own_hosts: tuple[str, ...] = ()):
        from .policy import Policy, compile_pattern
        scopes: dict[str, list] = {}
        for r in self.scope_patterns():
            scopes.setdefault(r["scope"], []).append(compile_pattern(r["pattern"]))
        public = [compile_pattern(r["pattern"]) for r in self.public_patterns()]
        return Policy(scopes, public, tuple(h for h in own_hosts if h))

    def seed_policy(self, seed: dict, cfg) -> bool:
        """Apply the bootstrap seed if this DB has never been seeded. Returns True if applied.

        Accepts [hosts] "host" = "scope", [scopes] name = ["pattern", ...] and
        [public] hosts = [...]."""
        if self.get_meta("seeded"):
            return False
        from .policy import compile_pattern, protected_pattern_problem, validate_scope_name
        scoped = list((seed.get("hosts") or {}).items())
        for scope, patterns in (seed.get("scopes") or {}).items():
            scoped += [(pattern, scope) for pattern in
                       ([patterns] if isinstance(patterns, str) else patterns)]
        public = list((seed.get("public") or {}).get("hosts", []))
        problems = []
        for pattern, scope in scoped:  # validate everything before writing anything
            try:
                validate_scope_name(scope)
                problem = protected_pattern_problem(compile_pattern(pattern), cfg)
                if problem:
                    problems.append(problem)
            except ValueError as e:
                problems.append(str(e))
        for pattern in public:
            try:
                compile_pattern(pattern)
            except ValueError as e:
                problems.append(str(e))
        if problems:
            raise ValueError("seed file: " + "; ".join(problems))
        for pattern, scope in scoped:
            with contextlib.suppress(ValueError):  # duplicates in the seed
                self.add_scope_pattern(scope, pattern, cfg)
        for pattern in public:
            with contextlib.suppress(ValueError):
                self.add_public(pattern)
        self.set_meta("seeded", {"at": now(), "applied": bool(seed)})
        return True

    def policy_problems(self, cfg) -> list[str]:
        """Stored scope patterns that the current configuration cannot serve."""
        from .policy import compile_pattern, protected_pattern_problem
        out = []
        for r in self.scope_patterns():
            try:
                problem = protected_pattern_problem(compile_pattern(r["pattern"]), cfg)
            except ValueError as e:
                problem = str(e)
            if problem:
                out.append(f"scope {r['scope']}: {problem}")
        return out

    # ---- meta / discovery ------------------------------------------------

    def get_meta(self, key: str, default=None):
        row = self.one("SELECT value FROM meta WHERE key=?", key)
        return json.loads(row["value"]) if row else default

    def set_meta(self, key: str, value) -> None:
        self.q("INSERT INTO meta (key, value) VALUES (?, ?)"
               " ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, json.dumps(value))

    def sync_services(self, routers: list, forwardauth_middlewares: list[dict]) -> None:
        """Upsert every router seen in this poll; mark the rest stale, never delete."""
        t = now()
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for r in routers:
                    self.db.execute(
                        "INSERT INTO services (name, provider, rule, hosts, entrypoints, middlewares,"
                        " status, gated, stale, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,0,?,?)"
                        " ON CONFLICT(name) DO UPDATE SET provider=excluded.provider,"
                        " rule=excluded.rule, hosts=excluded.hosts, entrypoints=excluded.entrypoints,"
                        " middlewares=excluded.middlewares, status=excluded.status,"
                        " gated=excluded.gated, stale=0, last_seen=excluded.last_seen",
                        (r.name, r.provider, r.rule, None if r.hosts is None else json.dumps(r.hosts),
                         json.dumps(r.entrypoints), json.dumps(r.middlewares), r.status,
                         int(r.gated), t, t))
                self.db.execute("UPDATE services SET stale=1 WHERE last_seen < ?", (t,))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        status = self.get_meta("discovery", {})
        self.set_meta("discovery", {"ok": True, "error": None, "attempt_at": t, "ok_at": t,
                                    "routers": len(routers), "since_error": status.get("error")})
        self.set_meta("forwardauth_middlewares", forwardauth_middlewares)

    def discovery_failed(self, error: str) -> None:
        status = self.get_meta("discovery", {})
        self.set_meta("discovery", {**status, "ok": False, "error": error, "attempt_at": now()})

    def routers(self, include_stale: bool = False) -> list:
        from .discovery import Router
        rows = self.q("SELECT * FROM services" + ("" if include_stale else " WHERE stale=0")
                      + " ORDER BY name")
        return [Router(name=r["name"], provider=r["provider"], rule=r["rule"],
                       hosts=None if r["hosts"] is None else json.loads(r["hosts"]),
                       entrypoints=json.loads(r["entrypoints"]),
                       middlewares=json.loads(r["middlewares"]), status=r["status"],
                       gated=bool(r["gated"])) for r in rows]

    def purge_expired(self) -> None:
        t = now()
        self.q("DELETE FROM sessions WHERE expires_at <= ?", t)
        self.q("DELETE FROM challenges WHERE expires_at <= ?", t)


def normalize_scopes(scopes: str) -> str:
    return " ".join(sorted({s for s in scopes.replace(",", " ").split() if s}))
