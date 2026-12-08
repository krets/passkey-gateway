"""SQLite store. The gateway process is the only writer."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}

SCHEMA = """
-- A person: what they may reach and how many passkeys they may hold.
CREATE TABLE IF NOT EXISTS accounts (
    id                INTEGER PRIMARY KEY,
    name              TEXT NOT NULL,
    user_handle       BLOB NOT NULL,
    scopes            TEXT NOT NULL,
    max_passkeys      INTEGER NOT NULL,  -- active passkeys plus open invites
    admin             INTEGER NOT NULL DEFAULT 0,  -- may open the admin panel (scopes do not)
    access_days       REAL,              -- NULL = indefinite
    access_expires_at INTEGER,           -- set on first approval
    revoked           INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
);
-- A single-use enrollment link: redeeming it creates exactly one passkey.
CREATE TABLE IF NOT EXISTS invites (
    id          INTEGER PRIMARY KEY,
    account_id  INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  INTEGER NOT NULL,
    preapproved INTEGER NOT NULL DEFAULT 0,  -- skips pairing approval when it is required
    created_by  TEXT NOT NULL,               -- admin, cli or self
    used_at     INTEGER,
    cancelled   INTEGER NOT NULL DEFAULT 0,
    cancelled_at INTEGER,                    -- withdrawn by an admin or the person (not expired)
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS invites_account ON invites(account_id);
CREATE TABLE IF NOT EXISTS credentials (
    credential_id BLOB PRIMARY KEY,
    public_key    BLOB NOT NULL,
    sign_count    INTEGER NOT NULL,
    account_id    INTEGER NOT NULL REFERENCES accounts(id),
    invite_id     INTEGER REFERENCES invites(id) ON DELETE SET NULL,
    label         TEXT NOT NULL DEFAULT '',
    pairing_code  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'revoked')),
    aaguid        TEXT,
    backed_up     INTEGER,
    created_at    INTEGER NOT NULL,
    approved_at   INTEGER,
    last_used_at  INTEGER
);
CREATE INDEX IF NOT EXISTS credentials_account ON credentials(account_id);
CREATE TABLE IF NOT EXISTS sessions (
    id_hash       TEXT PRIMARY KEY,
    credential_id BLOB NOT NULL REFERENCES credentials(credential_id) ON DELETE CASCADE,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_cred ON sessions(credential_id);
-- Admin sessions. "web": the admin host over 443, entered with a fresh
-- user-verifying passkey assertion, bound to the parent session and credential
-- (and deleted with either). "lan": the break-glass password listener.
CREATE TABLE IF NOT EXISTS admin_sessions (
    id_hash       TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('web', 'lan')),
    parent_hash   TEXT REFERENCES sessions(id_hash) ON DELETE CASCADE,
    credential_id BLOB REFERENCES credentials(credential_id) ON DELETE CASCADE,
    csrf          TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    stepup_at     INTEGER NOT NULL,   -- last user-verifying assertion
    flash         TEXT                -- JSON message for the next page after a redirect
);
CREATE INDEX IF NOT EXISTS admin_sessions_parent ON admin_sessions(parent_hash);
-- Sessions on hosts outside the cookie domain, which the session cookie never
-- reaches. Each is handed off from a session on the auth host, works for one
-- host only, and dies with its parent (sign-out, revocation, expiry).
CREATE TABLE IF NOT EXISTS host_sessions (
    id_hash     TEXT PRIMARY KEY,
    parent_hash TEXT NOT NULL REFERENCES sessions(id_hash) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS host_sessions_parent ON host_sessions(parent_hash);
CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY,
    at         INTEGER NOT NULL,
    actor      TEXT NOT NULL,         -- account/credential, "lan" or "cli"
    action     TEXT NOT NULL,
    target     TEXT,
    before     TEXT,                  -- JSON
    after      TEXT,                  -- JSON
    ip         TEXT,
    user_agent TEXT,
    account_id INTEGER                -- the person the entry is about, if any (not a foreign key)
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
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
-- Routes from the admin panel, written for Traefik's file provider (routes.py).
CREATE TABLE IF NOT EXISTS routes (
    id         INTEGER PRIMARY KEY,
    host       TEXT NOT NULL UNIQUE,
    target     TEXT NOT NULL,         -- backend URL, checked against GATEWAY_ROUTE_TARGETS
    insecure   INTEGER NOT NULL DEFAULT 0,  -- https backend with a self-signed certificate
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
    service     TEXT NOT NULL DEFAULT '',     -- Traefik service, provider-qualified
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
    account_id: int = 0
    admin: bool = False


# Schema v1 kept the person on the invite (one multi-use link per person).
# v2 splits it into accounts and single-use invites; credentials move with it.
MIGRATE_V1 = """
BEGIN;
ALTER TABLE invites RENAME TO v1_invites;
ALTER TABLE credentials RENAME TO v1_credentials;
""" + "{schema}" + """
INSERT INTO accounts (id, name, user_handle, scopes, max_passkeys, access_days,
                      access_expires_at, revoked, created_at)
    SELECT id, name, user_handle, scopes, max_devices, access_days, access_expires_at,
           revoked, created_at FROM v1_invites;
INSERT INTO invites (account_id, token_hash, expires_at, preapproved, created_by, created_at)
    SELECT id, token_hash, link_expires_at, preapproved, 'admin', created_at FROM v1_invites
    WHERE revoked = 0 AND used_count < max_devices AND link_expires_at > {now};
INSERT INTO credentials (credential_id, public_key, sign_count, account_id, label, pairing_code,
                         status, aaguid, backed_up, created_at, approved_at, last_used_at)
    SELECT credential_id, public_key, sign_count, invite_id, label, pairing_code, status, aaguid,
           backed_up, created_at, approved_at, last_used_at FROM v1_credentials;
-- v1 made every "*" holder an admin; keep that so nobody is locked out.
UPDATE accounts SET admin = 1 WHERE ' ' || scopes || ' ' LIKE '% * %';
DROP TABLE v1_credentials;
DROP TABLE v1_invites;
DELETE FROM challenges;
COMMIT;
"""


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self._migrate()
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self._upgrade()
        self.lock = threading.Lock()
        self.policy_local_rev = 0

    def _migrate(self) -> None:
        """Bring a v1 database (person = invite) to v2 (accounts + single-use invites)."""
        acols = {r[1] for r in self.db.execute("PRAGMA table_info(accounts)")}
        if acols and "admin" not in acols:
            # Admin used to be implied by "*"; it is an explicit flag now.
            self.db.execute("ALTER TABLE accounts ADD COLUMN admin INTEGER NOT NULL DEFAULT 0")
            self.db.execute("UPDATE accounts SET admin = 1 WHERE ' ' || scopes || ' ' LIKE '% * %'")
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(invites)")}
        if "name" not in cols:
            return
        if "preapproved" not in cols:
            self.db.execute("ALTER TABLE invites ADD COLUMN preapproved INTEGER NOT NULL DEFAULT 0")
        # Foreign keys off and legacy renames on, so sessions keep pointing at
        # "credentials" (the new table) rather than following the rename.
        self.db.execute("PRAGMA foreign_keys=OFF")
        self.db.execute("PRAGMA legacy_alter_table=ON")
        try:
            self.db.executescript(MIGRATE_V1.replace("{schema}", SCHEMA).replace("{now}", str(now())))
        finally:
            self.db.execute("PRAGMA legacy_alter_table=OFF")
        bad = self.db.execute("PRAGMA foreign_key_check").fetchall()
        if bad:
            raise SystemExit(f"Database migration left dangling references: {bad[:5]}")

    def _upgrade(self) -> None:
        """Columns added since v2, and one-off data fixes. Idempotent."""
        def cols(table: str) -> set[str]:
            return {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}

        if "cancelled_at" not in cols("invites"):
            self.db.execute("ALTER TABLE invites ADD COLUMN cancelled_at INTEGER")
            self.db.execute("UPDATE invites SET cancelled_at=created_at WHERE cancelled=1")
        if "service" not in cols("services"):
            self.db.execute("ALTER TABLE services ADD COLUMN service TEXT NOT NULL DEFAULT ''")
        if "flash" not in cols("admin_sessions"):
            self.db.execute("ALTER TABLE admin_sessions ADD COLUMN flash TEXT")
        if "account_id" not in cols("audit"):
            self.db.execute("ALTER TABLE audit ADD COLUMN account_id INTEGER")
            self._backfill_audit_accounts()
        self.db.execute("CREATE INDEX IF NOT EXISTS audit_account ON audit(account_id)")
        # "*" covers every other scope; older writes could store "* grafana".
        self.db.execute("UPDATE accounts SET scopes='*' WHERE scopes != '*'"
                        " AND ' ' || scopes || ' ' LIKE '% * %'")

    def _backfill_audit_accounts(self) -> None:
        """Tie existing audit entries to a person, from their target or actor text."""
        names = {r[0]: r[1] for r in self.db.execute("SELECT name, id FROM accounts")}
        for row_id, target, actor in self.db.execute("SELECT id, target, actor FROM audit").fetchall():
            m = (re.search(r"\baccount (\d+)\b", target or "")
                 or re.search(r"\(account (\d+)\)$", actor or ""))
            account = int(m.group(1)) if m else None
            if account is None and (m := re.match(r"credential .* of (.+)$", target or "")):
                account = names.get(m.group(1))
            if account is not None:
                self.db.execute("UPDATE audit SET account_id=? WHERE id=?", (account, row_id))

    def q(self, sql: str, *args) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def one(self, sql: str, *args) -> sqlite3.Row | None:
        rows = self.q(sql, *args)
        return rows[0] if rows else None

    # ---- accounts ------------------------------------------------------

    def create_account(self, name: str, scopes: str, max_passkeys: int,
                       access_days: float | None, admin: bool = False) -> int:
        name, scopes = name.strip(), normalize_scopes(scopes)
        if not name or not scopes:
            raise ValueError("Name and scopes are required.")
        if max_passkeys < 1:
            raise ValueError("The passkey limit must be at least 1.")
        with self.lock:
            taken = {r[0].casefold() for r in self.db.execute("SELECT name FROM accounts")}
            if name.casefold() in taken:
                raise ValueError(f"There is already a person called {name}; pick a distinct name.")
            cur = self.db.execute(
                "INSERT INTO accounts (name, user_handle, scopes, max_passkeys, access_days, admin,"
                " created_at) VALUES (?,?,?,?,?,?,?)",
                (name, secrets.token_bytes(16), scopes, max_passkeys, access_days, int(admin), now()))
        return cur.lastrowid

    def account(self, account_id: int) -> sqlite3.Row | None:
        return self.one("SELECT * FROM accounts WHERE id=?", account_id)

    def set_scopes(self, account_id: int, scopes: str) -> None:
        self.q("UPDATE accounts SET scopes=? WHERE id=?", normalize_scopes(scopes), account_id)

    def set_admin(self, account_id: int, admin: bool) -> None:
        self.q("UPDATE accounts SET admin=? WHERE id=?", int(admin), account_id)
        if not admin:
            # Their open admin panels close at once.
            self.q("DELETE FROM admin_sessions WHERE kind='web' AND credential_id IN"
                   " (SELECT credential_id FROM credentials WHERE account_id=?)", account_id)

    def set_max_passkeys(self, account_id: int, n: int) -> None:
        if n < 1:
            raise ValueError("The passkey limit must be at least 1.")
        self.q("UPDATE accounts SET max_passkeys=? WHERE id=?", n, account_id)

    def approved_ever(self, account_id: int) -> bool:
        """Whether any passkey of this account has been approved (its access period started)."""
        return bool(self.one("SELECT 1 FROM accounts a WHERE id=? AND (access_expires_at IS NOT NULL"
                             " OR EXISTS (SELECT 1 FROM credentials WHERE account_id=a.id"
                             " AND approved_at IS NOT NULL))", account_id))

    ACCESS_MODES = ("after_approval", "from_now", "none")

    def set_access(self, account_id: int, mode: str, days: float | None = None) -> None:
        """after_approval: `days` from the first approval, which must still be ahead.
        from_now: `days` from now. none: no expiry."""
        if mode not in self.ACCESS_MODES:
            raise ValueError("Choose when access ends.")
        if mode == "none":
            days = None
        elif days is None:
            raise ValueError("Enter a number of days.")
        if mode == "after_approval" and self.approved_ever(account_id):
            raise ValueError("Already approved, so access can no longer start at the first "
                             "approval. Choose From now instead.")
        expires = now() + int(days * 86400) if mode == "from_now" else None
        self.q("UPDATE accounts SET access_days=?, access_expires_at=? WHERE id=?",
               days, expires, account_id)

    def revoke_account(self, account_id: int) -> None:
        with self.lock:
            self.db.execute("UPDATE accounts SET revoked=1 WHERE id=?", (account_id,))
            self.db.execute("UPDATE invites SET cancelled=1, cancelled_at=? WHERE account_id=?"
                            " AND used_at IS NULL AND cancelled=0", (now(), account_id))
            self.db.execute("UPDATE credentials SET status='revoked' WHERE account_id=?", (account_id,))
            self.db.execute("DELETE FROM sessions WHERE credential_id IN"
                            " (SELECT credential_id FROM credentials WHERE account_id=?)", (account_id,))
            self.db.execute("DELETE FROM admin_sessions WHERE credential_id IN"
                            " (SELECT credential_id FROM credentials WHERE account_id=?)", (account_id,))

    def delete_account(self, account_id: int) -> int:
        """Remove a person, their invites and passkey records. Returns passkeys deleted.
        The caller decides who may be deleted (inactive people only, in the admin UI)."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if self.db.execute("SELECT 1 FROM accounts WHERE id=?", (account_id,)).fetchone() is None:
                    raise ValueError("No such person.")
                # Sessions and admin sessions go with their credentials (ON DELETE CASCADE).
                n = self.db.execute("DELETE FROM credentials WHERE account_id=?", (account_id,)).rowcount
                self.db.execute("DELETE FROM challenges WHERE invite_id IN"
                                " (SELECT id FROM invites WHERE account_id=?)", (account_id,))
                self.db.execute("DELETE FROM invites WHERE account_id=?", (account_id,))
                self.db.execute("DELETE FROM accounts WHERE id=?", (account_id,))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return n

    def _slots_used(self, account_id: int) -> int:
        """Active passkeys plus open invites. Call with the lock held."""
        return self.db.execute(
            "SELECT (SELECT COUNT(*) FROM credentials WHERE account_id=:a AND status != 'revoked')"
            " + (SELECT COUNT(*) FROM invites WHERE account_id=:a AND used_at IS NULL"
            "    AND cancelled=0 AND expires_at > :t)", {"a": account_id, "t": now()}).fetchone()[0]

    def slots(self, account_id: int) -> tuple[int, int]:
        """(passkeys and open invites counted against the limit, the limit)."""
        with self.lock:
            used = self._slots_used(account_id)
        acct = self.account(account_id)
        return used, acct["max_passkeys"] if acct else 0

    # ---- invites ---------------------------------------------------------

    def create_invite(self, account_id: int, ttl: int, created_by: str,
                      preapproved: bool = False) -> tuple[int, str]:
        """A single-use link for one more passkey on `account_id`. Refused at the limit."""
        token = secrets.token_urlsafe(24)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                acct = self.db.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
                if acct is None:
                    raise ValueError("No such account.")
                if acct["revoked"]:
                    raise ValueError(f"{acct['name']} is revoked.")
                if self._slots_used(account_id) >= acct["max_passkeys"]:
                    raise ValueError(f"{acct['name']} is at the limit of {acct['max_passkeys']} "
                                     "passkey(s), counting open invites. Revoke a passkey, cancel "
                                     "an invite or raise the limit first.")
                cur = self.db.execute(
                    "INSERT INTO invites (account_id, token_hash, expires_at, preapproved, created_by,"
                    " created_at) VALUES (?,?,?,?,?,?)",
                    (account_id, sha256(token), now() + ttl, int(preapproved), created_by, now()))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return cur.lastrowid, token

    INVITE_JOIN = ("SELECT i.*, a.name, a.user_handle, a.scopes, a.revoked AS account_revoked"
                   " FROM invites i JOIN accounts a ON a.id=i.account_id")

    def invite(self, invite_id: int) -> sqlite3.Row | None:
        return self.one(self.INVITE_JOIN + " WHERE i.id=?", invite_id)

    def invite_for_token(self, token: str) -> sqlite3.Row | None:
        """An invite that can still enroll a passkey, or None."""
        inv = self.one(self.INVITE_JOIN + " WHERE i.token_hash=?", sha256(token))
        return inv if inv is not None and invite_open(inv) else None

    def open_invites(self, account_id: int) -> list[sqlite3.Row]:
        return self.q("SELECT * FROM invites WHERE account_id=? AND used_at IS NULL AND cancelled=0"
                      " AND expires_at > ? ORDER BY created_at", account_id, now())

    def cancel_invite(self, invite_id: int) -> bool:
        return bool(self.q("UPDATE invites SET cancelled=1, cancelled_at=? WHERE id=?"
                           " AND used_at IS NULL AND cancelled=0 RETURNING id", now(), invite_id))

    # ---- credentials ---------------------------------------------------

    def add_credential(self, invite_id: int, credential_id: bytes, public_key: bytes,
                       sign_count: int, label: str, aaguid: str, backed_up: bool) -> str:
        """Redeem `invite_id` for this passkey (pending). Returns its pairing code."""
        code = f"{secrets.randbelow(10**6):06d}"
        code = f"{code[:3]} {code[3:]}"
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                inv = self.db.execute(self.INVITE_JOIN + " WHERE i.id=?", (invite_id,)).fetchone()
                if inv is None or not invite_open(inv):
                    raise ValueError("This invite link is invalid, expired or already used.")
                active = self.db.execute("SELECT COUNT(*) FROM credentials WHERE account_id=?"
                                         " AND status != 'revoked'", (inv["account_id"],)).fetchone()[0]
                cap = self.db.execute("SELECT max_passkeys FROM accounts WHERE id=?",
                                      (inv["account_id"],)).fetchone()[0]
                if active >= cap:
                    raise ValueError("This account already holds as many passkeys as it may.")
                self.db.execute(
                    "INSERT INTO credentials (credential_id, public_key, sign_count, account_id,"
                    " invite_id, label, pairing_code, status, aaguid, backed_up, created_at)"
                    " VALUES (?,?,?,?,?,?,?, 'pending', ?,?,?)",
                    (credential_id, public_key, sign_count, inv["account_id"], invite_id, label[:60],
                     code, aaguid, int(backed_up), now()))
                self.db.execute("UPDATE invites SET used_at=? WHERE id=?", (now(), invite_id))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return code

    def credential(self, credential_id: bytes) -> sqlite3.Row | None:
        return self.one(
            "SELECT c.*, a.name, a.scopes, a.admin, a.revoked AS account_revoked, a.access_expires_at"
            " FROM credentials c JOIN accounts a ON a.id=c.account_id WHERE c.credential_id=?",
            credential_id)

    def credentials_for(self, account_id: int) -> list[sqlite3.Row]:
        return self.q("SELECT * FROM credentials WHERE account_id=? ORDER BY created_at", account_id)

    def approve(self, credential_id: bytes) -> None:
        with self.lock:
            self.db.execute("UPDATE credentials SET status='approved', approved_at=?"
                            " WHERE credential_id=? AND status='pending'", (now(), credential_id))
            # Access period starts at the account's first approval.
            self.db.execute(
                "UPDATE accounts SET access_expires_at = ? + CAST(access_days * 86400 AS INTEGER)"
                " WHERE id=(SELECT account_id FROM credentials WHERE credential_id=?)"
                " AND access_days IS NOT NULL AND access_expires_at IS NULL",
                (now(), credential_id))

    def revoke(self, credential_id: bytes) -> None:
        with self.lock:
            self.db.execute("UPDATE credentials SET status='revoked' WHERE credential_id=?",
                            (credential_id,))
            self.db.execute("DELETE FROM sessions WHERE credential_id=?", (credential_id,))
            self.db.execute("DELETE FROM admin_sessions WHERE credential_id=?", (credential_id,))

    def delete_credential(self, credential_id: bytes) -> None:
        """Reject a pending passkey; its slot frees up with it."""
        self.q("DELETE FROM credentials WHERE credential_id=?", credential_id)

    def delete_revoked_credential(self, credential_id: bytes) -> None:
        """Remove a revoked passkey's record."""
        with self.lock:
            row = self.db.execute("SELECT status FROM credentials WHERE credential_id=?",
                                  (credential_id,)).fetchone()
            if row is None or row["status"] != "revoked":
                raise ValueError("Only revoked passkeys can be deleted.")
            self.db.execute("DELETE FROM credentials WHERE credential_id=?", (credential_id,))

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

    def revoke_sessions(self, *, account_id: int | None = None, credential_id: bytes | None = None,
                        everything: bool = False) -> int:
        """Delete sessions (and, by cascade, admin sessions bound to them)."""
        if everything:
            n = self.q("DELETE FROM sessions RETURNING id_hash")
        elif credential_id is not None:
            n = self.q("DELETE FROM sessions WHERE credential_id=? RETURNING id_hash", credential_id)
        elif account_id is not None:
            n = self.q("DELETE FROM sessions WHERE credential_id IN (SELECT credential_id FROM"
                       " credentials WHERE account_id=?) RETURNING id_hash", account_id)
        else:
            raise ValueError("say which sessions to revoke")
        return len(n)

    def sessions_for(self, credential_id: bytes) -> list[sqlite3.Row]:
        return self.q("SELECT created_at, last_seen_at, expires_at FROM sessions"
                      " WHERE credential_id=? AND expires_at > ? ORDER BY last_seen_at DESC",
                      credential_id, now())

    # ---- host sessions (hosts outside the cookie domain) -------------------

    def create_host_session(self, parent_hash: str, host: str) -> tuple[str, int] | None:
        """A session for one host, bound to a live parent session and ending with it.
        Returns (token, lifetime in seconds), or None if the parent is gone."""
        parent = self.one("SELECT expires_at FROM sessions WHERE id_hash=?", parent_hash)
        t = now()
        if parent is None or parent["expires_at"] <= t:
            return None
        token = secrets.token_urlsafe(32)
        self.q("INSERT INTO host_sessions VALUES (?,?,?,?,?)",
               sha256(token), parent_hash, host, t, parent["expires_at"])
        return token, parent["expires_at"] - t

    def host_identity(self, token: str, host: str, idle: int) -> Identity | None:
        """The identity behind a host session, which is valid only on its own host
        and only while its parent session is (that check also slides its idle timer)."""
        found = self.host_session(token, host, idle)
        return found[0] if found else None

    def host_session(self, token: str, host: str, idle: int) -> tuple[Identity, str] | None:
        """host_identity(), plus the hash of the parent session."""
        row = self.one("SELECT * FROM host_sessions WHERE id_hash=?", sha256(token))
        if row is None or not hmac.compare_digest(row["host"], host):
            return None
        if row["expires_at"] <= now():
            self.q("DELETE FROM host_sessions WHERE id_hash=?", row["id_hash"])
            return None
        ident = self.session_identity(row["parent_hash"], idle)
        return (ident, row["parent_hash"]) if ident else None

    # ---- admin sessions --------------------------------------------------

    def create_admin_session(self, kind: str, max_age: int, parent_hash: str | None = None,
                             credential_id: bytes | None = None) -> tuple[str, str]:
        """Returns (cookie token, CSRF token). `parent_hash` is the hash of the normal
        session behind a web admin session."""
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        t = now()
        self.q("INSERT INTO admin_sessions (id_hash, kind, parent_hash, credential_id, csrf,"
               " created_at, last_seen_at, expires_at, stepup_at) VALUES (?,?,?,?,?,?,?,?,?)",
               sha256(token), kind, parent_hash,
               credential_id, csrf, t, t, t + max_age, t)
        return token, csrf

    def admin_session(self, token: str | None, kind: str, idle: int,
                      parent_hash: str | None = None,
                      credential_id: bytes | None = None) -> sqlite3.Row | None:
        """A live admin session of `kind`; web sessions must match their parent
        session and credential. Touches last_seen_at (sliding idle timeout)."""
        if not token:
            return None
        row = self.one("SELECT * FROM admin_sessions WHERE id_hash=?", sha256(token))
        if row is None:
            return None
        t = now()
        dead = (row["kind"] != kind or row["expires_at"] <= t or row["last_seen_at"] + idle <= t)
        if kind == "web":
            dead = dead or (parent_hash is None or row["parent_hash"] != parent_hash
                            or row["credential_id"] != credential_id)
        if dead:
            if row["kind"] == kind:
                self.q("DELETE FROM admin_sessions WHERE id_hash=?", row["id_hash"])
            return None
        self.q("UPDATE admin_sessions SET last_seen_at=? WHERE id_hash=?", t, row["id_hash"])
        return row

    def admin_stepped_up(self, token: str) -> None:
        self.q("UPDATE admin_sessions SET stepup_at=? WHERE id_hash=?", now(), sha256(token))

    def set_flash(self, token: str, value: dict) -> None:
        self.q("UPDATE admin_sessions SET flash=? WHERE id_hash=?", json.dumps(value), sha256(token))

    def pop_flash(self, token: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT flash FROM admin_sessions WHERE id_hash=?",
                                  (sha256(token),)).fetchone()
            if row is None or row["flash"] is None:
                return None
            self.db.execute("UPDATE admin_sessions SET flash=NULL WHERE id_hash=?", (sha256(token),))
        return json.loads(row["flash"])

    def delete_admin_session(self, token: str) -> None:
        self.q("DELETE FROM admin_sessions WHERE id_hash=?", sha256(token))

    # ---- audit -----------------------------------------------------------

    def audit(self, actor: str, action: str, target: str | None = None, before=None, after=None,
              ip: str | None = None, user_agent: str | None = None, *,
              account_id: int | None = None) -> None:
        """Record an action. `account_id` is the person it concerns, for their activity list."""
        enc = lambda v: None if v is None else json.dumps(v, sort_keys=True, default=str)  # noqa: E731
        if account_id is None and (m := re.search(r"\baccount (\d+)\b", target or "")):
            account_id = int(m.group(1))
        self.q("INSERT INTO audit (at, actor, action, target, before, after, ip, user_agent, account_id)"
               " VALUES (?,?,?,?,?,?,?,?,?)", now(), actor, action, target, enc(before), enc(after),
               ip, (user_agent or "")[:300] or None, account_id)

    def audit_log(self, *, since: int | None = None, actor: str = "", action: str = "",
                  person: int | None = None, limit: int = 500) -> list[sqlite3.Row]:
        sql, args = "SELECT * FROM audit WHERE 1=1", []
        if person is not None:
            sql += " AND account_id = ?"
            args.append(person)
        if since:
            sql += " AND at >= ?"
            args.append(since)
        if actor:
            sql += " AND actor LIKE ?"
            args.append(f"%{actor}%")
        if action:
            sql += " AND action LIKE ?"
            args.append(f"%{action}%")
        return self.q(sql + " ORDER BY id DESC LIMIT ?", *args, limit)

    def identity(self, token: str, idle: int) -> Identity | None:
        """Validate a session token; re-checks credential and account status every time."""
        return self.session_identity(sha256(token), idle)

    def session_identity(self, id_hash: str, idle: int) -> Identity | None:
        """identity() for a session known by its hash (the parent of a host session)."""
        row = self.one(
            "SELECT s.*, c.status, c.label, c.account_id, a.name, a.scopes, a.admin, a.revoked,"
            " a.access_expires_at"
            " FROM sessions s JOIN credentials c ON c.credential_id=s.credential_id"
            " JOIN accounts a ON a.id=c.account_id WHERE s.id_hash=?", id_hash)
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
                        set(row["scopes"].split()), row["account_id"], bool(row["admin"]))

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

    def add_scope_pattern(self, scope: str, pattern: str) -> tuple[str, str]:
        from .policy import compile_pattern, validate_scope_name
        scope = validate_scope_name(scope)
        p = compile_pattern(pattern)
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
        p = compile_pattern(pattern, allow_path=True)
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
        public = [compile_pattern(r["pattern"], allow_path=True) for r in self.public_patterns()]
        return Policy(scopes, public, tuple(h for h in own_hosts if h))

    def seed_policy(self, seed: dict) -> bool:
        """Apply the bootstrap seed if this DB has never been seeded. Returns True if applied.

        Accepts [hosts] "host" = "scope", [scopes] name = ["pattern", ...] and
        [public] hosts = [...]."""
        if self.get_meta("seeded"):
            return False
        from .policy import compile_pattern, validate_scope_name
        scoped = list((seed.get("hosts") or {}).items())
        for scope, patterns in (seed.get("scopes") or {}).items():
            scoped += [(pattern, scope) for pattern in
                       ([patterns] if isinstance(patterns, str) else patterns)]
        public = list((seed.get("public") or {}).get("hosts", []))
        problems = []
        for pattern, scope in scoped:  # validate everything before writing anything
            try:
                validate_scope_name(scope)
                compile_pattern(pattern)
            except ValueError as e:
                problems.append(str(e))
        for pattern in public:
            try:
                compile_pattern(pattern, allow_path=True)
            except ValueError as e:
                problems.append(str(e))
        if problems:
            raise ValueError("seed file: " + "; ".join(problems))
        for pattern, scope in scoped:
            with contextlib.suppress(ValueError):  # duplicates in the seed
                self.add_scope_pattern(scope, pattern)
        for pattern in public:
            with contextlib.suppress(ValueError):
                self.add_public(pattern)
        self.set_meta("seeded", {"at": now(), "applied": bool(seed)})
        return True

    # ---- meta / discovery ------------------------------------------------

    # ---- routes ----------------------------------------------------------

    def routes(self) -> list[sqlite3.Row]:
        return self.q("SELECT * FROM routes ORDER BY host")

    def add_route(self, host: str, target: str, insecure: bool) -> sqlite3.Row:
        try:
            self.q("INSERT INTO routes (host, target, insecure, created_at) VALUES (?,?,?,?)",
                   host, target, int(insecure), now())
        except sqlite3.IntegrityError:
            raise ValueError(f"{host} already has a route") from None
        return self.one("SELECT * FROM routes WHERE host=?", host)

    def remove_route(self, host: str) -> sqlite3.Row | None:
        row = self.one("SELECT * FROM routes WHERE host=?", host)
        if row is not None:
            self.q("DELETE FROM routes WHERE id=?", row["id"])
        return row

    def get_meta(self, key: str, default=None):
        row = self.one("SELECT value FROM meta WHERE key=?", key)
        return json.loads(row["value"]) if row else default

    def set_meta(self, key: str, value) -> None:
        self.q("INSERT INTO meta (key, value) VALUES (?, ?)"
               " ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, json.dumps(value))

    # ---- settings (setup wizard) -----------------------------------------

    def settings(self) -> dict[str, str]:
        """Identity settings stored by the setup wizard (env var name -> value)."""
        return self.get_meta("settings", {})

    def save_settings(self, values: dict[str, str]) -> None:
        self.set_meta("settings", {k: v for k, v in values.items() if v})

    def clear_settings(self) -> None:
        self.q("DELETE FROM meta WHERE key='settings'")

    def set_lan_password(self, password: str | None) -> None:
        """Store the break-glass password as an scrypt hash, or remove it (None)."""
        if not password:
            self.q("DELETE FROM meta WHERE key='lan_password'")
            return
        salt = secrets.token_bytes(16)
        digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
        self.set_meta("lan_password", f"scrypt${salt.hex()}${digest.hex()}")

    def has_lan_password(self) -> bool:
        return self.get_meta("lan_password") is not None

    def check_lan_password(self, password: str) -> bool:
        stored = self.get_meta("lan_password")
        if not stored:
            return False
        _, salt, digest = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT)
        return hmac.compare_digest(got.hex(), digest)

    def has_admin(self) -> bool:
        return self.one("SELECT 1 FROM accounts WHERE admin=1 AND revoked=0") is not None

    def sync_services(self, routers: list, forwardauth_middlewares: list[dict]) -> None:
        """Upsert every router seen in this poll; mark the rest stale, never delete."""
        t = now()
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for r in routers:
                    self.db.execute(
                        "INSERT INTO services (name, provider, rule, hosts, entrypoints, middlewares,"
                        " status, gated, service, stale, first_seen, last_seen)"
                        " VALUES (?,?,?,?,?,?,?,?,?,0,?,?)"
                        " ON CONFLICT(name) DO UPDATE SET provider=excluded.provider,"
                        " rule=excluded.rule, hosts=excluded.hosts, entrypoints=excluded.entrypoints,"
                        " middlewares=excluded.middlewares, status=excluded.status,"
                        " gated=excluded.gated, service=excluded.service, stale=0,"
                        " last_seen=excluded.last_seen",
                        (r.name, r.provider, r.rule, None if r.hosts is None else json.dumps(r.hosts),
                         json.dumps(r.entrypoints), json.dumps(r.middlewares), r.status,
                         int(r.gated), r.service, t, t))
                seen = [r.name for r in routers]
                self.db.execute("UPDATE services SET stale=1 WHERE name NOT IN"
                                f" ({','.join('?' * len(seen))})" if seen else
                                "UPDATE services SET stale=1", seen)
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
                       gated=bool(r["gated"]), service=r["service"]) for r in rows]

    def purge_expired(self, session_idle: int | None = None, admin_idle: int | None = None) -> None:
        """Hourly cleanup: expired or idle sessions, admin sessions (and with them
        their step-up state), and abandoned WebAuthn challenges."""
        t = now()
        self.q("DELETE FROM sessions WHERE expires_at <= ?", t)
        self.q("DELETE FROM host_sessions WHERE expires_at <= ?", t)
        if session_idle:
            self.q("DELETE FROM sessions WHERE last_seen_at + ? <= ?", session_idle, t)
        self.q("DELETE FROM admin_sessions WHERE expires_at <= ?", t)
        if admin_idle:
            self.q("DELETE FROM admin_sessions WHERE kind='web' AND last_seen_at + ? <= ?",
                   admin_idle, t)
        self.q("DELETE FROM challenges WHERE expires_at <= ?", t)


def invite_open(inv) -> bool:
    return (not inv["used_at"] and not inv["cancelled"] and inv["expires_at"] > now()
            and not inv["account_revoked"])


def normalize_scopes(scopes: str) -> str:
    """Sorted, de-duplicated scope names; "*" already covers every other scope."""
    names = {s for s in scopes.replace(",", " ").split() if s}
    return "*" if "*" in names else " ".join(sorted(names))
