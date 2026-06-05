"""A person's derived state, and what follows from it.

One function decides each person's state; the people list (its sections), the
person page and the ⋮ menu all use it, and the admin actions check the same
rules server-side."""

from __future__ import annotations

import time
from dataclasses import dataclass

from .store import now

# Display order of the people list's sections.
SECTIONS = ("needs_approval", "active", "invited", "inactive")
SECTION_LABEL = {"needs_approval": "Needs approval", "active": "Active", "invited": "Invited",
                 "inactive": "Inactive"}
REASONS = ("revoked", "access expired", "no passkeys", "invite expired", "invite cancelled")


@dataclass(frozen=True)
class State:
    key: str          # one of SECTIONS
    reason: str = ""  # inactive only: one of REASONS

    @property
    def word(self) -> str:
        return SECTION_LABEL[self.key].lower()

    @property
    def revoked(self) -> bool:
        return self.reason == "revoked"


def access_expired(acct, t: int | None = None) -> bool:
    exp = acct["access_expires_at"]
    return exp is not None and exp <= (now() if t is None else t)


def invite_is_open(inv, t: int) -> bool:
    return not inv["used_at"] and not inv["cancelled"] and inv["expires_at"] > t


def person_state(acct, creds, invites, t: int | None = None) -> State:
    """`creds`: all of the account's passkeys. `invites`: all of its invites, used,
    cancelled and expired included (the newest one explains an unused account)."""
    t = now() if t is None else t
    if acct["revoked"]:
        return State("inactive", "revoked")
    if any(c["status"] == "pending" for c in creds):
        return State("needs_approval")
    # An expired account stays inactive even with a passkey or an open link: neither
    # gets them in until Access… sets a new period.
    if access_expired(acct, t):
        return State("inactive", "access expired")
    if any(c["status"] == "approved" for c in creds):
        return State("active")
    if any(invite_is_open(i, t) for i in invites):
        return State("invited")
    if creds or not invites:
        return State("inactive", "no passkeys")
    last = max(invites, key=lambda i: (i["created_at"], i["id"]))
    if last["cancelled"]:
        return State("inactive", "invite cancelled")
    if last["used_at"]:
        return State("inactive", "no passkeys")   # redeemed, then the passkey was rejected
    return State("inactive", "invite expired")


def blocked_reason(acct, t: int | None = None) -> str:
    """Why none of this account's passkeys get in, whatever their own status."""
    if acct["revoked"]:
        return "The account is revoked"
    if access_expired(acct, t):
        return f"Access expired {fmt_date(acct['access_expires_at'])}"
    return ""


# ---- what may be done to a person ---------------------------------------------

@dataclass(frozen=True)
class Allowed:
    edit: bool               # scopes, access, passkey limit
    invite: bool             # a new invite link may be offered at all
    invite_blocked: str      # ...but is refused now, and why ("" if it is not)
    admin: bool              # make or remove admin
    revoke_sessions: bool
    revoke_all: bool
    delete: bool


def allowed(state: State, *, live_keys: int, open_invites: int, sessions: int, cap: int) -> Allowed:
    """`live_keys`: passkeys not revoked (approved or pending)."""
    used = live_keys + open_invites
    return Allowed(
        edit=not state.revoked,
        invite=not state.revoked,
        invite_blocked=f"At passkey limit ({cap} incl. open invites)" if used >= cap else "",
        admin=state.key in ("active", "invited", "needs_approval"),
        revoke_sessions=sessions > 0,
        revoke_all=not state.revoked and (live_keys > 0 or open_invites > 0),
        delete=state.key == "inactive",
    )


# ---- formatting -----------------------------------------------------------------

DAY = 86400


def fmt_date(ts: int | None) -> str:
    """19 Dec 2026, 01:57 (server local time, like every timestamp in the admin UI)."""
    if not ts:
        return "—"
    tm = time.localtime(ts)
    return f"{tm.tm_mday} {time.strftime('%b %Y, %H:%M', tm)}"


def fmt_day(ts: int | None) -> str:
    if not ts:
        return "—"
    tm = time.localtime(ts)
    return f"{tm.tm_mday} {time.strftime('%b %Y', tm)}"


def num(n: float) -> str:
    """A day count without exponent notation: 14, 0.5, 0.00002."""
    return f"{n:.6f}".rstrip("0").rstrip(".") or "0"


def plural(n: float, word: str) -> str:
    return f"{num(n)} {word}{'' if n == 1 else 's'}"


def access_mode(acct) -> str:
    """The Access dialog's radio for the current policy."""
    if acct["access_days"] is None:
        return "none"
    return "after_approval" if acct["access_expires_at"] is None else "from_now"


def access_policy(acct, t: int | None = None) -> str:
    """The access policy and its effective result, in words."""
    t = now() if t is None else t
    days, exp = acct["access_days"], acct["access_expires_at"]
    if days is None:
        return "no expiry"
    if exp is None:
        return f"{plural(days, 'day')} after first approval (not yet approved)"
    if exp <= t:
        return f"expired {fmt_date(exp)}"
    return f"ends {fmt_date(exp)}"


def left(seconds: int) -> str:
    """Compact time remaining: 58m, 20h, 6d."""
    if seconds < 3600:
        return f"{max(1, seconds // 60)}m"
    if seconds < 2 * DAY:
        return f"{seconds // 3600}h"
    return f"{seconds // DAY}d"
