"""The people table on the admin dashboard: status, staleness, sorting, deletion."""

from __future__ import annotations

import re
import time

import pytest

from gateway import admin
from gateway.admin import STALE_FACES, ago, sort_people, stale_badge, stale_face

from .conftest import account_of, approved_session, enroll
from .test_admin import Clock, csrf_of, entered, boss, app  # noqa: F401  (fixtures)

DAY = 86400


@pytest.mark.parametrize("days, face", [
    (0, ""), (29, ""), (30, "😑"), (59, "😑"), (60, "😶"), (90, "😐"), (150, "😕"),
    (329, "😫"), (330, "😵"), (359, "😵"), (360, "💀"), (2000, "💀"),
])
def test_stale_faces_by_month(days, face):
    assert stale_face(int(time.time()) - days * DAY - 60) == face


def test_stale_sequence_is_twelve_months_to_dead():
    assert len(STALE_FACES) == 12 and STALE_FACES[0] == "😑" and STALE_FACES[-1] == "💀"
    assert stale_face(None) == ""


def test_stale_badge_tooltip():
    badge = stale_badge(int(time.time()) - 45 * DAY - 60)
    assert "title='No login for 45 days'" in badge and "😑" in badge
    assert stale_badge(int(time.time()) - 3 * DAY) == ""


def test_ago():
    t = int(time.time())
    assert ago(None) == "never" and ago(t) == "today" and ago(t - DAY - 5) == "yesterday"
    assert ago(t - 12 * DAY - 5) == "12 days ago" and ago(t - 95 * DAY) == "3 months ago"
    assert ago(t - 800 * DAY) == "2 years ago"


def person(name, status="active", last=None, sessions=0, stale_days=0):
    return {"name": name, "status": status, "last_login": last, "sessions": sessions,
            "stale_days": stale_days}


def names(rows):
    return [r["name"] for r in rows]


def test_sorting():
    rows = [person("carol", "revoked", 300, 0), person("Bob", "active", 500, 4),
            person("alice", "pending", None, 1), person("dave", "active", 100, 2, stale_days=40),
            person("erin", "invited")]
    assert names(sort_people(rows, "status", "asc")) == ["alice", "erin", "Bob", "dave", "carol"]
    assert names(sort_people(rows, "status", "desc"))[0] == "carol"
    assert names(sort_people(rows, "name", "asc")) == ["alice", "Bob", "carol", "dave", "erin"]
    assert names(sort_people(rows, "name", "desc"))[0] == "erin"
    # Never-logged-in people stay at the bottom both ways.
    assert names(sort_people(rows, "login", "desc")) == ["Bob", "carol", "dave", "alice", "erin"]
    assert names(sort_people(rows, "login", "asc")) == ["dave", "carol", "Bob", "alice", "erin"]
    assert names(sort_people(rows, "sessions", "desc"))[:2] == ["Bob", "dave"]


def row_of(html: str, name: str) -> str:
    within_row = r"(?:(?!</tr>).)*?"
    m = re.search(r"<tr class=person id=account-\d+[^>]*>" + within_row + "<strong>"
                  + re.escape(name) + "</strong>" + within_row + "</tr>", html, re.S)
    assert m, name
    return m.group(0)


def test_status_flags_on_dashboard(entered, store, cfg, monkeypatch):
    approved_session(store, cfg, "Normal")
    stale_token, stale_cred = approved_session(store, cfg, "Sleepy")
    store.q("UPDATE credentials SET last_used_at=? WHERE credential_id=?",
            int(time.time()) - 75 * DAY, stale_cred)
    _, revoked_cred = approved_session(store, cfg, "Gone")
    store.revoke_account(account_of(store, "Gone"))
    store.create_invite(store.create_account("Newbie", "grafana", 1, None), 3600, "admin")
    store.create_account("Lapsed", "grafana", 1, None)                 # its invite ran out
    _, lost_cred = approved_session(store, cfg, "Keyless")
    store.revoke(lost_cred)                                           # invite itself still active

    page = entered.get("/").text
    normal = row_of(page, "Normal")
    assert "pill" not in normal and "staleface" not in normal       # approved: no flag
    sleepy = row_of(page, "Sleepy")
    assert "😶" in sleepy and "No login for 75 days" in sleepy and "class=staleface" in sleepy
    assert "pill revoked" in row_of(page, "Gone")
    assert "pill invited" in row_of(page, "Newbie")
    assert "passkeys revoked" in row_of(page, "Keyless") and "invited" not in row_of(page, "Keyless")
    assert "invite expired" in row_of(page, "Lapsed")
    assert page.index("<strong>Newbie</strong>") < page.index("<strong>Normal</strong>") \
        < page.index("<strong>Gone</strong>")                       # default: status order
    assert "Delete person" in page                                  # revoked rows can be deleted
    for key in ("name", "status", "login", "sessions"):
        assert entered.get(f"/?sort={key}&dir=desc").status_code == 200
    assert entered.get("/?sort=bogus&dir=sideways").status_code == 200


def test_pending_shows_flag_and_banner(entered, store, cfg):
    enroll(store, store.create_account("Waiter", "grafana", 2, None), "Waiter phone", approve=False)
    page = entered.get("/").text
    assert "pill pending" in row_of(page, "Waiter")
    assert "Waiting for approval" in page and "Waiter phone" in page


def test_delete_revoked_only(entered, store, cfg):
    csrf = csrf_of(entered)
    _, cred = approved_session(store, cfg, "Temp")
    acct = account_of(store, "Temp")

    r = entered.post(f"/credentials/{cred.hex()}/delete", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 400 and "Only revoked passkeys" in r.text
    r = entered.post(f"/accounts/{acct}/delete", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 400 and "revoke them first" in r.text

    store.revoke(cred)
    r = entered.post(f"/credentials/{cred.hex()}/delete",
                     data={"csrf": csrf, "back": f"/#account-{acct}"})
    assert r.status_code == 303 and r.headers["location"] == f"/#account-{acct}"
    assert store.credential(cred) is None

    approved_session(store, cfg, "Temp2")
    acct2 = account_of(store, "Temp2")
    store.create_invite(acct2, 3600, "admin")
    store.revoke_account(acct2)
    assert entered.post(f"/accounts/{acct2}/delete", data={"csrf": csrf, "back": "/"}).status_code == 303
    assert store.account(acct2) is None
    assert store.q("SELECT COUNT(*) AS n FROM credentials WHERE account_id=?", acct2)[0]["n"] == 0
    assert store.q("SELECT COUNT(*) AS n FROM invites WHERE account_id=?", acct2)[0]["n"] == 0
    actions = {a["action"] for a in store.audit_log()}
    assert {"credential.delete", "account.delete"} <= actions


def test_delete_needs_fresh_step_up(entered, store, cfg, monkeypatch):
    approved_session(store, cfg, "Old")
    acct = account_of(store, "Old")
    store.revoke_account(acct)
    Clock(monkeypatch).advance(301)
    csrf = csrf_of(entered)
    r = entered.post(f"/accounts/{acct}/delete", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 403 and store.account(acct) is not None


def test_back_target_is_validated(entered, store):
    csrf = csrf_of(entered)
    acct = account_of(store, "Boss")
    for back, expected in (("/#account-3", "/#account-3"),
                           ("/?sort=name&dir=desc#account-3", "/?sort=name&dir=desc#account-3"),
                           ("/audit", "/audit"), ("https://evil.example.org/", "/"),
                           ("//evil.example.org/", "/"), ("/#<script>", "/"), ("/invites", "/")):
        r = entered.post(f"/accounts/{acct}/passkeys",
                         data={"csrf": csrf, "back": back, "max_passkeys": "3"})
        assert r.status_code == 303 and r.headers["location"] == expected, back


def test_old_invites_page_redirects(entered):
    r = entered.get("/invites")
    assert r.status_code == 301 and r.headers["location"] == "/"


def test_admin_module_has_no_inline_style_in_people_table(entered, store, cfg):
    approved_session(store, cfg, "Styled")
    page = entered.get("/").text
    assert " style=" not in page and "<script>" not in page and "onclick" not in page
    assert admin.STALE_AFTER_DAYS == 30


def test_star_absorbs_other_scopes():
    from gateway.store import normalize_scopes
    assert normalize_scopes("* grafana n8n") == "*"
    assert normalize_scopes("n8n, grafana grafana") == "grafana n8n"


def test_names_are_unique(store):
    store.create_account("Lisa", "grafana", 1, None)
    with pytest.raises(ValueError, match="already a person called"):
        store.create_account("lisa ", "grafana", 1, None)


def test_access_before_first_approval_still_starts_at_approval(store, cfg):
    acct = store.create_account("Later", "grafana", 2, 7)
    store.set_access(acct, 3)
    assert store.account(acct)["access_expires_at"] is None
    enroll(store, acct)
    assert store.account(acct)["access_expires_at"] == pytest.approx(time.time() + 3 * DAY, abs=5)
    store.set_access(acct, 1)                                   # started: counts from now
    assert store.account(acct)["access_expires_at"] == pytest.approx(time.time() + DAY, abs=5)


def test_row_carries_current_values_for_the_edit_dialog(entered, store, cfg):
    acct = store.create_account("Penny", "grafana", 4, 7)
    store.create_invite(acct, 3600, "admin")
    page = entered.get("/").text
    row = row_of(page, "Penny")
    assert "data-scopes='grafana'" in row and "data-days='7'" in row and "data-max='4'" in row
    assert "link 59m" in row or "link 1h" in row or "link 60m" in row
    assert "access 7d" in row
    assert "Actions for Penny" in row and "<dialog id=edit" in page
    enroll(store, acct)
    row = row_of(entered.get("/").text, "Penny")
    assert re.search(r"data-days='(6\.99|7)'", row) and re.search(r"access [67]d left", row)


def test_star_shows_as_all_and_unknown_scopes_warn(entered, store):
    csrf = csrf_of(entered)
    r = entered.post("/accounts", data={"csrf": csrf, "back": "/", "name": "Typo",
                                        "scopes": "nope grafana", "link_hours": "1"})
    assert r.status_code == 200 and "no host pattern uses nope" in r.text
    row = row_of(r.text, "Typo")
    assert "class=unknown" in row and "nope" in row
    acct = account_of(store, "Typo")
    r = entered.post(f"/accounts/{acct}/scopes", data={"csrf": csrf, "back": f"/#account-{acct}",
                                                       "scopes": "* grafana"})
    assert r.status_code == 303 and store.account(acct)["scopes"] == "*"
    assert "<span class='pill all'" in row_of(entered.get("/").text, "Typo")


def test_rejected_invite_keeps_what_was_typed(entered, store):
    store.create_account("Lisa", "grafana", 1, None)
    r = entered.post("/accounts", data={"csrf": csrf_of(entered), "back": "/", "name": "Lisa",
                                        "scopes": "grafana", "max_passkeys": "4", "link_hours": "48",
                                        "admin": "1"})
    assert r.status_code == 400 and "already a person called Lisa" in r.text
    assert "<details class='card mb newinvite' open>" in r.text
    assert "value='4'" in r.text and "value='48'" in r.text and "value=1 checked" in r.text


def test_sort_by_scopes_and_passkeys():
    rows = [dict(person("a"), scopes="grafana", active_keys=1),
            dict(person("b"), scopes="*", active_keys=3),
            dict(person("c"), scopes="n8n", active_keys=2)]
    assert names(sort_people(rows, "scopes", "asc")) == ["b", "a", "c"]
    assert names(sort_people(rows, "passkeys", "desc")) == ["b", "c", "a"]
