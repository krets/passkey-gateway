"""People: derived state, the sectioned list, the person page, the state-aware menu."""

from __future__ import annotations

import re
import time

import pytest

from gateway import admin
from gateway.admin import STALE_FACES, ago, safe_back, sort_people, stale_badge, stale_face
from gateway.people import access_policy, allowed, person_state
from gateway.store import Store

from .conftest import account_of, approved_session, enroll
from .test_admin import Clock, csrf_of, entered, boss, app  # noqa: F401  (fixtures)

DAY = 86400


# ---- small helpers ------------------------------------------------------------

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


def person(name, last=None, sessions=0, scopes="grafana", keys=1, expires=None):
    return {"name": name, "last_login": last, "sessions": sessions, "scopes": scopes,
            "live_keys": keys, "expires": expires}


def names(rows):
    return [r["name"] for r in rows]


def test_sorting():
    rows = [person("carol", 300, 0, expires=50), person("Bob", 500, 4, "*", 3),
            person("alice", None, 1, "n8n", 2, expires=10), person("dave", 100, 2)]
    assert names(sort_people(rows, "name", "asc")) == ["alice", "Bob", "carol", "dave"]
    assert names(sort_people(rows, "name", "desc"))[0] == "dave"
    # Never-logged-in people and people without an expiry stay at the bottom both ways.
    assert names(sort_people(rows, "login", "desc")) == ["Bob", "carol", "dave", "alice"]
    assert names(sort_people(rows, "login", "asc")) == ["dave", "carol", "Bob", "alice"]
    assert names(sort_people(rows, "expires", "asc")) == ["alice", "carol", "Bob", "dave"]
    assert names(sort_people(rows, "expires", "desc")) == ["carol", "alice", "Bob", "dave"]
    assert names(sort_people(rows, "sessions", "desc"))[:2] == ["Bob", "dave"]
    assert names(sort_people(rows, "scopes", "asc")) == ["Bob", "carol", "dave", "alice"]
    assert names(sort_people(rows, "passkeys", "desc")) == ["Bob", "alice", "carol", "dave"]


def test_back_target_validation():
    for back, expected in (
            ("/#account-3", "/#account-3"),
            ("/?sort=name&dir=desc#account-3", "/?sort=name&dir=desc#account-3"),
            ("/?q=J%C3%BCrgen", "/?q=J%C3%BCrgen"),
            ("/people/7", "/people/7"),
            ("/people/7?back=sort%3Dlogin%26dir%3Ddesc", "/people/7?back=sort%3Dlogin%26dir%3Ddesc"),
            ("/audit", "/audit"), ("https://evil.example.org/", "/"), ("//evil.example.org/", "/"),
            ("/#<script>", "/"), ("/invites", "/"), ("/?sort=status", "/"), ("/?next=x", "/"),
            ("/people/7?back=next%3D%2F%2Fevil", "/"), ("/people/x", "/"), ("/audit?x=1", "/")):
        assert safe_back(back) == expected, back


# ---- derived state ----------------------------------------------------------------

def acct_row(**kw):
    return {"revoked": 0, "access_days": None, "access_expires_at": None, **kw}


def cred(status):
    return {"status": status}


def inv(created, used=None, cancelled=0, expires=None, id=1):
    return {"id": id, "created_at": created, "used_at": used, "cancelled": cancelled,
            "expires_at": expires if expires is not None else created + 3600}


@pytest.mark.parametrize("acct, creds, invites, key, reason", [
    (acct_row(revoked=1), [cred("approved")], [], "inactive", "revoked"),
    (acct_row(), [cred("pending")], [], "needs_approval", ""),
    (acct_row(), [cred("approved"), cred("revoked")], [], "active", ""),
    (acct_row(access_days=1, access_expires_at=900), [cred("approved")], [], "inactive", "access expired"),
    (acct_row(), [], [inv(900, expires=2000)], "invited", ""),
    (acct_row(), [cred("revoked")], [inv(100, used=200)], "inactive", "no passkeys"),
    (acct_row(), [], [inv(100, expires=500)], "inactive", "invite expired"),
    (acct_row(), [], [inv(100, cancelled=1)], "inactive", "invite cancelled"),
    (acct_row(), [], [inv(100, cancelled=1), inv(500, id=2, expires=900)], "inactive", "invite expired"),
    (acct_row(), [], [], "inactive", "no passkeys"),
])
def test_person_state(acct, creds, invites, key, reason):
    st = person_state(acct, creds, invites, t=1000)
    assert (st.key, st.reason) == (key, reason)


def test_menu_rules():
    gavin = allowed(person_state(acct_row(revoked=1), [], [inv(1, cancelled=1)]),
                    live_keys=0, open_invites=0, sessions=0, cap=2)
    assert (gavin.edit, gavin.invite, gavin.admin, gavin.revoke_sessions, gavin.revoke_all,
            gavin.delete) == (False, False, False, False, False, True)
    carol = allowed(person_state(acct_row(access_days=1, access_expires_at=1), [cred("approved")], []),
                    live_keys=1, open_invites=0, sessions=0, cap=2)
    assert (carol.edit, carol.invite, carol.admin, carol.revoke_sessions, carol.revoke_all,
            carol.delete) == (True, True, False, False, True, True)
    assert carol.invite_blocked == ""
    full = allowed(person_state(acct_row(), [cred("approved")], [inv(int(time.time()))]),
                   live_keys=1, open_invites=1, sessions=3, cap=2)
    assert full.invite_blocked == "At passkey limit (2 incl. open invites)"
    assert full.admin and full.revoke_sessions and full.revoke_all and not full.delete


def test_access_policy_wording():
    t = int(time.time())
    assert access_policy(acct_row()) == "no expiry"
    assert access_policy(acct_row(access_days=14)) == "14 days after first approval (not yet approved)"
    assert access_policy(acct_row(access_days=1)).startswith("1 day after")
    assert re.fullmatch(r"ends \d{1,2} \w{3} \d{4}, \d\d:\d\d",
                        access_policy(acct_row(access_days=14, access_expires_at=t + 5 * DAY)))
    assert access_policy(acct_row(access_days=1, access_expires_at=t - 5)).startswith("expired ")


# ---- the list -----------------------------------------------------------------------

def row_of(html: str, name: str) -> str:
    within_row = r"(?:(?!</tr>).)*?"
    m = re.search(r"<tr class='person[^']*' id=account-\d+[^>]*>" + within_row + r"<a href='/people/\d+[^']*'>"
                  + re.escape(name) + "</a>" + within_row + "</tr>", html, re.S)
    assert m, name
    return m.group(0)


def section_of(html: str, name: str) -> str:
    row = row_of(html, name)
    before = html[:html.index(row)]
    return re.findall(r"<tbody class=sec id=sec-(\w+)", before)[-1]


def menu_of(row: str) -> list[str]:
    menu = re.search(r"<div id=menu-\d+ popover class=menu role=menu>(.*?)</div>\s*</td>", row, re.S).group(1)
    return re.findall(r"<button[^>]*>([^<]+)</button>", menu)


def people_fixture(store, cfg):
    approved_session(store, cfg, "Normal")
    _, sleepy = approved_session(store, cfg, "Sleepy")
    store.q("UPDATE credentials SET last_used_at=? WHERE credential_id=?",
            int(time.time()) - 75 * DAY, sleepy)
    approved_session(store, cfg, "Gone")
    store.revoke_account(account_of(store, "Gone"))
    store.create_invite(store.create_account("Newbie", "grafana", 1, None), 3600, "admin")
    lapsed = store.create_account("Lapsed", "grafana", 1, None)
    store.create_invite(lapsed, 3600, "admin")
    store.q("UPDATE invites SET expires_at=1 WHERE account_id=?", lapsed)
    cancelled = store.create_account("Withdrawn", "grafana", 1, None)
    store.cancel_invite(store.create_invite(cancelled, 3600, "admin")[0])
    _, lost = approved_session(store, cfg, "Keyless")
    store.revoke(lost)
    expired = store.create_account("Carol", "grafana", 2, 0.00001)
    enroll(store, expired)
    store.q("UPDATE accounts SET access_expires_at=? WHERE id=?", int(time.time()) - 60, expired)
    enroll(store, store.create_account("Waiter", "grafana", 2, None), "Waiter phone", approve=False)


def test_sections_and_reasons(entered, store, cfg):
    people_fixture(store, cfg)
    page = entered.get("/").text
    order = re.findall(r"<tbody class=sec id=sec-(\w+)", page)
    assert order == ["needs_approval", "active", "invited", "inactive"]
    assert re.search(r"Active <span class=count>· 3</span>", page)       # Boss, Normal, Sleepy
    assert re.search(r"Inactive <span class=count>· 5</span></button>", page)
    assert section_of(page, "Waiter") == "needs_approval"
    assert section_of(page, "Newbie") == "invited"
    for name, reason in (("Gone", "revoked"), ("Lapsed", "invite expired"),
                         ("Withdrawn", "invite cancelled"), ("Keyless", "no passkeys"),
                         ("Carol", "access expired")):
        row = row_of(page, name)
        assert section_of(page, name) == "inactive" and f"<span class=reason> · {reason}</span>" in row
        assert "class='person inactive'" in row
    sleepy = row_of(page, "Sleepy")
    assert "😶" in sleepy and "No login for 75 days" in sleepy
    # No Status column, no red pills, no second line in any cell.
    assert ">Status<" not in page and "pill revoked" not in page and "pill expired" not in page
    assert "class=sub" not in page and "<br>" not in page.split("<table class=people>")[1].split("</table>")[0]
    assert "tr class=detail" not in page and "twisty" not in page


def test_sorting_applies_within_sections(entered, store, cfg):
    people_fixture(store, cfg)
    page = entered.get("/?sort=login&dir=desc").text
    assert re.findall(r"<tbody class=sec id=sec-(\w+)", page) == ["needs_approval", "active", "invited",
                                                                   "inactive"]
    active = page.split("id=sec-active")[1].split("</tbody>")[0]
    assert active.index(">Boss<") < active.index(">Sleepy<") < active.index(">Normal<")  # never: last
    # sort=status is gone: ignored, back to name order.
    page = entered.get("/?sort=status&dir=desc").text
    inactive = page.split("id=sec-inactive")[1].split("</tbody>")[0]
    found = re.findall(r"<a href='/people/\d+'>([^<]+)</a>", inactive)
    assert found == sorted(found, key=str.lower)
    for key in admin.SORT_KEYS:
        assert entered.get(f"/?sort={key}&dir=desc").status_code == 200
    assert entered.get("/?sort=bogus&dir=sideways").status_code == 200
    head = page.split("<thead>")[1].split("</thead>")[0]
    assert head.count("data-sort>") == 6                               # every column but ⋮


def test_state_aware_menu(entered, store, cfg):
    people_fixture(store, cfg)
    gavin = store.create_account("Gavin", "n8n", 2, None)
    store.create_invite(gavin, 3600, "admin")
    store.revoke_account(gavin)
    page = entered.get("/").text
    assert menu_of(row_of(page, "Gavin")) == ["Delete person"]
    assert menu_of(row_of(page, "Carol")) == ["Edit…", "New invite link", "Revoke all", "Delete person"]
    withdrawn = menu_of(row_of(page, "Withdrawn"))
    assert "Revoke sessions" not in withdrawn and "Revoke all" not in withdrawn
    normal = menu_of(row_of(page, "Normal"))
    assert normal == ["Edit…", "New invite link", "Revoke sessions", "Revoke all"]
    # Dividers only between non-empty groups.
    gavin_row = row_of(page, "Gavin")
    assert "<hr>" not in gavin_row
    assert row_of(page, "Carol").count("<hr>") == 2


def test_invite_link_disabled_at_limit(entered, store):
    acct = store.create_account("Full", "grafana", 1, None)
    store.create_invite(acct, 3600, "admin")
    row = row_of(entered.get("/").text, "Full")
    assert "<button type=button disabled title='At passkey limit (1 incl. open invites)'>New invite link" in row


def test_server_validates_menu_actions(entered, store, cfg):
    csrf = csrf_of(entered)
    gone = store.create_account("Gone", "grafana", 2, None)
    store.create_invite(gone, 3600, "admin")
    store.revoke_account(gone)
    for path, data in ((f"/accounts/{gone}/scopes", {"scopes": "n8n"}),
                       (f"/accounts/{gone}/access", {"mode": "none"}),
                       (f"/accounts/{gone}/passkeys", {"max_passkeys": "4"}),
                       (f"/accounts/{gone}/invite", {}), (f"/accounts/{gone}/admin", {"admin": "1"}),
                       (f"/accounts/{gone}/revoke", {})):
        r = entered.post(path, data={"csrf": csrf, "back": "/", **data})
        assert r.status_code == 400, path
    _, cred_id = approved_session(store, cfg, "Live")
    r = entered.post(f"/accounts/{account_of(store, 'Live')}/delete", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 400 and "Revoke them first" in r.text


def test_expires_column(entered, store, cfg):
    soon = store.create_account("Hourly", "grafana", 2, 14)
    store.create_invite(soon, 3600, "admin")
    later = store.create_account("Daily", "grafana", 2, None)
    store.create_invite(later, 3 * DAY, "admin")
    limited = store.create_account("Limited", "grafana", 2, 14)
    enroll(store, limited)
    approved_session(store, cfg, "Forever")
    page = entered.get("/").text
    hourly = row_of(page, "Hourly")
    assert re.search(r"<td class='c-expires soon' title='Invite link expires [^']+ · Access: 14 days "
                     r"after first approval \(not yet approved\)'>(59m|1h)</td>", hourly)
    assert re.search(r"<td class='c-expires' title='[^']+'>3d</td>", row_of(page, "Daily"))
    assert re.search(r"<td class='c-expires' title='Access ends [^']+ · 14 days access'>1[34]d</td>",
                     row_of(page, "Limited"))
    assert re.search(r"<td class='c-expires' title='Access: no expiry'></td>", row_of(page, "Forever"))
    assert "title='0 of 2 (+1 open invite)'>0</td>" in hourly


def test_row_carries_current_values_for_the_edit_dialog(entered, store):
    acct = store.create_account("Penny", "grafana", 4, 7)
    store.create_invite(acct, 3600, "admin")
    row = row_of(entered.get("/").text, "Penny")
    assert f"data-person-id='{acct}'" in row and "data-scopes='grafana'" in row
    assert "data-days='7'" in row and "data-max='4'" in row and "data-mode='after_approval'" in row
    assert "data-approved='0'" in row and "data-used='1'" in row
    assert "Actions for Penny" in row
    enroll(store, acct)
    row = row_of(entered.get("/").text, "Penny")
    assert re.search(r"data-days='(6\.99|7)'", row) and "data-mode='from_now'" in row
    assert "data-approved='1'" in row


def test_name_links_keep_the_list_state(entered, store, cfg):
    approved_session(store, cfg, "Linked")
    pid = account_of(store, "Linked")
    page = entered.get("/?sort=login&dir=desc&q=lin").text
    assert f"<a href='/people/{pid}?back=sort%3Dlogin%26dir%3Ddesc%26q%3Dlin'>Linked</a>" in page
    assert "id=filter" in page and "value='lin'" in page


# ---- person page ---------------------------------------------------------------------

def test_person_page(entered, store, cfg):
    people_fixture(store, cfg)
    carol = account_of(store, "Carol")
    assert entered.get("/people/99999").status_code == 404
    page = entered.get(f"/people/{carol}?back=sort%3Dlogin%26dir%3Ddesc").text
    assert "<a href='/?sort=login&amp;dir=desc'>← People</a>" in page
    assert "<h1>Carol</h1>" in page and "inactive · access expired" in page
    assert "<dt>Access</dt><dd>expired " in page and "<dt>Passkeys</dt><dd>1 of 2" in page
    # The account is expired, so its approved passkey is blocked, never "active".
    assert re.search(r"<span class=s-blocked title='Access expired [^']+'>blocked</span>", page)
    assert "s-active" not in page
    # Every form returns here.
    backs = set(re.findall(r"name=back value='([^']*)'", page))
    assert backs == {f"/people/{carol}?back=sort%3Dlogin%26dir%3Ddesc", "/"}   # "/" is Sign out
    assert re.search(r"name=back value='/'></form>|action='/logout'", page)
    assert "Sign out this device" in page and "Revoke passkey" in page
    assert f"href='/audit?person={carol}'" in page and "<dialog id=edit" in page

    withdrawn = account_of(store, "Withdrawn")
    page = entered.get(f"/people/{withdrawn}").text
    assert "No passkeys and no open invite." in page and "New invite link</button>" in page
    assert "<h2>Open invites</h2>" not in page and "<h2>Passkeys</h2>" not in page
    newbie = account_of(store, "Newbie")
    page = entered.get(f"/people/{newbie}").text
    assert "<h2>Open invites</h2>" in page and "Cancel invite" in page and "by admin" not in page
    assert "<td>admin</td>" in page


def test_actions_on_person_page_return_there_with_a_flash(entered, store, cfg):
    csrf = csrf_of(entered)
    _, cred_id = approved_session(store, cfg, "Pat")
    pid = account_of(store, "Pat")
    here = f"/people/{pid}"
    for path, data, says in (
            (f"/accounts/{pid}/passkeys", {"max_passkeys": "5"}, "Passkey limit of Pat: 5."),
            (f"/accounts/{pid}/scopes", {"scope": ["grafana", "media"]}, "Scopes of Pat: grafana media."),
            (f"/accounts/{pid}/access", {"mode": "from_now", "days": "7"}, "Access for Pat: ends "),
            (f"/accounts/{pid}/sessions/revoke", {}, "Signed Pat out of 1 session."),
            (f"/credentials/{cred_id.hex()}/revoke", {}, "Revoked the passkey Pat device of Pat."),
            (f"/credentials/{cred_id.hex()}/delete", {}, "Deleted the revoked passkey Pat device of Pat.")):
        r = entered.post(path, data={"csrf": csrf, "back": here, **data})
        assert r.status_code == 303 and r.headers["location"] == here, path
        page = entered.get(here).text
        assert says in page, path
        assert says not in entered.get(here).text, path            # shown once
    r = entered.post(f"/accounts/{pid}/invite", data={"csrf": csrf, "back": here})
    assert r.status_code == 200 and "/enroll#" in r.text and "<h1>Pat</h1>" in r.text
    inv = store.open_invites(pid)[0]["id"]
    r = entered.post(f"/invites/{inv}/cancel", data={"csrf": csrf, "back": here})
    assert r.headers["location"] == here
    assert "Cancelled an invite link for Pat." in entered.get(here).text
    r = entered.post(f"/accounts/{pid}/delete", data={"csrf": csrf, "back": here + "?back=q%3Dpa"})
    assert r.status_code == 303 and r.headers["location"] == "/?q=pa"
    page = entered.get("/?q=pa").text
    assert "Deleted Pat and 0 passkey records." in page and store.account(pid) is None


def test_errors_on_person_page_render_it(entered, store):
    csrf = csrf_of(entered)
    pid = store.create_account("Errie", "grafana", 1, None)
    r = entered.post(f"/accounts/{pid}/passkeys",
                     data={"csrf": csrf, "back": f"/people/{pid}", "max_passkeys": "0"})
    assert r.status_code == 400 and "<h1>Errie</h1>" in r.text and "at least 1" in r.text


def test_delete_inactive_only(entered, store, cfg):
    csrf = csrf_of(entered)
    _, cred = approved_session(store, cfg, "Temp")
    acct = account_of(store, "Temp")
    r = entered.post(f"/credentials/{cred.hex()}/delete", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 400 and "Only revoked passkeys" in r.text
    r = entered.post(f"/accounts/{acct}/delete", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 400 and "Revoke them first" in r.text

    store.revoke(cred)                                  # now inactive: no passkeys
    r = entered.post(f"/credentials/{cred.hex()}/delete",
                     data={"csrf": csrf, "back": f"/#account-{acct}"})
    assert r.status_code == 303 and r.headers["location"] == f"/#account-{acct}"
    assert store.credential(cred) is None

    _, cred2 = approved_session(store, cfg, "Temp2")
    acct2 = account_of(store, "Temp2")
    store.q("UPDATE accounts SET access_days=1, access_expires_at=1 WHERE id=?", acct2)  # expired
    r = entered.post(f"/accounts/{acct2}/delete", data={"csrf": csrf, "back": f"/#account-{acct2}"})
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert store.account(acct2) is None and store.credential(cred2) is None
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


def test_activity_and_audit_person_filter(entered, store, cfg):
    csrf = csrf_of(entered)
    _, cred_id = approved_session(store, cfg, "Audrey")
    pid = account_of(store, "Audrey")
    entered.post(f"/accounts/{pid}/passkeys", data={"csrf": csrf, "back": "/", "max_passkeys": "4"})
    entered.post(f"/credentials/{cred_id.hex()}/revoke", data={"csrf": csrf, "back": "/"})
    other = store.create_account("Other", "grafana", 1, None)
    entered.post(f"/accounts/{other}/passkeys", data={"csrf": csrf, "back": "/", "max_passkeys": "3"})
    page = entered.get(f"/people/{pid}").text
    activity = page.split("<h2>Activity</h2>")[1]
    assert "account.passkeys" in activity and "credential.revoke" in activity
    assert '"max_passkeys": 3' not in activity
    page = entered.get(f"/audit?person={pid}").text
    assert "credential.revoke" in page and '"max_passkeys": 3' not in page
    assert f"<a href='/people/{pid}'>Audrey</a>" in page


def test_audit_backfill_ties_old_entries_to_people(cfg):
    s = Store(cfg.db_path)
    acct = s.create_account("Old", "grafana", 1, None)
    s.db.execute("DROP INDEX audit_account")
    s.db.execute("ALTER TABLE audit DROP COLUMN account_id")
    s.db.execute("INSERT INTO audit (at, actor, action, target) VALUES (1, 'lan', 'account.scopes', ?)",
                 (f"account {acct} (Old)",))
    s.db.execute("INSERT INTO audit (at, actor, action, target) VALUES (1, 'lan', 'credential.delete',"
                 " 'credential phone of Old')")
    s.db.close()
    s = Store(cfg.db_path)
    assert [a["action"] for a in s.audit_log(person=acct)] == ["credential.delete", "account.scopes"]
    s.db.close()


# ---- bug fixes ---------------------------------------------------------------------

def test_cancelled_invite_is_not_expired(entered, store):
    csrf = csrf_of(entered)
    acct = store.create_account("Cancelled", "grafana", 2, None)
    inv, _ = store.create_invite(acct, 3600, "admin")
    r = entered.post(f"/invites/{inv}/cancel", data={"csrf": csrf, "back": "/"})
    assert r.status_code == 303
    assert store.invite(inv)["cancelled_at"] is not None
    assert "<span class=reason> · invite cancelled</span>" in row_of(entered.get("/").text, "Cancelled")
    entry = store.audit_log(action="invite.cancel")[0]
    assert entry["after"] == '{"status": "cancelled"}' and entry["account_id"] == acct


def test_access_modes(store, cfg):
    acct = store.create_account("Later", "grafana", 2, 7)
    store.set_access(acct, "after_approval", 3)
    assert store.account(acct)["access_expires_at"] is None
    enroll(store, acct)
    assert store.account(acct)["access_expires_at"] == pytest.approx(time.time() + 3 * DAY, abs=5)
    with pytest.raises(ValueError, match="Already approved"):
        store.set_access(acct, "after_approval", 3)
    store.set_access(acct, "from_now", 1)
    assert store.account(acct)["access_expires_at"] == pytest.approx(time.time() + DAY, abs=5)
    store.set_access(acct, "none")
    assert store.account(acct)["access_days"] is None and store.account(acct)["access_expires_at"] is None
    fresh = store.create_account("Fresh", "grafana", 2, None)
    store.set_access(fresh, "from_now", 2)          # before any approval: starts now anyway
    assert store.account(fresh)["access_expires_at"] == pytest.approx(time.time() + 2 * DAY, abs=5)
    with pytest.raises(ValueError):
        store.set_access(fresh, "sometime", 2)


def test_reinstating_expired_access(entered, store, cfg):
    csrf = csrf_of(entered)
    _, cred_id = approved_session(store, cfg, "Lapsy")
    pid = account_of(store, "Lapsy")
    store.q("UPDATE accounts SET access_days=1, access_expires_at=? WHERE id=?", int(time.time()) - 5, pid)
    assert section_of(entered.get("/").text, "Lapsy") == "inactive"
    r = entered.post(f"/accounts/{pid}/access", data={"csrf": csrf, "back": f"/people/{pid}",
                                                      "mode": "after_approval", "days": "7"})
    assert r.status_code == 400 and "Already approved" in r.text
    r = entered.post(f"/accounts/{pid}/access", data={"csrf": csrf, "back": f"/people/{pid}",
                                                      "mode": "from_now", "days": "7"})
    assert r.status_code == 303
    assert section_of(entered.get("/").text, "Lapsy") == "active"
    page = entered.get(f"/people/{pid}").text
    assert "<dt>Access</dt><dd>ends " in page and "s-active" in page


def test_edit_dialog_markup(entered, boss):
    page = entered.get("/").text
    dialog = page.split("<dialog id=edit")[1].split("</dialog>")[0]
    for mode, label in (("after_approval", "After first approval"), ("from_now", "From now"),
                        ("none", "No expiry")):
        assert f"name=mode value={mode}> {label}" in dialog
    for part in ("name=scope ", "name=scopes_other", "name=max_passkeys", "name=admin value=1",
                 "name=access_changed", "data-stepup=edit"):
        assert part in dialog, part
    assert "id=edit-preview" in dialog and "Days from now" not in page
    assert "Access ends" in page and "data-preview-for=ni-days" in page
    me = row_of(page, "Boss")
    assert "data-admin='1'" in me and "data-admin-lock='You cannot remove your own admin flag" in me


def edit(client, pid, csrf, **fields):
    data = {"csrf": csrf, "back": f"/people/{pid}", "max_passkeys": "2", "admin_shown": "1",
            "scope": ["grafana"], **fields}
    return client.post(f"/accounts/{pid}", data=data)


def test_edit_applies_only_what_changed(entered, store, cfg):
    csrf = csrf_of(entered)
    _, cred_id = approved_session(store, cfg, "Eddie")
    pid = account_of(store, "Eddie")
    store.set_max_passkeys(pid, 2)
    before = len(store.audit_log())
    r = edit(entered, pid, csrf, mode="from_now", days="3")      # access untouched: ignored
    assert r.status_code == 303 and r.headers["location"] == f"/people/{pid}"
    assert "No changes to Eddie." in entered.get(f"/people/{pid}").text
    assert len(store.audit_log()) == before and store.account(pid)["access_days"] is None

    r = edit(entered, pid, csrf, scope=["grafana", "media"], max_passkeys="4", access_changed="1",
             mode="from_now", days="7", admin="1")
    assert r.status_code == 303
    acct = store.account(pid)
    assert (acct["scopes"], acct["max_passkeys"], acct["access_days"], acct["admin"]) == \
        ("grafana media", 4, 7, 1)
    assert acct["access_expires_at"] == pytest.approx(time.time() + 7 * DAY, abs=5)
    page = entered.get(f"/people/{pid}").text
    assert re.search(r"Saved Eddie: scopes grafana media; access ends [^;]+; passkey limit 4; now an admin\.",
                     page)
    actions = [a["action"] for a in store.audit_log()[:4]]
    assert sorted(actions) == ["account.access", "account.admin", "account.passkeys", "account.scopes"]


def test_edit_validates_everything_first(entered, store, cfg):
    csrf = csrf_of(entered)
    approved_session(store, cfg, "Strict")
    pid = account_of(store, "Strict")
    r = edit(entered, pid, csrf, scope=["grafana", "media"], max_passkeys="0")
    assert r.status_code == 400 and "at least 1" in r.text and "<h1>Strict</h1>" in r.text
    assert store.account(pid)["scopes"] == "grafana"            # nothing was written
    r = edit(entered, pid, csrf, access_changed="1", mode="after_approval", days="5")
    assert r.status_code == 400 and "Already approved" in r.text
    r = edit(entered, pid, csrf, scope=[], scopes_other="")
    assert r.status_code == 400 and "at least one scope" in r.text


def test_edit_step_up_only_for_scopes_and_admin(entered, store, cfg, monkeypatch):
    approved_session(store, cfg, "Stepper")
    pid = account_of(store, "Stepper")
    store.set_max_passkeys(pid, 2)
    Clock(monkeypatch).advance(301)
    csrf = csrf_of(entered)
    assert edit(entered, pid, csrf, max_passkeys="3").status_code == 303           # limit: no step-up
    assert edit(entered, pid, csrf, max_passkeys="3", access_changed="1", mode="none").status_code == 303
    for fields in ({"scope": ["media"]}, {"admin": "1"}):
        r = edit(entered, pid, csrf, max_passkeys="3", **fields)
        assert r.status_code == 403 and "fresh passkey confirmation" in r.text
    acct = store.account(pid)
    assert acct["scopes"] == "grafana" and not acct["admin"] and acct["max_passkeys"] == 3


def test_edit_admin_rules(entered, store, cfg, boss):
    csrf = csrf_of(entered)
    r = edit(entered, boss.account_id, csrf, scope=["*"], max_passkeys="3")   # admin box unticked
    assert r.status_code == 400 and "own admin flag" in r.text
    assert store.account(boss.account_id)["admin"] == 1
    r = edit(entered, boss.account_id, csrf, scope=["*"], max_passkeys="3", admin_shown="")
    assert r.status_code == 303 and store.account(boss.account_id)["admin"] == 1  # locked box: ignored
    expired = store.create_account("Expy", "grafana", 2, 1)
    enroll(store, expired)
    store.q("UPDATE accounts SET access_expires_at=1 WHERE id=?", expired)
    r = edit(entered, expired, csrf, admin="1")
    assert r.status_code == 400 and "can be made admin" in r.text
    gone = store.create_account("Gone", "grafana", 2, None)
    store.revoke_account(gone)
    assert edit(entered, gone, csrf).status_code == 400


def test_scope_chips(entered, store):
    csrf = csrf_of(entered)
    page = entered.get("/").text
    form = page.split("<form class='' method=post action='/accounts'")[1].split("</form>")[0]
    scopes_field = form.split("<legend>Scopes</legend>")[1]
    assert scopes_field.index("value='grafana'") < scopes_field.index("<summary>Other…</summary>")
    assert "name=scopes_other" in scopes_field and "name=scopes " not in form
    r = entered.post("/accounts", data={"csrf": csrf, "back": "/", "name": "Chips",
                                        "scope": ["grafana", "*"], "scopes_other": "custom",
                                        "link_hours": "1"})
    assert r.status_code == 200 and store.account(account_of(store, "Chips"))["scopes"] == "*"
    r = entered.post("/accounts", data={"csrf": csrf, "back": "/", "name": "Typo",
                                        "scope": "grafana", "scopes_other": "nope", "link_hours": "1"})
    assert r.status_code == 200 and "no host pattern uses nope" in r.text
    row = row_of(r.text, "Typo")
    assert "class=unknown" in row and "nope" in row
    acct = account_of(store, "Typo")
    r = entered.post(f"/accounts/{acct}/scopes", data={"csrf": csrf, "back": f"/#account-{acct}",
                                                       "scope": ["*", "grafana"]})
    assert r.status_code == 303 and store.account(acct)["scopes"] == "*"
    assert "<span class='pill all'" in row_of(entered.get("/").text, "Typo")


def test_star_scopes_are_collapsed_on_upgrade(cfg):
    s = Store(cfg.db_path)
    acct = s.create_account("contractor-temp", "grafana", 1, None)
    s.q("UPDATE accounts SET scopes='* grafana n8n' WHERE id=?", acct)
    s.db.close()
    s = Store(cfg.db_path)
    assert s.account(acct)["scopes"] == "*"
    s.db.close()


def test_star_absorbs_other_scopes():
    from gateway.store import normalize_scopes
    assert normalize_scopes("* grafana n8n") == "*"
    assert normalize_scopes("n8n, grafana grafana") == "grafana n8n"


def test_rejected_invite_keeps_what_was_typed(entered, store):
    store.create_account("Lisa", "grafana", 1, None)
    r = entered.post("/accounts", data={"csrf": csrf_of(entered), "back": "/", "name": "Lisa",
                                        "scope": "grafana", "scopes_other": "extra", "max_passkeys": "4",
                                        "link_hours": "48", "admin": "1"})
    assert r.status_code == 400 and "already a person called Lisa" in r.text
    assert "<details class='card mb newinvite' open>" in r.text
    assert "value='4'" in r.text and "value='48'" in r.text and "value=1 checked" in r.text
    assert "value='grafana' checked" in r.text and "value='extra'" in r.text


def test_no_summary_line_in_the_list(entered, store, cfg):
    approved_session(store, cfg, "Summ")
    page = entered.get("/").text
    assert "passkeys 1 of" not in page and " · since " not in page


# ---- escaping --------------------------------------------------------------------------

def test_names_render_as_text_everywhere(entered, store):
    csrf = csrf_of(entered)
    pid = store.create_account("<b>bold</b>", "grafana", 2, None)
    store.cancel_invite(store.create_invite(pid, 3600, "admin")[0])
    page = entered.get("/").text
    assert "<b>bold</b>" not in page and "&lt;b&gt;bold&lt;/b&gt;" in page
    assert menu_of(row_of(page, "&lt;b&gt;bold&lt;/b&gt;")) == ["Edit…", "New invite link", "Delete person"]
    page = entered.get(f"/people/{pid}").text
    assert "<b>bold</b>" not in page and "<h1>&lt;b&gt;bold&lt;/b&gt;</h1>" in page
    entered.post(f"/accounts/{pid}/passkeys", data={"csrf": csrf, "back": f"/people/{pid}",
                                                    "max_passkeys": "3"})
    page = entered.get(f"/people/{pid}").text
    assert "Passkey limit of &lt;b&gt;bold&lt;/b&gt;: 3." in page and "<b>bold</b>" not in page


def test_no_inline_script_or_style(entered, store, cfg):
    approved_session(store, cfg, "Styled")
    for path in ("/", f"/people/{account_of(store, 'Styled')}"):
        page = entered.get(path).text
        assert " style=" not in page and "<script>" not in page and "onclick" not in page
    assert admin.STALE_AFTER_DAYS == 30


def test_old_invites_page_redirects(entered):
    r = entered.get("/invites")
    assert r.status_code == 301 and r.headers["location"] == "/"


def test_names_are_unique(store):
    store.create_account("Lisa", "grafana", 1, None)
    with pytest.raises(ValueError, match="already a person called"):
        store.create_account("lisa ", "grafana", 1, None)
