"""Who is an admin: the groups come from the active version. The other test files replace
`admin_groups_of` (conftest.py), and this one uses the real function."""
import asyncio
import logging
import time
import types
from pathlib import Path

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from app import auth, main
from app.auth import admin_groups_of as real_admin_groups_of
from app.control_plane.store import Store
from tests.conftest import TEST_DB, requires_db, session_cookie

AUTH = {"Authorization": "Bearer test-supervisor-token"}


@pytest.fixture(autouse=True)
def _real_groups(_test_admin_is_admin, monkeypatch):
    monkeypatch.setattr(auth, "admin_groups_of", real_admin_groups_of)


def document(groups) -> dict:
    return {"gateway": {"admin": {"admin_groups": groups}}}


def member_of(c: TestClient, *groups: str) -> TestClient:
    c.cookies.set("session", session_cookie({"sub": "u", "groups": list(groups)}))
    return c


def is_admin(c: TestClient, *groups: str) -> bool:
    location = member_of(c, *groups).get("/", follow_redirects=False).headers["location"]
    assert location in ("/spend/dashboard", "/not-authorized")
    allowed = location == "/spend/dashboard"
    assert (c.get("/config", follow_redirects=False).status_code == 200) == allowed
    return allowed


def candidate(doc: dict) -> int:
    """Store the document as a version that the replica `p` is trying."""
    async def go():
        s = await Store.open(TEST_DB)
        try:
            v = await s.create_version(doc, "x", "sha", "oidc:t", "")
            await s.submit_candidate(v["id"])
            await s.claim_candidate("p")
            return v["id"]
        finally:
            await s.close()
    return asyncio.run(go())


def report(c: TestClient, version_id: int, ok: bool) -> None:
    r = c.post(f"/internal/config/{version_id}/report", json={"pod": "p", "ok": ok}, headers=AUTH)
    assert r.status_code == 200


@pytest.mark.parametrize("doc, groups", [
    (document(["Example Admins", "authors"]), ["Example Admins", "authors"]),
    (document(["authors", "${ADMINS}", "x-${ADMINS}", "", 7, None, ["authors"]]), ["authors"]),
    (document("authors"), []),
    (document(None), []),
    ({"gateway": {"admin": ["authors"]}}, []),
    ({"gateway": {"admin": None}}, []),
    ({"gateway": "authors"}, []),
    ({}, []),
])
def test_the_groups_of_a_document(doc, groups):
    assert real_admin_groups_of(doc) == groups


WRITE_OUT = "write the group names out"


@pytest.mark.parametrize("admins, allowed, groups, reason", [
    (["admins"], None, ["admins", "x"], None),
    (["admins"], ["admins"], ["admins"], None),
    (["admins"], ["staff"], ["admins", "staff"], None),       # the sign-in works through `staff`
    (["admins"], ["staff"], ["admins"], "oidc.allowed_groups has none of your groups"),
    (["other"], None, ["admins"], "admin.admin_groups has none of your groups"),
    (["Admins"], None, ["admins"], "admin.admin_groups has none of your groups"),
    (["other"], ["other"], ["admins"], "admin.admin_groups has none of your groups"),
    ([], None, ["admins"], "admin.admin_groups has none of your groups"),
    ("admins", None, ["admins"], "admin.admin_groups has none of your groups"),
    (["admins"], None, "admins", "admin.admin_groups has none of your groups"),
    (["admins"], None, [["admins"], 7], "admin.admin_groups has none of your groups"),
    (["${ADMINS}"], None, ["admins"], WRITE_OUT),
    (["admins", "x-${ADMINS}"], None, ["admins"], WRITE_OUT),
    (["${ADMINS}"], None, ["${ADMINS}"], WRITE_OUT),
    (["admins"], ["${STAFF}"], ["admins"], WRITE_OUT),
    (["admins"], ["${STAFF}", "admins"], ["admins"], None),
])
def test_what_would_lock_the_admin_out(admins, allowed, groups, reason):
    doc = document(admins)
    doc["gateway"]["oidc"] = {} if allowed is None else {"allowed_groups": allowed}
    said = auth.lockout_problem(doc, groups)
    assert (reason in said) if reason else said is None
    if reason and reason != WRITE_OUT:
        assert "list the old and the new one together" in said
        assert "sign in through the new settings" in said and "remove the old one" in said
        assert "Admins" not in said and "staff" not in said


@pytest.mark.parametrize("domains, email, refused", [
    (["example.com"], "me@example.com", False),
    (["other.example", "EXAMPLE.com"], "me@Example.COM", False),
    ([" @example.com "], "me@example.com", False),
    (["example.com"], '"a@b"@example.com', False),
    (["other.example"], "me@example.com", True),
    (["example.com"], "me@mail.example.com", True),            # not a subdomain either
    (["mail.example.com"], "me@example.com", True),
    (["*.example.com", ".example.com", "*"], "me@mail.example.com", True),
    (["me@example.com"], "me@example.com", True),
    # The console can't tell in these cases, so it leaves the decision to the gateway.
    (["other.example"], None, False),
    (["other.example"], "me", False),
    (["other.example"], ["me@example.com"], False),
    (["other.example", "${DOMAIN}"], "me@example.com", False),
    ([], "me@example.com", False),
    ("other.example", "me@example.com", False),
])
def test_an_email_domain_that_would_lock_the_admin_out(domains, email, refused):
    """The gateway 2.1.355 was measured with each kind of domain."""
    doc = document(["admins"])
    doc["gateway"]["oidc"] = {"allowed_email_domains": domains, "allowed_groups": ["admins"]}
    said = auth.lockout_problem(doc, ["admins"], email)
    assert (said is not None) == refused
    if refused:
        assert "oidc.allowed_email_domains" in said and "example" not in said
        assert "list the old and the new one together" in said


def test_without_a_database_the_gateway_decides(monkeypatch):
    asked = []

    async def answer(self, request):
        asked.append(request.url.path)
        return httpx.Response(200, json={"data": []})
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)
    monkeypatch.setattr(main.settings, "control_plane_database_url", "")
    with TestClient(main.app) as c:
        member_of(c, "any-group")
        assert c.get("/spend/dashboard", follow_redirects=False).status_code == 200
        assert asked
        assert c.get("/groups", follow_redirects=False).status_code == 200
        assert "not configured" in c.get("/config", follow_redirects=False).text


@requires_db
def test_a_new_database_lets_nobody_in(truncate_db, caplog):
    with caplog.at_level(logging.WARNING, logger="uvicorn.error"):
        with TestClient(main.app) as c:
            assert not is_admin(c, "authors")
            assert c.get("/spend/dashboard", follow_redirects=False).status_code == 303
    assert "nobody can use the console" in caplog.text


def test_the_log_says_how_many_groups_the_console_ignores(caplog):
    auth.use_admin_groups_of(document(["${OWNERS}", "x-${ADMINS}"]), at_start=True)
    assert "nobody can use the console" in caplog.text
    assert "2 ignored" in caplog.text and "${NAME}" in caplog.text
    assert "OWNERS" not in caplog.text and "ADMINS" not in caplog.text


@requires_db
def test_an_accepted_version_changes_the_groups_at_once(truncate_db):
    with TestClient(main.app) as c:
        report(c, candidate(document(["Authors", "second"])), ok=True)
        assert is_admin(c, "Authors") and is_admin(c, "other", "second")
        assert not is_admin(c, "authors")             # the case counts, as in the gateway
        assert not is_admin(c)

        report(c, candidate(document(["next"])), ok=False)
        assert is_admin(c, "Authors") and not is_admin(c, "next")

        report(c, candidate(document(["next"])), ok=True)
        assert is_admin(c, "next") and not is_admin(c, "Authors")
    with TestClient(main.app) as c:                    # a restart reads the same list
        assert is_admin(c, "next") and not is_admin(c, "Authors")


@requires_db
def test_a_rollback_brings_back_the_admin_groups_of_the_old_version(truncate_db):
    minimal = (Path(__file__).parent / "fixtures" / "gateway.minimal.yaml").read_text()

    def activate(version_id: int) -> None:
        assert c.get("/internal/config/candidate", params={"pod": "p"},
                     headers=AUTH).json()["id"] == version_id
        report(c, version_id, ok=True)

    with TestClient(main.app) as c:
        auth.set_admin_groups(["old-group"])
        member_of(c, "old-group", "new-group")
        for version_id, group in ((1, "old-group"), (2, "new-group")):
            text = minimal.replace("admin_groups: [authors]", f"admin_groups: [{group}]")
            c.post("/config/import", data={"yaml": text, "note": ""})
            c.post(f"/config/versions/{version_id}/publish")
            activate(version_id)
        assert is_admin(c, "new-group") and not is_admin(c, "old-group")
        r = member_of(c, "new-group").post("/config/versions/1/rollback", follow_redirects=False)
        assert "error=" in r.headers["location"]       # it would lock this person out
        member_of(c, "old-group", "new-group")
        c.post("/config/versions/1/rollback")
        activate(3)
        assert is_admin(c, "old-group") and not is_admin(c, "new-group")


@requires_db
def test_a_poll_corrects_the_groups_after_a_lost_answer(truncate_db, monkeypatch, caplog):
    """The database commits the promotion, and the connection breaks before it says so."""
    def poll() -> int:
        return c.get("/internal/config/active", params={"pod": "p"}, headers=AUTH).status_code

    with TestClient(main.app) as c:
        store = c.app.state.store
        commit = store.report_candidate

        async def lose_the_answer(*args):
            await commit(*args)
            raise psycopg.OperationalError("connection lost")

        report(c, candidate(document(["old-group"])), ok=True)
        version_id = candidate(document(["new-group"]))
        send = {"url": f"/internal/config/{version_id}/report", "headers": AUTH,
                "json": {"pod": "p", "ok": True}}
        with monkeypatch.context() as m:
            m.setattr(store, "report_candidate", lose_the_answer)
            assert c.post(**send).status_code == 503
        assert c.post(**send).status_code == 409
        assert is_admin(c, "old-group")

        caplog.set_level(logging.INFO, logger="uvicorn.error")
        caplog.clear()
        assert poll() == poll() == 200
        assert is_admin(c, "new-group") and not is_admin(c, "old-group")
        assert caplog.text.count("console admin gate") == 1      # only the change
        assert "new-group" not in caplog.text


@requires_db
def test_a_poll_without_an_active_version_leaves_no_admin(truncate_db):
    with TestClient(main.app) as c:
        auth.set_admin_groups(["authors"])
        r = c.get("/internal/config/active", headers=AUTH)
        assert r.status_code == 404
        assert not is_admin(c, "authors")


def test_the_not_authorized_page_says_whose_problem_it_is():
    with TestClient(main.app) as c:
        member_of(c, "other")
        auth.set_admin_groups(["authors"])
        page = c.get("/not-authorized").text
        assert "is not a member" in page and "no admin groups yet" not in page
        assert "whoever runs the server can open the setup again" in " ".join(page.split())
        auth.set_admin_groups([])
        c.app.state.store_error = "PoolTimeout: secret-host"
        page = c.get("/not-authorized").text
        assert "no admin groups yet" in page and "is not a member" not in page
        assert "PoolTimeout" not in page and "secret-host" not in page


@requires_db
def test_a_malformed_admin_section_lets_nobody_in(truncate_db):
    with TestClient(main.app) as c:
        report(c, candidate({"gateway": {"admin": "authors"}}), ok=True)
        assert not is_admin(c, "authors")
    with TestClient(main.app) as c:
        assert not is_admin(c, "authors")


def test_nobody_gets_in_until_the_database_answers(monkeypatch):
    """Not even after the connection opens, until the groups are read."""
    calls = {"open": 0, "read": 0, "closed": 0}
    up = False

    async def get_active():
        calls["read"] += 1
        if calls["read"] == 1:
            raise RuntimeError("connection lost")
        return {"document": document(["authors"])}

    async def get_setup():
        return {"completed_at": "2026-01-01"}

    async def close():
        calls["closed"] += 1

    async def open_(url):
        calls["open"] += 1
        if not up:
            raise RuntimeError("connection refused")
        return types.SimpleNamespace(get_active=get_active, get_setup=get_setup,
                                     close=close)

    monkeypatch.setattr(main.settings, "control_plane_database_url", "postgresql://down")
    monkeypatch.setattr(main, "STORE_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(Store, "open", staticmethod(open_))
    auth.set_admin_groups(["authors"])                 # left by an earlier start
    with TestClient(main.app) as c:
        member_of(c, "authors")
        for path in ("/config", "/spend/dashboard"):
            r = c.get(path, follow_redirects=False)
            assert (r.status_code, r.headers["location"]) == (303, "/signin")
        up = True
        deadline = time.time() + 5
        while c.app.state.store is None and time.time() < deadline:
            time.sleep(0.02)
        assert calls["read"] == 2 and calls["closed"] == 1     # the first pool isn't leaked
        r = c.get("/", follow_redirects=False)
        assert r.headers["location"] == "/spend/dashboard"


def test_an_admin_does_not_stay_on_the_not_authorized_page():
    with TestClient(main.app) as c:
        member_of(c, "authors")
        auth.set_admin_groups(["authors"])
        r = c.get("/not-authorized", follow_redirects=False)
        assert (r.status_code, r.headers["location"]) == (303, "/")
