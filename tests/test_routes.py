import asyncio
import html
import json
import re
import time
import types
from pathlib import Path
from urllib.parse import unquote

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app import main
from app.auth import set_admin_groups
from app.config import settings
from app.control_plane.secret_files import SecretFiles
from app.gateway_client import GatewayClient, GatewayError, GatewayUnreachable
from app.main import app
from tests.conftest import (ADMIN_GROUP, admin_claims, gateway_token, requires_db,
                            session_cookie)

FIXTURE = Path(__file__).parent / "fixtures" / "gateway.full.yaml"
MINIMAL = Path(__file__).parent / "fixtures" / "gateway.minimal.yaml"


def client() -> TestClient:
    # `with` runs the lifespan, which opens the store when the env enables it.
    return TestClient(app)


def signed_in() -> TestClient:
    c = TestClient(app)
    # The domain of the client's own address, so that a new session replaces this one.
    c.cookies.set("session", session_cookie(admin_claims()), domain="testserver.local")
    return c


def test_require_admin_lives_in_auth():
    from app.auth import require_admin  # noqa: F401  (import is the assertion)


def test_lifespan_sets_store_and_templates():
    with client() as c:
        assert hasattr(c.app.state, "store")
        assert "group_name" in c.app.state.templates.env.globals


def test_dashboard_redirects_when_signed_out():
    with client() as c:
        r = c.get("/spend/dashboard", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/signin"


def test_signed_in_cookie_helper_is_accepted():
    with signed_in() as c:
        # `/` makes no gateway call (the tests have no gateway): an admin is sent
        # to the dashboard, a non-admin to /not-authorized, signed-out to /signin.
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/spend/dashboard"


def test_config_page_without_control_plane_explains():
    # The page keys off app.state.store (set by the lifespan), not the setting,
    # so simulate "not configured" by clearing the store for one request.
    with signed_in() as c:
        saved = c.app.state.store
        c.app.state.store = None
        try:
            r = c.get("/config")
        finally:
            c.app.state.store = saved
        assert r.status_code == 200
        assert "not configured" in r.text


@requires_db
def test_import_publish_view_cancel_rollback(truncate_db):
    with signed_in() as c:
        # Import a config as version 1.
        r = c.post(
            "/config/import",
            data={"yaml": FIXTURE.read_text(), "note": "seed from a file"},
            follow_redirects=False,
        )
        assert r.status_code == 303
        assert "success=" in r.headers["location"]
        page = c.get("/config").text
        assert "seed from a file" in page and "draft" in page
        assert "oidc:admin-sub-1" in page and "import" in page   # audit tail renders

        # Publish -> candidate; cancel -> draft; publish again.
        r = c.post("/config/versions/1/publish", follow_redirects=False)
        assert r.status_code == 303 and "success=" in r.headers["location"]
        assert "candidate" in c.get("/config").text
        r = c.post("/config/versions/1/cancel", follow_redirects=False)
        assert r.status_code == 303 and "success=" in r.headers["location"]
        assert "candidate" not in c.get("/config").text
        c.post("/config/versions/1/publish")

        # View shows the rendered YAML and explains there is no active yet.
        view = c.get("/config/versions/1").text
        assert "public_url" in view and "No active version" in view

        # Promote via the supervisor API so rollback has something to roll from.
        auth = {"Authorization": "Bearer test-supervisor-token"}
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=auth)
        assert "candidate</span> on p\n" in c.get("/config").text
        c.post("/internal/config/1/report", json={"pod": "p", "ok": True}, headers=auth)

        # A second import with a changed value diffs against the active version.
        changed = FIXTURE.read_text().replace("port: 8080", "port: 8081")
        c.post("/config/import", data={"yaml": changed, "note": "port 8081"},
               follow_redirects=False)
        view2 = c.get("/config/versions/2").text
        assert "-  port: 8080" in view2 and "+  port: 8081" in view2

        # Rollback of the active version creates a new candidate with its document.
        r = c.post("/config/versions/1/rollback", follow_redirects=False)
        assert r.status_code == 303
        assert "candidate" in c.get("/config").text


@requires_db
def test_import_rejects_literal_secret(truncate_db):
    with signed_in() as c:
        leaked = FIXTURE.read_text().replace("${GATEWAY_POSTGRES_URL}", "postgres://u:p@h/db")
        r = c.post("/config/import", data={"yaml": leaked, "note": ""}, follow_redirects=False)
        assert r.status_code == 303
        assert "literal secret" in unquote(r.headers["location"])


def _store_run(coro_fn):
    """One-shot store call from a sync test -- the pattern tests/test_store.py uses."""
    import asyncio
    from app.control_plane.store import Store
    from tests.conftest import TEST_DB

    async def go():
        s = await Store.open(TEST_DB)
        try:
            return await coro_fn(s)
        finally:
            await s.close()

    return asyncio.run(go())


def seed_bad_row() -> int:
    """A row that bypassed the validator: its stored text fails it."""
    return _store_run(lambda s: s.create_version(
        {"gateway": {"listen": {}}}, "listen: {}\n", "sha-bad", "oidc:tester",
        "row that bypassed the validator"))["id"]


@requires_db
def test_config_lists_the_newest_ten_plus_active_and_shows_all_on_request(truncate_db):
    ids = [seed_bad_row() for _ in range(13)]

    async def activate_oldest_and_audit(s):
        async with s._pool.connection() as conn:
            await conn.execute("UPDATE control_plane.config_versions SET state = 'active' "
                               "WHERE id = %s", (ids[0],))
        for i in ids:
            await s.audit("oidc:tester", "import", i, {})
    _store_run(activate_oldest_and_audit)

    def rows(page, section):
        return page.split(f'id="{section}"')[1].split("</table>")[0].count("<tr>") - 1

    with signed_in() as c:
        page = c.get("/config").text
        assert rows(page, "versions") == 11          # newest 10 + the older active row
        assert f'href="/config/versions/{ids[0]}"' in page
        assert f'href="/config/versions/{ids[2]}"' not in page.split('id="changes"')[0]
        assert "11 shown of 13" in page and "10 shown of 13" in page
        page = c.get("/config?versions=all&changes=all").text
        assert rows(page, "versions") == 13 and rows(page, "changes") == 13
        assert "Show latest 10" in page and "Show all" not in page
    # retention is untouched: every version and event is still stored
    assert _store_run(lambda s: s.count_versions()) == 13
    assert _store_run(lambda s: s.count_audit()) == 13


@requires_db
def test_import_refuses_a_document_the_text_validator_rejects(truncate_db):
    """The banner carries the validator's own line, never the value, and the refusal leaves
    neither a version row nor an audit row."""
    import yaml as _yaml
    d = _yaml.safe_load(FIXTURE.read_text())
    d["oidc"]["allowed_groups"] = "hunter2"
    text = _yaml.safe_dump(d, sort_keys=False, allow_unicode=True, width=1000)
    with signed_in() as c:
        r = c.post("/config/import", data={"yaml": text, "note": "bad"}, follow_redirects=False)
        assert r.status_code == 303
        location = unquote(r.headers["location"])
        assert "oidc: allowed_groups must be a non-empty list" in location
        assert "hunter2" not in location
    assert _store_run(lambda s: s.list_versions()) == []
    assert _store_run(lambda s: s.list_audit()) == []      # nothing was mutated


@requires_db
def test_publish_refuses_a_draft_whose_stored_text_fails_the_validator(truncate_db):
    """Save AND publish: a row that bypassed the validator is caught at publish and
    stays a draft."""
    vid = seed_bad_row()
    with signed_in() as c:
        r = c.post(f"/config/versions/{vid}/publish", follow_redirects=False)
        assert r.status_code == 303
        assert "top level: missing section(s)" in unquote(r.headers["location"])
        assert "candidate" not in c.get("/config").text
    # The refusal precedes store.audit, so a refused publish audits nothing.
    assert _store_run(lambda s: s.list_audit()) == []
    assert [v["state"] for v in _store_run(lambda s: s.list_versions())] == ["draft"]


@requires_db
def test_rollback_refuses_a_source_that_fails_the_validator_and_creates_no_draft(truncate_db):
    vid = seed_bad_row()
    with signed_in() as c:
        r = c.post(f"/config/versions/{vid}/rollback", follow_redirects=False)
        assert r.status_code == 303
        assert "top level: missing section(s)" in unquote(r.headers["location"])
    assert [v["id"] for v in _store_run(lambda s: s.list_versions())] == [vid]
    # Refused BEFORE the draft is created, so there is nothing to audit either.
    assert _store_run(lambda s: s.list_audit()) == []


@requires_db
@pytest.mark.parametrize("action", ["publish", "rollback"])
def test_a_stored_version_that_sends_an_own_secret_is_refused_with_the_reason(truncate_db, action):
    """It was saved before the rule existed."""
    document = yaml.safe_load(FIXTURE.read_text())
    document["upstreams"][0]["auth"] = {"api_key": "${GATEWAY_JWT_SECRET}"}
    vid = _store_run(lambda s: s.create_version(
        {"gateway": document}, yaml.safe_dump(document), "sha", "oidc:tester", "old"))["id"]
    with signed_in() as c:
        page = html.unescape(c.post(f"/config/versions/{vid}/{action}").text)
    assert "upstreams[0].auth.api_key holds one of the gateway's own secrets" in page
    assert "GATEWAY_JWT_SECRET" not in page
    assert [v["state"] for v in _store_run(lambda s: s.list_versions())] == ["draft"]


@requires_db
def test_publish_twice_is_a_clean_error(truncate_db):
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "a"})
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "b"})
        c.post("/config/versions/1/publish")
        r = c.post("/config/versions/2/publish", follow_redirects=False)
        assert "already the candidate" in unquote(r.headers["location"])


def test_config_requires_admin():
    with TestClient(app) as c:
        r = c.get("/config", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/signin"


@requires_db
def test_non_admin_cannot_read_or_write_config(truncate_db):
    """/config/* never round-trips to the gateway, so require_admin is the only gate."""
    import psycopg
    from tests.conftest import TEST_DB

    claims = {"sub": "u1", "email": "u@example.test", "groups": ["not-the-admin-group"]}
    with TestClient(app) as c:
        c.cookies.set("session", session_cookie(claims))
        assert c.get("/config", follow_redirects=False).headers["location"] == "/signin"
        posts = [
            ("/config/import", {"data": {"yaml": FIXTURE.read_text(), "note": ""}}),
            ("/config/versions/1/publish", {}),
            ("/config/versions/1/cancel", {}),
            ("/config/versions/1/rollback", {}),
        ]
        for path, kw in posts:
            r = c.post(path, follow_redirects=False, **kw)
            assert r.status_code == 303 and r.headers["location"] == "/signin", path
    with psycopg.connect(TEST_DB) as conn:
        count = conn.execute("SELECT count(*) FROM control_plane.config_versions").fetchone()[0]
        assert count == 0


AUTH = {"Authorization": "Bearer test-supervisor-token"}


def _promote_v1(c: TestClient) -> None:
    c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "a"})
    c.post("/config/versions/1/publish")
    c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
    c.post("/internal/config/1/report", json={"pod": "p", "ok": True}, headers=AUTH)


@requires_db
def test_rollback_copy_is_byte_identical_to_source(truncate_db):
    """JSONB reorders keys: a rollback must copy the stored text, not re-render."""
    import psycopg
    from tests.conftest import TEST_DB

    with signed_in() as c:
        _promote_v1(c)
        c.post("/config/versions/1/rollback")
        assert "Identical to the active version" in c.get("/config/versions/2").text
    with psycopg.connect(TEST_DB) as conn:
        rows = conn.execute(
            "SELECT rendered_sha, rendered FROM control_plane.config_versions ORDER BY id"
        ).fetchall()
    assert rows[1] == rows[0]


@requires_db
def test_rollback_blocked_by_candidate_still_audits_the_draft(truncate_db):
    with signed_in() as c:
        _promote_v1(c)
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "b"})
        c.post("/config/versions/2/publish")
        r = c.post("/config/versions/1/rollback", follow_redirects=False)
        assert "already the candidate" in unquote(r.headers["location"])
        page = c.get("/config").text
        assert "rollback to v1" in page          # the draft exists ...
        assert "from_version: 1" in page         # ... and the audit tail shows who made it


@requires_db
def test_untrusted_text_is_escaped_in_config_pages(truncate_db):
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "<b>note</b>"})
        c.post("/config/versions/1/publish")
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post(
            "/internal/config/1/report",
            json={"pod": "p", "ok": False, "failure": "<script>alert(1)</script>"},
            headers=AUTH,
        )
        listing = c.get("/config").text
        assert "<b>note</b>" not in listing and "&lt;b&gt;note" in listing
        view = c.get("/config/versions/1").text
        assert "<script>" not in view and "&lt;script&gt;" in view
        flash = c.get("/config?error=<script>x</script>").text
        assert "<script>x" not in flash


def test_readyz_is_200_when_the_store_is_up_or_the_control_plane_is_off():
    with client() as c:
        r = c.get("/readyz")
        assert r.status_code == 200 and r.json() == {"ready": True}


def test_readyz_is_503_while_a_configured_store_is_down(monkeypatch):
    from app import main as m
    from app.control_plane.store import Store

    async def refuse(url):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(m.settings, "control_plane_database_url", "postgresql://down")
    monkeypatch.setattr(m, "STORE_RETRY_SECONDS", 3600)    # no second attempt in this test
    monkeypatch.setattr(Store, "open", staticmethod(refuse))
    with client() as c:
        r = c.get("/readyz")
        assert r.status_code == 503
        assert r.json() == {"ready": False, "reason": "RuntimeError"}   # class only, no text
        assert c.get("/healthz").status_code == 200    # liveness is unconditional


def test_store_open_is_retried_in_the_background(monkeypatch):
    from app import main as m
    from app.control_plane.store import Store
    calls = {"n": 0}

    async def close():
        pass

    async def get_active():
        return None

    async def get_setup():
        return {"completed_at": "2026-01-01"}

    async def flaky_open(url):
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError(f"attempt {calls['n']} refused")
        return types.SimpleNamespace(close=close, get_active=get_active, get_setup=get_setup,
                                     opened=True)

    monkeypatch.setattr(m.settings, "control_plane_database_url", "postgresql://flaky")
    monkeypatch.setattr(m, "STORE_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(Store, "open", staticmethod(flaky_open))
    with client() as c:
        deadline = time.time() + 5
        while c.app.state.store is None and time.time() < deadline:
            time.sleep(0.02)
        assert getattr(c.app.state.store, "opened", False) and calls["n"] == 3
        assert c.app.state.store_error is None
        assert c.get("/readyz").status_code == 200


def test_config_page_lists_the_gateway_pods(truncate_db):
    from tests.test_internal_api import AUTH, seed
    vid = seed()
    with signed_in() as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        c.post(f"/internal/config/{vid}/report", json={"pod": "pod-a", "ok": True}, headers=AUTH)
        c.get("/internal/config/active", headers=AUTH,
              params={"pod": "pod-a", "current_sha": "sha-1", "current_id": vid})
        c.get("/internal/config/active", headers=AUTH,
              params={"pod": "pod-b", "current_sha": "old", "current_id": ""})
        c.get("/internal/config/active", headers=AUTH,
              params={"pod": "pod-c", "current_sha": "", "current_id": ""})
        r = c.get("/config")
        assert r.status_code == 200 and "Gateway pods" in r.text

        def row(pod):   # the pod's table row -- the versions table also says "active"
            i = r.text.index(f"data-label=\"Pod\">{pod}</td>")
            return r.text[i:i + 500]

        assert "badge--success\">active" in row("pod-a")
        assert "badge--warning\">behind" in row("pod-b")
        assert "badge--warning\">unversioned" in row("pod-c")


def test_config_page_marks_a_pod_that_stopped_polling_as_stale(truncate_db):
    """The frozen-table case: a pod served the active sha, then went silent, and
    nothing else polls -- so nothing prunes. The page must not say `active` in green
    about a pod nobody can find."""
    import psycopg
    from tests.conftest import TEST_DB
    from tests.test_internal_api import AUTH, seed
    vid = seed()
    with signed_in() as c:
        c.get("/internal/config/candidate", params={"pod": "gone"}, headers=AUTH)
        c.post(f"/internal/config/{vid}/report", json={"pod": "gone", "ok": True}, headers=AUTH)
        c.get("/internal/config/active", headers=AUTH,
              params={"pod": "gone", "current_sha": "sha-1", "current_id": vid})
        c.get("/internal/config/active", headers=AUTH,         # would be `behind`
              params={"pod": "gone-behind", "current_sha": "old", "current_id": ""})
        c.get("/internal/config/active", headers=AUTH,         # would be `unversioned`
              params={"pod": "gone-nosha", "current_sha": "", "current_id": ""})
        with psycopg.connect(TEST_DB) as conn:
            conn.execute(
                "UPDATE control_plane.pod_status SET seen_at = now() - interval '11 minutes'")
        r = c.get("/config")
        assert r.status_code == 200

        def row(pod):
            i = r.text.index(f"data-label=\"Pod\">{pod}</td>")
            return r.text[i:i + 500]

        assert "badge--warning\">stale" in row("gone")
        assert "badge--success" not in row("gone")
        # `stale` is decided before the sha, so it beats the other two arms as well.
        assert "badge--warning\">stale" in row("gone-behind")
        assert "badge--warning\">stale" in row("gone-nosha")
        assert "<strong>stale:</strong>" in r.text     # the legend explains it


def test_config_pages_turn_a_db_outage_into_the_banner_redirect(truncate_db, monkeypatch):
    import psycopg

    async def down(*a, **kw):
        raise psycopg.OperationalError("connection refused")

    with signed_in() as c:
        monkeypatch.setattr(c.app.state.store, "get_version", down)
        r = c.get("/config/versions/1", follow_redirects=False)
        assert r.status_code == 303
        assert r.headers["location"].startswith("/config?error=Control%20plane%20database")


# The page sends every provider's field. Blank means the model's own ID on the first one.
ADD_MODEL = {"model_id": "claude-opus-6", "label": "Opus 6",
             "upstream": "anthropic", "upstream_id": ""}


def _import_fixture(c) -> None:
    c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "base"},
           follow_redirects=False)


@requires_db
def test_models_page_lists_bare_rows_and_every_one_can_go(truncate_db):
    with signed_in() as c:
        _import_fixture(c)
        page = c.get("/config/models?version=1").text
        assert "claude-opus-5" in page and "claude-fable-5" in page
        assert "claude-opus-5[1m]" not in page        # an older twin is never its own line
        assert "Add model" in page
        assert page.count("/config/models/remove") == 5   # the fixture's bare rows
        assert "badge--info\">required" not in page


@requires_db
def test_add_model_creates_a_draft_with_one_row_and_audits_it(truncate_db):
    with signed_in() as c:
        _import_fixture(c)
        r = c.post("/config/models/add?version=1",
                   data=ADD_MODEL,
                   follow_redirects=False)
        assert r.status_code == 303
        assert "success=" in r.headers["location"]
    versions = _store_run(lambda s: s.list_versions())
    assert len(versions) == 2
    rendered = versions[0]["rendered"]
    assert "claude-opus-6" in rendered and "claude-opus-6[1m]" not in rendered
    assert [a["action"] for a in _store_run(lambda s: s.list_audit())][0] == "catalog_edit"


PROVIDERS = [{"provider": "anthropic", "auth": {"api_key": "${DIRECT_KEY}"}},
             {"provider": "bedrock", "name": "my cloud: eu.1", "region": "us-east-1", "auth": {}},
             {"provider": "bedrock", "name": 'q"<b>', "region": "us-east-1", "auth": {}}]


def _import_with_providers(c, upstreams=PROVIDERS) -> None:
    import yaml as _yaml
    text = _yaml.safe_dump({**_yaml.safe_load(FIXTURE.read_text()), "upstreams": upstreams},
                           sort_keys=False, width=1000)
    r = c.post("/config/import", data={"yaml": text, "note": "base"}, follow_redirects=False)
    assert "success=" in r.headers["location"], unquote(r.headers["location"])


def _newest_map(model_id: str) -> dict:
    rows = _store_run(lambda s: s.list_versions())[0]["document"]["gateway"]["models"]
    return {m["id"]: m["upstream_model"] for m in rows}[model_id]


@requires_db
def test_map_drafts_the_ids_under_any_provider_name_and_audits_it(truncate_db):
    with signed_in() as c:
        _import_with_providers(c)
        r = c.post("/config/models/map?version=1", data={
            "model_id": " claude-opus-5 ", "upstream": [u.get("name", "anthropic")
                                                        for u in PROVIDERS],
            "upstream_id": ["", " anthropic.claude-x-v1:0 ", "arn:x/y"]}, follow_redirects=False)
        assert unquote(r.headers["location"]) == (
            "/config/models?success=Version 2 saved as a draft (models: map claude-opus-5)"
            "&version=2")
        page = c.get("/config/models?version=2").text
    want = {"my cloud: eu.1": "anthropic.claude-x-v1:0", 'q"<b>': "arn:x/y"}
    assert _newest_map("claude-opus-5") == _newest_map("claude-opus-5[1m]") == want
    assert 'value="anthropic.claude-x-v1:0"' in page and 'value="arn:x/y"' in page
    assert "<b>" not in page and 'q&#34;&lt;b&gt;' in page
    assert _store_run(lambda s: s.list_versions())[0]["note"] == "models: map claude-opus-5"
    audit = _store_run(lambda s: s.list_audit())[0]
    assert (audit["action"], audit["actor"]) == ("catalog_edit", "oidc:admin-sub-1")
    assert audit["detail"] == {"action": "map", "model_id": "claude-opus-5", "base_version": 1}


@requires_db
def test_add_takes_an_id_for_each_provider(truncate_db):
    with signed_in() as c:
        _import_with_providers(c)
        r = c.post("/config/models/add?version=1", data={
            **ADD_MODEL, "upstream": ["anthropic", "my cloud: eu.1"],
            "upstream_id": ["claude-opus-6", "my-deployment"]}, follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
        assert _newest_map("claude-opus-6") == {
            "anthropic": "claude-opus-6", "my cloud: eu.1": "my-deployment"}
        c.post("/config/models/add?version=1", data=ADD_MODEL)
    assert _newest_map("claude-opus-6") == {"anthropic": "claude-opus-6"}


@requires_db
@pytest.mark.parametrize("action", ["map", "add"])
@pytest.mark.parametrize("fields,reason", [
    ({}, "the form has no upstream, upstream_id"),
    ({"upstream": "anthropic"}, "the form has no upstream_id"),
    ({"upstream": ["anthropic", "my cloud: eu.1"], "upstream_id": "typed-value"},
     "one upstream_id for each upstream"),
    ({"upstream": "typed-name", "upstream_id": "typed-value"}, "not the name of a provider"),
    ({"upstream": "anthropic", "upstream_id": "typed-value[1m]"}, "without [1m]"),
])
def test_a_bad_provider_form_saves_nothing_and_quotes_nothing(truncate_db, action, fields, reason):
    with signed_in() as c:
        _import_with_providers(c)
        model = "claude-opus-5" if action == "map" else "claude-opus-6"
        r = c.post(f"/config/models/{action}?version=1",
                   data={"model_id": model, "label": "Opus", **fields}, follow_redirects=False)
        location = unquote(r.headers["location"])
        assert location.startswith("/config/models?error=Model catalog: ") and reason in location
        assert "typed-" not in location and location.endswith("&version=1")
        assert "alert--error" in c.get(r.headers["location"]).text
    assert len(_store_run(lambda s: s.list_versions())) == 1


@requires_db
def test_blanking_every_provider_of_a_model_is_refused(truncate_db):
    with signed_in() as c:
        _import_fixture(c)
        r = c.post("/config/models/map?version=1", data={
            "model_id": "claude-opus-5", "upstream": "anthropic", "upstream_id": " "},
            follow_redirects=False)
    assert "at least one provider must serve the model" in unquote(r.headers["location"])
    assert len(_store_run(lambda s: s.list_versions())) == 1


@requires_db
def test_the_page_has_a_field_for_each_provider_and_explains_the_order(truncate_db):
    with signed_in() as c:
        _import_fixture(c)
        one = c.get("/config/models?version=1").text
        _import_with_providers(c)
        three = c.get("/config/models?version=2").text
    # five models and the add form
    assert one.count('name="upstream_id"') == one.count('name="upstream"') == 6
    assert three.count('name="upstream_id"') == three.count('name="upstream"') == 18
    assert one.count(">Save IDs<") == three.count(">Save IDs<") == 5
    note = "The gateway tries the providers from left to right"
    assert note in three and note not in one


@requires_db
def test_each_field_on_the_page_belongs_to_the_provider_it_names(truncate_db):
    field = re.compile(r'<label for="([^"]+)">([^<]+)</label>\s*'
                       r'<input type="hidden" name="upstream" value="([^"]*)">\s*'
                       r'<input type="text" id="([^"]+)" name="upstream_id"(?: value="([^"]*)")?')
    names = [u.get("name", "anthropic") for u in PROVIDERS]
    with signed_in() as c:
        _import_with_providers(c)
        c.post("/config/models/map?version=1", data={
            "model_id": "claude-opus-5", "upstream": names, "upstream_id": ["id-1", "", "id-3"]})
        page = c.get("/config/models?version=2").text
    rows = [[html.unescape(x) for x in f] for f in field.findall(page)]
    # five models and the add form
    assert [upstream for _, _, upstream, _, _ in rows] == names * 6
    assert [label.removeprefix("ID at ") for _, label, *_ in rows] == names * 6
    assert all(f[0] == f[3] for f in rows) and len({f[3] for f in rows}) == 18
    first = page[page.index('aria-label="IDs of claude-opus-5"'):]
    assert [f[4] for f in field.findall(first)[:3]] == ["id-1", "", "id-3"]
    forms = re.findall(r'action="/config/models/map([^"]*)"[^>]*aria-label="IDs of ([^"]+)">\s*'
                       r'<input type="hidden" name="model_id" value="([^"]+)">', page)
    assert len(forms) == 5 and all(q == "?version=2" and a == b for q, a, b in forms)


@requires_db
def test_saving_the_ids_repairs_a_stored_map_that_is_not_a_mapping(truncate_db):
    import yaml as _yaml
    gateway = _yaml.safe_load(FIXTURE.read_text())
    row = gateway["models"][0]
    row["upstream_model"] = "text"
    _store_run(lambda s: s.create_version(
        {"gateway": gateway}, FIXTURE.read_text(), "0" * 64, "oidc:tester", "malformed"))
    with signed_in() as c:
        r = c.post("/config/models/map?version=1", data={
            "model_id": row["id"], "upstream": "anthropic", "upstream_id": "x"},
            follow_redirects=False)
    assert "success=" in r.headers["location"], unquote(r.headers["location"])
    assert _newest_map(row["id"]) == {"anthropic": "x"}


def test_a_token_without_groups_is_not_an_admin():
    claims = {k: v for k, v in admin_claims().items() if k != "groups"}
    with TestClient(app) as c:
        set_admin_groups([ADMIN_GROUP])
        c.cookies.set("session", session_cookie(claims))
        r = c.get("/config", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/signin"


def test_map_needs_a_sign_in():
    with TestClient(app) as c:
        r = c.post("/config/models/map", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/signin"


@requires_db
@pytest.mark.parametrize("section,value", [
    ("models", "text"), ("models", ["text"]), ("models", [{"id": "m", "upstream_model": "text"}]),
    ("upstreams", None), ("upstreams", "text"), ("upstreams", ["text"])])
def test_a_malformed_stored_catalog_is_a_page_not_a_500(truncate_db, section, value):
    import yaml as _yaml
    gateway = {**_yaml.safe_load(FIXTURE.read_text()), section: value}
    _store_run(lambda s: s.create_version(
        {"gateway": gateway}, FIXTURE.read_text(), "0" * 64, "oidc:tester", "malformed"))
    with signed_in() as c:
        page = c.get("/config/models?version=1")
        assert page.status_code == 200
        # A map that isn't a mapping shows as blank fields.
        assert ("alert--error" in page.text) == (not isinstance(value, list) or value == ["text"])
        r = c.post("/config/models/map?version=1", data={
            "model_id": "m", "upstream": "anthropic", "upstream_id": "x"}, follow_redirects=False)
        assert r.status_code == 303
        if section == "upstreams":      # the page has no provider fields, and a reload adds none
            r = c.post("/config/models/add?version=1", data={"model_id": "n", "label": "N"},
                       follow_redirects=False)
            assert "no usable provider" in unquote(r.headers["location"])


@requires_db
def test_make_default_drafts_the_model_first_without_losing_any(truncate_db):
    with signed_in() as c:
        _import_fixture(c)
        r = c.post("/config/models/promote?version=1", data={"model_id": "claude-sonnet-5"},
                   follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
        page = c.get("/config/models?version=2").text
        # five bare rows: every one but the first offers the button
        assert page.count('action="/config/models/promote') == 4
        assert "first row is Claude Desktop" in page
    new, old = _store_run(lambda s: s.list_versions())[:2]
    ids = [[m["id"] for m in ver["document"]["gateway"]["models"]] for ver in (new, old)]
    assert ids[0][:2] == ["claude-sonnet-5", "claude-sonnet-5[1m]"]
    assert sorted(ids[0]) == sorted(ids[1])
    audit = _store_run(lambda s: s.list_audit())[0]
    assert audit["action"] == "catalog_edit" and audit["detail"]["action"] == "promote"


@requires_db
def test_removing_the_auto_mode_model_creates_a_draft(truncate_db):
    import yaml as _yaml
    d = _yaml.safe_load(FIXTURE.read_text())
    d["managed"]["policies"][-1]["cli"]["env"]["ANTHROPIC_DEFAULT_SONNET_MODEL"] = \
        "claude-opus-5[1m]"
    with signed_in() as c:
        c.post("/config/import", data={"yaml": _yaml.safe_dump(d, sort_keys=False, width=1000),
                                       "note": "base"}, follow_redirects=False)
        r = c.post("/config/models/remove?version=1", data={"model_id": "claude-sonnet-5"},
                   follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
    assert "id: claude-sonnet-5" not in _store_run(lambda s: s.list_versions())[0]["rendered"]
    audit = _store_run(lambda s: s.list_audit())[0]
    assert audit["action"] == "catalog_edit" and audit["detail"]["action"] == "remove"


@requires_db
def test_relabel_moves_both_halves(truncate_db):
    with signed_in() as c:
        _import_fixture(c)
        c.post("/config/models/relabel?version=1",
               data={"model_id": "claude-opus-5", "label": "Opus 5.1"}, follow_redirects=False)
    rendered = _store_run(lambda s: s.list_versions())[0]["rendered"]
    import yaml as _yaml
    rows = {m["id"]: m for m in _yaml.safe_load(rendered)["models"]}
    assert rows["claude-opus-5"]["label"] == rows["claude-opus-5[1m]"]["label"] == "Opus 5.1"


@requires_db
def test_removing_a_row_an_env_pin_points_at_is_refused_by_the_validator(truncate_db):
    """The cli.env pins are a different section edited on a different page; the editor never
    touches them. render_checked is what catches the orphan, and the banner must carry the
    validator's OWN line -- this is the coupling that makes a catalog edit non-obvious."""
    with signed_in() as c:
        _import_fixture(c)
        before = len(_store_run(lambda s: s.list_versions()))
        r = c.post("/config/models/remove?version=1", data={"model_id": "claude-opus-5"},
                   follow_redirects=False)
        assert r.status_code == 303
        loc = unquote(r.headers["location"])
        assert "names a model that is not in models" in loc, loc
    assert len(_store_run(lambda s: s.list_versions())) == before


@requires_db
def test_a_catalog_edit_carries_the_policy_section_forward_unchanged(truncate_db):
    """`_catalog_save` calls validate_document as well as render_checked. On the raw fixture
    validate_document is a no-op (no policy, no mcp), so deleting it leaves the suite green.
    This exercises the base shape where it actually does work."""
    from app.control_plane.model import (attach_policy, import_gateway_yaml,
                                         render_gateway_yaml, sha256_of)
    from tests.test_policy_merge import policy_with_lane
    from tests.test_policy_model import FIXTURE as POLICY_BASE
    doc = attach_policy(import_gateway_yaml(POLICY_BASE.read_text()), policy_with_lane())
    rendered = render_gateway_yaml(doc)
    vid = _store_run(lambda s: s.create_version(
        doc, rendered, sha256_of(rendered), "oidc:tester", "policy base"))["id"]
    with signed_in() as c:
        r = c.post(f"/config/models/add?version={vid}",
                   data=ADD_MODEL,
                   follow_redirects=False)
        assert r.status_code == 303, r.headers.get("location")
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
    new = _store_run(lambda s: s.list_versions())[0]
    # Equality, not presence: a mutator that emptied policy to {} would pass `"policy" in`.
    # (The mcp half is covered at unit level -- test_catalog.py -- because POLICY_BASE carries
    # no document-level mcp section; the name says policy only for that reason.)
    assert new["document"]["policy"] == doc["policy"], "a catalog edit must not alter policy"
    assert "claude-opus-6" in new["rendered"]


@requires_db
def test_the_models_page_explains_instead_of_looping_when_the_store_is_down(truncate_db):
    """A GET that redirects to ITSELF loops forever while the control plane is unreachable --
    the admin gets ERR_TOO_MANY_REDIRECTS instead of the banner. /config explains; this page
    must send them there, as /config/policy does."""
    from app.main import app as _app
    with signed_in() as c:
        saved = getattr(_app.state, "store", None)
        _app.state.store = None
        try:
            for path in ("/config/models", "/config/mcp"):
                r = c.get(path, follow_redirects=False)
                assert r.status_code == 303
                assert r.headers["location"].startswith("/config?"), path
        finally:
            _app.state.store = saved


@requires_db
def test_a_catalog_edit_still_runs_validate_document_not_only_the_text_validator(truncate_db):
    """`_catalog_save` calls validate_document AND render_checked, and only the first catches a
    document carrying both a hand-authored `gateway.managed` and a `policy` section: the render
    DERIVES managed from the policy, so the rendered text comes out clean and the text
    validator passes it. Without this test, deleting validate_document would leave the suite
    green."""
    from app.control_plane.model import (attach_policy, import_gateway_yaml,
                                         render_gateway_yaml, sha256_of)
    from tests.test_policy_merge import policy_with_lane
    from tests.test_policy_model import FIXTURE as POLICY_BASE
    doc = attach_policy(import_gateway_yaml(POLICY_BASE.read_text()), policy_with_lane())
    rendered = render_gateway_yaml(doc)
    doc["gateway"]["managed"] = {"policies": [{"match": {}}]}     # the second source
    vid = _store_run(lambda s: s.create_version(
        doc, rendered, sha256_of(rendered), "oidc:tester", "two managed sources"))["id"]
    before = len(_store_run(lambda s: s.list_versions()))
    with signed_in() as c:
        r = c.post(f"/config/models/add?version={vid}",
                   data=ADD_MODEL,
                   follow_redirects=False)
        assert r.status_code == 303
        assert "one source only" in unquote(r.headers["location"]), unquote(r.headers["location"])
    assert len(_store_run(lambda s: s.list_versions())) == before


def test_a_member_of_the_second_admin_group_is_a_console_admin():
    # Console admins == gateway admins: any group in the list gates the UI, not only [0].
    # Negative control (a group in neither) stays refused -- same session shape.
    first, second = "11111111-2222-3333-4444-555555555555", "00000000-0000-4000-8000-000000000005"
    with TestClient(app) as c:
        set_admin_groups([first, second])      # after the start, which sets them too
        c.cookies.set("session", session_cookie(
            {"sub": "u2", "email": "second@example.test", "groups": [second]}))
        assert c.get("/config", follow_redirects=False).status_code == 200
        c.cookies.set("session", session_cookie(
            {"sub": "u3", "email": "x@example.test", "groups": ["not-an-admin-group"]}))
        assert c.get("/config", follow_redirects=False).headers["location"] == "/signin"


def test_index_routes_each_admin_group_member_to_the_dashboard():
    # Both list positions reach the dashboard (a [0]-only OR a [-1]-only regression fails
    # one of them); an empty groups claim is the first assertion of the /not-authorized
    # redirect anywhere in the suite. No DB needed: index() never touches the store.
    first, second = "11111111-2222-3333-4444-555555555555", "00000000-0000-4000-8000-000000000005"
    with TestClient(app) as c:
        set_admin_groups([first, second])
        for g in (first, second):
            c.cookies.set("session", session_cookie({"sub": g, "groups": [g]}))
            assert c.get("/", follow_redirects=False).headers["location"] == "/spend/dashboard"
        c.cookies.set("session", session_cookie({"sub": "u", "groups": []}))
        assert c.get("/", follow_redirects=False).headers["location"] == "/not-authorized"


@requires_db
def test_a_broken_yaml_import_keeps_the_pasted_text_out_of_the_url(truncate_db):
    broken = "listen: {}\noidc:\n  client_secret: 'hunter2-secret' oops\n"
    with signed_in() as c:
        r = c.post("/config/import", data={"yaml": broken, "note": ""}, follow_redirects=False)
    error = unquote(r.headers["location"])
    assert r.status_code == 303 and "not valid YAML" in error and "line 3" in error
    assert "hunter2" not in error


WARNING_HEADING = "Less strict than the defaults"


def _import(c, text: str, note: str = "") -> None:
    r = c.post("/config/import", data={"yaml": text, "note": note}, follow_redirects=False)
    assert "success=" in r.headers["location"], unquote(r.headers["location"])


@requires_db
def test_a_version_page_lists_its_warnings(truncate_db):
    with signed_in() as c:
        _import(c, FIXTURE.read_text())
        _import(c, FIXTURE.read_text().replace("ttl_hours: 8", "ttl_hours: 24"))
        assert WARNING_HEADING not in c.get("/config/versions/1").text
        page = c.get("/config/versions/2").text
    section = page.split('id="warnings"')[1].split("Diff against")[0]      # above the diff
    assert f"<h2>{WARNING_HEADING}" in section
    assert section.count("<li>") == 1 and "ttl_hours is above 8" in section


@requires_db
def test_the_versions_table_counts_warnings_beside_publish(truncate_db):
    with signed_in() as c:
        _import(c, FIXTURE.read_text())
        _import(c, FIXTURE.read_text().replace("ttl_hours: 8", "ttl_hours: 24"))
        _import(c, MINIMAL.read_text())
        page = c.get("/config").text

        def row(n):
            return page.split(f'<a href="/config/versions/{n}">')[1].split("</tr>")[0]

        assert "warning" not in row(1)
        for n, count in ((2, "1 warning"), (3, "3 warnings")):
            assert f'<a href="/config/versions/{n}#warnings">{count}</a>' in row(n)
            confirm = row(n).split('data-confirm="')[1].split('"')[0]
            assert f"This version has {count}, listed on its page." in confirm
        c.post("/config/versions/3/publish")
        page = c.get("/config").text
        assert "#warnings" not in row(3)                 # nothing to publish on this row

        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/internal/config/3/report", json={"pod": "p", "ok": True}, headers=AUTH)
        page = c.get("/config").text
        assert "Roll back to this" in row(3)             # it publishes a copy, warnings included
        assert '<a href="/config/versions/3#warnings">3 warnings</a>' in row(3)
        confirm = row(3).split('data-confirm="')[1].split('"')[0]
        assert "This version has 3 warnings, listed on its page." in confirm


@requires_db
def test_the_versions_table_says_which_changes_are_your_own(truncate_db):
    with signed_in() as c:
        _import(c, FIXTURE.read_text())
        _store_run(lambda s: s.create_version({}, "x", "f" * 64, "oidc:somebody-else", "theirs"))
        page = c.get("/config").text
    table = page.split('id="versions"')[1].split("</table>")[0]
    theirs, mine = table.split("<tbody>")[1].split("</tr>")[:2]
    assert ">you<" in mine and 'title="oidc:admin-sub-1"' in mine
    assert ">you<" not in theirs and 'title="oidc:somebody-else"' in theirs


@requires_db
def test_a_second_view_does_not_count_the_warnings_again(truncate_db, monkeypatch):
    import asyncio
    from app.control_plane import model
    real, calls = model.document_warnings, []

    def counted(document, rendered):
        with pytest.raises(RuntimeError):                # not on the loop that answers the polls
            asyncio.get_running_loop()
        calls.append(rendered)
        return real(document, rendered)
    monkeypatch.setattr(model, "document_warnings", counted)
    with signed_in() as c:
        _import(c, MINIMAL.read_text())
        assert "3 warnings" in c.get("/config").text and len(calls) == 1
        assert "3 warnings" in c.get("/config").text and len(calls) == 1
        _import(c, FIXTURE.read_text())
        c.get("/config")
        assert len(calls) == 2                           # only the new version


@requires_db
def test_a_count_is_not_shared_with_another_database(truncate_db):
    """The same ID and text, but a fleet section that the text doesn't show."""
    import psycopg
    from tests.conftest import TEST_DB
    signature = {"policy": {"isDesktopExtensionSignatureRequired": False}}
    for extra, count in (({}, "3 warnings"), ({"fleet": signature}, "5 warnings")):
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("TRUNCATE control_plane.config_versions RESTART IDENTITY")
        _store_run(lambda s: s.create_version(
            {"gateway": {}, **extra}, MINIMAL.read_text(), "same-sha", "oidc:tester", ""))
        with signed_in() as c:
            assert f'<a href="/config/versions/1#warnings">{count}</a>' in c.get("/config").text


def test_the_cached_counts_are_bounded(monkeypatch):
    import asyncio
    from app.control_plane import model
    monkeypatch.setattr(model, "WARNING_COUNTS_MAX", 2)
    counts = {}
    versions = [{"id": i, "rendered_sha": "s", "rendered": MINIMAL.read_text(),
                 "document": {"gateway": {}}, "created_at": "t"} for i in range(4)]
    asyncio.run(model.count_warnings(counts, versions))
    assert [v["warnings"] for v in versions] == [3] * 4
    assert list(counts) == [(2, "t", "s"), (3, "t", "s")]


def test_a_count_is_not_reused_for_a_version_of_another_time():
    """A restored database can give the same ID and text to another document."""
    import asyncio
    from app.control_plane import model
    signature = {"policy": {"isDesktopExtensionSignatureRequired": False}}
    first = {"id": 1, "rendered_sha": "s", "rendered": MINIMAL.read_text(), "created_at": 1,
             "document": {"gateway": {}}}
    second = {**first, "created_at": 2, "document": {"gateway": {}, "fleet": signature}}
    counts = {}
    for version, count in ((first, 3), (second, 5)):
        asyncio.run(model.count_warnings(counts, [version]))
        assert version["warnings"] == count


@requires_db
def test_warnings_from_the_policy_and_the_fleet_are_listed_too(truncate_db):
    from app.control_plane.model import (attach_policy, import_gateway_yaml, render_checked,
                                         sha256_of)
    from tests.test_policy_merge import fleet_section, policy_with_lane
    from tests.test_policy_model import FIXTURE as POLICY_BASE
    policy, fleet = policy_with_lane(), fleet_section()
    policy["base"]["wslInheritsWindowsSettings"] = False
    fleet["policy"]["isDesktopExtensionSignatureRequired"] = False
    doc = attach_policy(import_gateway_yaml(POLICY_BASE.read_text()), policy, fleet=fleet)
    text = render_checked(doc)
    vid = _store_run(lambda s: s.create_version(
        doc, text, sha256_of(text), "oidc:tester", ""))["id"]
    with signed_in() as c:
        section = c.get(f"/config/versions/{vid}").text.split('id="warnings"')[1]
    items = section.split("</ul>")[0]
    assert items.count("wslInheritsWindowsSettings") == 1
    assert items.count("isDesktopExtensionSignatureRequired") == 1


@requires_db
def test_warnings_do_not_block_publish(truncate_db):
    with signed_in() as c:
        _import(c, MINIMAL.read_text())
        r = c.post("/config/versions/1/publish", follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
    assert [v["state"] for v in _store_run(lambda s: s.list_versions())] == ["candidate"]


@requires_db
def test_a_warning_escapes_html(truncate_db, monkeypatch):
    """No real warning quotes the document, so this one is made up."""
    monkeypatch.setattr("app.control_plane.routes.document_warnings",
                        lambda document, rendered: ["<script>alert(1)</script>"])
    with signed_in() as c:
        _import(c, FIXTURE.read_text())
        page = c.get("/config/versions/1").text
    assert "<script>alert" not in page
    assert "<li>&lt;script&gt;alert(1)&lt;/script&gt;</li>" in page


CONFIG_PAGES = ("/config", "/config/policy", "/config/mcp", "/config/models", "/config/fleet",
                "/config/served", "/config/secrets")
GATEWAY_PAGES = ("/spend/dashboard", "/spend/limits", "/spend/audit", "/groups", "/models")


@pytest.fixture
def empty_gateway(monkeypatch):
    """A gateway with no data, whose policy has no desktop block."""
    async def answer(self, request):
        if request.url.path == "/user/bootstrap":
            return httpx.Response(404, json={"error": {"message": "no desktop policy"}})
        return httpx.Response(200, json={"data": []})
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)


@requires_db
def test_every_page_opens_before_the_first_import(truncate_db, empty_gateway):
    with signed_in() as c:
        for path in (*CONFIG_PAGES, *GATEWAY_PAGES):
            assert c.get(path, follow_redirects=False).status_code == 200, path


@requires_db
def test_every_page_opens_on_a_minimal_config(truncate_db, empty_gateway):
    with signed_in() as c:
        _import(c, MINIMAL.read_text())
        drafts = [f"{p}?version=1" for p in CONFIG_PAGES if p not in ("/config", "/config/served")]

        def all_open():
            for path in (*CONFIG_PAGES, *drafts, "/config/fleet?groups=authors",
                         "/config/mcp?groups=authors", "/config/versions/1", *GATEWAY_PAGES):
                assert c.get(path, follow_redirects=False).status_code == 200, path
            # No policy section, so there is nothing to export. The page says so.
            r = c.get("/config/versions/1/export.tar", follow_redirects=False)
            assert r.status_code == 303 and "policy" in unquote(r.headers["location"])
            assert c.get(r.headers["location"]).status_code == 200

        all_open()                                       # as a draft
        c.post("/config/versions/1/publish")
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/internal/config/1/report", json={"pod": "p", "ok": True}, headers=AUTH)
        assert _store_run(lambda s: s.get_active())["id"] == 1
        all_open()                                       # as the active version


UNREACHABLE = [
    httpx.ConnectError("[Errno 61] Connection refused"),
    httpx.ConnectError("[Errno 8] nodename nor servname provided, or not known"),
    httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"),
    httpx.ConnectTimeout(""), httpx.ReadTimeout(""),
    httpx.LocalProtocolError("Illegal header value b'Bearer test-bearer'"),
]


@pytest.fixture(params=UNREACHABLE, ids=["refused", "dns", "tls", "connect", "read", "header"])
def unreachable_gateway(request, monkeypatch):
    async def fail(self, _):
        raise request.param
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", fail)
    return request.param


def _says_unreachable(text: str) -> bool:
    text = html.unescape(text)
    assert "test-bearer" not in text
    return "The console couldn't reach the gateway" in text and "GATEWAY_BASE_URL" in text


def test_every_page_opens_while_the_gateway_is_unreachable(unreachable_gateway):
    with signed_in() as c:
        for path in GATEWAY_PAGES:
            r = c.get(path, follow_redirects=False)
            assert r.status_code == 200 and _says_unreachable(r.text), path
            assert r.text.count('class="alert alert--error"') == 1, path


def test_a_write_that_gets_no_answer_says_that_the_gateway_may_have_it(unreachable_gateway):
    with signed_in() as c:
        for path, data in (("/spend/limits/create", {"scope_type": "organization",
                                                     "amount_dollars": "5", "period": "monthly"}),
                           ("/spend/limits/abc/delete", {})):
            page = html.unescape(c.post(path, data=data).text)     # that page can't load either
            assert _says_unreachable(page), path
            for words in ("may have received the change", "Could not load spend limits"):
                assert words in page, (path, words)


def test_sign_in_says_that_the_gateway_is_unreachable(unreachable_gateway):
    with client() as c:
        r = c.post("/signin/start")
    assert r.status_code == 200 and _says_unreachable(r.text)
    assert 'action="/signin/start"' in r.text                      # to try again


def test_a_sign_in_poll_survives_an_unreachable_gateway(unreachable_gateway, monkeypatch):
    from app import main
    monkeypatch.setitem(main._pending_devices, "code", {})
    with client() as c:
        for _ in range(2):                                         # the code is still pending
            r = c.post("/signin/poll", json={"device_code": "code"})
            assert r.status_code == 200 and r.json()["status"] == "pending"
            assert _says_unreachable(r.json()["message"])


@requires_db
def test_a_refused_insert_keeps_the_document_out_of_the_page_and_the_log(truncate_db, caplog):
    """Postgres quotes the failing row in DETAIL, and the row holds the document."""
    import psycopg
    from app.control_plane.routes import _db_banner
    from tests.conftest import TEST_DB

    host = "canary.example"          # named here: a stack in the log shows source lines
    text = MINIMAL.read_text().replace("gateway.example.com", host)
    table = "ALTER TABLE control_plane.config_versions"
    with signed_in() as c, psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute(f"{table} ADD CONSTRAINT refuse CHECK (note <> 'refused')")
        try:
            with pytest.raises(psycopg.errors.CheckViolation) as refused:
                _store_run(lambda s: s.create_version(
                    {"x": host}, "text", "sha", "oidc:tester", "refused"))
            assert host in str(refused.value)                        # what must not get out
            banner = _db_banner(refused.value)
            r = c.post("/config/import", data={"yaml": text, "note": "refused"},
                       follow_redirects=False)
        finally:
            conn.execute(f"{table} DROP CONSTRAINT refuse")
    location = unquote(r.headers["location"])
    assert r.status_code == 303 and location.startswith("/config?error=")
    for shown in (banner, location):
        assert "CheckViolation (SQLSTATE 23514)" in shown
        assert host not in shown and "Failing row" not in shown
    assert caplog.text.count("CheckViolation (SQLSTATE 23514)") == 2
    assert "in create_version" in caplog.text                        # the traceback stays
    assert host not in caplog.text and "Failing row" not in caplog.text


@requires_db
def test_a_database_message_that_quotes_a_value_is_not_shown(truncate_db):
    """The first line of an error can quote a value too, not only its DETAIL."""
    import psycopg
    from app.control_plane.store import error_text
    from tests.conftest import TEST_DB
    with psycopg.connect(TEST_DB) as conn:
        with pytest.raises(psycopg.DataError) as e:
            conn.execute("SELECT %s::text::int", ("hunter2",))
    assert "hunter2" in str(e.value)
    assert error_text(e.value) == "InvalidTextRepresentation (SQLSTATE 22P02)"


def test_a_connection_error_still_says_why():
    import psycopg
    from app.control_plane.store import error_text
    assert error_text(psycopg.OperationalError("connection refused")) == \
        "OperationalError: connection refused"


NOT_A_GATEWAY = [
    httpx.Response(200, text="<html>SECRET-PAGE</html>"),
    httpx.Response(200, content=b"\xff\xfeSECRET-PAGE"),
    httpx.Response(204),
    httpx.Response(302, headers={"location": "https://example.com/SECRET-PAGE"}),
    *(httpx.Response(200, json=body) for body in (
        ["SECRET-PAGE"], "SECRET-PAGE", None, 7, {"data": "SECRET-PAGE"}, {"data": None},
        {"data": ["SECRET-PAGE"]}, {"data": [["SECRET-PAGE"]]})),
]


@pytest.fixture(params=NOT_A_GATEWAY)
def another_website(request, monkeypatch):
    async def answer(self, _):
        sent = request.param                              # a response can be read only once
        return httpx.Response(sent.status_code, headers=sent.headers, content=sent.content)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)
    return request.param


def test_every_page_opens_when_another_website_answers(another_website):
    with signed_in() as c:
        for path in GATEWAY_PAGES:
            r = c.get(path, follow_redirects=False)
            assert r.status_code == 200 and _says_unreachable(r.text), path
            assert "SECRET-PAGE" not in r.text, path


def test_a_write_and_a_sign_in_that_another_website_answers(another_website, monkeypatch):
    from app import main
    monkeypatch.setitem(main._pending_devices, "code", {})
    with signed_in() as c:
        for path, data in (("/spend/limits/create", {"scope_type": "organization",
                                                     "amount_dollars": "5", "period": "monthly"}),
                           ("/spend/limits/abc/delete", {})):
            r = c.post(path, data=data)
            assert r.status_code == 200 and _says_unreachable(r.text), path
            assert "SECRET-PAGE" not in r.text, path
    with client() as c:
        r = c.post("/signin/start")
        assert r.status_code == 200 and _says_unreachable(r.text)
        r = c.post("/signin/poll", json={"device_code": "code"})
        assert r.json()["status"] == "pending" and _says_unreachable(r.json()["message"])


@pytest.mark.parametrize("path,row", [
    ("/spend/limits", {"id": "x", "amount": "5", "period": "monthly"}),
    ("/spend/limits", {"scope": {"type": "user"}, "period": "monthly"}),
    ("/spend/limits", {"scope": {"type": "rbac_group", "rbac_group_id": ["g"]}, "amount": "5"}),
    ("/spend/limits", {"scope": "organization", "amount": "5"}),
    ("/groups", {"scope": {"type": "rbac_group", "rbac_group_id": {}}, "amount": "5"}),
    ("/spend/dashboard", {"amount": "5", "period_to_date_spend": "1"}),
    ("/spend/dashboard", {"scope": {}, "amount": None}),
    ("/spend/dashboard", {"scope": {}, "amount": None, "period_to_date_spend": "1",
                          "groups": 5}),
    ("/spend/dashboard", {"scope": {}, "amount": None, "period_to_date_spend": "1",
                          "groups": [["g"]]}),
    ("/spend/dashboard", {"scope": {}, "amount": None, "period_to_date_spend": "1",
                          "actor": "me"}),
    ("/spend/audit", {"after": "x"}),
    ("/spend/audit", {"before": {"scope": ["x"]}}),
    ("/spend/audit", {"after": {"scope": {"type": "rbac_group", "rbac_group_id": ["g"]}}}),
    ("/models", "claude"),
])
def test_a_row_of_the_wrong_shape_is_a_banner(path, row, monkeypatch):
    async def answer(self, _):
        return httpx.Response(200, json={"data": [row]})
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)
    with signed_in() as c:
        r = c.get(path)
        assert r.status_code == 200 and _says_unreachable(r.text)


def test_rows_with_only_what_the_pages_need_are_shown(monkeypatch):
    rows = {
        "/v1/organizations/spend_limits": {
            "id": "lim-1", "scope": {"type": "organization"}, "amount": None, "extra": [1]},
        "/v1/organizations/spend_limits/effective": {
            "scope": {"type": "user", "user_id": "user-1"}, "amount": "500",
            "period_to_date_spend": None, "groups": None},
        "/v1/organizations/spend_limits/audit": {"action": "created", "after": None},
        "/v1/models": {"id": "claude-opus-5"}}

    async def answer(self, request):
        return httpx.Response(200, json={"data": [rows[request.url.path]]})
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", answer)
    with signed_in() as c:
        for path, text in (("/spend/limits", "lim-1"), ("/spend/dashboard", "user-1"),
                           ("/spend/audit", "Created"), ("/models", "claude-opus-5"),
                           ("/groups", "Groups")):
            page = c.get(path).text
            assert text in page and "alert--error" not in page, path


@pytest.mark.parametrize("answer,status,message", [
    (httpx.Response(400, json={"error": "authorization_pending"}), "pending", None),
    (httpx.Response(429, json={"error": "slow_down"}), "pending", None),
    (httpx.Response(429, json={"error": {"type": "rate_limit", "message": "Too many"}}),
     "pending", "Too many"),
    (httpx.Response(429, text="Slow"), "pending", "HTTP 429 without a message"),
    (httpx.Response(500, json={"error": "server_error"}), "pending", "server_error"),
    (httpx.Response(502, text="<html>"), "pending", "HTTP 502 without a message"),
    (httpx.Response(503, text=""), "pending", "HTTP 503 without a message"),
    (httpx.Response(401, json={"error": "invalid_client"}), "error", "invalid_client"),
    (httpx.Response(400, json={"error": "access_denied", "error_description": "You said no"}),
     "error", "You said no"),
    (httpx.Response(400, json={"error": "expired_token"}), "error", "expired_token"),
    (httpx.Response(400, json=["x"]), "error", "HTTP 400 without a message"),
    (httpx.Response(400, text="Bad request"), "error", "HTTP 400 without a message"),
    (httpx.Response(200, json={"access_token": "no-jwt"}), "error", "no valid token"),
    (httpx.Response(200, json={"access_token": "a.WzFd.c"}), "error", "no valid token"),
])
def test_what_a_sign_in_poll_makes_of_the_answer(answer, status, message, monkeypatch):
    from app import main

    async def send(self, _):
        return answer
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    monkeypatch.setitem(main._pending_devices, "code", {})
    with client() as c:
        r = c.post("/signin/poll", json={"device_code": "code"})
        assert ("code" in main._pending_devices) == (status == "pending")   # a retry needs it
    assert r.status_code == 200 and r.json()["status"] == status
    assert (message or "") in r.json().get("message", "")
    assert r.json().get("slow_down", False) == ("slow_down" in answer.text)     # RFC 8628, 3.5


def sign_in(c: TestClient, monkeypatch, claims: dict) -> httpx.Response:
    from app import main

    async def send(self, _):
        return httpx.Response(200, json={"access_token": gateway_token(claims)})
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    monkeypatch.setitem(main._pending_devices, "code", {})
    return c.post("/signin/poll", json={"device_code": "code"})


def test_an_admin_in_many_groups_can_sign_in(monkeypatch):
    groups = [ADMIN_GROUP, *(f"00000000-0000-4000-8000-{n:012}" for n in range(39))]
    with client() as c:
        r = sign_in(c, monkeypatch, {**admin_claims(), "groups": groups})
        assert r.json() == {"status": "complete", "redirect": "/spend/dashboard"}
        assert len(r.headers["set-cookie"]) <= 4096      # this client has no limit, a browser has
        assert c.get("/", follow_redirects=False).headers["location"] == "/spend/dashboard"


@pytest.mark.parametrize("claims, hours", [
    ({}, 8), ({"exp": time.time() + 24 * 3600}, 24),
    ({"exp": "4102444800"}, 8), ({"exp": None}, 8), ({"exp": [1]}, 8),
])
def test_a_session_ends_with_the_gateways_token(monkeypatch, claims, hours):
    """A token without a number in `exp` counts as 8 hours."""
    now = time.time()
    with client() as c:
        r = sign_in(c, monkeypatch, {**admin_claims(), **claims})
        assert "max-age" not in r.headers["set-cookie"].lower()
        for later, page in ((hours - 0.1, "/spend/dashboard"), (hours + 0.1, "/signin")):
            monkeypatch.setattr(time, "time", lambda: now + later * 3600)
            assert c.get("/", follow_redirects=False).headers["location"] == page


# ---- a sign-in whose waiting page was left ----

@pytest.fixture
def codes(monkeypatch):
    """A gateway that gives the codes CODE-1, CODE-2 and so on, for 600 seconds. `approved` has
    the codes that somebody confirmed."""
    from app.gateway_client import DeviceAuthorization
    fake = types.SimpleNamespace(given=0, approved=set())

    async def start(self):
        fake.given += 1
        url = "https://gateway.example.com/device"
        return DeviceAuthorization(f"device-{fake.given}", f"CODE-{fake.given}", url, url, 600, 5)

    async def token(self, device_code):
        return {"access_token": gateway_token(admin_claims())} \
            if device_code in fake.approved else None
    monkeypatch.setattr(GatewayClient, "start_device_authorization", start)
    monkeypatch.setattr(GatewayClient, "poll_token", token)
    return fake


def test_an_approved_sign_in_goes_on_after_its_page_was_left(codes):
    with client() as c:
        assert "CODE-1" in c.post("/signin/start").text
        codes.approved.add("device-1")
        page = c.get("/signin").text                    # the same code, and the script that asks
        assert "CODE-1" in page and '"device-1"' in page
        assert "setTimeout(poll, 0)" in page            # a code that failed shows at once
        assert c.get("/", follow_redirects=False).headers["location"] == "/signin"   # no GET does
        r = c.post("/signin/poll", json={"device_code": "device-1"})
        assert r.json() == {"status": "complete", "redirect": "/spend/dashboard"}
        assert c.get("/", follow_redirects=False).headers["location"] == "/spend/dashboard"


def test_only_the_browser_that_began_a_sign_in_sees_its_code(codes):
    with client() as c, client() as other:
        c.post("/signin/start")
        page = other.get("/signin").text
        assert "CODE-1" not in page and 'action="/signin/start"' in page


def test_a_sign_in_that_ended_is_not_shown_again(codes, monkeypatch):
    with client() as c:
        c.post("/signin/start")
        codes.approved.add("device-1")
        c.post("/signin/poll", json={"device_code": "device-1"})
        c.get("/signout")
        assert "CODE-1" not in c.get("/signin").text

        assert "CODE-2" in c.post("/signin/start").text
        c.get("/signout")
        assert "CODE-2" not in c.get("/signin").text

        now = time.time()
        assert "CODE-3" in c.post("/signin/start").text
        monkeypatch.setattr(time, "time", lambda: now + 601)
        assert "CODE-3" not in c.get("/signin").text
        assert "CODE-4" in c.post("/signin/start").text


def test_a_test_sign_in_goes_on_after_its_page_was_left(codes):
    """An admin who is signed in never sees /signin, and selects "Test sign-in" again."""
    with signed_in() as c:
        assert "setTimeout(poll, pollInterval);\n  </script>" in c.post("/signin/start").text
        page = c.post("/signin/start").text
        assert "CODE-1" in page and "setTimeout(poll, 0)" in page
        assert codes.given == 1


def test_the_waiting_page_says_how_to_come_back(codes):
    with client() as c:
        assert "open the console's address again" in html.unescape(c.post("/signin/start").text)
    with signed_in() as c:                              # without room, the code is lost
        cookie = session_cookie({**admin_claims(), "x": "x" * 2030})
        c.cookies.set("session", cookie, domain="testserver.local")
        page = c.post("/signin/start").text
        assert "Keep this page open" in page and "goes on with this code" not in page


def test_a_new_code_is_one_click_away(codes):
    """The gateway may not take a code twice, for example after a mistake at the provider."""
    with client() as c:
        page = c.post("/signin/start").text
        assert 'action="/signin/start"' in page and 'name="new_code"' in page
        assert "CODE-2" in c.post("/signin/start", data={"new_code": "1"}).text
        assert "CODE-2" in c.get("/signin").text


def test_a_sign_in_never_makes_the_cookie_too_long(codes):
    """A browser ignores a cookie of more than 4096 bytes. The page must not count on it."""
    sizes = {}
    for length in range(1900, 2040, 4):
        with client() as c:
            cookie = session_cookie({**admin_claims(), "x": "x" * length})
            c.cookies.set("session", cookie, domain="testserver.local")
            r = c.post("/signin/start")
            assert r.status_code == 200 and "CODE-" in r.text
            sizes[length] = len(r.headers.get("set-cookie", ""))
            assert c.get("/", follow_redirects=False).headers["location"] == "/spend/dashboard"
    assert 4085 < max(sizes.values()) <= 4096
    assert sizes[1900] and not sizes[2036]              # without room, the cookie stays as it was


def test_a_sign_in_whose_cookie_a_browser_would_drop_says_why(monkeypatch):
    """A browser drops a cookie of more than 4096 bytes without an error."""
    sizes = {}
    for length in range(1500, 2100):
        with client() as c:
            r = sign_in(c, monkeypatch, {**admin_claims(), "exp": 4102444800, "x": "x" * length})
        cookie = r.headers.get("set-cookie", "")
        assert ("session=" in cookie) == (r.json()["status"] == "complete")
        sizes[length] = len(cookie)
        if not cookie:
            break
    assert 4090 < max(sizes.values()) <= 4096        # the last one that fits is stored
    assert "too large" in r.json()["message"] and "too many groups" in r.json()["message"]
    assert "identity provider" in r.json()["message"]


def test_a_session_without_a_readable_token_is_signed_out(monkeypatch):
    monkeypatch.setattr("tests.conftest.gateway_token", lambda claims: "no-jwt")
    with signed_in() as c:
        assert c.get("/", follow_redirects=False).headers["location"] == "/signin"


@pytest.mark.parametrize("amount", ["inf", "1e999", "-inf", "nan", "x"])
def test_a_cap_that_is_not_an_amount_is_a_banner(amount):
    with signed_in() as c:
        r = c.post("/spend/limits/create", follow_redirects=False, data={
            "scope_type": "organization", "amount_dollars": amount, "period": "monthly"})
    assert r.status_code == 303
    assert unquote(r.headers["location"]) == "/spend/limits?error=Invalid amount"


@pytest.mark.parametrize("answer", [
    httpx.Response(502, text="<html>SECRET-PAGE</html>"),
    httpx.Response(403, json=["SECRET-PAGE"]),
    httpx.Response(500, json={"error": {"message": {"x": "SECRET-PAGE"}}}),
    httpx.Response(404, text=""),
])
def test_an_error_answer_without_a_message_shows_its_status_only(answer, monkeypatch):
    async def send(self, _):
        return answer
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", send)
    with signed_in() as c:
        page = c.get("/spend/limits").text
    assert f"HTTP {answer.status_code} without a message" in page
    assert "SECRET-PAGE" not in page


def _chain(e) -> list:
    return [e, *_chain(e.__context__), *_chain(e.__cause__)] if e else []


@pytest.mark.parametrize("fail", [httpx.ConnectError("refused"), httpx.ReadTimeout(""),
                                  httpx.Response(200, text="<html>")])
def test_no_exception_in_the_chain_holds_the_request(fail):
    """The request's headers hold the admin's bearer."""
    import asyncio

    def handler(request):
        if isinstance(fail, httpx.Response):
            return fail
        fail.request = request
        raise fail
    gateway = GatewayClient(base_url="https://gw.test", bearer_token="t")
    gateway._transport = httpx.MockTransport(handler)
    with pytest.raises(GatewayUnreachable) as e:
        asyncio.run(gateway.list_spend_limits())
    assert _chain(e.value) == [e.value]


@pytest.mark.parametrize("token", ["SECRET-é", "SECRET-\n", "SECRET-\0", "SECRET "])
def test_a_token_that_no_header_can_hold_asks_for_a_new_sign_in(token):
    import asyncio

    gateway = GatewayClient(base_url="https://gw.test", bearer_token=token)
    gateway._transport = httpx.MockTransport(lambda _: httpx.Response(200, json={}))
    with pytest.raises(GatewayError) as e:
        asyncio.run(gateway.list_spend_limits())
    assert _chain(e.value) == [e.value] and "SECRET" not in str(e.value)
    assert "sign in again" in e.value.message and "GATEWAY_BASE_URL" not in e.value.message


def test_an_error_without_text_shows_only_its_name(monkeypatch):
    async def refuse(self, _):
        raise httpx.ConnectError("")
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", refuse)
    with signed_in() as c:
        assert "reach the gateway (ConnectError). Check" in html.unescape(c.get("/models").text)


# ---- a test message to a model ----

SERVED = "claude-sonnet-5"
READABLE = ("req_0123456789: ModelNotReadyException at projects/example/locations/"
            "us-east5/publishers/anthropic/models/claude-opus-4-5@20251101")
HELLO = {"model": SERVED, "stop_reason": "end_turn",
         "content": [{"type": "text", "text": "Hello!"}]}


@pytest.fixture
def model_gateway(monkeypatch):
    """A gateway that serves one model. `answer` is what the model gives, and `sent` has what the
    console sent to it."""
    gateway = types.SimpleNamespace(answer=httpx.Response(200, json=HELLO), sent=[],
                                    models=httpx.Response(200, json={"data": [{"id": SERVED}]}))

    async def handle(self, request):
        if request.url.path == "/v1/models":
            answer = gateway.models
        else:
            gateway.sent.append(request)
            answer = gateway.answer
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer.status_code, content=answer.content)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    return gateway


OWN_PAGE = {"Origin": "http://localhost:8080"}


def _result_page(c: TestClient, path: str, **form: str) -> str:
    """The page that a test gives. No address holds the result."""
    r = c.post(path, data=form, headers=OWN_PAGE, follow_redirects=False)
    assert r.status_code == 200 and "location" not in r.headers
    return r.text


def _test_model(c: TestClient, model: str = SERVED) -> str:
    return html.unescape(_result_page(c, "/models/test", model=model))


def _alert(page: str, kind: str) -> str:
    """The text of the page's only result."""
    [(found, text)] = re.findall(r'<div class="alert alert--(error|success)">(.*?)</div>', page,
                                 re.S)
    assert found == kind
    return text


def _json(status: int, body: dict) -> httpx.Response:
    """Like `json=`, and it also takes half of a character, which JSON can hold."""
    return httpx.Response(status, text=json.dumps(body))


def _refused(message: str) -> httpx.Response:
    return _json(400, {"error": {"type": "invalid_request_error", "message": message}})


def test_a_click_sends_one_short_message_with_the_persons_own_token(model_gateway):
    with signed_in() as c:
        page = c.get("/models").text
        r = c.get("/models/test", follow_redirects=False)  # Enter in the address bar after a test
        assert r.status_code == 303 and r.headers["location"] == "/models"
        assert model_gateway.sent == []                    # nothing without a click
        button = re.search(r'action="/models/test".*?<button[^>]*>(.*?)</button>', page, re.S)[1]
        assert "a few tokens" in button and "your own spend" in button
        assert f'<option value="{SERVED}">' in page
        assert _alert(_test_model(c), "success") == f"{SERVED} answered: Hello!"
    [request] = model_gateway.sent
    assert (request.method, request.url.path) == ("POST", "/v1/messages")
    assert request.headers["authorization"] == f"Bearer {gateway_token(admin_claims())}"
    assert request.headers["anthropic-version"] == "2023-06-01"
    body = json.loads(request.content)
    assert [m["role"] for m in body.pop("messages")] == ["user"]
    assert body == {"model": SERVED, "max_tokens": 16}
    assert request.extensions["timeout"]["read"] == 60


@pytest.mark.parametrize("path", ["/models/test", "/models/test-all"])
@pytest.mark.parametrize("claims", [None, {"sub": "u", "groups": ["other"]}])
def test_only_an_admin_can_send_a_test_message(model_gateway, claims, path):
    with client() as c:
        set_admin_groups([ADMIN_GROUP])
        if claims:
            c.cookies.set("session", session_cookie(claims), domain="testserver.local")
        r = c.post(path, data={"model": SERVED}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/signin"
    assert model_gateway.sent == []


@pytest.mark.parametrize("origin", ["null", "https://other.example.com"])
def test_a_form_of_another_site_sends_nothing(model_gateway, origin):
    model_gateway.models = AssertionError("the console asked the gateway")
    with signed_in() as c:
        r = c.post("/models/test", data={"model": SERVED}, headers={"Origin": origin})
    assert r.status_code == 403 and model_gateway.sent == []


def test_a_model_that_the_gateway_does_not_list_gets_no_message(model_gateway):
    with signed_in() as c:
        for model in ("typed-by-hand", "", SERVED.upper()):
            page = _test_model(c, model)
            error = _alert(page, "error")
            assert "list" in error and f'<option value="{SERVED}">' in page
            assert not model or model not in error
        assert "typed-by-hand" not in _test_model(c, "typed-by-hand")
        model_gateway.models = httpx.Response(403, json={"error": {"message": "not an admin"}})
        page = _test_model(c, "typed-by-hand")
        assert "not an admin" in _alert(page, "error") and "typed-by-hand" not in page
    assert model_gateway.sent == []


@pytest.mark.parametrize("content, shown", [
    ([{"type": "thinking", "thinking": "", "signature": "x"},
      {"type": "text", "text": " Hel"}, {"type": "text", "text": "lo\n\n you "}], "Hello you"),
    ([{"type": "text", "text": "x" * 81}], "x" * 80),
    ([{"type": "text", "text": "<script>alert(1)</script>"}], "<script>alert(1)</script>"),
    ([{"type": "text", "text": "a \ud800 b & c=d"}], "a ? b & c=d"),
])
def test_the_page_shows_the_start_of_the_answer_as_text(model_gateway, content, shown):
    model_gateway.answer = _json(200, {**HELLO, "content": content})
    with signed_in() as c:
        r = c.post("/models/test", data={"model": SERVED}, headers=OWN_PAGE)
    assert html.unescape(_alert(r.text, "success")) == f"{SERVED} answered: {shown}"
    assert "<script>alert" not in r.text


@pytest.mark.parametrize("content", [
    [], [{"type": "thinking", "thinking": "SECRET", "signature": "x"}],
    [{"type": "text", "text": " \n"}]])
def test_an_answer_without_text_is_an_answer(model_gateway, content):
    model_gateway.answer = httpx.Response(200, json={**HELLO, "content": content,
                                                     "stop_reason": "max_tokens"})
    with signed_in() as c:
        page = _test_model(c)
    alert = _alert(page, "success")
    assert alert.startswith(f"{SERVED} answered, but without text, for example because")
    assert "SECRET" not in page


@pytest.mark.parametrize("answer, shown", [
    (httpx.Response(429, json={"error": {"type": "billing_error", "message": (
        "spend limit reached · resets Dec 1 · ask at https://forms.example.com/d/1FAIpQLSd0123"
        "456789abcdef/viewform")}}),
     "ask at https://forms.example.com/d/1FAIpQLSd0123456789abcdef/viewform"),
    (httpx.Response(502, json={"error": {"message": "all upstreams failed (1 attempted)"}}),
     "all upstreams failed (1 attempted)"),
    (_refused("claude-sonnet-4-5-20250929 is\nan invalid_request_error_type"),
     "claude-sonnet-4-5-20250929 is an invalid_request_error_type"),
    (_refused(READABLE), READABLE),
    (_refused("a \ud800 b"), "a ? b"),
    (_refused("x " * 9999), "x x x"),
    (_refused(""), "the gateway gave no reason (HTTP 400)"),
    (httpx.Response(502, json={"error": {"message": " \n"}}),
     "the gateway gave no reason (HTTP 502)"),
    (httpx.Response(502, text="<html>SECRET-PAGE</html>"), "HTTP 502 without a message"),
    (httpx.Response(200, json={"content": "SECRET-PAGE"}), "isn't what a gateway sends"),
    (httpx.Response(200, json={"content": [{"type": "text", "text": 5}]}),
     "isn't what a gateway sends"),
    (httpx.ConnectError("refused"), "couldn't reach the gateway"),
    (httpx.ReadTimeout(""), "no answer within 60 seconds"),
])
def test_a_failed_test_shows_the_gateways_own_message(model_gateway, answer, shown):
    model_gateway.answer = answer
    with signed_in() as c:
        page = _test_model(c)
    alert = _alert(page, "error")
    assert alert.startswith(f"The test of {SERVED} failed: ") and shown in alert
    assert len(alert) < 400
    assert "SECRET-PAGE" not in page and "received the change" not in page


def _test_that_repeats(c, gateway, text: str) -> list[str]:
    """What the page says when an error and an answer repeat this text."""
    gateway.answer = httpx.Response(401, json={"error": {"message": text}})
    error = _alert(_test_model(c), "error")
    gateway.answer = httpx.Response(200, json={**HELLO, "content": [
        {"type": "text", "text": text}]})
    return [error, _alert(_test_model(c), "success")]


@pytest.mark.parametrize("key", ["Example-Key-1234", "aB3$kL9!mN2#pQ7&xY5*zW1^",
                                 "two words\nand a line", "K" * 400])
def test_a_saved_key_that_a_provider_repeats_is_hidden(model_gateway, tmp_path, monkeypatch, key):
    """An error of Anthropic's API, or of a proxy in its place, reaches the console unchanged."""
    SecretFiles(tmp_path).write("anthropic_api_key", key)
    monkeypatch.setattr(settings, "secrets_dir", str(tmp_path))
    with signed_in() as c:
        for text in _test_that_repeats(c, model_gateway, f"Bad key {key}, sorry"):
            assert text.endswith(": Bad key [redacted], sorry")


@pytest.mark.parametrize("text, shown", [
    ("see https://user:Pa55@proxy.example.com/v1", "see https[redacted]proxy.example.com/v1"),
    ("https://proxy.example.com/sk-ant-api03-example/v1", "https://proxy.example.com/[redacted]"),
    ("not Bearer abc", "not [redacted]"),
])
def test_a_text_that_looks_like_a_key_is_hidden(model_gateway, text, shown):
    with signed_in() as c:
        for found in _test_that_repeats(c, model_gateway, text):
            assert found.endswith(f": {shown}")


def test_a_key_is_hidden_before_the_text_is_cut(model_gateway):
    with signed_in() as c:
        for before in (270, 50):                 # an error is cut at 300, an answer at 80
            text = f"{'x' * before} https://user:Pa55-{'y' * 300}@proxy.example.com"
            for found in _test_that_repeats(c, model_gateway, text):
                assert "Pa55" not in found


def test_a_folder_for_keys_that_can_not_be_read_hides_the_text(
        model_gateway, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(settings, "secrets_dir", str(tmp_path / "missing"))
    with signed_in() as c:
        for text in _test_that_repeats(c, model_gateway, "Bad key Example-Key-1234"):
            assert "can't read its folder for keys" in text and "Bad key" not in text
    assert "missing" in caplog.text and "Bad key" not in caplog.text


def test_a_blank_text_needs_no_check_for_keys(model_gateway, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "secrets_dir", str(tmp_path / "missing"))
    with signed_in() as c:
        error, success = _test_that_repeats(c, model_gateway, " \n")
    assert "gave no reason (HTTP 401)" in error and "without text" in success


def _test_every_model(c: TestClient) -> str:
    return _result_page(c, "/models/test-all")


def _results(page: str) -> dict[str, str]:
    """What the row of each model says about its test."""
    cells = re.findall(r'data-copy="([^"]*)".*?<td data-label="Test">(.*?)</td>', page, re.S)
    return {model: html.unescape(" ".join(re.sub("<[^>]*>", " ", cell).split()))
            for model, cell in cells}


def test_a_test_of_every_model_shows_which_ones_fail(model_gateway, monkeypatch):
    model_gateway.models = _json(200, {"data": [{"id": m} for m in ("a", "b", "c", "a")]})
    asked = []

    async def answer(self, model):
        asked.append(model)
        if model == "b":
            raise GatewayError(400, "x", "unknown provider for\n<b>model</b> b", None)
        return "" if model == "c" else "Hello!"
    monkeypatch.setattr(GatewayClient, "send_test_message", answer)
    with signed_in() as c:
        assert 'data-label="Test"' not in c.get("/models/test-all").text and not asked
        page = _test_every_model(c)
    assert _results(page) == {
        "a": "Answered", "c": "Answered", "b": "Failed unknown provider for <b>model</b> b"}
    assert _alert(page, "error") == "1 of 3 models failed. Their rows say why."
    assert sorted(asked) == ["a", "b", "c"]
    assert re.findall(r'badge--(\w+)">(\w+)', page) == [
        ("success", "Answered"), ("error", "Failed"), ("success", "Answered"),
        ("success", "Answered")]


def test_a_test_of_every_model_when_all_answer(model_gateway):
    with signed_in() as c:
        page = _test_every_model(c)
    assert _alert(page, "success") == "All models answered."
    assert _results(page) == {SERVED: "Answered"} and len(model_gateway.sent) == 1


def test_models_that_hang_do_not_hold_up_the_others(model_gateway, monkeypatch):
    hang = [f"hangs-{n}" for n in range(main.TESTS_AT_A_TIME)]
    model_gateway.models = _json(200, {"data": [{"id": m} for m in (*hang, "quick")]})
    monkeypatch.setattr(main, "TEST_ONE_SECONDS", 0.05)

    async def answer(self, model):
        await asyncio.sleep(30 if model in hang else 0)
        return "Hello!"
    monkeypatch.setattr(GatewayClient, "send_test_message", answer)
    with signed_in() as c:
        results = _results(_test_every_model(c))
        assert results.pop("quick") == "Answered"
        assert set(results) == set(hang)
        assert all(r.startswith("Failed There was no answer within") for r in results.values())
        # the end of the whole test says nothing about a model that it cuts off
        monkeypatch.setattr(main, "TEST_ALL_SECONDS", 0.02)
        page = _test_every_model(c)
    assert all(r.startswith("Not tested") for r in _results(page).values())
    assert _alert(page, "error") == ("0 of 5 models failed, and 5 got no result. Their rows say "
                                     "why.")


def test_a_test_of_every_model_sends_a_few_messages_at_a_time(model_gateway, monkeypatch):
    model_gateway.models = _json(200, {"data": [{"id": str(n)} for n in range(12)]})
    running, most = 0, 0

    async def answer(self, model):
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.01)
        running -= 1
        return "Hello!"
    monkeypatch.setattr(GatewayClient, "send_test_message", answer)
    with signed_in() as c:
        assert len(_results(_test_every_model(c))) == 12
    assert 1 < most <= 4


def test_a_test_of_every_model_without_a_list_says_why(model_gateway):
    model_gateway.models = httpx.Response(403, json={"error": {"message": "not an admin"}})
    with signed_in() as c:
        assert "not an admin" in _alert(_test_every_model(c), "error")
        model_gateway.models = httpx.Response(200, json={"data": []})
        assert "no models" in _alert(_test_every_model(c), "error")
    assert model_gateway.sent == []


def test_the_tested_model_stays_selected(model_gateway):
    model_gateway.models = httpx.Response(200, json={"data": [{"id": "a"}, {"id": SERVED}]})
    with signed_in() as c:
        assert " selected" not in c.get("/models").text
        for model_gateway.answer in (httpx.Response(200, json=HELLO), _refused("no")):
            page = _test_model(c)
            assert re.findall('<option value="(.*?)" selected>', page) == [SERVED]


def test_a_test_is_sent_once_for_two_clicks(model_gateway):
    """The script disables the button. Without a script the form is a plain one."""
    script = (Path(__file__).parent.parent / "app/static/js/console.js").read_text()
    with signed_in() as c:
        page = c.get("/models").text
    for path in ("/models/test", "/models/test-all"):
        assert f'<form method="post" action="{path}" data-submit-once>' in page
    assert "form[data-submit-once]" in script


@pytest.mark.parametrize("models", [httpx.ConnectError("refused"),
                                    httpx.Response(200, json={"data": []})])
def test_a_page_without_models_offers_to_load_it_again(model_gateway, models):
    model_gateway.models = models
    with signed_in() as c:
        for page in (c.get("/models?success=The setup is finished").text, _test_model(c)):
            assert '<a href="/models">Reload the page</a>' in page
            assert 'action="/models/test"' not in page     # there is no model to choose


def test_the_page_of_served_models_leads_to_the_spend_limits(model_gateway):
    with signed_in() as c:
        page = c.get("/models?success=<b>The setup is finished").text
    assert '<div class="alert alert--success">&lt;b&gt;The setup is finished</div>' in page
    assert '<a href="/spend/limits">Spend limits</a>' in page.split("<main")[1]


# ---- a change that would lock the admin out ----

def _states() -> list[tuple]:
    return [(v["id"], v["state"]) for v in _store_run(lambda s: s.list_versions())]


def _run_version(c: TestClient, version: int, *pods: str) -> None:
    """The first replica tries the version, and then each one says that it runs it."""
    tried = c.get("/internal/config/candidate", params={"pod": pods[0]}, headers=AUTH).json()
    assert tried["id"] == version
    c.post(f"/internal/config/{version}/report", json={"pod": pods[0], "ok": True}, headers=AUTH)
    for pod in pods:
        _polls(c, pod, tried["sha256"])


def _polls(c: TestClient, pod: str, sha: str) -> None:
    c.get("/internal/config/active", params={"pod": pod, "current_sha": sha}, headers=AUTH)


def _publish(c: TestClient, old: str = "", new: str = "", pods=("p",)) -> int:
    """Import the small config with one change, publish it, and have the replicas run it."""
    c.post("/config/import", data={"yaml": MINIMAL.read_text().replace(old, new), "note": ""})
    version = _states()[0][0]
    r = c.post(f"/config/versions/{version}/publish", follow_redirects=False)
    assert "success=" in r.headers["location"], unquote(r.headers["location"])
    _run_version(c, version, *pods)
    return version


ALLOW = "client_secret: ${OIDC_CLIENT_SECRET}"
LOCKOUTS = [
    ("[authors]", "[typed-group]", "admin.admin_groups has none of your groups"),
    ("[authors]", "[authors, '${ADMINS}']", "write the group names out"),
    (ALLOW, f"{ALLOW}\n  allowed_groups: [typed-group]",
     "oidc.allowed_groups has none of your groups"),
    (ALLOW, f"{ALLOW}\n  allowed_email_domains: [typed-group.example]",
     "oidc.allowed_email_domains doesn't have the domain")]


@requires_db
@pytest.mark.parametrize("old, new, reason", LOCKOUTS)
def test_a_publish_that_locks_its_admin_out_changes_nothing(truncate_db, old, new, reason):
    with signed_in() as c:
        c.post("/config/import", data={"yaml": MINIMAL.read_text().replace(old, new), "note": ""})
        r = c.post("/config/versions/1/publish", follow_redirects=False)
        location = unquote(r.headers["location"])
        assert location.startswith("/config?error=") and reason in location
        assert "typed-group" not in location and "ADMINS" not in location
        assert "alert--error" in c.get(r.headers["location"]).text
    assert _states() == [(1, "draft")]
    assert [e["action"] for e in _store_run(lambda s: s.list_audit())] == ["import"]


@requires_db
@pytest.mark.parametrize("old, new, reason", LOCKOUTS)
def test_a_rollback_that_locks_its_admin_out_leaves_no_draft(truncate_db, old, new, reason):
    import yaml as _yaml
    text = MINIMAL.read_text().replace(old, new)
    _store_run(lambda s: s.create_version(
        {"gateway": _yaml.safe_load(text)}, text, "sha", "oidc:tester", ""))
    with signed_in() as c:
        r = c.post("/config/versions/1/rollback", follow_redirects=False)
        location = unquote(r.headers["location"])
        assert "Rollback to v1 refused" in location and reason in location
        assert "typed-group" not in location
    assert _states() == [(1, "draft")] and _store_run(lambda s: s.list_audit()) == []


@requires_db
def test_a_publish_that_keeps_one_way_in_for_its_admin_passes(truncate_db):
    with signed_in() as c:
        _publish(c, "[authors]", "[new-provider-admins, authors]")
        _publish(c, ALLOW, f"{ALLOW}\n  allowed_groups: [{ADMIN_GROUP}]")
    assert _states() == [(2, "active"), (1, "superseded")]


# ---- a sign-in that nobody has tried yet ----

UNTESTED = "Nobody has signed in"
NEW_CLIENT = ("client_id: claude-gateway", "client_id: another-client")


@pytest.fixture
def signs_in(truncate_db, monkeypatch):
    """A gateway that signs `claims` in, and answers its admin API with the status `answer`."""
    from app.gateway_client import DeviceAuthorization
    fake = types.SimpleNamespace(claims={**admin_claims(), "sub": "again"}, answer=200, asked=0)

    async def start(self):
        url = "https://gateway.example.com/device"
        return DeviceAuthorization("device", "ABCD", url, url, 600, 5)

    async def token(self, device_code):
        return {"access_token": gateway_token(fake.claims)}

    async def limits(self, limit):
        fake.asked += 1
        if fake.answer != 200:
            raise GatewayError(fake.answer, "x", "not <allowed>", None)
        return {"data": []}

    async def nothing_else(self, request):
        raise httpx.ConnectError("no network in a test")
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", nothing_else)
    monkeypatch.setattr(GatewayClient, "start_device_authorization", start)
    monkeypatch.setattr(GatewayClient, "poll_token", token)
    monkeypatch.setattr(GatewayClient, "list_spend_limits", limits)
    return fake


def _start(c: TestClient) -> str:
    r = c.post("/signin/start")
    assert r.status_code == 200 and "ABCD" in r.text
    return r.text


def _finish(c: TestClient) -> str:
    r = c.post("/signin/poll", json={"device_code": "device"}).json()
    assert r["status"] == "complete"
    return unquote(r["redirect"])


def _proven() -> str | None:
    return _store_run(lambda s: s.get_setup())["proven_sign_in"]


def _session(c: TestClient) -> dict:
    import base64
    import json
    return json.loads(base64.b64decode(c.cookies["session"].split(".")[0]))


def _who(c: TestClient) -> str:
    from app.auth import decode_jwt_payload_unverified
    return decode_jwt_payload_unverified(_session(c)["gateway_token"])["sub"]


def _digest(version: int) -> str:
    from app.control_plane.setup_routes import sign_in_digest
    return sign_in_digest(_store_run(lambda s: s.get_version(version))["document"])


def _prove(c: TestClient) -> None:
    _start(c)
    _finish(c)
    assert _proven() == _digest(_states()[0][0])


@requires_db
def test_a_second_tab_does_not_spoil_a_sign_in(signs_in, monkeypatch):
    """Both ask for one code, and the other tab's answer comes first."""
    async def token(self, device_code):
        main._pending_devices.pop(device_code)
        return {"access_token": gateway_token(signs_in.claims)}
    with signed_in() as c:
        _publish(c)
        _start(c)
        monkeypatch.setattr(GatewayClient, "poll_token", token)
        assert _finish(c) == "/config?success=The sign-in works"
        r = c.post("/signin/poll", json={"device_code": "device"})
        assert r.status_code == 400 and "another tab" in r.json()["message"]


@requires_db
def test_a_sign_in_of_an_older_version_is_not_taken_up_again(signs_in, monkeypatch):
    """It couldn't count, because another version runs now."""
    from app import main
    with signed_in() as c:
        run = ["one"]
        monkeypatch.setattr(main, "_run", lambda version: run[0])
        _start(c)
        first = _session(c)["pending_sign_in"]
        run[0] = "two"
        monkeypatch.setattr(main.GatewayClient, "start_device_authorization", _other_code)
        c.post("/signin/start")
        assert _session(c)["pending_sign_in"] != first
        c.get("/signout")                               # a sign-in that proves nothing goes on
        page = c.post("/signin/start").text
        run[0] = "three"
        assert "EFGH" in page and "EFGH" in c.get("/signin").text


async def _other_code(self):
    from app.gateway_client import DeviceAuthorization
    url = "https://gateway.example.com/device"
    return DeviceAuthorization("device-2", "EFGH", url, url, 600, 5)


@requires_db
def test_a_new_sign_in_needs_a_test_until_somebody_has_signed_in(signs_in):
    with signed_in() as c:
        _publish(c)
        _prove(c)
        assert UNTESTED not in c.get("/config").text
        _publish(c, "[authors]", "[authors, second]")             # another section
        assert UNTESTED not in c.get("/config").text
        _publish(c, *NEW_CLIENT)
        for path in (*CONFIG_PAGES, "/config/versions/1"):
            page = c.get(path).text
            assert UNTESTED in page and "version 3" in page, path
            assert 'action="/signin/start"' in page, path
            # Version 1 has the same sign-in, but version 2 is newer.
            assert 'action="/config/versions/2/rollback"' in page, path
            assert "Roll back to version 2" in page and "whole" in page, path
        assert UNTESTED not in c.get("/spend/limits").text        # only the pages under /config
        asked = signs_in.asked
        _start(c)
        assert _finish(c).startswith("/config?success=")
        assert signs_in.asked == asked + 1 and _who(c) == "again"
        assert _proven() == _digest(3) and UNTESTED not in c.get("/config").text
        _start(c)                                                 # nothing is left to store
        _finish(c)
        assert signs_in.asked == asked + 1


@requires_db
def test_a_roll_back_ends_the_warning_too(signs_in):
    with signed_in() as c:
        _publish(c)
        _prove(c)
        _publish(c, *NEW_CLIENT)
        _publish(c, "client_id: claude-gateway", "client_id: a-third")
        page = c.get("/config").text
        assert "Roll back to version 1" in page and 'versions/1/rollback" data-confirm' in page
        c.post("/config/versions/1/rollback")
        _run_version(c, 4, "p")
        assert UNTESTED not in c.get("/config").text


@requires_db
def test_another_address_of_the_gateway_needs_a_test_too(signs_in):
    """The provider sends people back to this address."""
    with signed_in() as c:
        _publish(c)
        _prove(c)
        _publish(c, "https://gateway.example.com", "https://other.example.com")
        page = c.get("/config").text
        assert UNTESTED in page and "Roll back to version 1" in page
        _publish(c)
        assert UNTESTED not in c.get("/config").text


@requires_db
def test_an_install_that_has_proven_nothing_gets_no_warning(signs_in):
    with signed_in() as c:
        _publish(c)
        _publish(c, *NEW_CLIENT)
        assert UNTESTED not in c.get("/config").text
        _prove(c)                                                 # from now on, it has
        _publish(c)
        page = c.get("/config").text
        assert UNTESTED in page and "Roll back to version 2" in page


@requires_db
def test_without_a_version_to_go_back_to_the_warning_offers_only_the_test(signs_in):
    _store_run(lambda s: s.set_proven_sign_in("of a database before this one"))
    with signed_in() as c:
        _publish(c)
        page = c.get("/config").text
        assert UNTESTED in page and "Test sign-in" in page and "Roll back to version" not in page


@requires_db
@pytest.mark.parametrize("change", ["publish", "publish and roll back", "a replica is behind",
                                    "no replica", "a replica tries another version",
                                    "a try begins", "a replica falls back",
                                    "a replica runs its own file"])
def test_a_sign_in_proves_only_a_version_that_every_replica_ran_from_its_start(signs_in, change):
    import psycopg
    from tests.conftest import TEST_DB
    with signed_in() as c:
        _store_run(lambda s: s.set_proven_sign_in("old"))
        _publish(c, pods=("p", "q"))
        if change == "a replica is behind":
            _polls(c, "q", "older")
        elif change == "a replica runs its own file":             # last-good or fallback
            _polls(c, "q", "")
        elif change == "no replica":
            with psycopg.connect(TEST_DB, autocommit=True) as conn:
                conn.execute("UPDATE control_plane.pod_status "
                             "SET seen_at = now() - interval '11 minutes'")
        if change != "a replica tries another version":
            _start(c)
        if change in ("a replica tries another version", "a try begins"):
            c.post("/config/import", data={"yaml": MINIMAL.read_text(), "note": ""})
            c.post("/config/versions/2/publish")
            c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        elif change == "a replica falls back":
            _polls(c, "q", "older")
        if change == "a replica tries another version":
            _start(c)
        if change.startswith("publish"):
            _publish(c, *NEW_CLIENT, pods=("p", "q"))
        if change == "publish and roll back":
            c.post("/config/versions/1/rollback")
            _run_version(c, 3, "p", "q")
        there = _finish(c)
        assert there.startswith("/config?error=") and "doesn't count yet" in there
        assert "every replica" in there and "works" not in there
        assert "no version is being tried" in there
        assert _proven() == "old" and signs_in.asked == 0 and _who(c) == "again"
        page = c.get("/config").text
        assert UNTESTED in page
        unsettled = "confirm yet that every replica runs version 1" in page
        assert unsettled == (not change.startswith("pub"))


@requires_db
@pytest.mark.parametrize("ending", ["cancelled", "failed", "stolen"])
def test_a_replica_that_may_run_a_withdrawn_version_proves_nothing(signs_in, ending):
    """Until its next poll of the active version, it can still answer with the other sign-in."""
    import psycopg
    from tests.conftest import TEST_DB
    replicas = ("p", "q") if ending == "stolen" else ("p",)
    with signed_in() as c:
        _store_run(lambda s: s.set_proven_sign_in("old"))
        _publish(c, pods=replicas)
        active = _store_run(lambda s: s.get_active())["rendered_sha"]
        c.post("/config/import", data={"yaml": MINIMAL.read_text().replace(*NEW_CLIENT),
                                       "note": ""})
        c.post("/config/versions/2/publish")
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        if ending == "stolen":
            with psycopg.connect(TEST_DB, autocommit=True) as conn:
                conn.execute("UPDATE control_plane.config_versions SET state_at = now() - "
                             "interval '6 minutes' WHERE state = 'candidate'")
            c.get("/internal/config/candidate", params={"pod": "q"}, headers=AUTH)
        if ending == "cancelled":
            c.post("/config/versions/2/cancel")
        else:
            c.post("/internal/config/2/report", headers=AUTH,
                   json={"pod": replicas[-1], "ok": False, "failure": "x"})
            if ending == "stolen":
                _polls(c, "q", active)
        page = c.get("/config").text
        assert "confirm yet that every replica runs version 1" in page
        assert re.search(r'"Pod">p</td>.*?versions/2">v2</a>.*?>behind<', page, re.S)
        _start(c)
        assert "doesn't count yet" in _finish(c) and _proven() == "old"
        _polls(c, "p", active)                                    # it went back
        _start(c)
        assert "success=" in _finish(c) and _proven() == _digest(1)


@requires_db
@pytest.mark.parametrize("next_poll", ["it took version 2", "it didn't take it"])
def test_a_replica_that_was_handed_another_version_proves_nothing(signs_in, next_poll):
    """It said version 1, and the answer was version 2. After a roll back to 1, its old word fits
    the active version again, but it may run version 2 until its next poll."""
    with signed_in() as c:
        _store_run(lambda s: s.set_proven_sign_in("old"))
        _publish(c, pods=("p", "q"))
        first = _store_run(lambda s: s.get_active())["rendered_sha"]
        _publish(c, *NEW_CLIENT, pods=("p",))
        second = _store_run(lambda s: s.get_active())["rendered_sha"]
        _polls(c, "q", first)                                     # and gets version 2
        c.post("/config/versions/1/rollback")
        _run_version(c, 3, "p")
        page = c.get("/config").text
        assert re.search(r'"Pod">p</td>.*?>active<', page, re.S)
        assert re.search(r'"Pod">q</td>.*?>behind<', page, re.S)
        _start(c)
        assert "doesn't count yet" in _finish(c) and _proven() == "old"
        if next_poll == "it took version 2":
            _polls(c, "q", second)                                # and gets version 3
            _start(c)
            assert "doesn't count yet" in _finish(c) and _proven() == "old"
        _polls(c, "q", first)
        assert not re.search(r'"Pod">q</td>.*?>behind<', c.get("/config").text, re.S)
        _start(c)
        assert "success=" in _finish(c) and _proven() == _digest(3)


@requires_db
def test_a_replica_that_never_got_what_it_was_offered_proves_nothing(signs_in):
    """The answer with the candidate got lost, and then another replica made the same config
    active. The row names that config, but the replica runs the old one."""
    with signed_in() as c:
        _store_run(lambda s: s.set_proven_sign_in("old"))
        _publish(c, pods=("p", "q"))
        text = MINIMAL.read_text().replace(*NEW_CLIENT)
        c.post("/config/import", data={"yaml": text, "note": ""})
        c.post("/config/versions/2/publish")
        r = c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/config/versions/2/cancel")
        c.post("/config/versions/2/publish")
        _run_version(c, 2, "q")
        assert re.search(r'"Pod">p</td>.*?>behind<', c.get("/config").text, re.S)
        _start(c)
        assert "doesn't count yet" in _finish(c) and _proven() == "old"
        _polls(c, "p", r.json()["sha256"])
        _start(c)
        assert "success=" in _finish(c) and _proven() == _digest(2)


def _quiet_for(minutes: int, pod: str) -> None:
    import psycopg
    from tests.conftest import TEST_DB
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.pod_status SET seen_at = now() - "
                     "make_interval(mins => %s) WHERE pod = %s", (minutes, pod))


@requires_db
@pytest.mark.parametrize("q", ["runs its own file since before the first version",
                               "is quiet for 9 minutes", "went silent while it tried a version"])
def test_a_replica_that_may_still_answer_a_sign_in_counts(signs_in, q):
    with signed_in() as c:
        _store_run(lambda s: s.set_proven_sign_in("old"))
        if q.startswith("runs"):
            _polls(c, "q", "")
            _publish(c)
        else:
            _publish(c, pods=("p", "q"))
        if q.startswith("is quiet"):
            _polls(c, "q", "older")
            _quiet_for(9, "q")
        elif q.startswith("went silent"):
            c.post("/config/import", data={"yaml": MINIMAL.read_text().replace(*NEW_CLIENT),
                                           "note": ""})
            c.post("/config/versions/2/publish")
            c.get("/internal/config/candidate", params={"pod": "q"}, headers=AUTH)
            _quiet_for(11, "q")
        _start(c)
        assert "doesn't count yet" in _finish(c) and _proven() == "old"


@requires_db
def test_a_replica_that_has_not_asked_since_a_publish_is_behind(signs_in):
    with signed_in() as c:
        _publish(c, pods=("p", "q"))
        _publish(c, *NEW_CLIENT, pods=("p",))
        page = c.get("/config").text
        assert re.search(r'"Pod">p</td>.*?>active<', page, re.S)
        assert re.search(r'"Pod">q</td>.*?>behind<', page, re.S)


@requires_db
def test_a_replica_that_stopped_polling_does_not_hold_the_proof_up(signs_in):
    import psycopg
    from tests.conftest import TEST_DB
    with signed_in() as c:
        _publish(c, pods=("p", "gone"))
        _polls(c, "gone", "older")
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.pod_status SET seen_at = now() - "
                         "interval '11 minutes' WHERE pod = 'gone'")
        _prove(c)


@requires_db
@pytest.mark.parametrize("why, said", [
    ("no admin group", "none of the admin groups"), (401, "not <allowed>"),
    (403, "not <allowed>")])
def test_a_failed_test_keeps_the_session_that_can_roll_back(signs_in, why, said):
    with signed_in() as c:
        _publish(c)
        _prove(c)
        _publish(c, *NEW_CLIENT)
        before = c.cookies["session"]
        signs_in.claims = {**admin_claims(), "sub": "refused"}
        if why == "no admin group":
            signs_in.claims["groups"] = ["others"]
        else:
            signs_in.answer = why
        page = _start(c)
        assert "You stay signed in" in page and "Keep this page open" in page
        assert "“Test sign-in” again" in html.unescape(page)
        there = _finish(c)
        assert there.startswith("/config?error=") and said in there and "oll back" in there
        assert "still signed in" in there and "others" not in there
        assert _who(c) == "again" and _proven() == _digest(1)
        assert before.split(".")[0] == c.cookies["session"].split(".")[0]
        page = c.get(there).text
        assert UNTESTED in page and "Roll back to version 1" in page and "<allowed>" not in page


@requires_db
def test_a_sign_in_whose_token_is_too_large_keeps_the_session_too(signs_in):
    with signed_in() as c:
        _publish(c)
        _prove(c)
        _publish(c, *NEW_CLIENT)
        signs_in.claims = {**admin_claims(), "sub": "refused", "x": "x" * 4096}
        _start(c)
        r = c.post("/signin/poll", json={"device_code": "device"}).json()
        assert r["status"] == "error" and "too large" in r["message"]
        assert _who(c) == "again" and "Roll back to version 1" in c.get("/config").text


@requires_db
def test_a_person_who_is_no_admin_signs_in_again_and_tests_nothing(signs_in):
    with signed_in() as c:
        _publish(c)
        c.cookies.clear()
        signs_in.claims["groups"] = ["others"]
        for _ in range(2):
            assert "You stay signed in" not in _start(c)
            assert _finish(c) == "/not-authorized"


@requires_db
@pytest.mark.parametrize("why", ["no admin group", 401, 403])
def test_without_a_session_to_keep_a_sign_in_goes_on_as_always(signs_in, why):
    with signed_in() as c:
        _publish(c)
        c.cookies.clear()
        if why == "no admin group":
            signs_in.claims["groups"] = ["others"]
        else:
            signs_in.answer = why
        assert "You stay signed in" not in _start(c)
        assert _finish(c) == ("/not-authorized" if why == "no admin group" else
                              "/spend/dashboard")
        assert _who(c) == "again" and _proven() is None


@requires_db
@pytest.mark.parametrize("broken", ["settled_version", "get_setup", "set_proven_sign_in",
                                    "the gateway"])
def test_no_error_of_the_proof_stops_a_sign_in(signs_in, monkeypatch, caplog, broken):
    import psycopg

    async def down(*args):
        raise psycopg.OperationalError("connection lost")
    with signed_in() as c:
        _publish(c)
        c.cookies.clear()
        with monkeypatch.context() as m:
            if broken == "the gateway":
                signs_in.answer = 503
            else:
                m.setattr(c.app.state.store, broken, down)
            _start(c)
            assert _finish(c) == "/spend/dashboard"
            _start(c)                                             # with a session, it says so
            there = _finish(c)
            assert there.startswith("/config?error=") and "doesn't count yet" in there
            assert "works" not in there
            assert ("gave no answer" in there) == (broken != "settled_version")
        assert _who(c) == "again" and _proven() is None
        assert ("connection lost" in caplog.text) == (broken != "the gateway")
        if broken == "the gateway":
            assert "not <allowed>" in caplog.text


@requires_db
def test_a_database_error_of_the_warning_leaves_the_pages_as_they_are(signs_in, monkeypatch):
    import psycopg

    async def down():
        raise psycopg.OperationalError("connection lost")
    with signed_in() as c:
        _publish(c)
        _prove(c)
        _publish(c, *NEW_CLIENT)
        monkeypatch.setattr(c.app.state.store, "get_setup", down)
        for path in (*CONFIG_PAGES, "/config/versions/1"):
            r = c.get(path, follow_redirects=False)
            assert r.status_code == 200 and UNTESTED not in r.text, path
        monkeypatch.setattr(c.app.state.store, "get_active", down)
        assert "Control plane database error" in c.get("/config/models").text


@requires_db
def test_only_an_admin_who_opens_a_page_makes_the_console_look(signs_in, monkeypatch):
    looks = []

    async def look():
        looks.append(1)
        return {"proven_sign_in": None}
    with signed_in() as c:
        monkeypatch.setattr(c.app.state.store, "get_setup", look)
        c.post("/config/versions/1/publish", follow_redirects=False)
        c.cookies.clear()
        c.get("/config", follow_redirects=False)
        assert looks == []


@requires_db
def test_a_malformed_active_version_still_has_its_pages(signs_in):
    _store_run(lambda s: s.set_proven_sign_in("old"))
    vid = seed_bad_row()

    async def activate(s):
        await s.submit_candidate(vid)
        await s.claim_candidate("p")
        await s.report_candidate(vid, "p", True, None)
    _store_run(activate)
    with signed_in() as c:
        assert UNTESTED in c.get("/config").text
        _polls(c, "p", "sha-bad")
        _start(c)
        _finish(c)
        assert UNTESTED not in c.get("/config").text


POST_ONLY = [("/config/import", "/config"), ("/config/policy/base", "/config/policy"),
             ("/config/policy/start", "/config/policy"), ("/config/mcp/grants", "/config/mcp"),
             ("/config/models/add", "/config/models"), ("/config/fleet/import", "/config/fleet"),
             ("/config/fleet/start", "/config/fleet"),
             ("/config/site/organization", "/config/site"),
             ("/config/secrets/delete", "/config/secrets"),
             ("/config/secrets/a_key/replace", "/config/secrets"),
             ("/config/versions/1/publish", "/config"), ("/spend/limits/create", "/spend/limits"),
             ("/spend/limits/abc/delete", "/spend/limits")]


@pytest.mark.parametrize("path, page", POST_ONLY)
def test_a_form_address_opened_without_its_form_leads_to_the_page(path, page):
    """A sign-in in front of the console can turn a sent form into this."""
    with TestClient(app) as c:
        r = c.get(path, follow_redirects=False)
        there = unquote(r.headers["location"])
        assert r.status_code == 303 and there.startswith(f"{page}?error=Nothing was saved")
        kept = c.get(f"{path}?version=7", follow_redirects=False).headers["location"]
        assert kept.endswith("&version=7")
        odd = c.get(f"{path}?version=x%26a", follow_redirects=False).headers["location"]
        assert "version" not in odd
        for method in ("PUT", "DELETE"):
            assert c.request(method, path, follow_redirects=False).status_code == 405


def test_every_form_address_has_a_page():
    """A new form can't bring the bare answer back."""
    from tests.test_forms_of_other_sites import OWN_ROUTES, address
    with TestClient(app) as c:
        for _, path in OWN_ROUTES:
            if not path.startswith("/setup/"):               # it answers 404 without a setup
                r = c.get(address(path), follow_redirects=False)
                assert r.status_code == (405 if path == "/signin/poll" else 303), path


def test_programs_still_get_the_bare_answer():
    with TestClient(app) as c:
        for path in ("/signin/poll", "/internal/config/1/report"):
            assert c.get(path, follow_redirects=False).status_code == 405
        assert c.get("/signin/start", follow_redirects=False).headers["location"] == "/signin"


def test_a_shared_budget_is_shown_and_its_loss_is_said(monkeypatch):
    cap = {"id": "a", "scope": {"type": "rbac_group", "rbac_group_id": "g"}, "amount": "1000",
           "period": "monthly"}
    pool = {"amount": "500000", "paused": False, "currency": "USD"}
    rows = [{**cap, "pooled_budget": pool}]

    async def limits(self, limit):
        return {"data": rows}
    monkeypatch.setattr(GatewayClient, "list_spend_limits", limits)
    with signed_in() as c:
        page = c.get("/spend/limits").text
        assert "shared budget $5000.00<" in page and 'data-confirm-pool="$5000.00"' in page
        for amount in ("500000.0", 500000, 500000.0):
            rows[:] = [{**cap, "pooled_budget": {**pool, "amount": amount}}]
            assert 'data-confirm-pool="$5000.00"' in c.get("/spend/limits").text, amount
        rows[:] = [{**cap, "pooled_budget": {**pool, "paused": True}}]
        assert 'data-confirm-pool="$5000.00, paused"' in c.get("/spend/limits").text
        # It is deleted with the cap, also when the page can't read its amount.
        for odd in ("x", [1], {"amount": None}, {"amount": "many"}):
            rows[:] = [{**cap, "pooled_budget": odd}]
            r = c.get("/spend/limits")
            assert r.status_code == 200 and 'data-confirm-pool="unknown amount"' in r.text, odd
        rows[:] = [{**cap, "pooled_budget": None}]
        assert "data-confirm-pool" not in c.get("/spend/limits").text
        rows[:] = [cap]
        assert "data-confirm-pool" not in c.get("/spend/limits").text


@requires_db
def test_a_try_that_ended_during_a_sign_in_makes_it_not_count(signs_in):
    """At both ends, every replica runs the active version. In between, one ran another."""
    with signed_in() as c:
        _store_run(lambda s: s.set_proven_sign_in("old"))
        _publish(c, pods=("p", "q"))
        _start(c)
        c.post("/config/import", data={"yaml": MINIMAL.read_text(), "note": ""})
        c.post("/config/versions/2/publish")
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/config/versions/2/cancel")
        sha = _store_run(lambda s: s.get_version(1))["rendered_sha"]
        _polls(c, "p", sha)
        assert _store_run(lambda s: s.settled_version())["id"] == 1
        assert "doesn't count yet" in _finish(c)
        assert _proven() == "old"
        _prove(c)                                                 # a new one counts


@requires_db
def test_another_change_during_a_sign_in_does_not_undo_it(signs_in):
    with signed_in() as c:
        _publish(c)
        _start(c)
        _store_run(lambda s: s.audit("oidc:other", "import", None, {}))
        _finish(c)
        assert _proven() == _digest(1)
