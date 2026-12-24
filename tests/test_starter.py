import copy
import html
from pathlib import Path
from urllib.parse import unquote

import yaml
from fastapi.testclient import TestClient

from app.control_plane import routes
from app.control_plane.model import (
    attach_policy,
    document_warnings,
    import_gateway_yaml,
    render_checked,
)
from app.control_plane.policy.sections import SECTIONS, apply_section, section_form
from app.control_plane.policy.validate import REQUIRED
from app.control_plane.starter import starter_sections
from app.main import app
from tests.conftest import admin_claims, requires_db, session_cookie
from tests.test_policy_merge import fleet_section
from tests.test_routes import _store_run

MINIMAL = (Path(__file__).parent / "fixtures/gateway.minimal.yaml").read_text()
START = "Start with recommended settings"
HAND_WRITTEN = """
managed:
  policies:
    - match: {}
      cli: {companyAnnouncements: [Written by hand]}
"""


def test_the_starter_with_the_minimal_config_has_no_warnings_from_its_sections():
    doc = import_gateway_yaml(MINIMAL)
    before = document_warnings(doc, render_checked(doc))
    assert any("no desktop block" in w for w in before)
    new = attach_policy(doc, **starter_sections())
    after = document_warnings(new, render_checked(new))
    # Sign-in limits and fail closed belong to the gateway section.
    assert after == [w for w in before if w.startswith(("oidc:", "enforcement:"))]


def test_the_starter_serves_what_the_page_promises():
    doc = attach_policy(import_gateway_yaml(MINIMAL), **starter_sections())
    assert set(REQUIRED) <= set(doc["policy"])
    (policy,) = yaml.safe_load(render_checked(doc))["managed"]["policies"]
    cli = policy["cli"]
    assert policy["match"] == {}
    assert cli["permissions"]["disableBypassPermissionsMode"] == "disable"
    deny = cli["permissions"]["deny"]
    # git writes ~/.git-credentials, and `**/` covers only the folder that a session starts in.
    assert {"Read(~/.ssh/**)", "Read(**/.git-credentials)", "Read(~/.git-credentials)",
            "Read(~/.config/git/credentials)"} <= set(deny)
    # A carve-out works only after the rule that it carves from.
    assert deny.index("Read(!**/.env.example)") > deny.index("Read(**/.env.*)")
    # The flag blocks nothing while allowedMcpServers is absent.
    assert cli["allowManagedMcpServersOnly"] is True and cli["allowedMcpServers"] == []
    assert cli["parentSettingsBehavior"] == "merge"
    assert cli["env"] == {}
    assert policy["desktop"] == {"builtinToolPolicy": {"Task": "ask"},
                                 "disableBypassPermissionsMode": True}
    assert doc["mcp"] == {"catalog": {}, "grants": []}


def test_each_raw_section_of_the_starter_can_be_saved_unchanged():
    policy = starter_sections()["policy"]
    for name, section in SECTIONS.items():
        form = section_form(policy, name)
        if section.kind == "json" and section.key in policy:
            assert apply_section(policy, name, form) == policy


def test_each_call_returns_a_fresh_copy():
    first = starter_sections()
    kept = copy.deepcopy(first)
    first["policy"]["security"]["permissions"]["deny"].clear()
    first["fleet"]["policy"].clear()
    assert starter_sections() == kept


def signed_in() -> TestClient:
    c = TestClient(app)
    c.cookies.set("session", session_cookie(admin_claims()))
    return c


def _version(version_id: int) -> dict:
    return _store_run(lambda s: s.get_version(version_id))


def _import(c, text: str) -> None:
    r = c.post("/config/import", data={"yaml": text}, follow_redirects=False)
    assert "success=" in r.headers["location"], unquote(r.headers["location"])


@requires_db
def test_start_creates_a_draft_and_an_audit_row(truncate_db):
    with signed_in() as c:
        _import(c, MINIMAL)
        page = c.get("/config/policy?version=1").text
        assert START in page and 'action="/config/policy/start?version=1"' in page
        assert "hand-written" not in page
        r = c.post("/config/policy/start?version=1", follow_redirects=False)
        location = r.headers["location"]
        assert r.status_code == 303 and "success=" in location and "version=2" in location
        page = c.get(location).text
        assert START not in page and "Org CLAUDE.md" in page
    draft = _version(2)
    assert draft["state"] == "draft"
    assert {k: draft["document"][k] for k in ("policy", "mcp", "fleet")} == starter_sections()
    row = _store_run(lambda s: s.list_audit())[0]
    assert (row["actor"], row["action"], row["version_id"], row["detail"]) == (
        "oidc:admin-sub-1", "policy_start", 2, {"base_version": 1})


@requires_db
def test_start_is_refused_when_a_policy_exists(truncate_db):
    with signed_in() as c:
        _import(c, MINIMAL)
        c.post("/config/policy/start?version=1")
        r = c.post("/config/policy/start?version=2", follow_redirects=False)
        assert "already has a policy section" in unquote(r.headers["location"])
        assert "version=2" in r.headers["location"]
    assert _version(3) is None


@requires_db
def test_start_says_that_it_replaces_a_hand_written_managed_block(truncate_db):
    with signed_in() as c:
        _import(c, MINIMAL + HAND_WRITTEN)
        page = html.unescape(c.get("/config/policy?version=1").text)
        # In the text and in the confirmation.
        assert page.count("This replaces the hand-written") == 2
        c.post("/config/policy/start?version=1")
    assert "Written by hand" not in _version(2)["rendered"]


@requires_db
def test_start_keeps_a_fleet_section_that_is_already_there(truncate_db):
    lock = "disableBypassPermissionsMode"
    with signed_in() as c:
        _import(c, MINIMAL)
        for base, chosen, served in ((2, {}, True), (4, {lock: False}, False)):
            fleet = fleet_section()
            fleet["policy"].update(chosen)
            doc = {**_version(1)["document"], "fleet": fleet}
            _store_run(lambda s: s.create_version(
                doc, render_checked(doc), "0" * 64, "oidc:x", ""))
            page = c.get(f"/config/policy?version={base}").text
            assert "starts to serve them" in page and "unless you already set it" in page
            r = c.post(f"/config/policy/start?version={base}", follow_redirects=False)
            assert "success=" in r.headers["location"], unquote(r.headers["location"])
            fleet["policy"][lock] = served
            assert _version(base + 1)["document"]["fleet"] == fleet


@requires_db
def test_start_needs_a_base_version(truncate_db):
    with signed_in() as c:
        assert START not in c.get("/config/policy").text
        r = c.post("/config/policy/start", follow_redirects=False)
        assert "No base version" in unquote(r.headers["location"])
        page = c.get(r.headers["location"])
        assert page.status_code == 200 and "No base version" in page.text
    assert _version(1) is None


@requires_db
def test_a_starter_that_is_refused_is_a_message_not_a_version(truncate_db, monkeypatch):
    sections = starter_sections()
    del sections["policy"]["lanes"]
    monkeypatch.setattr(routes, "starter_sections", lambda: sections)
    with signed_in() as c:
        _import(c, MINIMAL)
        r = c.post("/config/policy/start?version=1", follow_redirects=False)
        assert "policy is missing lanes" in unquote(r.headers["location"])
        page = c.get(r.headers["location"]).text
        assert "policy is missing lanes" in page and START in page
    assert _version(2) is None


@requires_db
def test_start_requires_an_admin(truncate_db):
    with TestClient(app) as c:
        r = c.post("/config/policy/start", follow_redirects=False)
        assert r.headers["location"] == "/signin"


EDITORS = ("policy", "mcp", "models", "fleet")
UNPUBLISHED = "Nothing is published yet"


@requires_db
def test_a_first_install_reaches_the_starter_from_the_page_itself(truncate_db):
    with signed_in() as c:
        _import(c, MINIMAL)
        page = c.get("/config/policy").text
        assert UNPUBLISHED in page and "based on v1" in page
        action = page.split('<form method="post" action="')[1].split('"')[0]
        assert action == "/config/policy/start?version=1"
        page = c.post(action).text                       # follows the redirect
        assert "Version 2 saved as a draft" in page and "Org CLAUDE.md" in page
        assert UNPUBLISHED in page and "based on v2" in page
        assert c.get("/config/policy").text.count("/config/policy/lane?version=2") == 1


@requires_db
def test_every_form_keeps_the_version_that_the_page_showed(truncate_db):
    """Another admin's draft in between must not become the base."""
    with signed_in() as c:
        _import(c, MINIMAL)
        c.post("/config/policy/start?version=1")
        c.post("/config/policy/lane?version=2", data={
            "required_minimum_version": "", "company_announcements": "Shown",
            "resource_attributes": ""})
        pages = {name: html.unescape(c.get(f"/config/{name}").text) for name in EDITORS}
        _import(c, MINIMAL)                              # v4, without a policy
        for name, page in pages.items():
            assert UNPUBLISHED in page and "based on v3" in page, name
            forms = page.split("<form ")[1:]
            posts = [f.split('action="')[1].split('"')[0] for f in forms if 'method="post"' in f]
            assert posts and all(a.endswith("?version=3") for a in posts), (name, posts)
            for f in forms:
                if f'action="/config/{name}"' in f:      # "Effective for a user"
                    assert '<input type="hidden" name="version" value="3">' in f, name
        c.post("/config/mcp/catalog?version=3", data={"catalog": "{}"})
    assert "Shown" in _version(5)["rendered"]


@requires_db
def test_a_form_without_a_base_version_does_not_guess_one(truncate_db):
    """A page rendered before the first import has no version for its forms to carry."""
    with signed_in() as c:
        _import(c, MINIMAL)
        for path in ("policy/start", "policy/lane", "mcp/catalog", "models/add",
                     "fleet/import"):
            r = c.post(f"/config/{path}", follow_redirects=False)
            assert "No base version" in unquote(r.headers["location"]), path
    assert _version(2) is None


@requires_db
def test_the_active_version_stays_the_base_when_there_is_one(truncate_db):
    with signed_in() as c:
        _import(c, MINIMAL)
        _store_run(lambda s: s.submit_candidate(1))
        _store_run(lambda s: s.claim_candidate("p"))
        _store_run(lambda s: s.report_candidate(1, "p", ok=True, failure=None))
        _import(c, MINIMAL)
        for name in EDITORS:
            page = c.get(f"/config/{name}").text
            assert UNPUBLISHED not in page and "?version=2" not in page, name
            assert UNPUBLISHED not in c.get(f"/config/{name}?version=2").text, name


@requires_db
def test_the_config_pages_ask_for_an_import_when_there_is_no_version(truncate_db):
    with signed_in() as c:
        for name in EDITORS:
            page = c.get(f"/config/{name}").text
            assert "There is no version to edit" in page and UNPUBLISHED not in page, name


@requires_db
def test_start_is_refused_when_the_active_version_has_a_policy(truncate_db):
    """Publishing a draft made from an older version would replace the active policy."""
    with signed_in() as c:
        _import(c, MINIMAL)
        c.post("/config/policy/start?version=1")
        _store_run(lambda s: s.submit_candidate(2))
        _store_run(lambda s: s.claim_candidate("p"))
        _store_run(lambda s: s.report_candidate(2, "p", ok=True, failure=None))
        page = c.get("/config/policy?version=1").text
        assert START not in page and 'href="/config/policy?version=2"' in page
        r = c.post("/config/policy/start?version=1", follow_redirects=False)
        location = unquote(r.headers["location"])
        assert "The active version 2 already has a policy section" in location
        assert "version=2" in location
    assert _version(3) is None
