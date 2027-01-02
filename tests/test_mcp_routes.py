"""The /config/mcp save routes. Mirrors tests/test_policy_routes.py exactly: a TestClient
with a signed-in session cookie, a seeded ACTIVE version, and asyncio.run for store reads.
There is no pytest-asyncio in this project."""

import asyncio
import json

import pytest
import yaml

from app.control_plane.model import (
    attach_policy,
    import_gateway_yaml,
    render_gateway_yaml,
    sha256_of,
)
from app.control_plane.store import Store
from tests.conftest import TEST_DB, requires_db
from tests.test_mcp import MCP, GOOD_REMOTE, G_FIRST, G_SECOND, G_OTHER
from tests.test_policy_merge import policy_with_lane
from tests.test_policy_model import FIXTURE
from tests.test_policy_routes import signed_in

pytestmark = requires_db

CATALOG = {"learn": GOOD_REMOTE}


def seed_active(mcp=None) -> int:
    """An ACTIVE version with a policy section and, optionally, an mcp section."""
    async def go():
        s = await Store.open(TEST_DB)
        doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
        if mcp is not None:
            doc["mcp"] = mcp
        r = render_gateway_yaml(doc)
        v = await s.create_version(doc, r, sha256_of(r), "oidc:seed", "mcp seed")
        await s.submit_candidate(v["id"])
        await s.claim_candidate("p")
        await s.report_candidate(v["id"], "p", ok=True, failure=None)
        await s.close()
        return v["id"]
    return asyncio.run(go())


def latest_version() -> dict:
    async def go():
        s = await Store.open(TEST_DB)
        rows = await s.list_versions()
        await s.close()
        return rows[0]
    return asyncio.run(go())


def latest_audit() -> dict:
    async def go():
        s = await Store.open(TEST_DB)
        rows = await s.list_audit()
        await s.close()
        return rows[0]
    return asyncio.run(go())


def count_versions() -> int:
    async def go():
        s = await Store.open(TEST_DB)
        rows = await s.list_versions()
        await s.close()
        return len(rows)
    return asyncio.run(go())


def test_page_renders_with_no_mcp_section(truncate_db):
    seed_active()
    with signed_in() as c:
        r = c.get("/config/mcp")
        assert r.status_code == 200
        assert "No MCP catalog" in r.text


def test_catalog_save_creates_a_draft_and_audits(truncate_db):
    seed_active()
    with signed_in() as c:
        r = c.post("/config/mcp/catalog", data={"catalog": json.dumps(CATALOG)},
                   follow_redirects=False)
    assert r.status_code == 303
    new = latest_version()
    assert new["state"] == "draft"
    assert new["document"]["mcp"]["catalog"] == CATALOG
    row = latest_audit()
    assert row["action"] == "mcp_edit"
    assert row["detail"]["section"] == "catalog"
    assert row["actor"].startswith("oidc:")


def test_grants_save_creates_a_draft(truncate_db):
    seed_active({"catalog": CATALOG, "grants": []})
    grants = [{"group": G_OTHER, "servers": ["learn"]}]
    with signed_in() as c:
        r = c.post("/config/mcp/grants", data={"grants": json.dumps(grants)},
                   follow_redirects=False)
    assert r.status_code == 303
    assert latest_version()["document"]["mcp"]["grants"] == grants


def test_a_saved_group_name_is_trimmed(truncate_db):
    """Groups match exactly, so a space would make a row that never counts."""
    seed_active({"catalog": CATALOG, "grants": []})
    grants = [{"group": f" {G_FIRST}\n", "servers": ["learn"]}]
    with signed_in() as c:
        c.post("/config/mcp/grants", data={"grants": json.dumps(grants)}, follow_redirects=False)
    assert latest_version()["document"]["mcp"]["grants"][0]["group"] == G_FIRST


def test_saves_chain_via_version_so_grants_can_reference_a_drafted_catalog(truncate_db):
    """The catalog and its grants must be able to land together. Save the catalog (a
    draft), then save grants AGAINST THAT DRAFT -- basing on active instead would validate
    the grants against a catalog that does not exist there yet, and refuse them."""
    seed_active()
    with signed_in() as c:
        r = c.post("/config/mcp/catalog", data={"catalog": json.dumps(CATALOG)},
                   follow_redirects=False)
        draft = latest_version()["id"]
        assert f"version={draft}" in r.headers["location"]
        r = c.post(f"/config/mcp/grants?version={draft}",
                   data={"grants": json.dumps([{"group": G_OTHER, "servers": ["learn"]}])},
                   follow_redirects=False)
    assert r.status_code == 303
    assert "error=" not in r.headers["location"]
    doc = latest_version()["document"]
    assert doc["mcp"]["catalog"] == CATALOG
    assert doc["mcp"]["grants"][0]["servers"] == ["learn"]


def test_invalid_json_is_a_flash_not_a_500(truncate_db):
    seed_active()
    with signed_in() as c:
        r = c.post("/config/mcp/catalog", data={"catalog": "{not json"},
                   follow_redirects=False)
    assert r.status_code == 303
    assert "error=" in r.headers["location"]


def test_a_refused_grant_never_becomes_a_version(truncate_db):
    seed_active({"catalog": CATALOG, "grants": []})
    before = count_versions()
    bad = [{"group": "00000000-0000-0000-0000-000000000000", "servers": ["learn"]}]
    with signed_in() as c:
        r = c.post("/config/mcp/grants", data={"grants": json.dumps(bad)},
                   follow_redirects=False)
    assert r.status_code == 303
    assert "error=" in r.headers["location"]
    assert count_versions() == before


def test_signed_out_is_redirected_to_signin(truncate_db):
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        r = c.post("/config/mcp/catalog", data={"catalog": "{}"}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/signin"


def test_page_lists_grants_in_precedence_order(truncate_db):
    seed_active(MCP)
    with signed_in() as c:
        body = c.get("/config/mcp").text
    # Precedence must be visible, and Research (grant 0) must appear before Support.
    assert body.index("Research") < body.index("Support")
    assert "first match wins" in body.lower()


def test_resolver_shows_the_single_winning_grant(truncate_db):
    seed_active(MCP)
    with signed_in() as c:
        r = c.get(f"/config/mcp?groups={G_FIRST}%0D%0A{G_SECOND}")
    assert r.status_code == 200
    assert "Research" in r.text
    assert "learn" in r.text


def test_ungranted_entries_are_surfaced_as_a_warning_not_an_error(truncate_db):
    seed_active({"catalog": CATALOG, "grants": []})
    with signed_in() as c:
        r = c.get("/config/mcp")
    assert r.status_code == 200
    assert "not granted to any group" in r.text


def test_import_carries_the_active_mcp_forward(truncate_db):
    """REGRESSION: attach_policy must not read `mcp` off the freshly-parsed document --
    import_gateway_yaml can never produce an mcp key, so re-importing a plain gateway.yaml
    would silently drop every MCP grant while flashing success. Nothing else catches it: an
    mcp-less document is perfectly valid."""
    seed_active(MCP)
    # The realistic re-import: `managed:` is derived from /config/policy once a
    # policy-bearing version is active, so an admin re-importing to bump an unrelated
    # setting pastes the YAML WITHOUT it (a pasted block is refused by design).
    plain = yaml.safe_load(FIXTURE.read_text())
    plain.pop("managed", None)
    with signed_in() as c:
        r = c.post("/config/import",
                   data={"yaml": yaml.safe_dump(plain), "note": "reimport over mcp"},
                   follow_redirects=False)
    assert r.status_code == 303
    assert "error=" not in r.headers["location"]
    doc = latest_version()["document"]
    assert doc["mcp"] == MCP, "the active version's catalog + grants must ride along"


def test_save_is_refused_when_the_base_has_no_policy_section(truncate_db):
    """Both disjuncts of the _mcp_save guard. Swapping its `or` for an `and` would
    otherwise pass the whole suite."""
    async def seed_plain():
        s = await Store.open(TEST_DB)
        doc = import_gateway_yaml(FIXTURE.read_text())
        r = render_gateway_yaml(doc)
        v = await s.create_version(doc, r, sha256_of(r), "oidc:seed", "no policy")
        await s.submit_candidate(v["id"])
        await s.claim_candidate("p")
        await s.report_candidate(v["id"], "p", ok=True, failure=None)
        await s.close()
    asyncio.run(seed_plain())
    before = count_versions()
    with signed_in() as c:
        r = c.post("/config/mcp/catalog", data={"catalog": json.dumps(CATALOG)},
                   follow_redirects=False)
    assert r.status_code == 303
    assert "No%20base%20version" in r.headers["location"]
    assert count_versions() == before


def test_save_with_no_active_version_at_all_is_refused(truncate_db):
    before = count_versions()
    with signed_in() as c:
        r = c.post("/config/mcp/catalog", data={"catalog": json.dumps(CATALOG)},
                   follow_redirects=False)
    assert r.status_code == 303 and "error=" in r.headers["location"]
    assert count_versions() == before


def test_missing_form_field_is_a_flash_not_a_500(truncate_db):
    seed_active()
    before = count_versions()
    with signed_in() as c:
        r = c.post("/config/mcp/catalog", data={}, follow_redirects=False)
    assert r.status_code == 303
    assert "nothing%20submitted" in r.headers["location"]
    assert count_versions() == before


def test_resolver_reports_no_match_through_the_template(truncate_db):
    seed_active(MCP)
    with signed_in() as c:
        r = c.get(f"/config/mcp?groups={G_OTHER}")     # granted to nobody in MCP
    assert r.status_code == 200
    assert "No grant matches" in r.text


@pytest.mark.parametrize("path,data", [
    ("catalog", {}), ("catalog", {"catalog": "{"}), ("catalog", {"catalog": "[]"})],
    ids=["nothing", "not JSON", "refused"])
def test_a_refused_save_stays_on_the_version_being_edited(truncate_db, path, data):
    seed_active(MCP)
    with signed_in() as c:
        r = c.post(f"/config/mcp/{path}?version=1", data=data, follow_redirects=False)
    assert "error=" in r.headers["location"] and "version=1" in r.headers["location"]


@pytest.mark.parametrize("path", ["mcp/catalog", "policy/claude_md"])
def test_a_save_on_a_version_without_a_policy_section_stays_on_it(truncate_db, path):
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": ""})
        r = c.post(f"/config/{path}?version=1", data={"catalog": "{}"}, follow_redirects=False)
    assert "error=" in r.headers["location"] and "version=1" in r.headers["location"]
