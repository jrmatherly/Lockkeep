"""/config/fleet -- the fleet lane's typed editor. Every POST is one draft through
render_checked; the resolver shows what a device in given groups would be served."""
import html
import json
import re
from urllib.parse import unquote

import pytest
import yaml
from psycopg.types.json import Json

from tests.conftest import requires_db
from app.control_plane.fleet import (PERMITTED_POLICY_KEYS, POLICY_KEY_ALIASES,
                                     lane_reach)
from app.control_plane.model import render_served_block
from app.control_plane.starter import starter_sections
from tests.test_device_files import NO_DESKTOP
from tests.test_fleet import FIXTURE_KEYS, MCP_TEXT, POLICY_TEXT
from tests.test_policy_routes import seed_active_with_policy, signed_in
from tests.test_mcp import MCP
from tests.test_routes import _store_run
from tests.test_site import plain_doc, seed

AUTH = {"Authorization": "Bearer test-supervisor-token"}


def _import(c) -> int:
    r = c.post("/config/fleet/import", data={"mcp_json": MCP_TEXT, "policy_json": POLICY_TEXT},
               follow_redirects=False)
    loc = unquote(r.headers["location"])
    assert r.status_code == 303 and "error=" not in loc, loc
    return int(loc.split("version=")[1].split("&")[0])


def _new_version(r) -> int:
    loc = unquote(r.headers["location"])
    assert "error=" not in loc, loc
    return int(loc.split("version=")[1].split("&")[0])


def entry_form(**fields) -> dict:
    """Every field that the page's catalog form sends."""
    return {**dict.fromkeys(("name", "label", "url", "oauth", "server", "client_id", "tenant_id",
                             "scope", "azure_cloud", "tool_policy"), ""),
            "kind": "url", **fields}


INFERENCE_FORM = dict.fromkeys(("gateway_url", "oidc_issuer", "oidc_client_id", "oidc_scopes",
                                "gateway_audience", "addin_gateway_url"), "")


def _publish(c, vid: int) -> None:
    c.post(f"/config/versions/{vid}/publish", follow_redirects=False)
    c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
    c.post(f"/internal/config/{vid}/report", json={"pod": "p", "ok": True}, headers=AUTH)


@requires_db
@pytest.mark.parametrize("damaged", [{}, {"gateway": None}, {"gateway": {}, "policy": "x"}])
def test_a_malformed_version_still_opens_the_page(truncate_db, damaged):
    seed(plain_doc())

    async def damage(s):
        async with s._pool.connection() as conn:
            await conn.execute("UPDATE control_plane.config_versions SET document = %s",
                               (Json(damaged),))
    _store_run(damage)
    with signed_in() as c:
        r = c.get("/config/fleet")
    assert r.status_code == 200 and "has no policy section" in r.text and START not in r.text


START = 'action="/config/fleet/start?version='


@requires_db
def test_page_without_a_section_offers_the_start_and_the_import(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.get("/config/fleet")
        assert r.status_code == 200 and START in r.text
        assert "Import the fleet lane" in r.text and "Grants" not in r.text


@requires_db
def test_the_start_lets_claude_desktop_in(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        before = _store_run(lambda s: s.get_active())["document"]
        assert "desktop" not in render_served_block(before)["policies"][-1]
        vid = _new_version(c.post("/config/fleet/start", follow_redirects=False))
        page = c.get(f"/config/fleet?version={vid}").text
        assert START not in page
        # A tier is chosen again on this draft. The menu opens the active version.
        assert f'href="/config/policy?version={vid}"' in page
    v = _store_run(lambda s: s.get_version(vid))
    recommended = starter_sections(before["gateway"])["fleet"]
    assert v["state"] == "draft" and v["document"] == {**before, "fleet": recommended}
    assert yaml.safe_load(v["rendered"])["managed"]["policies"][-1]["desktop"] == (
        recommended["policy"])


@requires_db
def test_the_start_adds_no_id_where_a_group_already_uses_claude_desktop(truncate_db):
    """Their data is under another ID, and Claude Desktop doesn't move it to a new one."""
    seed_active_with_policy()
    with signed_in() as c:
        doc = _store_run(lambda s: s.get_active())["document"]
        group = doc["gateway"]["oidc"]["allowed_groups"][0]
        tier = {"group": group, "servers": [], "settings": {"claude": {}}}
        for grants, has_id in (([{"group": group, "servers": ["learn"]}], False), ([], True),
                               ([tier], True)):
            new = {**doc, "mcp": {**MCP, "grants": grants}}
            vid = _store_run(lambda s: s.create_version(new, "x", "0" * 64, "oidc:x", ""))["id"]
            draft = _new_version(c.post(f"/config/fleet/start?version={vid}",
                                        follow_redirects=False))
            fleet = _store_run(lambda s: s.get_version(draft))["document"]["fleet"]
            assert ("deploymentOrganizationUuid" in fleet["policy"]) == has_id


@requires_db
def test_the_warning_on_site_leads_to_the_start_and_ends_with_its_publish(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        page = c.get("/config/site").text
        assert NO_DESKTOP in page
        assert 'no settings of their own on <a href="/config/audiences">' in page
        assert 'start on <a href="/config/fleet">' in page and "desktop: {}" not in page
        assert "has no policy section" not in c.get("/config/fleet").text
        _publish(c, _new_version(c.post("/config/fleet/start", follow_redirects=False)))
        assert NO_DESKTOP not in c.get("/config/site").text


@requires_db
def test_the_start_never_replaces_a_section(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        vid = _import(c)
        r = c.post(f"/config/fleet/start?version={vid}", follow_redirects=False)
    assert "already has a Fleet lane section" in unquote(r.headers["location"])
    assert _store_run(lambda s: s.get_version(vid + 1)) is None


@requires_db
def test_without_a_policy_section_the_start_leads_to_managed_policy(truncate_db):
    """The gateway gets the Fleet lane settings only from a version with a policy section."""
    vid = seed(plain_doc())
    with signed_in() as c:
        page = c.get("/config/fleet").text
        r = c.post("/config/fleet/start", follow_redirects=False)
        assert START not in page and f'href="/config/policy?version={vid}"' in page
        assert "Managed policy" in unquote(r.headers["location"])
        assert _store_run(lambda s: s.get_version(vid + 1)) is None
        imported = _import(c)                    # with a fleet section, it is still not served
        page = c.get(f"/config/fleet?version={imported}").text
    assert f'href="/config/policy?version={imported}"' in page


@requires_db
def test_the_card_offers_every_permitted_key_and_marks_the_absent_ones_not_set(truncate_db):
    """The route passes `permitted_keys=sorted(PERMITTED_POLICY_KEYS)` and the template badges
    any key the document does not carry. Neither was covered: a regression that rendered only
    the keys that are set, or an inverted badge condition, would have gone unnoticed."""
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        page = c.get(f"/config/fleet?version={v}").text
        for key in sorted(PERMITTED_POLICY_KEYS):
            assert key in page, key
        # The fixture carries 18 keys, so every OTHER permitted key must be badged.
        # Asserted per key, not by counting: a count would pass if the badge landed on the
        # wrong rows.
        rows = {k: v_ for k, v_ in (
            (k, f'data-label="Key">{k} <span class="badge">not set</span></td>' in page)
            for k in sorted(PERMITTED_POLICY_KEYS))}
        assert {k for k, badged in rows.items() if badged} == (
            PERMITTED_POLICY_KEYS - FIXTURE_KEYS
            - {"chatTabEnabled", "chatAdvancedFileAnalysisEnabled"})


@requires_db
def test_saving_an_optional_key_adds_it_and_a_bad_value_is_refused(truncate_db):
    """End-to-end through the real route: form -> set_policy_key -> validate_document ->
    _POLICY_VALUE_CHECKS."""
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.post(f"/config/fleet/policy?version={v}",
                   data={"key": "updateViaUpdatesHost", "value": "true"},
                   follow_redirects=False)
        v2 = _new_version(r)
        page = c.get(f"/config/fleet?version={v2}").text
        assert '<td class="mono" data-label="Key">updateViaUpdatesHost</td>' in page
        assert 'data-label="Key">sshHostAllowlist <span class="badge">not set</span></td>' in page

        # A bad value is a flash on the redirect, not a new version.
        r = c.post(f"/config/fleet/policy?version={v2}",
                   data={"key": "inferenceGatewayOidcAuthFlow", "value": '"brokerr"'},
                   follow_redirects=False)
        loc = unquote(r.headers["location"])
        assert "error=" in loc and "browser" in loc, loc


@requires_db
def test_policy_remove_drafts_a_version_without_the_key(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.post(f"/config/fleet/policy/remove?version={v}", data={"key": "chatTabEnabled"},
                   follow_redirects=False)
        v2 = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v2))["document"]
        assert "chatTabEnabled" not in doc["fleet"]["policy"]
        assert "policy remove chatTabEnabled" in unquote(r.headers["location"])
        # list_audit is ORDER BY id DESC: [0] is the newest row, the removal
        audit = [a for a in _store_run(lambda s: s.list_audit()) if a["action"] == "fleet_edit"][0]
        assert audit["detail"] == {"section": "policy", "base_version": v, "key": "chatTabEnabled",
                                   "removed": True}
        r = c.post(f"/config/fleet/policy/remove?version={v2}", data={"key": "banner"},
                   follow_redirects=False)
        v3 = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v3))["document"]
        assert not {"banner", "chatTabEnabled"} & set(doc["fleet"]["policy"])
        before = len(_store_run(lambda s: s.list_versions()))
        r = c.post(f"/config/fleet/policy/remove?version={v2}", data={"key": "chatTabEnabled"},
                   follow_redirects=False)       # already gone: refused, not a no-op draft
        assert "is not set" in unquote(r.headers["location"])
        assert len(_store_run(lambda s: s.list_versions())) == before
        page = c.get(f"/config/fleet?version={v2}").text
        assert 'action="/config/fleet/policy/remove' in page


@requires_db
def test_fleet_policy_card_is_grouped_by_category_with_every_key_once(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        page = html.unescape(c.get(f"/config/fleet?version={v}").text)
        card = page.split("<h2>Desktop bootstrap policy</h2>")[1].split("<h2>MCP catalog</h2>")[0]
        assert card.index("Connection and models") < card.index("Surfaces, tools and sandbox")
        assert "General restrictions" in card
        for k in (k for k in PERMITTED_POLICY_KEYS if lane_reach(k) == "both"):
            assert len(re.findall(rf'<td class="mono" data-label="Key">{k}[ <]', card)) == 1, k
        assert 'data-table-filter="[data-policy-table]"' in card


@requires_db
def test_import_then_each_card_makes_one_audited_draft(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        page = c.get(f"/config/fleet?version={v}").text
        for card in ("Desktop bootstrap policy", "MCP catalog", "Grants", "Inference"):
            assert card in page
        r = c.post(f"/config/fleet/policy?version={v}", data={"key": "chatTabEnabled",
                                                              "value": "false"},
                   follow_redirects=False)
        v2 = _new_version(r)
        assert v2 == v + 1
        r = c.post(f"/config/fleet/catalog?version={v2}", data=entry_form(
            name="docs", url="https://mcp.example.com/docs", label="Docs", oauth="dcr"),
            follow_redirects=False)
        v3 = _new_version(r)
        r = c.post(f"/config/fleet/grants?version={v3}", data={
            "group": "00000000-0000-4000-8000-000000000004", "names": ["github", "docs"]},
            follow_redirects=False)
        v4 = _new_version(r)
        r = c.post(f"/config/fleet/inference?version={v4}",
                   data={**INFERENCE_FORM, "gateway_url": "https://tools.example.com/llm/claude",
                         "oidc_issuer": "https://login.microsoftonline.com/"
                                        "00000000-0000-4000-8000-000000000006/v2.0",
                         "oidc_client_id": "00000000-0000-4000-8000-000000000016",
                         "oidc_scopes": "openid offline_access x", "gateway_audience": "",
                         "model_discovery": "on"}, follow_redirects=False)
        v5 = _new_version(r)
        r = c.post(f"/config/fleet/models?version={v5}",
                   data={"models_json": json.dumps(["claude-haiku-4-5"])}, follow_redirects=False)
        v6 = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v6))["document"]
        assert doc["fleet"]["policy"]["chatTabEnabled"] is False
        assert doc["fleet"]["mcp"]["grants"]["00000000-0000-4000-8000-000000000004"] == [
            "github", "docs"]
        assert "gateway_audience" not in doc["fleet"]["inference"]
        assert doc["fleet"]["inference"]["models"] == ["claude-haiku-4-5"]
        audits = [a for a in _store_run(lambda s: s.list_audit()) if a["action"] == "fleet_edit"]
        assert len(audits) == 6 and all(a["actor"].startswith("oidc:") for a in audits)
        assert {a["detail"]["section"] for a in audits} == {
            "import", "policy", "catalog", "grants", "inference", "models"}


@requires_db
def test_a_bad_edit_is_a_flash_not_a_version(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        before = len(_store_run(lambda s: s.list_versions()))
        r = c.post(f"/config/fleet/catalog?version={v}", data=entry_form(
            name="evil", url="http://plain", label="x"),
            follow_redirects=False)
        loc = unquote(r.headers["location"])
        assert "error=" in loc and "https" in loc and f"version={v}" in loc
        assert len(_store_run(lambda s: s.list_versions())) == before
        r = c.post(f"/config/fleet/catalog/remove?version={v}", data={"name": "github"},
                   follow_redirects=False)
        assert "granted" in unquote(r.headers["location"])
        r = c.post(f"/config/fleet/models?version={v}", data={"models_json": "{nope"},
                   follow_redirects=False)
        assert "not JSON" in unquote(r.headers["location"])
        assert len(_store_run(lambda s: s.list_versions())) == before


@requires_db
def test_resolver_shows_both_lanes_for_a_group(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.get(f"/config/fleet?version={v}&groups=00000000-0000-4000-8000-000000000004")
        page = html.unescape(r.text)
        assert "Bearer {{gateway_token}}" in page            # add-in lane shows the template
        assert '"mode": "byo"' in page                       # CoWork lane shows the oauth block


@requires_db
def test_fleet_requires_admin(truncate_db):
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        assert c.get("/config/fleet", follow_redirects=False).status_code == 303


@requires_db
def test_a_gateway_import_and_a_policy_save_and_an_mcp_save_keep_the_fleet_section(truncate_db):
    """Every path that rebuilds the document must carry fleet too, or it drops the section.
    Three paths, one test."""
    from tests.test_policy_model import FIXTURE
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        _publish(c, v)                                       # the fleet-bearing version is active
        # 1. a plain gateway.yaml re-import (no managed: block, the policy section gives it)
        plain = {k: v for k, v in yaml.safe_load(FIXTURE.read_text()).items() if k != "managed"}
        r = c.post("/config/import", data={"yaml": yaml.safe_dump(plain), "note": "re-import"},
                   follow_redirects=False)
        loc = unquote(r.headers["location"])
        assert "error=" not in loc, loc
        vid = int(loc.split("Version ")[1].split(" ")[0])
        assert _store_run(lambda s: s.get_version(vid))["document"].get("fleet"), "import dropped"
        # 2. a policy-section save (the raw JSON editor: a whole section round-trips)
        base = _store_run(lambda s: s.get_version(vid))["document"]
        r = c.post(f"/config/policy/security?version={vid}",
                   data={"json": json.dumps(base["policy"]["security"])},
                   follow_redirects=False)
        vid2 = _new_version(r)
        assert _store_run(lambda s: s.get_version(vid2))["document"].get("fleet"), "policy dropped"
        # 3. an mcp save
        r = c.post(f"/config/mcp/catalog?version={vid2}", data={"catalog": json.dumps({})},
                   follow_redirects=False)
        vid3 = _new_version(r)
        assert _store_run(lambda s: s.get_version(vid3))["document"].get("fleet"), "mcp dropped"


# ---- the route branches the chain test does not reach --------------------------------------

@requires_db
def test_connector_kind_grants_and_resolves_on_the_cowork_lane_only(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.post(f"/config/fleet/catalog?version={v}", data=entry_form(
            name="m365", kind="server", server="microsoft365", label="M365",
            tenant_id="00000000-0000-4000-8000-000000000006"), follow_redirects=False)
        loc = unquote(r.headers["location"])
        assert "connector microsoft365 requires ['clientId']" in loc
        r = c.post(f"/config/fleet/catalog?version={v}", data=entry_form(
            name="m365", kind="server", server="microsoft365", label="M365",
            client_id="00000000-0000-4000-8000-000000000016",
            tenant_id="00000000-0000-4000-8000-000000000006",
            tool_policy='{"mode": "ask"}'), follow_redirects=False)
        v2 = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v2))["document"]
        entry = doc["fleet"]["mcp"]["catalog"]["m365"]
        assert entry == {"label": "M365", "server": "microsoft365",
                         "clientId": "00000000-0000-4000-8000-000000000016",
                         "tenantId": "00000000-0000-4000-8000-000000000006",
                         "toolPolicy": {"mode": "ask"}}
        r = c.post(f"/config/fleet/grants?version={v2}", data={
            "group": "00000000-0000-0000-0000-00000000aaaa", "names": ["m365"]},
            follow_redirects=False)
        v3 = _new_version(r)
        page = html.unescape(c.get(
            f"/config/fleet?version={v3}&groups=00000000-0000-0000-0000-00000000aaaa").text)
        assert '"server": "microsoft365"' in page and '"addin": []' in page
        r = c.post(f"/config/fleet/catalog?version={v3}", data={
            "name": "x", "kind": "url", "url": "https://x", "label": "x",
            "tool_policy": "{nope"}, follow_redirects=False)
        assert "toolPolicy is not JSON (" in unquote(r.headers["location"])


@requires_db
def test_grants_form_with_no_boxes_removes_the_group_then_the_entry_can_go(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        holders = [g for g, n in _store_run(lambda s: s.get_version(v))["document"]["fleet"]
                   ["mcp"]["grants"].items() if "github" in n]
        assert len(holders) == 2
        for g in holders:
            r = c.post(f"/config/fleet/grants?version={v}", data={"group": g},
                       follow_redirects=False)
            v = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v))["document"]
        assert not any(g in doc["fleet"]["mcp"]["grants"] for g in holders)
        audits = [a for a in _store_run(lambda s: s.list_audit())
                  if a["action"] == "fleet_edit" and a["detail"]["section"] == "grants"]
        assert all(a["detail"]["count"] == 0 for a in audits) and len(audits) == 2
        r = c.post(f"/config/fleet/catalog/remove?version={v}", data={"name": "github"},
                   follow_redirects=False)
        v = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v))["document"]
        assert "github" not in doc["fleet"]["mcp"]["catalog"]


@requires_db
def test_import_flashes_name_the_file_and_write_nothing(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        before = len(_store_run(lambda s: s.list_versions()))
        r = c.post("/config/fleet/import", data={"mcp_json": "{nope", "policy_json": POLICY_TEXT},
                   follow_redirects=False)
        assert "mcp.json is not JSON" in unquote(r.headers["location"])
        r = c.post("/config/fleet/import", data={"mcp_json": MCP_TEXT, "policy_json": "["},
                   follow_redirects=False)
        assert "policy.json is not JSON" in unquote(r.headers["location"])
        r = c.post("/config/fleet/import",
                   data={"mcp_json": MCP_TEXT, "policy_json": '{"notAKey": 1}'},
                   follow_redirects=False)
        assert "unpermitted key" in unquote(r.headers["location"])
        assert len(_store_run(lambda s: s.list_versions())) == before


@requires_db
def test_inference_unchecked_discovery_with_no_models_is_refused(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.post(f"/config/fleet/models?version={v}", data={"models_json": "[]"},
                   follow_redirects=False)
        assert "model_discovery false with an empty models list" in unquote(r.headers["location"])
        r = c.post(f"/config/fleet/inference?version={v}", data={
            **INFERENCE_FORM, "gateway_url": "https://tools.example.com/llm/claude"},
            follow_redirects=False)
        v2 = _new_version(r)          # discovery unchecked, models still present: stored False
        inf = _store_run(lambda s: s.get_version(v2))["document"]["fleet"]["inference"]
        assert inf["model_discovery"] is False and inf["models"]


@requires_db
def test_a_lone_token_cap_half_renders_an_inert_badge(truncate_db):
    """The signal that replaces a validator refusal. Both halves must be SAVEABLE one at a time
    -- a cross-key refusal would make each save a lone half and lock the pair out forever."""
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.post(f"/config/fleet/policy?version={v}",
                   data={"key": "inferenceMaxTokensPerWindow", "value": "5000000"},
                   follow_redirects=False)
        v2 = _new_version(r)                                   # accepted, not refused
        page = c.get(f"/config/fleet?version={v2}").text
        # Pin the badge CLASS and text next to the key, not the whole span: the title= tooltip
        # is prose and would make this assertion a copy of the template.
        assert re.search(r'inferenceMaxTokensPerWindow <span class="badge badge--warning"[^>]*>'
                         r'inert</span>', page)
        r = c.post(f"/config/fleet/policy?version={v2}",
                   data={"key": "inferenceTokenWindowHours", "value": "24"},
                   follow_redirects=False)
        v3 = _new_version(r)
        page = c.get(f"/config/fleet?version={v3}").text
        assert "inert" not in page                             # both halves: the cap works


@requires_db
def test_a_dict_valued_policy_key_round_trips_through_the_typed_card(truncate_db):
    """otlpHeaders/inferenceCustomHeaders are the FIRST permitted keys whose value is a dict.
    Every earlier key is a scalar or a list, so only these take a mapping through the
    <input type=text> -> Form(str) -> json.loads -> json.dumps re-render path.
    Also proves the header-NAME guard is wired into the route, not just into validate_fleet."""
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        r = c.post(f"/config/fleet/policy?version={v}",
                   data={"key": "inferenceCustomHeaders",
                         "value": '{"X-Tenant-Id": "example", "X-Route": "primary"}'},
                   follow_redirects=False)
        v2 = _new_version(r)
        page = c.get(f"/config/fleet?version={v2}").text
        # The re-rendered input carries the mapping back. Assert on the UNESCAPED page: Jinja
        # writes &#34; where html.escape writes &quot;, so pinning either spelling would be a
        # test of the escaper rather than of the round-trip.
        assert '{"X-Tenant-Id": "example", "X-Route": "primary"}' in html.unescape(page)
        # and a credential-named header is refused by the ROUTE, with no version created
        r = c.post(f"/config/fleet/policy?version={v2}",
                   data={"key": "inferenceCustomHeaders", "value": '{"Authorization": "abc"}'},
                   follow_redirects=False)
        assert r.status_code == 303
        assert "must+be+a+mapping+of+routing" in r.headers["location"].replace("%20", "+")
        assert c.get(f"/config/fleet?version={v2 + 1}").text.count("does not exist") == 1


@requires_db
def test_the_fleet_page_says_which_lane_each_key_reaches(truncate_db):
    """Follows this module's idiom: seed_active_with_policy() + signed_in() + _import(c)."""
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        page = c.get(f"/config/fleet?version={v}").text
    assert "Both lanes" in page
    # a refused key shows the gateway's own reason, not a generic badge
    assert "it relays OTLP itself" in page


@requires_db
@pytest.mark.parametrize("text", ['{"a": NaN}', '{"a": 1e999}', "9" * 5000, "[" * 100_000,
                                  '{"a": Infinity}', "[" * 900 + "]" * 900,
                                  '{"a":' * 3000 + "1" + "}" * 3000,
                                  '{"twiceNamed": {}, "b": 1, "twiceNamed": {}}'],
                         ids=["nan", "overflow", "long-integer", "deep-nesting", "infinity",
                              "nested-900", "nested-3000", "the-same-name-twice"])
def test_json_python_cannot_store_is_a_banner_on_every_json_form(truncate_db, text):
    """json.loads takes NaN and Infinity, which Postgres then refuses, and raises something other
    than JSONDecodeError on the last two. Each was a bare 500."""
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        before = len(_store_run(lambda s: s.list_versions()))
        for url, data in (
                ("/config/fleet/policy", {"key": "autoModeRules", "value": text}),
                ("/config/fleet/models", {"models_json": text}),
                ("/config/fleet/import", {"mcp_json": text, "policy_json": "{}"}),
                ("/config/fleet/catalog", {"name": "x", "label": "X", "kind": "url",
                                           "url": "https://x.example.com/mcp",
                                           "tool_policy": text}),
                ("/config/mcp/catalog", {"catalog": text}),
                ("/config/policy/security", {"json": text})):
            r = c.post(f"{url}?version={v}", data=data, follow_redirects=False)
            assert r.status_code == 303, url
            assert "error=" in r.headers["location"], url
            assert "JSON" in unquote(r.headers["location"]), unquote(r.headers["location"])
            assert "twiceNamed" not in r.headers["location"]
        assert len(_store_run(lambda s: s.list_versions())) == before


@requires_db
def test_a_key_that_may_ask_people_says_so_on_the_page(truncate_db):
    from app.control_plane.fleet import USER_CONSENT_KEYS
    seed_active_with_policy()
    with signed_in() as c:
        page = c.get(f"/config/fleet?version={_import(c)}").text
        assert "address doesn&#39;t come from device management" in page
        for key in PERMITTED_POLICY_KEYS:
            row = re.split(rf'<td class="mono" data-label="Key">{key}[ <]', page)[1]
            assert ("may ask" in row.split("</tr>")[0]) == (key in USER_CONSENT_KEYS), key


@requires_db
def test_each_key_has_one_row_and_remove_only_where_it_works(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post(f"/config/fleet/policy?version={_import(c)}",
                   data={"key": "inferenceSessionLifetimeSec", "value": "28800"},
                   follow_redirects=False)       # a key from the last table
        page = c.get(f"/config/fleet?version={_new_version(r)}").text
    removable = {POLICY_KEY_ALIASES.get(k, k) for k in json.loads(POLICY_TEXT)} | {
        "inferenceSessionLifetimeSec"}
    for key in PERMITTED_POLICY_KEYS:
        parts = re.split(rf'<td class="mono" data-label="Key">{key}[ <]', page)
        assert len(parts) == 2, key
        row = parts[1].split("</tr>")[0]
        assert ("/config/fleet/policy/remove" in row) == (key in removable), key
        assert ("data-confirm=" in row) == (key in removable), key


@requires_db
def test_a_json_error_names_the_line_it_is_on(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post(f"/config/mcp/catalog?version={_import(c)}",
                   data={"catalog": '{\n  "a": 1,\n  "b": NaN\n}'}, follow_redirects=False)
        assert "NaN is not JSON this console can store at line 3" in unquote(r.headers["location"])


@requires_db
def test_a_fleet_section_without_policy_keys_can_be_imported_and_filled(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post("/config/fleet/import", data={"mcp_json": MCP_TEXT, "policy_json": "{}"},
                   follow_redirects=False)
        v = _new_version(r)
        page = c.get(f"/config/fleet?version={v}")
        assert page.status_code == 200 and "/config/fleet/policy/remove" not in page.text
        r = c.post(f"/config/fleet/policy?version={v}",
                   data={"key": "autoUpdaterEnforcementHours", "value": "24"},
                   follow_redirects=False)
        v = _new_version(r)
        doc = _store_run(lambda s: s.get_version(v))["document"]
        assert doc["fleet"]["policy"] == {"autoUpdaterEnforcementHours": 24}


@requires_db
def test_a_group_name_is_shown_whole(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post(f"/config/fleet/grants?version={_import(c)}",
                   data={"group": "example-engineering", "names": ["learn"]},
                   follow_redirects=False)
        _new_version(r)
        assert "grants example-engineering" in unquote(r.headers["location"])


@requires_db
@pytest.mark.parametrize("section,value", [
    ("catalog", {"x": {"transport": ["http"], "url": "https://a.example"}}),
    ("catalog", {"x": {"transport": {"a": 1}, "url": "https://a.example"}}),
    ("catalog", {"x": {"server": ["github"]}}), ("catalog", {"x": {"server": {}}}),
    ("grants", [{"group": "00000000-0000-4000-8000-000000000001", "servers": [["x"]]}]),
    ("grants", [{"group": "00000000-0000-4000-8000-000000000001", "servers": [{"x": 1}]}])])
def test_a_list_where_an_mcp_name_belongs_is_a_banner(truncate_db, section, value):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post(f"/config/mcp/{section}", data={section: json.dumps(value)},
                   follow_redirects=False)
        title = {"catalog": "MCP catalog", "grants": "Who gets what"}[section]
        assert r.status_code == 303 and f"error={title}: mcp." in unquote(r.headers["location"])


@requires_db
def test_a_field_that_is_absent_from_a_form_is_refused_not_cleared(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        page = c.get(f"/config/fleet?version={v}").text
        for section, form in (("inference", INFERENCE_FORM), ("catalog", entry_form(
                name="learn", url="https://a.example/mcp", label="x"))):
            sent = page.split(f'action="/config/fleet/{section}?')[1].split("</form>")[0]
            assert set(form) <= set(re.findall(r' name="(\w+)"', sent))        # the page sends all
            for field in form:
                r = c.post(f"/config/fleet/{section}?version={v}",
                           data={k: x for k, x in form.items() if k != field},
                           follow_redirects=False)
                assert f"the form has no {field}, so nothing was saved" in unquote(
                    r.headers["location"])


@requires_db
def test_ungranting_a_group_without_a_grant_leaves_no_trace_of_the_text(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        v = _import(c)
        before = len(_store_run(lambda s: s.list_audit()))
        for text in ("CorrectHorseBattery", "sk-ant-abcdefgh12345"):
            r = c.post(f"/config/fleet/grants?version={v}", data={"group": text},
                       follow_redirects=False)
            assert "error=" in r.headers["location"] and text not in r.headers["location"]
        assert len(_store_run(lambda s: s.list_audit())) == before


@requires_db
def test_a_group_name_may_hold_a_comma_in_both_resolvers(truncate_db):
    group = "CN=Eng,OU=x"
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post(f"/config/fleet/grants?version={_import(c)}",
                   data={"group": group, "names": ["learn"]}, follow_redirects=False)
        v = _new_version(r)
        for groups, granted in ((f"other\r\n {group} \r\n", True), ("CN=Eng\nOU=x", False)):
            page = html.unescape(c.get("/config/fleet", params={"version": v,
                                                                "groups": groups}).text)
            assert ('"name": "learn"' in page) == granted
        assert "one per line" in page
        page = html.unescape(c.get("/config/audiences", params={"groups": f"a\n{group}"}).text)
        assert f">a\n{group}</textarea>" in page and "one per line" in page
