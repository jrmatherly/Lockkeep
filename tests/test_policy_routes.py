import asyncio
import copy
import html
import json
import re
from urllib.parse import unquote

import pytest
import yaml
from fastapi.testclient import TestClient

from app.control_plane.model import (
    attach_policy,
    import_gateway_yaml,
    render_gateway_yaml,
    sha256_of,
)
from app.control_plane.policy.sections import FIELDS, TEMPLATE_SWITCHES, TEMPLATES
from app.control_plane.starter import starter_sections
from app.control_plane.store import Store
from app.control_plane.tiers import TIERS, differences, tier_of
from app.main import app
from tests.conftest import TEST_DB, admin_claims, requires_db, session_cookie
from tests.test_policy_merge import fleet_section, policy_with_lane
from tests.test_policy_model import FIXTURE
from tests.test_routes import _store_run

pytestmark = requires_db


def signed_in() -> TestClient:
    c = TestClient(app)
    c.cookies.set("session", session_cookie(admin_claims()))
    return c


def seed_active_with_policy() -> int:
    async def go():
        s = await Store.open(TEST_DB)
        doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
        r = render_gateway_yaml(doc)
        v = await s.create_version(doc, r, sha256_of(r), "oidc:seed", "policy seed")
        await s.submit_candidate(v["id"])
        await s.claim_candidate("p")
        await s.report_candidate(v["id"], "p", ok=True, failure=None)
        await s.close()
        return v["id"]
    return asyncio.run(go())


def fleet_doc_and_stale_render() -> tuple[dict, str]:
    """A document whose stored text lacks a key (`banner`) that rendering it now would add, as
    happens when the render rules change after a version was saved."""
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane(),
                        fleet=fleet_section())
    stale = copy.deepcopy(doc)
    del stale["fleet"]["policy"]["banner"]
    return doc, render_gateway_yaml(stale)


def seed_active_with_fleet() -> int:
    async def go():
        s = await Store.open(TEST_DB)
        doc, r = fleet_doc_and_stale_render()
        v = await s.create_version(doc, r, sha256_of(r), "oidc:seed", "fleet seed")
        await s.submit_candidate(v["id"])
        await s.claim_candidate("p")
        await s.report_candidate(v["id"], "p", ok=True, failure=None)
        await s.close()
        return v["id"]
    return asyncio.run(go())


def test_policy_page_without_a_policy_document_explains(truncate_db):
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "plain"})
        r = c.get("/config/policy")
        assert r.status_code == 200 and "no policy section" in r.text


def test_policy_page_renders_sections(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        page = c.get("/config/policy").text
        for title in ("Announcements", "Model pins", "Permissions", "MCP allowlist",
                      "Org CLAUDE.md", "Gateway lane"):
            assert title in page, title
        assert "claude-opus-5[1m]" in page


def test_typed_edit_creates_an_audited_draft(truncate_db):
    vid = seed_active_with_policy()
    with signed_in() as c:
        r = c.post("/config/policy/base", data={
            "required_minimum_version": "2.1.200", "minimum_version": "2.1.200",
            "auto_updates_channel": "stable",
            "company_announcements": "Line one\nLine two",
        }, follow_redirects=False)
        loc = r.headers["location"]
        assert r.status_code == 303 and f"version={vid + 1}" in loc and "success=" in loc
        page = c.get("/config").text
        assert "policy: base" in page and "section: base" in page
        view = html.unescape(c.get(f"/config/versions/{vid + 1}").text)
        # A `base` edit changes the FRAGMENT only: the gateway lane overrides floors and
        # announcements, so the served block -- and therefore gateway.yaml -- is unchanged.
        # (Also proves the json column: a reordered gateway section would show up as a diff.)
        assert "config is the same as in the active version" in view
        assert "Fragment diff" in view and "managed-settings.base.json" in view
        assert '"requiredMinimumVersion": "2.1.200"' in view
        assert '"requiredMinimumVersion": "2.1.190"' in view


def test_edit_that_breaks_a_rule_is_a_flash_not_a_version(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post("/config/policy/model_pins", data={
            "opus_model": "claude-opus-5[1m]", "opus_name": "Opus 4.8", "opus_description": "x 5",
            "sonnet_model": "claude-sonnet-5[1m]", "sonnet_name": "Sonnet 5",
            "sonnet_description": "5",
            "haiku_model": "claude-haiku-4-5", "haiku_name": "Haiku 4.5",
            "haiku_description": "4.5",
            "fable_model": "claude-fable-5-2[1m]", "fable_name": "", "fable_description": "",
            "custom_model": "claude-fable-5[1m]", "custom_name": "Fable 5",
            "custom_description": "5",
        }, follow_redirects=False)
        assert "triple" in unquote(r.headers["location"])
        assert "2 shown" not in c.get("/config").text   # still one version


def test_json_section_edit_round_trips(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        page = html.unescape(c.get("/config/policy").text)
        assert '"allowManagedMcpServersOnly": true' in page
        mcp = policy_with_lane()["mcp"]
        mcp["allowedMcpServers"].append({"serverName": "newtool"})
        r = c.post("/config/policy/mcp", data={"json": json.dumps(mcp)}, follow_redirects=False)
        assert "success=" in r.headers["location"]
        assert "newtool" in c.get("/config/policy?version=2").text


def test_mcp_allowlist_typed_parser(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post("/config/policy/mcp_allowlist", data={
            "entries": "url https://tools.example.com/*\nname serena\nbogus line"},
            follow_redirects=False)
        assert "cannot parse line 3" in unquote(r.headers["location"])


def test_policy_requires_admin(truncate_db):
    with TestClient(app) as c:
        assert c.get("/config/policy", follow_redirects=False).headers["location"] == "/signin"
        r = c.post("/config/policy/base", data={}, follow_redirects=False)
        assert r.headers["location"] == "/signin"


def test_import_keeps_an_existing_policy_and_refuses_hand_managed(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "x"},
                   follow_redirects=False)
        assert "derived from /config/policy" in unquote(r.headers["location"])
        plain = {k: v for k, v in yaml.safe_load(FIXTURE.read_text()).items() if k != "managed"}
        r = c.post("/config/import", data={"yaml": yaml.safe_dump(plain), "note": "x"},
                   follow_redirects=False)
        assert "success=" in r.headers["location"]
        assert "Model pins" in c.get("/config/policy?version=2").text   # policy carried forward


def save(doc: dict, publish: bool = False) -> int:
    async def go():
        s = await Store.open(TEST_DB)
        r = render_gateway_yaml(doc)
        v = await s.create_version(doc, r, sha256_of(r), "oidc:seed", "seed")
        if publish:
            await s.submit_candidate(v["id"])
            await s.claim_candidate("p")
            await s.report_candidate(v["id"], "p", ok=True, failure=None)
        await s.close()
        return v["id"]
    return asyncio.run(go())


def import_text(gateway: dict) -> tuple[str, dict | None]:
    """The message of an import and the version it made."""
    async def newest():
        s = await Store.open(TEST_DB)
        rows = await s.list_versions(1)
        await s.close()
        return max(rows, key=lambda v: v["id"])
    with signed_in() as c:
        r = c.post("/config/import", data={"yaml": yaml.safe_dump(gateway), "note": ""},
                   follow_redirects=False)
    message = unquote(r.headers["location"])
    return message, asyncio.run(newest()) if "success=" in message else None


HAND_WRITTEN = yaml.safe_load(FIXTURE.read_text())
WITHOUT_MANAGED = {k: v for k, v in HAND_WRITTEN.items() if k != "managed"}
MCP = {"catalog": {}, "grants": []}


@pytest.mark.parametrize("publish", [True, False])
def test_an_import_keeps_a_fleet_section_that_has_no_policy_beside_it(truncate_db, publish):
    vid = save({"gateway": HAND_WRITTEN, "fleet": fleet_section()}, publish)
    message, new = import_text(HAND_WRITTEN)
    assert new["document"] == {"gateway": HAND_WRITTEN, "fleet": fleet_section()}
    assert f"It keeps these sections of version {vid}: fleet" in message


def test_an_import_builds_on_the_newest_draft_when_nothing_is_active(truncate_db):
    save({"gateway": WITHOUT_MANAGED, "policy": policy_with_lane()})
    doc = {"gateway": WITHOUT_MANAGED, "policy": policy_with_lane(), "mcp": MCP,
           "fleet": fleet_section()}
    vid = save(doc)
    message, new = import_text(WITHOUT_MANAGED)
    assert new["document"] == doc
    assert f"It keeps these sections of version {vid}: policy, mcp, fleet" in message


def test_a_pasted_managed_block_replaces_the_policy_of_a_draft(truncate_db):
    """Recovery needs this: the exported gateway.yaml has its managed block."""
    vid = save({"gateway": WITHOUT_MANAGED, "policy": policy_with_lane(), "mcp": MCP,
                "fleet": fleet_section()})
    message, new = import_text(HAND_WRITTEN)
    assert new["document"] == {"gateway": HAND_WRITTEN, "fleet": fleet_section()}
    assert f"It keeps these sections of version {vid}: fleet" in message
    assert ("The pasted managed block replaces these sections of version "
            f"{vid}: policy, mcp") in message


def test_an_import_checks_the_sections_that_it_keeps(truncate_db):
    fleet = fleet_section()
    fleet["policy"]["autoModeClassifierModel"] = "claude-sonnet-5"
    save({"gateway": WITHOUT_MANAGED, "fleet": fleet})
    message, _ = import_text({**WITHOUT_MANAGED, "models": []})
    assert "Import rejected: fleet.policy.autoModeClassifierModel is not in" in message


def test_a_first_import_says_nothing_about_other_versions(truncate_db):
    message, new = import_text(HAND_WRITTEN)
    assert message.endswith("Version 1 saved as a draft") and set(new["document"]) == {"gateway"}


def test_raw_json_bad_shape_is_a_flash_not_a_500(truncate_db):
    """Wrong-typed leaves pasted into a raw editor flash a named path; no version row."""
    seed_active_with_policy()
    with signed_in() as c:
        security = policy_with_lane()["security"]
        security["permissions"] = []
        r = c.post("/config/policy/security", data={"json": json.dumps(security)},
                   follow_redirects=False)
        assert r.status_code == 303
        assert "must be a mapping" in unquote(r.headers["location"])
        assert "2 shown" not in c.get("/config").text   # still one version


def test_blank_lane_and_model_fields_remove_the_settings(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        page = c.get("/config/policy").text
        for v, (title, section) in enumerate((("Announcements &amp; floors", "base"),
                                              ("Model pins", "model_pins"),
                                              ("Gateway lane", "lane")), 1):
            form = page.split(f"<h2>{title}</h2>")[1].split("</form>")[0]
            assert not re.search(r"<input[^>]* required[ >]", form), title    # the browser's check
            fields = re.findall(r'<(?:input|textarea|select)[^>]* name="(\w+)"', form)
            url = f"/config/policy/{section}?version={v}"
            r = c.post(url, data=dict.fromkeys(fields[1:], ""), follow_redirects=False)
            assert f"has no {fields[0]}" in unquote(r.headers["location"])
            blank = dict.fromkeys(fields, "")
            if section == "lane":
                blank["settings_under"] = "cli"        # a choice, so it is never blank
            r = c.post(url, data=blank, follow_redirects=False)
            assert "success=" in r.headers["location"], unquote(r.headers["location"])
        page = html.unescape(c.get("/config/policy?version=4").text)
        assert "ANTHROPIC_DEFAULT_OPUS_MODEL" not in page


def test_the_settings_can_reach_the_code_tab(truncate_db):
    vid = seed_active_with_fleet()
    chosen = '<option value="{}" selected>'
    form = {"required_minimum_version": "2.1.330", "company_announcements": "",
            "resource_attributes": ""}
    with signed_in() as c:
        assert chosen.format("cli") in c.get("/config/policy").text
        r = c.post("/config/policy/lane", data={**form, "settings_under": "settings"},
                   follow_redirects=False)
        assert "settings_under may only be cli or code" in unquote(r.headers["location"])
        r = c.post("/config/policy/lane", data={**form, "settings_under": "code"},
                   follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
        assert chosen.format("code") in c.get(f"/config/policy?version={vid + 1}").text
        view = html.unescape(c.get(f"/config/versions/{vid + 1}").text)
    assert "Claude Desktop's Code tab doesn't start" in view

    rendered = _store_run(lambda s: s.get_version(vid + 1))["rendered"]
    policy = yaml.safe_load(rendered)["managed"]["policies"][-1]
    assert set(policy) == {"match", "code", "desktop"}


def seed_recommended(publish: bool = True, **lane) -> int:
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), **starter_sections({}))
    doc["policy"]["lanes"]["gateway"] |= lane
    return save(doc, publish)


def tier_card(page: str) -> str:
    return html.unescape(page.split("<h2>Tier</h2>")[1].split('<div class="container"')[0])


def choice(card: str, name: str) -> str:
    """The part of the card about one tier."""
    return card.split(f'value="{name}"')[1].split('<input type="radio"')[0]


def test_a_tier_becomes_an_audited_draft(truncate_db):
    vid = seed_recommended()
    with signed_in() as c:
        r = c.post(f"/config/policy/tier?version={vid}", data={"tier": "Company"},
                   follow_redirects=False)
        location = unquote(r.headers["location"])
        assert f"success=Version {vid + 1} saved as a draft (policy: tier Company)" in location
        assert location.endswith(f"version={vid + 1}")
        assert "<strong>Company</strong>" in tier_card(c.get(r.headers["location"]).text)
    new = _store_run(lambda s: s.get_version(vid + 1))
    assert new["state"] == "draft" and tier_of(new["document"]) == "Company"
    event = _store_run(lambda s: s.list_audit(1))[0]
    assert event["action"] == "policy_edit" and event["version_id"] == vid + 1
    assert event["detail"] == {"section": "tier", "base_version": vid}
    assert event["actor"] == new["created_by"] == "oidc:admin-sub-1"


def test_a_tier_changes_the_draft_that_the_page_shows(truncate_db):
    seed_recommended()
    draft = seed_recommended(publish=False, settings_under="code")
    with signed_in() as c:
        card = tier_card(c.get(f"/config/policy?version={draft}").text)
        action = re.search(r'<form method="post" action="([^"]+)"', card)[1]
        assert action == f"/config/policy/tier?version={draft}"
        c.post(action, data={"tier": "Company"})
    new = _store_run(lambda s: s.get_version(draft + 1))
    assert new["document"]["policy"]["lanes"]["gateway"]["settings_under"] == "code"
    assert _store_run(lambda s: s.list_audit(1))[0]["detail"]["base_version"] == draft


def test_a_blank_mcp_allowlist_says_what_it_does(truncate_db):
    empty, missing = "The saved list is empty", "No list is saved"
    with signed_in() as c:
        seed_recommended()
        page = c.get("/config/policy").text
        assert empty in page and missing not in page
        c.post("/config/policy/tier", data={"tier": "Personal"})
        page = c.get("/config/policy?version=2").text
        assert missing in page and empty not in page
        c.post("/config/policy/mcp_allowlist?version=2", data={"entries": "name example"})
        page = c.get("/config/policy?version=3").text
        assert missing not in page and empty not in page
        draft = seed_recommended(publish=False, cli={"drop_keys": ["allowedMcpServers"]})
        page = c.get(f"/config/policy?version={draft}").text
        assert "Gateway lane leaves this list out" in page and empty not in page


def test_the_page_shows_what_each_tier_would_change(truncate_db):
    vid = seed_recommended()
    with signed_in() as c:
        card = tier_card(c.get("/config/policy").text)
        assert "fit no tier (<strong>Custom</strong>)" in card
        for name in TIERS:
            part = choice(card, name)
            for setting in differences(_store_run(lambda s: s.get_version(vid))["document"],
                                       name):
                assert f"<li>{setting}</li>" in part, (name, setting)
        c.post("/config/policy/tier", data={"tier": "Company"})
        card = tier_card(c.get(f"/config/policy?version={vid + 1}").text)
    assert "fit the tier <strong>Company</strong>" in card and "Custom" not in card
    assert "<li>" not in choice(card, "Company") and "Fits now" in choice(card, "Company")
    assert "2 settings would change" in choice(card, "Regulated")
    assert "<li>disableNonessentialServices</li>" in choice(card, "Regulated")


def test_the_page_says_where_the_locks_of_a_tier_do_not_count(truncate_db):
    hint = "don't reach the Code tab"
    with signed_in() as c:
        seed_recommended()
        card = tier_card(c.get("/config/policy").text)
        for name in TIERS:
            assert (hint in choice(card, name)) == (name in ("Company", "Regulated"))
        page = c.get(f"/config/policy?version={seed_recommended(settings_under='code')}").text
        assert hint not in tier_card(page)
    # The link goes to the card of Gateway lane.
    target = re.search(r'href="#([\w-]+)"', choice(card, "Company"))[1]
    assert page.split(f'id="{target}"')[1].split("<h2>")[1].startswith("Gateway lane</h2>")


def test_without_settings_for_claude_desktop_a_tier_changes_only_claude_code(truncate_db):
    vid = seed_active_with_policy()
    with signed_in() as c:
        assert "changes only Claude Code" in tier_card(c.get("/config/policy").text)
        r = c.post("/config/policy/tier", data={"tier": "Team"}, follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
        card = tier_card(c.get(r.headers["location"]).text)
    assert "fit the tiers <strong>Personal</strong> and <strong>Team</strong>" in card
    assert "fleet" not in _store_run(lambda s: s.get_version(vid + 1))["document"]


@pytest.mark.parametrize("form", [{"tier": "CorrectHorseBattery"}, {"tier": ""}, {}])
def test_an_unknown_tier_is_refused_without_repeating_it(truncate_db, form):
    vid = seed_recommended()
    with signed_in() as c:
        r = c.post("/config/policy/tier", data=form, follow_redirects=False)
    location = unquote(r.headers["location"])
    assert "error=Tier: " in location and "CorrectHorse" not in location
    assert form == {} or "choose Personal, Team, Company or Regulated" in location
    assert _store_run(lambda s: s.count_versions()) == vid


def test_a_tier_needs_a_base_version_that_has_a_policy(truncate_db):
    save({"gateway": HAND_WRITTEN}, publish=True)
    with signed_in() as c:
        r = c.post("/config/policy/tier", data={"tier": "Team"}, follow_redirects=False)
        assert "No base version with a policy section" in unquote(r.headers["location"])
        assert "<h2>Tier</h2>" not in c.get("/config/policy").text


def test_a_tier_requires_admin(truncate_db):
    with TestClient(app) as c:
        r = c.post("/config/policy/tier", data={"tier": "Team"}, follow_redirects=False)
    assert r.headers["location"] == "/signin"


def test_a_floor_that_is_not_a_version_is_refused(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        for bad in ("two", "2.1", "2.1.200x"):
            r = c.post("/config/policy/base", data={
                "required_minimum_version": bad, "minimum_version": "2.1.200",
                "auto_updates_channel": "stable", "company_announcements": ""},
                follow_redirects=False)
            assert "base.requiredMinimumVersion must be a version such as 2.1.323" in unquote(
                r.headers["location"])


def test_an_unknown_section_name_is_not_repeated(truncate_db):
    seed_active_with_policy()
    with signed_in() as c:
        r = c.post("/config/policy/CorrectHorseBattery", data={}, follow_redirects=False)
        location = unquote(r.headers["location"])
        assert "error=Policy: unknown section; allowed: base, " in location
        assert "CorrectHorse" not in location


def test_two_saves_chain_into_one_draft(truncate_db):
    """The redirect's ?version= makes the second save build on the first draft."""
    vid = seed_active_with_policy()
    with signed_in() as c:
        c.post(f"/config/policy/base?version={vid}", data={
            "required_minimum_version": "2.1.200", "minimum_version": "2.1.200",
            "auto_updates_channel": "stable", "company_announcements": "One",
        })
        c.post(f"/config/policy/permissions?version={vid + 1}", data={
            "ask": "Bash(custom-rule:*)", "deny": "Read(secret)"})
        view = html.unescape(c.get(f"/config/versions/{vid + 2}").text)
        assert '"requiredMinimumVersion": "2.1.200"' in view   # first edit survived
        assert "Bash(custom-rule:*)" in view                   # second edit present


def test_export_of_pre_policy_version_flashes(truncate_db):
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": ""})
        r = c.get("/config/versions/1/export.tar", follow_redirects=False)
        assert r.status_code == 303
        assert "no policy section" in unquote(r.headers["location"])


def test_version_page_survives_a_stored_unrenderable_policy(truncate_db):
    """A stored row that no longer renders degrades the diff panels, never the page."""
    seed_active_with_policy()

    async def poison():
        s = await Store.open(TEST_DB)
        p = policy_with_lane()
        gw = {k: v for k, v in yaml.safe_load(FIXTURE.read_text()).items() if k != "managed"}
        doc = {"gateway": gw, "policy": p}
        rendered = render_gateway_yaml(doc)
        p["claude_md"] = 3          # bypasses validation: written via the store directly
        v = await s.create_version(doc, rendered, sha256_of(rendered), "oidc:t", "poisoned")
        await s.close()
        return v["id"]

    vid = asyncio.run(poison())
    with signed_in() as c:
        r = c.get(f"/config/versions/{vid}")
        assert r.status_code == 200
        assert "policy diff unavailable" in r.text


@requires_db
def test_the_served_page_shows_the_stored_render_not_a_re_render(truncate_db):
    """A version's pods serve its STORED rendered text. Re-rendering an old document under
    new render rules reports a mismatch that exists on no pod."""
    seed_active_with_fleet()

    async def stored_desktop():
        s = await Store.open(TEST_DB)
        active = await s.get_active()
        await s.close()
        return yaml.safe_load(active["rendered"])["managed"]["policies"][-1]["desktop"]

    desk = asyncio.run(stored_desktop())
    with signed_in() as c:
        page = c.get("/config/served").text
    for k in desk:
        assert k in page, k
    # Discriminating half: a key the CURRENT renderer adds but the STORED text lacks must not
    # appear. Assert the premise first -- if the stored block already had it, the check below
    # would pass for the wrong reason.
    assert "banner" not in desk
    assert "banner" not in page


@requires_db
def test_the_version_diff_shows_the_stored_render_not_a_re_render(truncate_db):
    """The SIBLING of the served-page test, for `_policy_diffs`'s block().

    The two sides must genuinely DIFFER or this is vacuous: with the
    fleet-bearing version as ACTIVE the page would diff it against itself, both sides
    re-rendered identically and the mutation sailed through. So: active carries NO fleet
    section, the draft under review DOES, and its stored render lacks `banner`. Re-rendering
    would add `banner` to the draft's side as an added line."""
    seed_active_with_policy()                    # active: no fleet section

    def make_fleet_draft() -> int:
        async def go():
            s = await Store.open(TEST_DB)
            doc, r = fleet_doc_and_stale_render()
            v = await s.create_version(doc, r, sha256_of(r), "oidc:seed", "fleet draft")
            await s.close()
            return v["id"]
        return asyncio.run(go())

    vid = make_fleet_draft()

    async def stored_desktop():
        s = await Store.open(TEST_DB)
        row = await s.get_version(vid)
        await s.close()
        return yaml.safe_load(row["rendered"])["managed"]["policies"][-1]["desktop"]

    desk = asyncio.run(stored_desktop())
    with signed_in() as c:
        page = c.get(f"/config/versions/{vid}").text
    # Premise first: the stored block cannot already carry `banner`,
    # otherwise the assertion below would pass for the wrong reason.
    assert "banner" not in desk
    assert "banner" not in page


def test_the_switches_for_shell_commands_are_saved_and_name_their_template(truncate_db):
    vid = seed_active_with_policy()

    def section(version):
        page = html.unescape(c.get(f"/config/policy?version={version}").text)
        return page.split("<h2>Shell commands and secret files</h2>")[1].split("</form>")[0]

    def saves(version, **changed):
        r = c.post(f"/config/policy/protection?version={version}",
                   data={**dict.fromkeys(FIELDS["protection"], "off"), **changed},
                   follow_redirects=False)
        return unquote(r.headers["location"])

    with signed_in() as c:
        form = section(vid)
        assert set(re.findall(r'<select[^>]* name="(\w+)"', form)) == set(FIELDS["protection"])
        # The script joins these names in the order of the page to find the template.
        assert tuple(re.findall(r'<select[^>]* name="(\w+)"[^>]* data-template-switch', form)
                     ) == TEMPLATE_SWITCHES
        assert re.findall(r'<option value="([^"]*)"', form.split("</select>")[0]) == [
            *map(" ".join, TEMPLATES.values()), "custom"]
        # Each field has its label and its hint.
        for field in re.findall(r"<select[^>]*>", form):
            name, hint = (re.search(rf' {a}="([^"]+)"', field)[1]
                          for a in ("id", "aria-describedby"))
            assert f'<label for="{name}">' in form and f'id="{hint}"' in form
        assert "success=" in saves(vid, sandbox="on", rerun_asks="on",
                                   powershell_asks="on")
        assert "match the template <strong>Sandbox</strong>." in section(vid + 1)
        # A field that showed the wrong value would save it the next time.
        shown = re.findall(r'<select[^>]* name="(\w+)".*?<option value="(\w+)" selected>',
                           section(vid + 1), re.S)
        on = ("sandbox", "rerun_asks", "powershell_asks")
        assert dict(shown) == {f: "on" if f in on else "off" for f in FIELDS["protection"]}
        assert "success=" in saves(vid + 1, sandbox="on")
        assert "match no template (<strong>Custom</strong>)." in section(vid + 2)
        location = saves(vid, sandbox="CorrectHorseBattery")
        assert "sandbox may only be on or off" in location and "CorrectHorse" not in location
    security = _store_run(lambda s: s.get_version(vid + 1))["document"]["policy"]["security"]
    assert security["sandbox"]["enabled"] is True
    assert "PowerShell" in security["permissions"]["ask"]
