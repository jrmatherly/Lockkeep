"""The `site` section: its rules, what it exports, its page, and that no other save drops it."""
import copy
import html
import json
from urllib.parse import unquote

import pytest
import yaml
from fastapi.testclient import TestClient

from app.control_plane.model import (ConfigError, attach_policy, import_gateway_yaml,
                                     render_gateway_yaml, sha256_of, validate_document)
from app.control_plane.policy.export import version_bundle
from app.control_plane.site import ORGANIZATION_KEYS, set_organization, site_yaml, validate_site
from app.main import app
from tests.conftest import requires_db
from tests.test_fleet import MCP_TEXT, POLICY_TEXT
from tests.test_mcp import G_OTHER, GOOD_REMOTE
from tests.test_policy_export import _version
from tests.test_policy_merge import fleet_section, policy_with_lane
from tests.test_policy_model import FIXTURE
from tests.test_routes import ADD_MODEL, MINIMAL, _store_run, signed_in

ORG = {"display_name": "Example", "short_name": "Example", "dns_prefix": "com.example",
       "support_contact": "help@example.com"}
SITE = {"organization": ORG}
DEPLOYMENT_ID = "00000000-0000-4000-8000-000000000008"


def plain_doc(**sections) -> dict:
    return {**import_gateway_yaml(MINIMAL.read_text()), **copy.deepcopy(sections)}


def policy_doc(**sections) -> dict:
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
    return {**doc, **copy.deepcopy(sections)}


# ---- the section ------------------------------------------------------------------------------

def test_a_complete_organization_passes_and_the_contact_is_optional():
    validate_site(SITE)
    validate_site({"organization": {k: v for k, v in ORG.items() if k != "support_contact"}})


@pytest.mark.parametrize("name", ["O'Brien & Söhne <R&D> 🚀", "x" * 64])
def test_a_display_name_may_hold_any_printable_text(name):
    validate_site({"organization": {**ORG, "display_name": name}})


SECRET = "sk-ant-api03-abcdefgh"  # gitleaks:allow (made-up key)


@pytest.mark.parametrize("key, value", [
    ("display_name", " "), ("display_name", "x" * 65), ("display_name", "Exa\nmple"),
    ("display_name", "Exa\u00a0mple"), ("display_name", 71234),
    ("short_name", "Exa mple"), ("short_name", "-Exampl"), ("short_name", "x" * 33),
    ("short_name", "Exämple"), ("short_name", "Example\n"),
    ("dns_prefix", "examplecom"), ("dns_prefix", "com.Example"), ("dns_prefix", "com..example"),
    ("dns_prefix", "com.-example"), ("dns_prefix", "com.example-"),
    ("dns_prefix", "com.example\n"), ("dns_prefix", "com." + "x" * 97),
    ("support_contact", "x" * 201), ("support_contact", "help\nme"), ("support_contact", ["help"]),
    *((k, v) for k in ORGANIZATION_KEYS for v in ("${EXAMPLE_NAME}", SECRET)),
])
def test_a_refusal_names_the_key_and_not_the_value(key, value):
    with pytest.raises(ConfigError) as e:
        validate_site({"organization": {**ORG, key: value}})
    message = str(e.value)
    assert f"site.organization.{key}" in message
    assert str(value).strip() == "" or str(value) not in message


@pytest.mark.parametrize("key", ["display_name", "short_name", "dns_prefix"])
def test_the_other_three_are_required(key):
    with pytest.raises(ConfigError, match=f"site.organization.{key} is required"):
        validate_site({"organization": {k: v for k, v in ORG.items() if k != key}})


@pytest.mark.parametrize("site", [
    "text", None, {}, {"organization": "text"}, {**SITE, "surprise": 1},
    {"organization": {**ORG, "surprise": "x"}}])
def test_another_shape_or_key_is_refused(site):
    with pytest.raises(ConfigError, match="site") as e:
        validate_document(plain_doc(site=site))
    assert "surprise" not in str(e.value)


def test_a_document_may_have_no_site():
    validate_document(plain_doc())
    validate_document(plain_doc(site=SITE))


def test_set_organization_returns_a_new_document_without_blank_values():
    doc = plain_doc(site=SITE)
    before = copy.deepcopy(doc)
    new = set_organization(doc, {**ORG, "display_name": "  Example Two ", "support_contact": " "})
    assert doc == before
    assert new == {**before, "site": {"organization": {
        "display_name": "Example Two", "short_name": "Example", "dns_prefix": "com.example"}}}


def test_the_gateway_never_sees_the_section():
    for make in (plain_doc, policy_doc):
        assert render_gateway_yaml(make(site=SITE)) == render_gateway_yaml(make())


# ---- site.yaml --------------------------------------------------------------------------------

def test_site_yaml_adds_what_the_other_sections_hold():
    fleet = fleet_section()
    fleet["policy"]["deploymentOrganizationUuid"] = DEPLOYMENT_ID
    doc = plain_doc(site=SITE, fleet=fleet)
    doc["gateway"]["listen"]["public_url"] = "https://gateway.example.com"
    assert yaml.safe_load(site_yaml(doc)) == {
        "format": 1, "organization": ORG, "gateway_url": "https://gateway.example.com",
        "deployment_id": DEPLOYMENT_ID}


@pytest.mark.parametrize("gateway", [{}, {"listen": None}, {"listen": {}}])
def test_site_yaml_leaves_out_what_the_document_does_not_have(gateway):
    assert yaml.safe_load(site_yaml({"gateway": gateway, "site": SITE})) == {
        "format": 1, "organization": ORG}


def test_site_yaml_keeps_a_name_as_it_was_typed():
    org = {**ORG, "display_name": "O'Brien & Söhne <R&D> 🚀"}
    text = site_yaml(plain_doc(site={"organization": org}))
    assert yaml.safe_load(text)["organization"] == org and "Söhne" in text


def test_the_bundle_has_site_yaml_only_when_the_document_has_a_site():
    doc = plain_doc(site=SITE)
    assert version_bundle(_version(doc))["site.yaml"] == site_yaml(doc)
    assert "site.yaml" not in version_bundle(_version(plain_doc()))


# ---- no save drops the section ----------------------------------------------------------------

def seed(doc: dict, active: bool = True) -> int:
    rendered = render_gateway_yaml(doc)

    async def go(s):
        v = await s.create_version(doc, rendered, sha256_of(rendered), "oidc:seed", "seed")
        if active:
            await s.submit_candidate(v["id"])
            await s.claim_candidate("p")
            await s.report_candidate(v["id"], "p", ok=True, failure=None)
        return v["id"]
    return _store_run(go)


def newest() -> dict:
    return _store_run(lambda s: s.list_versions(1))[0]


def latest_audit() -> dict:
    return _store_run(lambda s: s.list_audit())[0]


SAVES = {
    "/config/import": (plain_doc, {"yaml": MINIMAL.read_text()}),
    "/config/policy/start": (plain_doc, {}),
    "/config/policy/security": (
        policy_doc, {"json": json.dumps(policy_with_lane()["security"])}),
    "/config/mcp/catalog": (policy_doc, {"catalog": json.dumps({"learn": GOOD_REMOTE})}),
    "/config/mcp/grants": (
        lambda **k: policy_doc(mcp={"catalog": {"learn": GOOD_REMOTE}, "grants": []}, **k),
        {"grants": json.dumps([{"group": G_OTHER, "servers": ["learn"]}])}),
    "/config/models/add": (plain_doc, ADD_MODEL),
    "/config/models/map": (policy_doc, {"model_id": "claude-opus-5", "upstream": "anthropic",
                                        "upstream_id": "my-deployment"}),
    "/config/fleet/start": (policy_doc, {}),
    "/config/fleet/import": (plain_doc, {"mcp_json": MCP_TEXT, "policy_json": POLICY_TEXT}),
    "/config/fleet/policy": (
        lambda **k: policy_doc(fleet=fleet_section(), **k),
        {"key": "chatTabEnabled", "value": "false"}),
    "/config/versions/{id}/rollback": (plain_doc, {}),
}


@requires_db
@pytest.mark.parametrize("path", SAVES)
def test_every_save_keeps_the_site_section(truncate_db, path):
    make, form = SAVES[path]
    vid = seed(make(site=SITE))
    query = "" if path in ("/config/import", "/config/versions/{id}/rollback") \
        else f"?version={vid}"
    with signed_in() as c:
        r = c.post(path.format(id=vid) + query, data=form, follow_redirects=False)
    assert "error=" not in r.headers["location"], unquote(r.headers["location"])
    v = newest()
    assert v["id"] == vid + 1 and v["document"].get("site") == SITE


# ---- the page ---------------------------------------------------------------------------------

@requires_db
def test_the_page_shows_the_base_version(truncate_db):
    with signed_in() as c:
        empty = c.get("/config/site")
        assert empty.status_code == 200 and "There is no version to edit" in empty.text
        seed(plain_doc())
        blank = c.get("/config/site").text
        draft = seed(plain_doc(site=SITE), active=False)
        page = c.get(f"/config/site?version={draft}").text
        assert "Version 99 does not exist" in c.get("/config/site?version=99").text
    for key in ORGANIZATION_KEYS:
        assert f'name="{key}" value=""' in blank
        assert f'name="{key}" value="{ORG[key]}"' in page
    assert 'href="/config/site">Site</a>' in page
    assert f'action="/config/site/organization?version={draft}"' in page
    assert f'href="/config/versions/{draft}/site.yaml"' in page
    assert "site.yaml</a>" not in blank


@requires_db
def test_a_save_makes_an_audited_draft(truncate_db):
    vid = seed(plain_doc())
    with signed_in() as c:
        r = c.post(f"/config/site/organization?version={vid}",
                   data={**ORG, "short_name": " Example "}, follow_redirects=False)
    assert unquote(r.headers["location"]) == (
        f"/config/site?success=Version {vid + 1} saved as a draft (site: organization)"
        f"&version={vid + 1}")
    v = newest()
    assert v["state"] == "draft" and v["document"]["site"] == SITE
    assert v["note"] == "site: organization"
    row = latest_audit()
    assert (row["action"], row["actor"]) == ("site_edit", "oidc:admin-sub-1")
    assert row["detail"] == {"section": "organization", "base_version": vid}


@requires_db
def test_a_bad_value_is_a_banner_without_the_value(truncate_db):
    vid = seed(plain_doc())
    with signed_in() as c:
        r = c.post(f"/config/site/organization?version={vid}",
                   data={**ORG, "short_name": "no spaces here"}, follow_redirects=False)
        location = unquote(r.headers["location"])
        assert location.startswith("/config/site?error=Site: site.organization.short_name must")
        assert "no spaces here" not in location
        assert "alert--error" in c.get(r.headers["location"]).text
    assert newest()["id"] == vid


@requires_db
@pytest.mark.parametrize("key", ORGANIZATION_KEYS)
def test_a_form_without_a_field_is_refused(truncate_db, key):
    vid = seed(plain_doc(site=SITE))
    with signed_in() as c:
        r = c.post(f"/config/site/organization?version={vid}",
                   data={k: v for k, v in ORG.items() if k != key}, follow_redirects=False)
    assert f"the form has no {key}" in unquote(r.headers["location"])
    assert newest()["id"] == vid


def test_the_pages_need_a_sign_in():
    with TestClient(app) as c:
        for r in (c.get("/config/site", follow_redirects=False),
                  c.post("/config/site/organization", data=ORG, follow_redirects=False),
                  c.get("/config/versions/1/site.yaml", follow_redirects=False)):
            assert r.status_code == 303 and r.headers["location"] == "/signin"


@requires_db
@pytest.mark.parametrize("site", ["text", {"organization": "text"}])
def test_a_malformed_stored_section_is_a_banner_and_can_be_repaired(truncate_db, site):
    vid = seed(plain_doc(site=site))
    with signed_in() as c:
        r = c.get("/config/site")
        assert r.status_code == 200 and "alert--error" in r.text
        assert c.get(f"/config/versions/{vid}").status_code == 200
        r = c.get(f"/config/versions/{vid}/site.yaml", follow_redirects=False)
        assert r.status_code == 303 and "must be a mapping" in unquote(r.headers["location"])
        c.post(f"/config/site/organization?version={vid}", data=ORG)
    assert newest()["document"]["site"] == SITE


@requires_db
def test_a_name_is_escaped_and_comes_back_as_typed(truncate_db):
    name = "O'Brien & Söhne <R&D> 🚀"
    vid = seed(plain_doc())
    with signed_in() as c:
        c.post(f"/config/site/organization?version={vid}", data={**ORG, "display_name": name})
        page = c.get(f"/config/site?version={vid + 1}").text
    assert newest()["document"]["site"]["organization"]["display_name"] == name
    assert "<R&D>" not in page and name in html.unescape(page)


@requires_db
def test_a_version_page_says_when_the_site_differs(truncate_db):
    seed(plain_doc(site=SITE))
    same = seed(plain_doc(site=SITE), active=False)
    other = seed(plain_doc(), active=False)
    both = plain_doc()
    both["gateway"]["listen"]["public_url"] = "https://moved.example.com"
    both = seed(both, active=False)
    with signed_in() as c:
        page = c.get(f"/config/versions/{same}").text
        assert "Identical to the active version" in page and "site details differ" not in page
        page = c.get(f"/config/versions/{other}").text
        assert "Identical to the active version" not in page and "site details differ" in page
        page = c.get(f"/config/versions/{both}").text
        assert "https://moved.example.com" in page and "site details differ" in page


@requires_db
def test_a_version_with_other_office_settings_is_not_called_identical(truncate_db):
    seed(plain_doc(fleet=fleet_section()))
    same = seed(plain_doc(fleet=fleet_section()), active=False)
    changed = fleet_section()
    changed["inference"]["gateway_url"] = "https://new.example.com"
    other = seed(plain_doc(fleet=changed), active=False)
    both = plain_doc(fleet=changed)
    both["gateway"]["listen"]["public_url"] = "https://moved.example.com"
    both = seed(both, active=False)
    bare = seed(plain_doc(), active=False)
    with signed_in() as c:
        assert "Fleet lane settings differ" not in c.get(f"/config/versions/{same}").text
        assert "Fleet lane settings differ" in c.get(f"/config/versions/{bare}").text
        page = c.get(f"/config/versions/{both}").text
        assert "https://moved.example.com" in page and "Fleet lane settings differ" in page
        assert f'href="/config/fleet?version={both}"' in page
        page = c.get(f"/config/versions/{other}").text
    assert "Fleet lane settings differ" in page
    assert "Identical to the active version" not in page
    assert "config is the same as in the active version" in page


@requires_db
def test_the_download_is_site_yaml(truncate_db):
    doc = plain_doc(site=SITE)
    vid, without = seed(doc), seed(plain_doc(), active=False)
    with signed_in() as c:
        assert f"/config/versions/{vid}/site.yaml" in c.get(f"/config/versions/{vid}").text
        r = c.get(f"/config/versions/{vid}/site.yaml")
        assert r.status_code == 200 and r.text == site_yaml(doc)
        assert r.headers["content-disposition"] == 'attachment; filename="site.yaml"'
        for i, reason in ((without, "has no site section"), (99, "does not exist")):
            r = c.get(f"/config/versions/{i}/site.yaml", follow_redirects=False)
            assert r.status_code == 303 and reason in unquote(r.headers["location"])
