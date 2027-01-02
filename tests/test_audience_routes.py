"""The page Who gets what: the rows of `mcp.grants`, and the servers for everybody."""
import html
import json
import re
from urllib.parse import unquote

import pytest
import yaml

from app.control_plane.model import render_checked, sha256_of
from app.control_plane.tiers import TIERS, row_settings
from tests.conftest import requires_db
from tests.test_policy_routes import signed_in
from tests.test_routes import _store_run
from tests.test_tiers import grant, rows, without_desktop

pytestmark = requires_db

PAGE = "/config/audiences"
GROUPS = ["lab", "staff", "finance"]
STAFF = {"group": "staff", "note": "All staff", "servers": ["a"]}
CUSTOM = {"group": "lab", "servers": ["a"], "settings": {"claude": {"disableAutoMode": None}}}
NEW = {"group": "finance", "note": "", "servers": ["", "b"], "tier": "Same as everybody"}


def seed(doc: dict) -> int:
    async def go(s):
        text = render_checked(doc)
        v = await s.create_version(doc, text, sha256_of(text), "oidc:seed", "seed")
        await s.submit_candidate(v["id"])
        await s.claim_candidate("p")
        await s.report_candidate(v["id"], "p", ok=True, failure=None)
        return v["id"]
    return _store_run(go)


def company(*grants, **more) -> dict:
    return rows("Company", *grants, **{"allowed_groups": GROUPS, **more})


def newest() -> dict:
    return _store_run(lambda s: s.list_versions(1))[0]


def stored() -> list[dict]:
    return newest()["document"]["mcp"]["grants"]


def post(action: str, data: dict, version: int | None = None) -> str:
    """Where the answer leads, readable."""
    with signed_in() as c:
        r = c.post(f"{PAGE}/{action}" + (f"?version={version}" if version else ""), data=data,
                   follow_redirects=False)
    assert r.status_code == 303
    return unquote(r.headers["location"])


def page(query: str = "") -> str:
    with signed_in() as c:
        r = c.get(PAGE + query)
    assert r.status_code == 200
    return html.unescape(r.text)


def text_of(body: str) -> str:
    """What a person reads, on one line."""
    return " ".join(re.sub(r"<[^>]+>", " ", body).split())


def table_row(body: str, name: str) -> str:
    return text_of(next(r for r in re.findall(r"<tr>.*?</tr>", body, re.S) if name in r))


def test_a_new_row_goes_to_the_end_and_is_audited(truncate_db):
    seed(company(grant("lab", "Team"), STAFF))
    where = post("add", {**NEW, "group": " finance\n", "note": " The money "}, 1)
    assert where.startswith(f"{PAGE}?success=Version 2 saved as a draft") and "version=2" in where
    assert stored()[2] == {"group": "finance", "note": "The money", "servers": ["b"]}
    assert stored()[:2] == [grant("lab", "Team"), STAFF] and newest()["state"] == "draft"
    event = _store_run(lambda s: s.list_audit())[0]
    assert event["action"] == "audience_edit" and event["actor"].startswith("oidc:")
    assert event["detail"] == {"action": "add", "group": "finance", "base_version": 1}


def test_a_draft_builds_on_the_version_of_the_page(truncate_db):
    seed(company())
    post("add", NEW, 1)
    post("add", {**NEW, "group": "lab"}, 2)
    assert [row["group"] for row in stored()] == ["finance", "lab"]


def test_a_version_without_mcp_gets_its_first_row(truncate_db):
    doc = company()
    del doc["mcp"]
    seed(doc)
    assert "No group has a row yet" in page()
    post("add", {**NEW, "servers": [""], "tier": "Team"})
    assert stored() == [{"group": "finance", "servers": [], "settings": row_settings("Team")}]


def test_moving_swaps_two_neighbours(truncate_db):
    lab, finance = grant("lab", "Team"), grant("finance", "Regulated")
    seed(company(lab, STAFF, finance))
    post("move", {"row": "finance", "direction": "up"}, 1)
    assert stored() == [lab, finance, STAFF]
    post("move", {"row": "lab", "direction": "down"}, 2)
    assert stored() == [finance, lab, STAFF]


@pytest.mark.parametrize("data, reason", [
    ({"row": "lab", "direction": "up"}, "can't move further"),
    ({"row": "staff", "direction": "down"}, "can't move further"),
    ({"row": "lab", "direction": "left"}, "up or down"),
    ({"row": "CorrectHorseBattery", "direction": "up"}, "has no such row"),
])
def test_a_move_that_cannot_work_saves_nothing(truncate_db, data, reason):
    seed(company(grant("lab", "Team"), STAFF))
    where = post("move", data, 1)
    assert where.startswith(f"{PAGE}?error=Who gets what: ") and reason in where
    assert "CorrectHorse" not in where and "version=1" in where and newest()["id"] == 1


@pytest.mark.parametrize("group", ["lab", "staff"])
def test_a_row_is_removed(truncate_db, group):
    both = [grant("lab", "Team"), STAFF]
    seed(company(*both))
    post("remove", {"row": group}, 1)
    assert stored() == [row for row in both if row["group"] != group]
    assert _store_run(lambda s: s.list_audit())[0]["detail"] == {
        "action": "remove", "group": group, "base_version": 1}


@pytest.mark.parametrize("action, data", [
    ("add", NEW), ("move", {"row": "staff", "direction": "up"}), ("remove", {"row": "staff"}),
    ("raw", {"grants": "[]"})])
def test_a_change_of_the_rows_keeps_the_servers_for_everybody(truncate_db, action, data):
    seed(company(grant("lab", "Team"), STAFF, everyone=["b"]))
    post(action, data, 1)
    assert newest()["id"] == 2 and newest()["document"]["mcp"]["everyone"] == ["b"]


def test_saving_the_catalog_keeps_the_rows_and_the_servers_for_everybody(truncate_db):
    doc = company(STAFF, everyone=["b"])
    seed(doc)
    with signed_in() as c:
        c.post("/config/mcp/catalog?version=1",
               data={"catalog": json.dumps(doc["mcp"]["catalog"])})
    assert newest()["id"] == 2 and newest()["document"]["mcp"] == doc["mcp"]


@pytest.mark.parametrize("name", TIERS)
def test_a_tier_is_stored_whole_and_recognized(truncate_db, name):
    seed(company(STAFF))
    post("save", {"row": "staff", "group": "staff", "note": "", "servers": ["", "a"],
                  "tier": name}, 1)
    assert stored() == [grant("staff", name, "a")]
    assert f" {name} a " in table_row(page("?version=2"), "staff")


def test_same_as_everybody_removes_the_settings(truncate_db):
    seed(company(grant("lab", "Team", "a")))
    post("save", {"row": "lab", "group": "lab", "note": "", "servers": ["", "a"],
                  "tier": "Same as everybody"}, 1)
    assert stored() == [{"group": "lab", "servers": ["a"]}]
    assert "Same as everybody" in table_row(page("?version=2"), "lab")


def test_settings_that_fit_no_tier_stay_when_the_servers_change(truncate_db):
    seed(company(STAFF))
    post("raw", {"grants": json.dumps([{**CUSTOM, "group": " lab "}, STAFF])}, 1)
    body = page("?version=2&row=1")
    assert "Custom" in table_row(body, "lab") and '<option value="Custom" selected>' in body
    post("save", {"row": "lab", "group": "lab", "note": "Lab", "servers": ["", "b", "a"],
                  "tier": "Custom"}, 2)
    assert stored() == [{**CUSTOM, "note": "Lab", "servers": ["a", "b"]}, STAFF]


def test_a_row_can_get_another_group(truncate_db):
    seed(company(grant("lab", "Team"), STAFF))
    post("save", {"row": "lab", "group": "finance", "note": "", "servers": "", "tier": "Team"}, 1)
    assert stored() == [grant("finance", "Team"), STAFF]


def test_the_servers_for_everybody(truncate_db):
    seed(company(STAFF))
    post("everyone", {"servers": ["", "b"]}, 1)
    assert newest()["document"]["mcp"]["everyone"] == ["b"]
    body = page("?version=2")
    assert "for everybody: b" in table_row(body, "All staff")
    assert " Company b " in table_row(body, "Everybody else")
    post("everyone", {"servers": ""}, 2)
    assert newest()["document"]["mcp"]["everyone"] == []


@pytest.mark.parametrize("action, data, reason", [
    ("add", {**NEW, "group": "CorrectHorseBattery"}, "row 2.group is not in the gateway's oidc."),
    ("add", {**NEW, "group": "staff"}, "row 2.group is granted twice"),
    ("add", {**NEW, "group": "  "}, "row 2.group must be a non-empty group name"),
    ("add", {**NEW, "servers": ""}, "choose a server or a tier"),
    ("add", {**NEW, "servers": ["CorrectHorseBattery"]}, "row 2.servers[0] is not in mcp.cat"),
    ("add", {**NEW, "tier": "CorrectHorseBattery"}, "choose Same as everybody, Personal, Team, "),
    ("add", {**NEW, "tier": "Custom"}, "choose Same as everybody, Personal, Team, "),
    ("save", {**NEW, "row": "CorrectHorseBattery"}, "has no such row"),
    ("everyone", {"servers": ["CorrectHorseBattery"]}, "mcp.everyone[0] is not in mcp.catalog"),
    ("raw", {"grants": "{CorrectHorseBattery"}, "not valid JSON"),
    ("raw", {"grants": "{}"}, "mcp.grants must be a list"),
    ("raw", {"grants": '[{"group": "CorrectHorseBattery", "servers": ["a"]}]'},
     "mcp.grants[0].group is not in the gateway's oidc.allowed_groups"),
    ("CorrectHorseBattery", {}, "nothing was saved"),
])
def test_a_refused_form_saves_nothing_and_repeats_nothing(truncate_db, action, data, reason):
    seed(company(STAFF))
    where = post(action, data, 1)
    assert "error=Who gets what: " in where and reason in where, where
    assert "CorrectHorse" not in where and "version=1" in where and newest()["id"] == 1


@pytest.mark.parametrize("action, form", [
    ("add", NEW), ("save", {**NEW, "row": "staff"}), ("move", {"row": "staff", "direction": "up"}),
    ("remove", {"row": "staff"}), ("everyone", {"servers": ""}), ("raw", {"grants": "[]"})])
def test_a_field_that_is_missing_is_not_a_blank_one(truncate_db, action, form):
    seed(company(STAFF))
    body = page("" if action == "add" else "?row=1")
    sent = body.split(f'action="{PAGE}/{action}?version=1"')[1].split("</form>")[0]
    assert set(form) <= set(re.findall(r' name="(\w+)"', sent))
    for field in form:
        where = post(action, {k: v for k, v in form.items() if k != field}, 1)
        assert f"the form has no {field}, so nothing was saved" in where


def test_a_looser_row_needs_a_way_to_name_everybody(truncate_db):
    seed(rows("Company", STAFF, allowed_email_domains=["example.com"]))
    assert "This version doesn't have that list" in page()
    seed(company(STAFF))
    assert "This version doesn't have that list" not in page("?version=2")
    where = post("add", {**NEW, "tier": "Personal"}, 1)
    assert "row 2.settings: a row is looser than the default in disableAutoMode" in where


def paste(change, says="saved as a draft") -> list:
    """What an import stores after somebody copies the YAML of version 1 and edits it."""
    async def rendered(s):
        return (await s.get_version(1))["rendered"]
    text = yaml.safe_load(_store_run(rendered))
    del text["managed"]
    change(text)
    with signed_in() as c:
        where = c.post("/config/import", data={"yaml": yaml.safe_dump(text)},
                       follow_redirects=False).headers["location"]

    async def stored(s):
        return (await s.get_version(2))["document"]["gateway"]["upstreams"]
    assert says in unquote(where).replace("+", " "), where
    return _store_run(stored)


def test_an_import_stores_no_list_that_the_console_wrote(truncate_db):
    """Otherwise a group that comes later can sign in and reaches no model."""
    doc = company(grant("lab", "Personal"))
    own = {**doc["gateway"]["upstreams"][0], "name": "own", "groups": ["lab"]}
    doc["gateway"]["upstreams"].append(own)
    seed(doc)
    upstreams = paste(lambda text: text["oidc"]["allowed_groups"].append("new"),
                      "the groups lists that the console wrote for anthropic, bedrock")
    assert upstreams == doc["gateway"]["upstreams"]


def test_an_import_keeps_a_list_that_the_admin_wrote(truncate_db):
    seed(company(grant("lab", "Personal")))
    upstreams = paste(lambda text: text["upstreams"][0].update(groups=["lab"]))
    assert upstreams[0]["groups"] == ["lab"] and "groups" not in upstreams[1]


def test_an_import_with_its_managed_block_keeps_the_lists_beside_it(truncate_db):
    """The console doesn't build that block, so it wouldn't write the lists again."""
    doc = company(grant("lab", "Personal"))
    text = render_checked(doc)
    _store_run(lambda s: s.create_version(doc, text, sha256_of(text), "oidc:seed", "a draft"))
    with signed_in() as c:
        said = unquote(c.post("/config/import", data={"yaml": text},
                              follow_redirects=False).headers["location"])
    assert "saved as a draft" in said and "leaves out" not in said

    async def stored(s):
        return (await s.get_version(2))["document"]
    document = _store_run(stored)
    assert "policy" not in document
    assert [u["groups"] for u in document["gateway"]["upstreams"]] == [GROUPS, GROUPS]


@pytest.mark.parametrize("damaged", [None, "x", [None], ["x"]])
def test_an_import_with_damaged_upstreams_is_refused(truncate_db, damaged):
    seed(company(grant("lab", "Personal")))
    text = yaml.safe_load(render_checked(company(STAFF)))
    del text["managed"]
    with signed_in() as c:
        where = c.post("/config/import", data={"yaml": yaml.safe_dump(
            text | {"upstreams": damaged})}, follow_redirects=False).headers["location"]
    assert "Import rejected" in unquote(where).replace("+", " ")


def test_without_a_looser_row_every_list_of_an_import_is_the_admins(truncate_db):
    seed(company(STAFF))
    upstreams = paste(lambda text: text["upstreams"][0].update(groups=list(GROUPS)))
    assert upstreams[0]["groups"] == list(GROUPS)


def test_the_check_names_the_row_that_counts_and_what_the_others_had(truncate_db):
    seed(company(grant("lab", "Team", "a"), grant("staff", "Regulated", "b"), everyone=["a"]))
    found = text_of(page("?groups=staff%0D%0A lab").split('id="check-result"')[1])
    assert "Row 1 counts: lab" in found and "Settings: Team" in found
    assert "MCP servers in Claude Desktop: a" in found
    assert "Row 2 doesn't count: staff" in found and "Servers that this person misses: b" in found
    assert "disableAutoMode" in found and "allowManagedHooksOnly" in found


@pytest.mark.parametrize("groups", ["Lab", "", "%0A "])
def test_the_check_says_who_cannot_sign_in(truncate_db, groups):
    seed(company(STAFF))
    found = text_of(page(f"?groups={groups}").split('id="check-result"')[1])
    assert "This person can't sign in" in found and "upper and lower case" in found
    assert "Settings:" not in found and 'id="check-result"' not in page()


@pytest.mark.parametrize("groups", ["Lab", ""])
def test_the_check_shows_what_everybody_gets(truncate_db, groups):
    seed(rows("Company", STAFF))
    found = text_of(page(f"?groups={groups}").split('id="check-result"')[1])
    assert "No row fits" in found and "Settings: Company" in found


def test_a_looser_row_above_a_stricter_one_gets_a_warning(truncate_db):
    strict = grant("finance", "Regulated")
    seed(company(grant("lab", "Team"), STAFF, strict))
    warning = "Row 1 (lab) is less strict than row 2 (All staff) and row 3 (finance)"
    body = text_of(page())
    assert f"{warning}. Somebody in the group of row 1 and in one of the others gets" in body
    assert "Row 2 (All staff) is less strict than row 3 (finance). Somebody in both gr" in body
    post("raw", {"grants": json.dumps([strict, STAFF, grant("lab", "Team")])}, 1)
    assert "To change that, move the stricter row up" not in page("?version=2")


def test_every_button_says_which_row_it_belongs_to(truncate_db):
    seed(company(grant("lab", "Team"), STAFF))
    body = page()
    for name in ("Move up", "Move down", "Remove", "Change"):
        assert f'aria-label="{name}: row 2, All staff"' in body, name
    first, last = (body.split(f'aria-label="{name}"')[1].split(">")[0] for name in
                   ("Move up: row 1, lab", "Move down: row 2, All staff"))
    assert "disabled" in first and "disabled" in last


def test_the_page_says_when_the_locks_miss_the_code_tab(truncate_db):
    doc = company(STAFF)
    seed(doc)
    assert "In this version they don't" not in page()
    doc["policy"]["lanes"]["gateway"]["settings_under"] = "cli"
    seed(doc)
    assert "In this version they don't" in page()


def test_a_version_without_claude_desktop_says_what_a_row_does(truncate_db):
    seed(without_desktop(company(STAFF)))
    body = page()
    assert "This version has no settings for Claude Desktop" in body
    assert f'action="{PAGE}/everyone' not in body


def test_a_version_without_a_policy_section_has_no_form(truncate_db):
    doc = {"gateway": company()["gateway"]}
    seed(doc)
    body = page()
    assert "no policy section" in body and f'action="{PAGE}/' not in body
    assert "has no policy section" in post("add", NEW, 1)


def test_the_old_address_of_the_grants_saves_the_same(truncate_db):
    seed(company(STAFF))
    with signed_in() as c:
        r = c.post("/config/mcp/grants?version=1", data={"grants": json.dumps([CUSTOM])},
                   follow_redirects=False)
    assert r.headers["location"].startswith(f"{PAGE}?success=") and stored() == [CUSTOM]


def test_signed_out_leads_to_the_sign_in(truncate_db):
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        for r in (c.get(PAGE, follow_redirects=False),
                  c.post(f"{PAGE}/add", data=NEW, follow_redirects=False)):
            assert r.status_code == 303 and r.headers["location"] == "/signin"


def test_a_version_says_how_long_a_stricter_setting_takes(truncate_db):
    doc = company(STAFF)
    seed(doc)
    post("remove", {"row": "staff"}, 1)
    with signed_in() as c:
        assert "session.ttl_hours" in c.get("/config/versions/2").text
        assert "session.ttl_hours" not in text_of(
            c.get("/config/versions/1").text.split("Rendered gateway.yaml")[0])
