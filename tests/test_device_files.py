"""The files that an admin gives to a device manager, made from the active version."""
import io
import json
import plistlib
import re
import uuid
import zipfile
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from psycopg.types.json import Json

from app.control_plane.device_files import (SCRIPTS, allows_gateway_only, device_files,
                                            zip_bytes)
from app.control_plane.model import ConfigError, attach_policy
from app.main import app
from tests.conftest import requires_db
from tests.test_policy_merge import fleet_section, policy_with_lane
from tests.test_routes import _store_run, signed_in
from tests.test_site import ORG, plain_doc, seed

URL = "https://gateway.example.com"
LOGIN = {"forceLoginMethod": "gateway", "forceLoginGatewayUrl": URL,
         "parentSettingsBehavior": "merge"}


def doc(url=URL, **org):
    d = plain_doc(site={"organization": {**ORG, **org}})
    d["gateway"]["listen"]["public_url"] = url
    return d


def code_doc():
    """Its Claude Code settings also reach Claude Desktop, as `gateway_only` needs."""
    d = doc()
    d["gateway"]["managed"] = {"policies": [
        {"match": {"groups": ["authors"]}, "desktop": {"managedMcpServers": []}},
        {"match": {}, "code": {"permissions": {}}, "desktop": {}}]}
    return d


def profile(document, **choice):
    return plistlib.loads(device_files(document, **choice)["macos/claude.mobileconfig"])


def test_linux_gets_only_the_sign_in():
    assert json.loads(device_files(doc())["linux/managed-settings.json"]) == LOGIN


def test_the_mac_profile_has_one_payload_for_each_product():
    p = profile(doc(display_name="O'Brien & Söhne <R&D>"))
    assert p["PayloadScope"] == "System" and p["PayloadOrganization"] == "O'Brien & Söhne <R&D>"
    assert p["PayloadType"] == "Configuration"
    assert p["PayloadIdentifier"] == "com.example.claude-gateway"
    code, desktop = p["PayloadContent"]
    for part in (p, code, desktop):
        assert part["PayloadVersion"] == 1 and part["PayloadDisplayName"]
    assert code["PayloadIdentifier"] == "com.example.claude-gateway.code"
    assert desktop["PayloadIdentifier"] == "com.example.claude-gateway.desktop"
    assert code["PayloadType"] == "com.anthropic.claudecode"
    assert {k: code[k] for k in LOGIN} == LOGIN
    assert desktop["PayloadType"] == "com.anthropic.claudefordesktop"
    assert desktop["bootstrapUrl"] == URL + "/user/bootstrap"
    assert "deploymentMode" not in desktop and "allowedProviders" not in code


def ids(p):
    return {p["PayloadUUID"], *(c["PayloadUUID"] for c in p["PayloadContent"])}


def test_the_ids_come_from_the_identifiers():
    p = profile(doc())
    for part in (p, *p["PayloadContent"]):
        expected = uuid.uuid5(uuid.NAMESPACE_URL, part["PayloadIdentifier"])
        assert part["PayloadUUID"] == str(expected).upper()


def test_an_update_keeps_the_ids_of_the_profile():
    assert len(ids(profile(doc()))) == 3
    assert ids(profile(doc())) == ids(profile(doc(url="https://new.example.com")))
    assert ids(profile(doc())).isdisjoint(ids(profile(doc(dns_prefix="org.example"))))


def test_a_trailing_slash_does_not_double():
    code, desktop = profile(doc(url=URL + "/"))["PayloadContent"]
    assert code["forceLoginGatewayUrl"] == URL
    assert desktop["bootstrapUrl"] == URL + "/user/bootstrap"


def test_each_windows_script_has_the_values_and_its_own_steps():
    files = device_files(doc())
    settings = json.dumps({**LOGIN, "wslInheritsWindowsSettings": True}, separators=(",", ":"))
    policies = "HKLM:\\SOFTWARE\\Policies"
    for name in ("Set", "Detect", "Remove"):
        script = files[f"windows/{name}.ps1"].decode("ascii")
        assert [line for line in script.splitlines() if line.startswith("  @{ ")] == [
            f"  @{{ Path = '{policies}\\ClaudeCode'; Name = 'Settings'; Want = '{settings}' }}",
            f"  @{{ Path = '{policies}\\Claude'; Name = 'bootstrapUrl'; "
            f"Want = '{URL}/user/bootstrap' }}",
            f"  @{{ Path = '{policies}\\Claude'; Name = 'deploymentMode'; Want = $null }}"]
        steps = (SCRIPTS / f"{name.lower()}.ps1").read_text()
        assert steps and script.endswith("}\n" + steps)


def test_the_windows_scripts_are_ascii_and_escape_a_quote():
    files = device_files(doc(url=URL + "/o'x"))
    for name in ("Set", "Detect", "Remove"):
        assert "/o''x" in files[f"windows/{name}.ps1"].decode("ascii")


@pytest.mark.parametrize("url", ["https://${HOST}", "http://localhost:8080",
                                 URL + "/\u2019;calc", URL + "/a\nb", URL + "/a\x01b",
                                 URL + "/?a=b", URL + "/#a"])
def test_an_address_that_devices_cannot_use_is_refused_without_showing_it(url):
    with pytest.raises(ConfigError, match="Gateway config") as e:
        device_files(doc(url=url))
    assert url not in str(e.value)


def test_no_address_and_no_site_each_name_their_page():
    d = doc()
    del d["gateway"]["listen"]["public_url"]
    with pytest.raises(ConfigError, match="Gateway config"):
        device_files(d)
    d = doc()
    del d["site"]
    with pytest.raises(ConfigError, match="Site"):
        device_files(d)


@pytest.mark.parametrize("site", [{}, {"organization": None}, {"organization": {}}])
def test_a_malformed_site_is_refused(site):
    with pytest.raises(ConfigError):
        device_files({**doc(), "site": site})


def test_the_same_files_give_the_same_zip():
    first, second = (zip_bytes(device_files(doc())) for _ in range(2))
    assert first == second
    archive = zipfile.ZipFile(io.BytesIO(first))
    assert archive.namelist() == sorted(device_files(doc()))
    assert {i.date_time for i in archive.infolist()} == {(1980, 1, 1, 0, 0, 0)}


def windows_rows(files):
    script = files["windows/Set.ps1"].decode("ascii")
    return dict(re.findall(r"^  @{ .* Name = '(\w+)'; Want = (.*) }$", script, re.M))


def test_gateway_only_adds_the_two_keys_that_stop_other_ways():
    files, only = device_files(code_doc()), {**LOGIN, "allowedProviders": ["gateway"]}
    strict = device_files(code_doc(), gateway_only=True)
    assert files == device_files(doc()) and files.keys() == strict.keys()
    assert json.loads(strict["linux/managed-settings.json"]) == only
    rows = windows_rows(strict)
    assert json.loads(rows["Settings"].strip("'")) == {**only, "wslInheritsWindowsSettings": True}
    assert rows["deploymentMode"] == "'3p'" and windows_rows(files)["deploymentMode"] == "$null"
    p = profile(code_doc(), gateway_only=True)
    code, desktop = p["PayloadContent"]
    assert {k: code[k] for k in only} == only and desktop["deploymentMode"] == "3p"
    assert ids(p) == ids(profile(code_doc()))


def test_gateway_only_needs_settings_that_reach_claude_desktop():
    """Otherwise allowedProviders refuses Claude Desktop's own sessions too."""
    under_cli, no_desktop, empty, group = (code_doc() for _ in range(4))
    last = under_cli["gateway"]["managed"]["policies"][-1]
    last["cli"] = last.pop("code")
    del no_desktop["gateway"]["managed"]["policies"][-1]["desktop"]
    empty["gateway"]["managed"]["policies"][-1]["code"] = {}
    group["gateway"]["managed"]["policies"].reverse()
    for d in (under_cli, no_desktop, empty, group, doc()):
        with pytest.raises(ConfigError, match="Gateway lane"):
            device_files(d, gateway_only=True)
        assert device_files(d) == device_files(doc())


@pytest.mark.parametrize("change", [
    {"gateway": {"managed": None}}, {"gateway": {"managed": ["x"]}}, {"gateway": None},
    {"policy": {}}, {"policy": {"lanes": None}}])
def test_a_malformed_document_is_not_mistaken_for_one_under_cli(change):
    with pytest.raises(ConfigError, match=r"the settings can't be read \(\w+\)$"):
        allows_gateway_only({**doc(), **change})


def test_gateway_only_reads_what_the_policy_section_renders():
    d = attach_policy(doc(), policy_with_lane(), fleet=fleet_section())
    with pytest.raises(ConfigError, match="Gateway lane"):
        device_files(d, gateway_only=True)
    d["policy"]["lanes"]["gateway"]["settings_under"] = "code"
    assert device_files(d, gateway_only=True) == device_files(code_doc(), gateway_only=True)


# ---- the download -----------------------------------------------------------------------------

DOWNLOAD = "/config/device-files.zip"


@requires_db
def test_the_download_is_the_active_version(truncate_db):
    active = seed(doc())
    seed(doc(url="https://draft.example.com"), active=False)
    with signed_in() as c:
        assert f'href="{DOWNLOAD}"' in c.get("/config/site").text
        r = c.get(DOWNLOAD)
    assert r.content == zip_bytes(device_files(doc()))
    assert r.headers["content-type"] == "application/zip"
    assert r.headers["content-disposition"] == (
        f'attachment; filename="claude-device-files-v{active}.zip"')


@requires_db
def test_the_download_for_devices_that_may_use_only_this_gateway(truncate_db):
    active = seed(code_doc())
    with signed_in() as c:
        assert f'href="{DOWNLOAD}?gateway_only=1"' in c.get("/config/site").text
        r = c.get(f"{DOWNLOAD}?gateway_only=1")
    assert r.content == zip_bytes(device_files(code_doc(), gateway_only=True))
    assert r.headers["content-disposition"] == (
        f'attachment; filename="claude-device-files-v{active}-gateway-only.zip"')


@requires_db
def test_a_malformed_active_version_still_opens_the_site_page(truncate_db):
    seed(doc())
    broken = {**doc(), "policy": {"lanes": None}}

    async def damage(s):
        async with s._pool.connection() as conn:
            await conn.execute("UPDATE control_plane.config_versions SET document = %s",
                               (Json(broken),))
    _store_run(damage)
    with signed_in() as c:
        page = c.get("/config/site")
        r = c.get(f"{DOWNLOAD}?gateway_only=1", follow_redirects=False)
    assert page.status_code == 200 and "the settings can&#39;t be read" in page.text
    assert "gateway_only" not in page.text and "Where these settings apply" not in page.text
    assert NO_DESKTOP not in page.text
    assert "the settings can't be read" in unquote(r.headers["location"])


@requires_db
def test_the_page_names_the_setting_that_gateway_only_needs(truncate_db):
    seed(doc())
    draft = seed(code_doc(), active=False)      # the files come from the active version
    with signed_in() as c:
        page = c.get(f"/config/site?version={draft}").text
        r = c.get(f"{DOWNLOAD}?gateway_only=1", follow_redirects=False)
    assert "gateway_only" not in page and "Where these settings apply" in page
    location = unquote(r.headers["location"])
    assert location.startswith("/config/site?error=") and "Gateway lane" in location


NO_DESKTOP = "Claude Desktop can't sign in with these files yet"


@requires_db
@pytest.mark.parametrize("make, warned", [(doc, True), (code_doc, False)])
def test_the_page_says_when_the_active_version_does_not_let_desktop_in(truncate_db, make, warned):
    active = seed(make())
    draft = seed(doc() if make is code_doc else code_doc(), active=False)
    with signed_in() as c:
        page = c.get(f"/config/site?version={draft}").text      # the draft doesn't count
    assert (NO_DESKTOP in page) is warned
    assert (f"The active version (v{active}) has no settings for it" in page) is warned
    assert f'href="{DOWNLOAD}"' in page                    # Claude Code can use the files


@requires_db
def test_a_hand_written_managed_block_gets_its_own_advice(truncate_db):
    """Managed policy would replace the whole block, to add one key."""
    d = code_doc()
    del d["gateway"]["managed"]["policies"][-1]["desktop"]
    seed(d)
    with signed_in() as c:
        site, fleet = c.get("/config/site").text, c.get("/config/fleet").text
    assert NO_DESKTOP in site
    for page in (site, fleet):
        assert "desktop: {}" in page and "can add it" not in page
    assert "add its settings on" not in site


@requires_db
def test_without_an_active_version_the_page_says_so(truncate_db):
    seed(doc(), active=False)
    with signed_in() as c:
        page = c.get("/config/site").text
        r = c.get(DOWNLOAD, follow_redirects=False)
    assert f'href="{DOWNLOAD}"' not in page and "Publish a version first" in page
    assert NO_DESKTOP not in page
    location = unquote(r.headers["location"])
    assert r.status_code == 303 and location.startswith("/config/site?error=")
    assert "active version" in location


@requires_db
def test_a_refused_value_comes_back_as_an_error(truncate_db):
    seed(doc(url="https://${HOST}"))
    with signed_in() as c:
        r = c.get(DOWNLOAD, follow_redirects=False)
        location = unquote(r.headers["location"])
        assert r.status_code == 303 and location.startswith("/config/site?error=")
        assert "Gateway config" in location and "HOST" not in location
        assert "alert--error" in c.get(r.headers["location"]).text


def test_the_download_needs_an_admin():
    with TestClient(app) as c:
        r = c.get(DOWNLOAD, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/signin"


@requires_db
def test_the_download_leaves_no_audit_record(truncate_db):
    seed(doc())
    before = _store_run(lambda s: s.list_audit())
    with signed_in() as c:
        assert c.get(DOWNLOAD).status_code == 200
    assert _store_run(lambda s: s.list_audit()) == before
