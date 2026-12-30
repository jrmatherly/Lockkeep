"""The files that an admin gives to a device manager, made from the active version."""
import io
import json
import plistlib
import uuid
import zipfile
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from app.control_plane.device_files import SCRIPTS, device_files, zip_bytes
from app.control_plane.model import ConfigError
from app.main import app
from tests.conftest import requires_db
from tests.test_routes import _store_run, signed_in
from tests.test_site import ORG, plain_doc, seed

URL = "https://gateway.example.com"
LOGIN = {"forceLoginMethod": "gateway", "forceLoginGatewayUrl": URL,
         "parentSettingsBehavior": "merge"}


def doc(url=URL, **org):
    d = plain_doc(site={"organization": {**ORG, **org}})
    d["gateway"]["listen"]["public_url"] = url
    return d


def profile(document):
    return plistlib.loads(device_files(document)["macos/claude.mobileconfig"])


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
def test_without_an_active_version_the_page_says_so(truncate_db):
    seed(doc(), active=False)
    with signed_in() as c:
        page = c.get("/config/site").text
        r = c.get(DOWNLOAD, follow_redirects=False)
    assert f'href="{DOWNLOAD}"' not in page and "Publish a version first" in page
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
