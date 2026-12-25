"""The page that replaces a pasted key, and what a missing or an older key file means for a publish
and a roll back."""
import html
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote

import psycopg
import pytest
import yaml
from fastapi.testclient import TestClient

from app import main
from app.control_plane.secret_files import SecretFiles, files_used
from tests.conftest import TEST_DB, admin_claims, requires_db, session_cookie
from tests.test_routes import MINIMAL, UNTESTED, _digest, _run_version, _states, _store_run
from tests.test_secret_files import KEY_PATHS, UNUSUAL_PATHS

LOCAL = "http://localhost:8080"
PAGE = "/config/secrets"
API, SECRET, ACCOUNT = "provider_anthropic_key", "oidc_client_secret", "provider_vertex_key"
AWS = ("provider_bedrock_key_id", "provider_bedrock_secret_key")
OLD, NEW = "CorrectHunterBatteryStaple", "AnotherHunterBatteryStaple"
UPLOAD = ("typed.txt", NEW)                          # a file in place of a text
GOOGLE = json.dumps({"type": "service_account", "private_key": f"{NEW}\n{NEW}"}, indent=1)


@pytest.fixture
def folder(truncate_db, monkeypatch, tmp_path):
    monkeypatch.setattr(main.settings, "secrets_dir", str(tmp_path))
    return tmp_path


def client(base_url: str = LOCAL, origin: str | None = LOCAL) -> TestClient:
    c = TestClient(main.app, base_url=base_url, follow_redirects=False,
                   headers={"Origin": origin} if origin else {})
    c.cookies.set("session", session_cookie(admin_claims()))
    return c


def write(folder, name: str, value: str = OLD, age: int = 0) -> str:
    """A key file that was saved `age` days ago. Gives its name."""
    file = SecretFiles(folder).write(name, value).file
    os.utime(folder / file, (time.time() - age * 86_400,) * 2)
    return file


def ref(file: str) -> str:
    return f"${{file:/secrets/{file}}}"


def config(api: str | None = None, secret: str | None = None, **more) -> str:
    """The small config with these key files."""
    gateway = yaml.safe_load(MINIMAL.read_text())
    if api:
        gateway["upstreams"][0]["auth"]["api_key"] = ref(api)
    if secret:
        gateway["oidc"]["client_secret"] = ref(secret)
    gateway["upstreams"] += more.get("upstreams", [])
    gateway["oidc"] |= more.get("oidc", {})
    return yaml.safe_dump(gateway, sort_keys=False)


def draft(c: TestClient, text: str) -> int:
    assert "success=" in go(c, "/config/import", yaml=text, note="")
    return _states()[0][0]


def publish(c: TestClient, text: str) -> int:
    version = draft(c, text)
    assert "success=" in (there := go(c, f"/config/versions/{version}/publish")), there
    _run_version(c, version, "p")
    return version


def go(c: TestClient, path: str, **form) -> str:
    """Send a form. Gives the address that follows."""
    r = c.post(path, data={k: v for k, v in form.items() if v is not UPLOAD},
               files={k: v for k, v in form.items() if v is UPLOAD})
    assert r.status_code == 303, (r.status_code, r.text)
    return unquote(r.headers["location"])


def document(version: int) -> dict:
    return _store_run(lambda s: s.get_version(version))["document"]


def audit() -> list[dict]:
    return _store_run(lambda s: s.list_audit(None))


def names(folder) -> set[str]:
    return {p.name for p in folder.iterdir()}


def text_of(c: TestClient, path: str = PAGE) -> str:
    r = c.get(path)
    assert r.status_code == 200
    return html.unescape(r.text)


def row(page: str, file: str) -> str:
    """The row of a file in the table."""
    return next(part for part in re.findall("<tr>.*?</tr>", page, re.S) if f">{file}<" in part)


# ---- the start ----

def test_the_start_removes_the_partial_files_of_a_crash(monkeypatch, tmp_path, caplog):
    monkeypatch.setattr(main.settings, "secrets_dir", str(tmp_path))
    (tmp_path / f".{API}.0123abcd").write_text(OLD)
    with client():
        assert names(tmp_path) == set()
    monkeypatch.setattr(main.settings, "secrets_dir", str(tmp_path / "gone"))
    with client() as c:                              # no folder is no reason not to start
        assert c.get("/healthz").status_code == 200
    assert "folder for keys can't be read" in caplog.text and OLD not in caplog.text


# ---- the page ----

@requires_db
def test_the_page_shows_the_names_the_dates_and_the_versions_and_no_value(folder):
    old, new = write(folder, API, age=40), write(folder, API, NEW, age=3)
    stray = write(folder, "provider_gone_key", age=90)
    with client() as c:
        publish(c, config(old))
        publish(c, config(new))
        draft(c, config(new))
        r = c.get(PAGE)
        page = html.unescape(r.text)
    assert r.headers["Cache-Control"] == "no-store"
    assert OLD not in page and NEW not in page
    assert 'side-nav__link--active" href="/config/secrets">Keys<' in page
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 40 * 86_400))
    assert "v1 (superseded)" in row(page, old) and day in row(page, old)
    assert "v3 (draft), v2 (active)" in row(page, new)
    assert "No version" in row(page, stray)
    assert "API key for anthropic" in page and f'action="{PAGE}/{API}/replace?version=2"' in page
    # What a variable holds can't be replaced here.
    for variable in ("OIDC_CLIENT_SECRET", "GATEWAY_JWT_SECRET", "GATEWAY_POSTGRES_URL"):
        assert variable in page
    assert "/config/secrets/oidc" not in page and "ANTHROPIC_API_KEY" not in page
    assert page.count('type="password"') == 1 and "value=" not in re.search(
        '<input type="password".*?>', page)[0]


@requires_db
def test_many_versions_are_a_few_and_a_count(folder):
    file = write(folder, API)
    with client() as c:
        for _ in range(8):
            draft(c, config(file))
        assert "v8 (draft), v7 (draft), v6 (draft), v5 (draft), v4 (draft) and 3 more" in row(
            text_of(c), file)


@requires_db
def test_a_service_account_key_gets_a_field_for_many_lines(folder):
    file = write(folder, ACCOUNT, GOOGLE)
    with client() as c:
        draft(c, vertex(file))
        page = text_of(c)
    assert "Service account key (JSON) for vertex" in page
    assert re.search(f'<textarea[^>]*id="key-{ACCOUNT}"', page)


def vertex(file: str) -> str:
    """Both settings that take the path of a file, and not a reference."""
    path = f"/secrets/{file}"
    return config(
        oidc={"google_groups": {"service_account_json_path": path,
                                "admin_email": "admin@example.com"}},
        upstreams=[{"provider": "vertex", "region": "us-east5", "project_id": "example",
                    "auth": {"service_account_json": path}}])


@requires_db
def test_without_a_folder_the_page_says_that_keys_come_from_the_environment(folder, monkeypatch):
    with client() as c:
        draft(c, config())
        monkeypatch.setattr(main.settings, "secrets_dir", "")
        page = text_of(c)
        assert "SECRETS_DIR" in page and "environment" in page
        assert "ANTHROPIC_API_KEY" in page and "<input" not in page and "To add a key" not in page
        assert "error=" in go(c, f"{PAGE}/{API}/replace?version=1", key=NEW)
        assert "error=" in go(c, f"{PAGE}/delete", file=f"{API}.00000000")


@requires_db
def test_over_plain_http_the_page_has_no_field_for_a_key(folder, monkeypatch):
    address = "http://console.example.com"
    monkeypatch.setattr(main.settings, "public_url", address)
    with client(address, address) as c:
        draft(c, config(write(folder, API)))
        page = text_of(c)
        assert "plain HTTP" in page and "password" not in page and API in page
        assert "To add a key" not in page
        before = names(folder)
        there = go(c, f"{PAGE}/{API}/replace?version=1", key=NEW)
        assert "plain HTTP" in there and NEW not in there
    assert names(folder) == before and len(_states()) == 1


@requires_db
def test_the_page_needs_an_admin_and_a_database(folder):
    with client() as c:
        saved, c.app.state.store = c.app.state.store, None
        try:
            assert "not configured" in unquote(c.get(PAGE).headers["location"])
            assert "not configured" in go(c, f"{PAGE}/{API}/replace", key=NEW)
            assert "not configured" in go(c, f"{PAGE}/delete", file="x")
        finally:
            c.app.state.store = saved
        file = write(folder, API)
        draft(c, config(file))
        c.cookies.set("session", session_cookie({"sub": "u", "groups": ["others"]}))
        assert c.get(PAGE).headers["location"] == "/signin"
        assert go(c, f"{PAGE}/{API}/replace?version=1", key=NEW) == "/signin"
        assert go(c, f"{PAGE}/delete", file=file) == "/signin"
    assert names(folder) == {file} and len(_states()) == 1


@requires_db
def test_a_folder_that_cannot_be_read_is_an_error_on_the_page(folder, monkeypatch):
    with client() as c:
        draft(c, config(write(folder, API)))
        monkeypatch.setattr(main.settings, "secrets_dir", str(folder / "gone"))
        page = text_of(c)
        assert "can't read its folder for keys" in page and "is gone" not in page
        assert "can't read its folder" in go(c, f"{PAGE}/delete", file=f"{API}.00000000")


@requires_db
@pytest.mark.parametrize("gateway", [{"listen": {}}, {"upstreams": "x", "oidc": ["x"]},
                                     {"upstreams": [None, {"name": ["x"], "auth": {
                                         "api_key": ref(f"{API}.00000000")}}]}, None])
def test_a_malformed_version_still_has_its_page(folder, gateway):
    _store_run(lambda s: s.create_version({"gateway": gateway}, "listen: {}\n", "sha", "x", ""))
    with client() as c:
        assert "Keys" in text_of(c, f"{PAGE}?version=1")
        assert "does not exist" in text_of(c, f"{PAGE}?version=9")


# ---- replace ----

@requires_db
def test_a_new_value_makes_a_file_and_a_draft_and_nothing_else_changes(folder):
    old = write(folder, API)
    with client() as c:
        publish(c, config(old))
        there = go(c, f"{PAGE}/{API}/replace?version=1", key=f" {NEW}\n")
        assert there.startswith(f"{PAGE}?success=Version 2 saved as a draft")
        assert there.endswith("version=2") and NEW not in there
        assert "alert--success" in c.get(there).text
    [new] = names(folder) - {old}
    assert re.fullmatch(rf"{API}\.[0-9a-f]{{8}}", new)
    assert (folder / new).read_text() == NEW and (folder / old).read_text() == OLD
    assert _states() == [(2, "draft"), (1, "active")]
    before, after = json.dumps(document(1)), json.dumps(document(2))
    assert after == before.replace(old, new) != before
    [event] = [e for e in audit() if e["action"] == "key_replace"]
    assert event["version_id"] == 2 and event["actor"] == "oidc:admin-sub-1"
    assert event["detail"] == {"key": API, "file": new, "base_version": 1}
    with psycopg.connect(TEST_DB) as conn:
        stored = conn.execute("SELECT v::text FROM control_plane.config_versions v UNION ALL "
                              "SELECT a::text FROM control_plane.audit_events a").fetchall()
    assert NEW not in str(stored) and OLD not in str(stored)


@requires_db
def test_two_keys_go_into_one_version(folder):
    ids = {name: write(folder, name) for name in AWS}
    text = config(upstreams=[{"name": "second", "provider": "bedrock", "region": "us-east-1",
                              "auth": {"aws_access_key_id": ref(ids[AWS[0]]),
                                       "aws_secret_access_key": ref(ids[AWS[1]])}}])
    with client() as c:
        publish(c, text)
        there = go(c, f"{PAGE}/{AWS[0]}/replace?version=1", key=NEW)
        page = text_of(c, there)
        [action] = re.findall(rf'action="({PAGE}/{AWS[1]}/replace[^"]*)"', page)
        go(c, action, key=NEW)
    used = files_used(document(3))
    assert len(used) == 2 and not used & set(ids.values())


@requires_db
def test_two_files_of_one_name_are_not_replaced_together(folder, monkeypatch):
    """Or one provider would get the key of the other, maybe at another vendor's address."""
    first, second = write(folder, API), write(folder, API)
    other = {"name": "other", "provider": "anthropic", "base_url": "https://models.example.com",
             "auth": {"api_key": ref(second)}}
    text = config(first, upstreams=[other])
    with client() as c:
        publish(c, text)
        page = text_of(c)
        for file, owner in ((first, "API key for anthropic"), (second, "API key for other")):
            [shown] = [li for li in re.findall("<li>.*?</li>", page, re.S) if file in li]
            assert owner in shown and "<form" not in shown
        assert f"More than one file has the name {API}" in page
        with monkeypatch.context() as m:                         # nobody can paste a value there
            m.setattr(main.settings, "secrets_dir", "")
            assert "More than one file" not in text_of(c)
        there = go(c, f"{PAGE}/{API}/replace?version=1", key=NEW)
        assert "error=" in there and f"More than one file has the name {API}" in there
        assert "Gateway config" in there and NEW not in there
        assert names(folder) == {first, second} and len(_states()) == 1
        # What the message says to do.
        draft(c, text.replace(second, "another_name.00000000"))
        assert "success=" in go(c, f"{PAGE}/another_name/replace?version=2", key=NEW)
        go(c, "/config/versions/3/publish")
        _run_version(c, 3, "p")
    used = files_used(document(3))
    assert first in used and second not in used and len(used) == 2


@requires_db
def test_a_key_for_a_new_provider_is_added_as_the_page_says(folder):
    with client() as c:
        publish(c, config())
        page = text_of(c)
        file = re.search(r"To add a key .*?\$\{file:/secrets/(.*?)\}", page, re.S)[1]
        second = {"name": "second", "provider": "anthropic", "auth": {"api_key": ref(file)}}
        draft(c, config(upstreams=[second]))
        assert "gone" in go(c, "/config/versions/2/publish")
        go(c, f"{PAGE}/{file.partition('.')[0]}/replace?version=2", key=NEW)
        assert "success=" in go(c, "/config/versions/3/publish")
    assert files_used(document(3)) == names(folder)


@requires_db
def test_a_plain_path_changes_everywhere_too(folder):
    old = write(folder, ACCOUNT, "{}" * 5)
    with client() as c:
        draft(c, vertex(old))
        there = go(c, f"{PAGE}/{ACCOUNT}/replace?version=1", key=NEW)
        assert "whole JSON object" in there and NEW not in there and names(folder) == {old}
        assert "success=" in go(c, f"{PAGE}/{ACCOUNT}/replace?version=1", key=GOOGLE)
    [new] = names(folder) - {old}
    gateway = document(2)["gateway"]
    assert gateway["oidc"]["google_groups"]["service_account_json_path"] == f"/secrets/{new}"
    assert gateway["upstreams"][-1]["auth"]["service_account_json"] == f"/secrets/{new}"


@requires_db
@pytest.mark.parametrize("name, form, reason", [
    (API, {"key": "short"}, "at least 8 characters"),
    (API, {"key": "       "}, "at least 8 characters"),
    (API, {}, "Reload the page"),
    (API, {"key": f"{NEW}\N{BULLET}"}, None),
    ("provider_other_key", {"key": NEW}, "doesn't use a key of this name"),
    (SECRET, {"key": NEW}, "doesn't use a key of this name"),        # it is in a variable
    ("Typed-Name", {"key": NEW}, "doesn't use a key of this name"),
    (API, {"key": UPLOAD}, "Reload the page"),
])
def test_what_a_replacement_refuses(folder, name, form, reason):
    old = write(folder, API)
    with client() as c:
        draft(c, config(old))
        there = go(c, f"{PAGE}/{name}/replace?version=1", **form)
    assert NEW not in there and "Typed" not in there
    if reason:
        assert "error=" in there and reason in there and there.endswith("version=1")
        assert names(folder) == {old} and len(_states()) == 1
    else:
        assert "success=" in there


@requires_db
@pytest.mark.parametrize("version", ["", "?version=9"])
def test_a_replacement_needs_the_version_that_its_page_showed(folder, version):
    with client() as c:
        draft(c, config(write(folder, API)))
        assert "No base version" in go(c, f"{PAGE}/{API}/replace{version}", key=NEW)
    assert len(names(folder)) == 1


@requires_db
@pytest.mark.parametrize("origin", [None, "http://console.example.com"])
def test_a_form_that_is_not_from_public_url_changes_nothing(folder, origin):
    """The check of all forms lets both through: a program, and a page at the address in Host."""
    file = write(folder, API)
    with client() as c:
        draft(c, config(file))
    stray = write(folder, API, NEW)
    with client(origin or LOCAL, origin) as c:
        for there in (go(c, f"{PAGE}/{API}/replace?version=1", key=NEW),
                      go(c, f"{PAGE}/delete", file=stray)):
            assert "didn't come from the console's own address" in there
    assert names(folder) == {file, stray} and len(_states()) == 1


@requires_db
def test_a_draft_that_cannot_be_leaves_no_file(folder):
    """The version bypassed today's rules, and a replacement doesn't mend it."""
    old = write(folder, API)
    bad = yaml.safe_load(config(old).replace("https://gateway", "ftp://gateway"))
    _store_run(lambda s: s.create_version({"gateway": bad}, "x: 1\n", "sha", "x", ""))
    with client() as c:
        there = go(c, f"{PAGE}/{API}/replace?version=1", key=NEW)
    assert "error=" in there and "public_url" in there
    assert names(folder) == {old} and len(_states()) == 1


@requires_db
def test_after_a_database_error_the_file_stays_because_the_draft_may_exist(folder, monkeypatch):
    async def lost(*args):
        raise psycopg.OperationalError("connection lost")
    with client() as c:
        draft(c, config(write(folder, API)))
        monkeypatch.setattr(c.app.state.store, "create_version", lost)
        assert "database error" in go(c, f"{PAGE}/{API}/replace?version=1", key=NEW)
    assert len(names(folder)) == 2


@requires_db
def test_a_folder_that_cannot_be_written_to_makes_no_draft(folder, monkeypatch, caplog):
    with client() as c:
        draft(c, config(write(folder, API)))
        monkeypatch.setattr(main.settings, "secrets_dir", str(folder / "gone"))
        there = go(c, f"{PAGE}/{API}/replace?version=1", key=NEW)
    assert "couldn't write the key" in there and len(_states()) == 1
    assert NEW not in there + caplog.text


@requires_db
def test_a_key_whose_file_is_gone_can_be_pasted_again(folder):
    with client() as c:
        old = write(folder, API)
        version = draft(c, config(old))
        (folder / old).unlink()
        assert "file is gone" in text_of(c)
        assert "success=" in go(c, f"{PAGE}/{API}/replace?version={version}", key=NEW)
        assert "success=" in go(c, "/config/versions/2/publish")


@requires_db
def test_a_new_client_secret_asks_for_a_test_of_the_sign_in(folder):
    with client() as c:
        publish(c, config(write(folder, API), write(folder, SECRET)))
        proven = _digest(1)
        _store_run(lambda s: s.set_proven_sign_in(proven))
        go(c, f"{PAGE}/{SECRET}/replace?version=1", key=NEW)
        assert UNTESTED not in text_of(c)
        go(c, "/config/versions/2/publish")
        _run_version(c, 2, "p")
        page = text_of(c)
        assert UNTESTED in page and "Test sign-in" in page
        # The third roll back button, with the same question as the others.
        [question] = re.findall(r'versions/1/rollback" data-confirm="([^"]*)"', page)
        assert f"go back to the value that version 1 used: {SECRET}." in question


# ---- delete ----

@requires_db
def test_only_a_file_that_nothing_needs_can_be_deleted(folder):
    files = [write(folder, API, age=9 - i) for i in range(5)]
    with client() as c:
        for file in files[:3]:
            publish(c, config(file))
        draft(c, config(files[3]))
        go(c, "/config/versions/4/publish")                      # the candidate
        page = text_of(c)
        for file, reason in ((files[1], "version 2"), (files[2], "active version 3"),
                             (files[3], "candidate, version 4")):
            assert reason in row(page, file) and "<form" not in row(page, file)
            there = go(c, f"{PAGE}/delete", file=file)
            assert "error=" in there and reason in there and API in there
        assert names(folder) == set(files)
        assert "<form" in row(page, files[0]) and "<form" in row(page, files[4])
        for file in (files[0], files[4]):
            assert "success=" in go(c, f"{PAGE}/delete", file=file)
    assert names(folder) == set(files[1:4])
    deleted = [e for e in audit() if e["action"] == "key_delete"]
    assert [e["detail"] for e in deleted] == [
        {"key": API, "file": files[4]}, {"key": API, "file": files[0]}]
    assert all(e["actor"] == "oidc:admin-sub-1" for e in deleted)


@requires_db
@pytest.mark.parametrize("path", KEY_PATHS + UNUSUAL_PATHS)
def test_a_key_stays_however_the_active_version_writes_its_path(folder, path):
    groups, account, ca = (write(folder, name) for name in ("groups", "account", "ca"))

    def at(file: str) -> str:
        return path.replace("key.00000001", file)
    oidc = {"google_groups": {"service_account_json_path": at(groups),
                              "admin_email": "admin@example.com"}}
    used = [groups, account]
    if path.startswith("/"):                                     # a reference needs a whole path
        oidc["ca_cert_pem"] = f"${{file:{at(ca)}}}"
        used.append(ca)
    with client() as c:
        publish(c, config(oidc=oidc, upstreams=[
            {"provider": "vertex", "region": "us-east5", "project_id": "example",
             "auth": {"service_account_json": at(account)}}]))
        page = text_of(c)
        for file in used:
            there = go(c, f"{PAGE}/delete", file=file)
            assert "error=" in there and f"{file} was not deleted" in there
            assert "the active version 1 uses it" in there
            assert "v1 (active)" in row(page, file) and "<form" not in row(page, file)
    assert names(folder) == {groups, account, ca}


@requires_db
def test_the_version_before_is_the_last_one_that_ran_not_the_highest_number(folder):
    first, second, third = (write(folder, API, age=9 - i) for i in range(3))
    with client() as c:
        for file in (first, second):
            draft(c, config(file))
        for version in (2, 1):                                   # number 1 ran last
            go(c, f"/config/versions/{version}/publish")
            _run_version(c, version, "p")
        publish(c, config(third))
        assert "error=" in go(c, f"{PAGE}/delete", file=first)
        assert "success=" in go(c, f"{PAGE}/delete", file=second)
    assert names(folder) == {first, third}


@requires_db
def test_the_version_that_the_banner_offers_keeps_its_file(folder):
    good, bad, worse = (write(folder, SECRET, age=9 - i) for i in range(3))
    with client() as c:
        publish(c, config(secret=good))
        proven = _digest(1)
        _store_run(lambda s: s.set_proven_sign_in(proven))
        publish(c, config(secret=bad))
        publish(c, config(secret=worse))
        page = text_of(c)
        assert "Roll back to version 1" in page
        assert "version 1" in row(page, good) and "<form" not in row(page, good)
        there = go(c, f"{PAGE}/delete", file=good)
        assert "error=" in there and "version 1" in there and "sign-in worked" in there
        assert "success=" in go(c, "/config/versions/1/rollback")
        _run_version(c, 4, "p")
        assert UNTESTED not in text_of(c)                        # so nothing offers version 2
        assert "success=" in go(c, f"{PAGE}/delete", file=bad)
    assert names(folder) == {good, worse}


@requires_db
def test_the_version_that_a_repair_offers_first_keeps_its_file(folder):
    """Also while the active version has a proven sign-in, so that no banner offers another."""
    good, other, active = (write(folder, API, age=9 - i) for i in range(3))
    with client() as c:
        publish(c, config(good))
        proven = _digest(1)
        publish(c, config(other, oidc={"client_id": "other"}))
        publish(c, config(active))
        _store_run(lambda s: s.set_proven_sign_in(proven))
        assert UNTESTED not in text_of(c)
        there = go(c, f"{PAGE}/delete", file=good)
        assert "error=" in there and "version 1" in there and "sign-in worked" in there
    assert names(folder) == {good, other, active}


@requires_db
def test_the_page_says_first_which_versions_lose_the_file(folder):
    old, new = write(folder, API, age=2), write(folder, API, NEW)
    with client() as c:
        draft(c, config(old))
        draft(c, config(old))
        publish(c, config(new))
        [question] = re.findall('data-confirm="([^"]*)"', row(text_of(c), old))
        assert "v2 (draft), v1 (draft)" in question and "can't be undone" in question
        assert go(c, f"{PAGE}/delete?version=2", file=old).endswith("version=2")
        there = go(c, "/config/versions/2/publish")
        assert "error=" in there and API in there and "gone" in there


@requires_db
@pytest.mark.parametrize("state", ["first_run", "reopened"])
def test_a_file_of_an_open_setup_stays(folder, state):
    mine, stray = write(folder, SECRET), write(folder, SECRET)

    async def answer(store):
        await store.save_setup_answers({"secrets": {SECRET: mine}})
    with client() as c:
        _store_run(answer)
        c.app.state.setup_state = state
        if state == "reopened":                                  # a first run closes every page
            assert "setup" in row(text_of(c), mine) and "<form" not in row(text_of(c), mine)
        else:
            assert go(c, f"{PAGE}/delete", file=mine) == "/setup"
            c.app.state.setup_state = "closed"
        there = go(c, f"{PAGE}/delete", file=mine)
        assert "error=" in there and "setup" in there
        assert "success=" in go(c, f"{PAGE}/delete", file=stray)
    assert names(folder) == {mine}


@requires_db
@pytest.mark.parametrize("form", [{}, {"file": ""}, {"file": "../typed-name"},
                                  {"file": f"{API}.00000000"}, {"file": "typed-name.json"},
                                  {"file": UPLOAD}])
def test_only_a_key_file_can_be_deleted(folder, form):
    (folder / "typed-name.json").write_text("x")
    with client() as c:
        there = go(c, f"{PAGE}/delete", **form)
    assert "error=" in there and "typed-name" not in there
    assert names(folder) == {"typed-name.json"} and audit() == []


@requires_db
def test_a_file_that_the_folder_keeps_is_not_reported_as_deleted(folder, monkeypatch):
    file = write(folder, API)

    def refused(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr("app.control_plane.secret_files.Path.unlink", refused)
    with client() as c:
        assert "couldn't delete" in go(c, f"{PAGE}/delete", file=file)
    assert audit() == []


@requires_db
def test_a_deleted_file_is_reported_when_the_audit_log_fails(folder, monkeypatch, caplog):
    file = write(folder, API)

    async def lost(*args):
        raise psycopg.OperationalError("connection lost")
    with client() as c:
        monkeypatch.setattr(c.app.state.store, "audit", lost)
        there = go(c, f"{PAGE}/delete", file=file)
    assert names(folder) == set()
    assert "error=" in there and f"{file} is deleted" in there and "Recent changes" in there
    assert file in caplog.text and OLD not in there + caplog.text


@requires_db
def test_a_delete_waits_for_a_publish_that_has_begun(folder):
    """Or the version could lose its file between the check and the submit."""
    file = write(folder, API)
    with client() as c, ThreadPoolExecutor() as pool:
        draft(c, config(file))
        lock = c.app.state.setup_lock
        for path, form in ((f"{PAGE}/delete", {"file": file}),
                           (f"{PAGE}/{API}/replace?version=1", {"key": NEW}),
                           ("/config/versions/1/publish", {}),
                           ("/config/versions/1/rollback", {})):
            c.portal.call(lock.acquire)
            waiting = pool.submit(go, c, path, **form)
            time.sleep(0.3)
            is_done = waiting.done()
            c.portal.call(lock.release)
            waiting.result()
            assert not is_done, path


# ---- publish and roll back ----

@requires_db
def test_a_version_whose_file_is_gone_is_refused_by_the_name_of_the_key(folder):
    api, secret, new = write(folder, API), write(folder, SECRET), write(folder, API)
    with client() as c:
        publish(c, config(api, secret))
        publish(c, config(new, secret))
        draft(c, config(api))
        (folder / api).unlink()
        before = _states(), len(audit())
        for path in ("versions/3/publish", "versions/1/rollback"):
            there = go(c, f"/config/{path}")
            assert "error=" in there and API in there and "gone" in there, path
            assert SECRET not in there
        assert f'href="{PAGE}?version=3">Keys of this version<' in text_of(c, "/config/versions/3")
        assert (_states(), len(audit())) == before


@requires_db
def test_a_folder_that_cannot_be_read_stops_a_version_that_needs_it(folder, monkeypatch):
    with client() as c:
        draft(c, config(write(folder, API)))
        draft(c, config())                                       # needs no file
        monkeypatch.setattr(main.settings, "secrets_dir", str(folder / "gone"))
        there = go(c, "/config/versions/1/publish")
        assert "can't read its folder for keys" in there and "gone" not in there
        assert "success=" in go(c, "/config/versions/2/publish")


@requires_db
def test_without_a_folder_nobody_knows_so_nothing_is_refused(folder, monkeypatch):
    with client() as c:
        draft(c, config(f"{API}.00000000"))
        monkeypatch.setattr(main.settings, "secrets_dir", "")
        assert "success=" in go(c, "/config/versions/1/publish")


@requires_db
@pytest.mark.parametrize("path", ["/secrets/own-file.json", "/secrets/corp_ca.20261224.pem",
                                  "/run/secrets/corp_ca.20261224.pem",
                                  "/run/secrets/corp_ca.20261224"])
def test_only_the_files_of_the_console_count(folder, path):
    with client() as c:
        draft(c, config(oidc={"ca_cert_pem": f"${{file:{path}}}"}))
        assert "success=" in go(c, "/config/versions/1/publish")
        _run_version(c, 1, "p")
        assert "success=" in go(c, "/config/versions/1/rollback")


@requires_db
def test_a_roll_back_asks_first_and_names_the_keys_that_go_back(folder):
    api, secret, new = write(folder, API), write(folder, SECRET), write(folder, API)
    with client() as c:
        publish(c, config(api, secret))
        publish(c, config(new, secret))
        publish(c, config(new))
        page = text_of(c, "/config")
        question = {int(v): text for v, text in re.findall(
            r'versions/(\d+)/rollback"[^>]*? data-confirm="([^"]*)"', page)}
        assert f"go back to the value that version 1 used: {SECRET}, {API}." in question[1]
        assert f"go back to the value that version 2 used: {SECRET}." in question[2]
        assert "go back to" not in question[3]


@requires_db
def test_the_list_reads_the_active_version_once(folder, monkeypatch):
    """A document can be large, and `?versions=all` lists every one."""
    read = []

    def counted(document):
        read.append(document)
        return files_used(document)
    with client() as c:
        publish(c, config(write(folder, API)))
        for _ in range(3):
            draft(c, config())
        for module in ("routes", "setup_routes"):
            monkeypatch.setattr(f"app.control_plane.{module}.files_used", counted)
        text_of(c, "/config?versions=all")
    assert len(read) == 5                                    # each of the 4, and the active one
