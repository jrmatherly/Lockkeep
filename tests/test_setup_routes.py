"""The setup pages: who gets in, what is saved, and where a pasted key may appear."""
import asyncio
import base64
import html
import json
import logging
import os
import re
import stat
import time
import types
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import psycopg
import pytest
import yaml
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import auth, main
from app.auth import admin_groups_of as real_admin_groups_of
from app.auth import may_paste_key, same_origin
from app.control_plane import setup_routes
from app.control_plane.model import render_checked, sha256_of
from app.control_plane.secret_files import SecretFiles
from app.control_plane.setup_document import (PROVIDER_FIELDS, SIGN_IN_PRESETS, STEPS,
                                              build_document, missing_secrets)
from app.control_plane.store import Store, StoreError
from app.control_plane.tiers import TIERS
from app.gateway_client import DeviceAuthorization, GatewayClient, GatewayError
from tests.conftest import TEST_DB, gateway_token, requires_db, session_cookie
from tests.test_setup_document import (EXTRAS, GOOGLE_PEOPLE, ORGANIZATION, PEOPLE, PROVIDERS,
                                       SIGN_INS)

CODE = "example-setup-code-0001"
LOCAL = "http://localhost:8080"
KEY = "CorrectHunterBatteryStaple"
MARK = "x" * 16                                 # as long as the mark of an unlock
ACCOUNT = json.dumps({"type": "service_account", "private_key": f"{KEY}\n{KEY}"}, indent=1)
SIGN_IN = SIGN_INS["entra"][0]
ANTHROPIC = {"action": "add", "name": "main", **PROVIDERS["anthropic"][0]}
STEP_FORMS = {"organization": ORGANIZATION, "sign_in": SIGN_IN, "people": PEOPLE,
              "providers": ANTHROPIC, "extras": EXTRAS, "secrets": {}}


def set_completed(value: str) -> None:
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute(f"UPDATE control_plane.setup SET answers = '{{}}', completed_at = {value}")


@pytest.fixture
def first_run(truncate_db, monkeypatch, tmp_path):
    """A database whose setup is open, a folder for keys, and no network. Gives the folder."""
    async def nothing(address):
        return None
    monkeypatch.setattr(setup_routes, "address_warning", nothing)
    monkeypatch.setattr(setup_routes, "discovery_problem", nothing)
    monkeypatch.setattr(main.settings, "setup_token", CODE)
    monkeypatch.setattr(main.settings, "secrets_dir", str(tmp_path))
    set_completed("NULL")
    yield tmp_path
    set_completed("now()")                       # the other files need a finished setup


def client(base_url: str = LOCAL, origin: str | None = LOCAL) -> TestClient:
    return TestClient(main.app, base_url=base_url, follow_redirects=False,
                      headers={"Origin": origin} if origin else {})


def unlock(c: TestClient, code: str = CODE):
    return c.post("/setup/unlock", data={"code": code})


def save(c: TestClient, step: str, **more):
    return c.post(f"/setup/{step}", data={**STEP_FORMS[step], **more})


def answers() -> dict:
    with psycopg.connect(TEST_DB) as conn:
        return conn.execute("SELECT answers FROM control_plane.setup").fetchone()[0]


def refused(r) -> str:
    """The text of the same page, with the reason on it."""
    assert r.status_code == 422
    return html.unescape(re.search(r'role="alert">(.*?)</div>', r.text, re.S)[1])


def location(r) -> str:
    assert r.status_code == 303, (r.status_code, r.text)
    return r.headers["location"]


def assert_finished(r) -> None:
    """The first setup has ended, and the test of a model is next. A repair ends elsewhere."""
    assert unquote(location(r)).startswith("/models?success=The setup is finished")
    assert " " not in location(r)


def request(origin: str | None, host: str = "localhost:8080") -> Request:
    headers = [(b"host", host.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    return Request({"type": "http", "method": "POST", "path": "/setup", "headers": headers})


# ---- where a request comes from ----

@pytest.mark.parametrize("origin, host, public_url, same, paste", [
    ("http://localhost:8080", "localhost:8080", "http://localhost:8080", True, True),
    ("http://127.0.0.1:8080", "127.0.0.1:8080", "http://localhost:8080", True, True),
    ("http://[::1]:8080", "[::1]:8080", "http://localhost:8080", True, True),
    ("http://localhost", "localhost", "https://console.example.com", True, True),
    ("http://localhost:9000", "localhost:8080", "http://localhost:8080", False, False),
    ("http://localhost", "localhost:8080", "https://console.example.com", False, False),
    ("https://console.example.com", "127.0.0.1:8080", "https://console.example.com/", True, True),
    ("https://console.example.com", "x", "https://Console.example.com:443", True, True),
    ("http://console.example.com", "127.0.0.1:8080", "http://console.example.com", True, False),
    ("http://console.example.com", "127.0.0.1:8080", "http://localhost:8080", False, False),
    ("http://console.example.com", "console.example.com", "https://console.example.com",
     False, False),
    ("https://other.example.com", "console.example.com", "https://console.example.com",
     False, False),
    ("http://localhost.example.com:8080", "localhost:8080", "http://localhost:8080", False, False),
    (None, "localhost:8080", "http://localhost:8080", False, False),
    ("null", "localhost:8080", "http://localhost:8080", False, False),
    ("", "localhost:8080", "", False, False),
    ("http://localhost:x", "localhost:x", "http://localhost:x", False, False),
])
def test_the_origin_of_a_form(monkeypatch, tmp_path, origin, host, public_url, same, paste):
    monkeypatch.setattr(main.settings, "public_url", public_url)
    monkeypatch.setattr(main.settings, "secrets_dir", str(tmp_path))
    r = request(origin, host)
    assert (same_origin(r), may_paste_key(r)) == (same, paste)
    monkeypatch.setattr(main.settings, "secrets_dir", "")
    assert not may_paste_key(r)


# ---- the state and the redirect ----

CLOSED_TO = ["/", "/signin", "/not-authorized", "/config", "/config/policy", "/spend/dashboard",
             "/groups", "/models", "/docs", "/no-such-page", "/staticx", "/setupx"]


@requires_db
def test_a_first_run_leads_every_page_to_the_setup(first_run):
    with client() as c:
        for signed_in in (False, True):
            if signed_in:
                c.cookies.set("session", session_cookie({"sub": "u", "groups": ["any"]}))
            for path in CLOSED_TO:
                assert location(c.get(path)) == "/setup", path
        assert location(c.post("/config/import", data={"yaml": "x"})) == "/setup"
        assert location(c.get("/config", headers={"Host": "x/setup?"})) == "/setup"


@requires_db
def test_a_first_run_leaves_the_sign_in_and_the_supervisor_alone(first_run, monkeypatch):
    async def refuse(self):
        raise main.GatewayError(503, "api_error", "no gateway yet", None)
    monkeypatch.setattr(main.GatewayClient, "start_device_authorization", refuse)
    with client() as c:
        assert "no gateway yet" in c.post("/signin/start").text
        assert c.post("/signin/poll", json={}).json()["status"] == "error"
        assert location(c.get("/signout")) == "/signin"
        for path in ("/healthz", "/readyz", "/static/js/console.js"):
            assert c.get(path).status_code == 200, path
        assert c.get("/internal/config/active").status_code == 401
        c.headers["Authorization"] = "Bearer test-supervisor-token"
        assert c.get("/internal/config/active").status_code == 404


@requires_db
def test_a_finished_setup_is_gone(first_run):
    with client() as c:
        unlock(c)
        assert c.get("/setup/people").status_code == 200
        cookies = dict(c.cookies)

    async def finish():
        s = await Store.open(TEST_DB)
        await s.complete_setup("oidc:u", "digest")
        await s.close()
    asyncio.run(finish())
    with client() as c:
        c.cookies.update(cookies)
        for path in ("", *(f"/{step}" for step in STEPS), "/finish", "/unlock", "/x"):
            assert c.get(f"/setup{path}").status_code == 404, path
            assert c.post(f"/setup{path}").status_code in (404, 405), path
        assert unlock(c).status_code == 404
        assert location(c.get("/")) == "/signin"


def test_without_a_database_there_is_no_setup(monkeypatch):
    monkeypatch.setattr(main.settings, "control_plane_database_url", "")
    with client() as c:
        assert c.get("/setup").status_code == 404
        assert location(c.get("/")) == "/signin"


def test_there_is_no_setup_until_the_database_answers(monkeypatch, caplog):
    """The code is logged when the store opens, which may be long after the start."""
    up = False

    async def open_(url):
        if not up:
            raise RuntimeError("connection refused")

        async def get_active():
            return None

        async def get_setup():
            return {"answers": {}, "completed_at": None}

        async def close():
            pass
        return types.SimpleNamespace(get_active=get_active, get_setup=get_setup, close=close)

    monkeypatch.setattr(main.settings, "control_plane_database_url", "postgresql://down")
    monkeypatch.setattr(main.settings, "setup_token", "")
    monkeypatch.setattr(main, "STORE_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(Store, "open", staticmethod(open_))
    caplog.set_level(logging.INFO, logger="uvicorn.error")
    with client() as c:
        for r in (c.get("/setup"), c.get("/setup/status"), c.post("/setup/publish")):
            assert r.status_code == 503 and "database doesn&#39;t answer" in r.text
            assert "refused" not in r.text and "no-store" in r.headers["cache-control"]
        assert 'href="/setup/finish">Try again' in r.text        # a link sends a GET
        assert c.get("/setupx").status_code == 404
        assert "setup code" not in caplog.text
        up = True
        for _ in range(500):
            if c.get("/setup").status_code == 200:
                break
            asyncio.run(asyncio.sleep(0.01))
        code = re.search(r"setup code: (\S+)", caplog.text)[1]
        assert unlock(c, code).status_code == 303
        assert caplog.text.count("setup code") == 1


# ---- the unlock ----

@requires_db
def test_the_setup_code_opens_the_setup(first_run):
    with client() as c:
        page = c.get("/setup")
        assert page.status_code == 200 and "setup code" in page.text.lower()
        assert CODE not in page.text
        # utf-7 is how a form can hold half of a character pair.
        odd = c.post("/setup/unlock", files={"code": (None, b"+2AA-" + b"x" * 16)}, headers={
            "Content-Type": "multipart/form-data; charset=utf-7; boundary=b"}, content=None)
        assert odd.status_code == 422
        for wrong in ("", "x", CODE[:-1], CODE.upper(), "é" * 16):
            r = unlock(c, wrong)
            assert "isn't the setup code" in refused(r)
            assert "é" not in r.text
        assert c.post("/setup/unlock", data={}).status_code == 422
        assert c.get("/setup/people").headers["location"] == "/setup"
        assert location(unlock(c, f" {CODE}\n")) == "/setup"
        assert location(c.get("/setup")) == "/setup/organization"
        odd = c.post("/setup/extras", files={"telemetry_url": (None, b"+2AA-")}, headers={
            "Content-Type": "multipart/form-data; charset=utf-7; boundary=b"})
        assert odd.status_code == 422
        assert "no-store" in c.get("/setup/organization").headers["cache-control"]


@requires_db
@pytest.mark.parametrize("step", [*STEPS, "finish"])
def test_a_step_without_the_unlock_saves_nothing(first_run, monkeypatch, step):
    async def fail(address):
        raise AssertionError("the console asked the network for somebody without the code")
    monkeypatch.setattr(setup_routes, "address_warning", fail)
    monkeypatch.setattr(setup_routes, "discovery_problem", fail)
    with client() as c:
        assert location(c.get(f"/setup/{step}")) == "/setup"
        if step in STEPS:
            pasted = {"paste_client_secret": KEY, "paste_api_key": KEY}
            assert location(save(c, step, **pasted)) == "/setup"
    assert answers() == {} and list(first_run.iterdir()) == []


@requires_db
def test_a_new_code_ends_an_old_unlock(first_run, monkeypatch, caplog):
    monkeypatch.setattr(main.settings, "setup_token", "")
    caplog.set_level(logging.INFO, logger="uvicorn.error")
    with client() as c:
        first = re.search(r"setup code: (\S+)", caplog.text)[1]
        assert len(first) >= 16
        unlock(c, first)
        assert c.get("/setup/people").status_code == 200
        cookies = dict(c.cookies)
    with client() as c:
        c.cookies.update(cookies)
        assert location(c.get("/setup/people")) == "/setup"
        assert first not in caplog.text.split("setup code: ")[-1]


@requires_db
def test_only_a_random_code_of_an_open_setup_is_logged(first_run, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    with client():
        pass
    assert CODE not in caplog.text and "setup code:" not in caplog.text
    set_completed("now()")
    monkeypatch.setattr(main.settings, "setup_token", "")
    with client():
        pass
    assert "setup code" not in caplog.text


@requires_db
def test_the_unlock_survives_a_sign_in_and_ends_with_the_sign_out(first_run):
    with client() as c:
        unlock(c)
        cookie = c.cookies["session"]
        request = Request({"type": "http", "headers": [], "session": {"left": "over"}})
        request.session[auth.SESSION_KEY_UNLOCK] = MARK
        token = gateway_token({"sub": "u"})
        auth.store_gateway_token(request, token)
        assert request.session[auth.SESSION_KEY_UNLOCK] == MARK
        assert "left" not in request.session

        c.get("/signout")
        assert c.cookies.get("session") != cookie
        assert location(c.get("/setup/people")) == "/setup"


def test_the_unlock_counts_in_the_size_of_the_cookie():
    def store(size: int, **session):
        r = Request({"type": "http", "headers": [], "session": session})
        auth.store_gateway_token(r, gateway_token({"sub": "u", "groups": ["x" * size]}))

    def fits(size: int, **session) -> bool:
        try:
            store(size, **session)
        except auth.TokenTooLarge:
            return False
        return True
    longest = max(size for size in range(1000, 3000) if fits(size))
    assert not fits(longest, **{auth.SESSION_KEY_UNLOCK: MARK})


# ---- other sites ----

@requires_db
def test_a_form_from_another_place_is_refused(first_run, monkeypatch):
    monkeypatch.setattr(main.settings, "public_url", LOCAL)
    posts = {r.path for r in setup_routes.router.routes if "POST" in r.methods}
    assert posts >= {"/setup/unlock", "/setup/publish", "/setup/{step}"}
    with client(origin=None) as c:
        for origin in (None, "null", "https://other.example.com", "http://localhost:9000"):
            headers = {"Origin": origin} if origin else {}
            r = c.post("/setup/unlock", data={"code": CODE}, headers=headers)
            assert r.status_code == 403 and "PUBLIC_URL" in r.text
        c.post("/setup/unlock", data={"code": CODE}, headers={"Origin": LOCAL})
        for origin in (None, "null", "https://other.example.com", "http://localhost:9000"):
            headers = {"Origin": origin} if origin else {}
            for path in posts:
                r = c.post(path.replace("{step}", "people"), data=PEOPLE, headers=headers)
                assert r.status_code == 403, (path, origin)
    assert answers() == {}


# ---- the steps ----

@requires_db
def test_the_answers_lead_from_step_to_step_and_survive_a_restart(first_run):
    following = [*STEPS[1:], "finish"]
    with client() as c:
        unlock(c)
        for step, after in zip(STEPS, following):
            assert location(c.get("/setup")) == f"/setup/{step}"
            page = c.get(f"/setup/{step}")
            assert page.status_code == 200 and 'aria-current="step"' in page.text
            # The providers are a list, so that page comes again.
            assert location(save(c, step)) == f"/setup/{step if step == 'providers' else after}"
        before = answers()
    with client() as c:
        unlock(c)
        assert answers() == before
        assert 'value="Example Org"' in c.get("/setup/organization").text
        assert "example-client" in c.get("/setup/sign_in").text
        assert "admins</textarea>" in c.get("/setup/people").text
        assert missing_secrets(before) == ["oidc_client_secret", "provider_main_key"]
        assert location(c.get("/setup")) == "/setup/secrets"
        save(c, "sign_in", paste_client_secret=KEY)
        save(c, "providers", paste_api_key=KEY)
        assert location(c.get("/setup")) == "/setup/finish"
        page = c.get("/setup/finish").text
        for text in ("Example Org", "example-client", "admins", "main"):
            assert text in page
        for step in STEPS:
            assert f'href="/setup/{step}"' in page
        build_document(answers())


@requires_db
def test_an_unknown_step_is_not_there(first_run):
    with client() as c:
        unlock(c)
        assert c.get("/setup/nothing").status_code == c.post("/setup/nothing").status_code == 404
        r = c.get("/setup/unlock")                           # opened without its form
        assert (r.status_code, r.headers["location"]) == (303, "/setup")


@requires_db
@pytest.mark.parametrize("step, field, value, message", [
    ("organization", "short_name", "no spaces!", '"Short name" must be'),
    ("sign_in", "issuer", "not-an-address", "The provider's address (issuer)\" must"),
    ("people", "admin_groups", "", '"Who may change settings" is required'),
    ("extras", "telemetry_url", "http://x.example.com", '"Usage numbers" must'),
    ("providers", "name", "Two Words", '"Name" must be'),
])
def test_a_refused_form_keeps_what_was_typed(first_run, step, field, value, message):
    typed = {**STEP_FORMS[step], field: value}
    with client() as c:
        unlock(c)
        r = c.post(f"/setup/{step}", data={**typed, "paste_client_secret": KEY})
        assert message in refused(r) and KEY not in r.text
        assert "Paste the key again" in r.text
        for name, text in typed.items():
            if text and name not in ("action", "desktop"):
                assert text in r.text, name
    assert answers() == {} and list(first_run.iterdir()) == []


@requires_db
@pytest.mark.parametrize("step, field", [
    ("organization", "support_contact"), ("sign_in", "client_id"), ("people", "allowed_groups"),
    ("providers", "base_url"), ("extras", "telemetry_url")])
def test_a_form_without_a_field_is_refused(first_run, step, field):
    form = {k: v for k, v in STEP_FORMS[step].items() if k != field}
    with client() as c:
        unlock(c)
        r = c.post(f"/setup/{step}", data=form)
        assert r.status_code == 422 and f"the form has no {field}" in r.text
        files = {field: ("a.txt", b"x")}
        assert c.post(f"/setup/{step}", data=form, files=files).status_code == 422
    assert answers() == {}


def _chosen(page: str) -> list[str]:
    """The tiers of the radio buttons that are selected."""
    buttons = re.findall(r'<input type="radio" name="tier" value="(\w+)"([^>]*)>', page)
    assert [name for name, _ in buttons] == list(TIERS)
    assert all("required" in more for _, more in buttons)
    return [name for name, more in buttons if "checked" in more]


@requires_db
def test_extras_asks_for_a_tier_and_selects_none(first_run):
    url = "https://otel.example.com"
    with client() as c:
        unlock(c)
        assert _chosen(c.get("/setup/extras").text) == []
        r = c.post("/setup/extras", data={"telemetry_url": url})
        assert refused(r) == '"Tier" is required.'
        assert url in r.text and 'name="desktop"' in r.text and _chosen(r.text) == []
        assert not re.search('name="desktop"[^>]*checked', r.text) and answers() == {}
        r = save(c, "extras", tier="Company", telemetry_url="http://x.example.com")
        assert r.status_code == 422 and _chosen(r.text) == ["Company"]
        save(c, "extras", tier="Regulated")
        assert answers()["extras"]["tier"] == "Regulated"
        assert _chosen(c.get("/setup/extras").text) == ["Regulated"]


@requires_db
def test_finish_shows_the_tier(first_run):
    def shown() -> str:
        return re.search(r"<dt>Tier</dt><dd>(.*?)</dd>", c.get("/setup/finish").text)[1]

    with client() as c:
        unlock(c)
        assert "Not set" in shown()
        for step in ("organization", "sign_in", "people", "providers"):
            save(c, step)
        save(c, "extras", tier="Team")
        assert shown() == "Team"
        # An answer from before the setup asked for a tier.
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.setup SET answers = answers #- '{extras,tier}'")
        assert shown() == "Recommended settings"
        assert _chosen(c.get("/setup/extras").text) == []


@requires_db
def test_what_somebody_typed_is_escaped(first_run):
    with client() as c:
        unlock(c)
        name = '"><script>alert(1)</script>'
        r = save(c, "organization", display_name=name, short_name="no!")
        assert r.status_code == 422 and "<script>alert" not in r.text
        save(c, "organization", display_name=name)
        assert "<script>alert" not in c.get("/setup/organization").text
        assert "<script>alert" not in c.get("/setup/finish").text


@requires_db
@pytest.mark.parametrize("step, check, field, address, after", [
    ("organization", "address_warning", "gateway_url", "https://gateway.example.com", "sign_in"),
    ("sign_in", "discovery_problem", "issuer", "https://id.example.com", "people")])
def test_a_network_check_warns_on_the_next_page(
        first_run, monkeypatch, step, check, field, address, after):
    asked = []

    async def warn(url):
        asked.append(url)
        assert answers()[step][field] == address        # saved first
        return "Check <this>."
    monkeypatch.setattr(setup_routes, check, warn)
    with client() as c:
        unlock(c)
        r = c.post(f"/setup/{step}", data={**STEP_FORMS[step], field: "bad address"})
        assert r.status_code == 422 and asked == []
        there = location(save(c, step))
        assert asked == [address]
        assert urlsplit(there).path == f"/setup/{after}"
        assert parse_qs(urlsplit(there).query) == {"warning": ["Check <this>."]}
        assert "Check &lt;this&gt;." in c.get(there).text


@requires_db
@pytest.mark.parametrize("preset", SIGN_IN_PRESETS)
def test_every_sign_in_provider_has_its_page(first_run, preset):
    row = next(form for form, _ in SIGN_INS.values() if form["preset"] == preset)
    with client() as c:
        unlock(c)
        assert "gateway's address" in c.get(f"/setup/sign_in?preset={preset}").text
        save(c, "organization")
        assert f"?preset={preset}" in c.get("/setup/sign_in").text
        page = c.get(f"/setup/sign_in?preset={preset}").text
        redirect = page.index("https://gateway.example.com/oauth/callback")
        assert redirect < page.index('name="client_id"')
        # Exactly the fields that the check asks for.
        names = set(re.findall(r'<(?:input|textarea)[^>]* name="([a-z_]+)"', page))
        assert {n for n in names if not n.startswith("paste_")} >= set(row) - {"issuer"}
        assert ("paste_service_account_json" in names) == (preset == "google")
        assert "paste_client_secret" in names
        form = {n: row.get(n, "") for n in names if not n.startswith("paste_")
                and n != "userinfo_fallback"}
        assert location(c.post("/setup/sign_in", data=form)) == "/setup/people"
        assert "example-client" in c.get("/setup/sign_in").text


@requires_db
@pytest.mark.parametrize("kind", PROVIDER_FIELDS)
def test_every_model_provider_has_its_page(first_run, kind):
    row = PROVIDERS[kind][0]
    with client() as c:
        unlock(c)
        page = c.get(f"/setup/providers?provider={kind}").text
        names = set(re.findall(r'<(?:input|textarea|select)[^>]* name="([a-z_]+)"', page))
        assert {n for n in names if not n.startswith("paste_")} == {"action", "name", *row}
        settings = {s for auth_ in PROVIDER_FIELDS[kind]["auth"].values()
                    for s, end in auth_.items() if isinstance(end, str)}
        assert {n for n in names if n.startswith("paste_")} == {f"paste_{s}" for s in settings}
        r = c.post("/setup/providers", data={"action": "add", "name": "", **row})
        assert location(r) == "/setup/providers"
        assert answers()["providers"][0]["name"] == kind
        # A second one of the same kind gets a free name, so it doesn't replace the first.
        assert f'value="{kind}_2"' in c.get(f"/setup/providers?provider={kind}").text
        edit = c.get(f"/setup/providers?edit={kind}").text
        assert f'value="{kind}"' in edit
        for text in row.values():
            assert text in edit


@requires_db
def test_the_list_of_providers_and_models(first_run):
    def order(key):
        return [row["name" if key == "providers" else "id"] for row in answers().get(key, [])]
    with client() as c:
        unlock(c)
        assert 'value="add_model"' not in c.get("/setup/providers").text
        assert 'href="/setup/extras">Continue' not in c.get("/setup/providers").text
        for name in ("one", "two"):
            save(c, "providers", name=name, paste_api_key=KEY)
        assert location(c.post("/setup/providers", data={"action": "up", "name": "two"}))
        assert order("providers") == ["two", "one"]
        model = {"action": "add_model", "id": "claude-example", "label": "Example",
                 "model_one": "", "model_two": "deployment-2"}
        page = c.get("/setup/providers").text
        assert 'name="model_one"' in page and 'name="model_two"' in page
        r = c.post("/setup/providers", data={**model, "label": ""})
        assert r.status_code == 422 and 'value="deployment-2"' in r.text
        c.post("/setup/providers", data=model)
        assert order("models") == ["claude-example"]
        assert "deployment-2" in c.get("/setup/providers").text
        c.post("/setup/providers", data={"action": "remove_model", "id": "claude-example"})
        assert order("models") == []
        c.post("/setup/providers", data={"action": "remove", "name": "two"})
        assert order("providers") == ["one"] and list(answers()["secrets"]) == ["provider_one_key"]
        assert c.post("/setup/providers", data={"name": "one"}).status_code == 422


@requires_db
def test_damaged_answers_give_pages_and_no_error(first_run):
    damaged = [[], "x", {"organization": 1, "sign_in": ["x"], "people": {"admin_groups": {}},
                         "providers": [7, {}, {"name": 1, "provider": "x", "auth": []}],
                         "models": [{"id": 1, "upstream_model": "x"}], "extras": None,
                         "secrets": ["x"]}]
    with client() as c:
        unlock(c)
        for stored in damaged:
            with psycopg.connect(TEST_DB, autocommit=True) as conn:
                conn.execute("UPDATE control_plane.setup SET answers = %s", (json.dumps(stored),))
            for step in (*STEPS, "finish"):
                assert c.get(f"/setup/{step}").status_code == 200, step
            assert location(c.get("/setup")) == "/setup/organization"
            for step in ("organization", "sign_in", "people", "extras"):
                assert save(c, step, **({"paste_client_secret": KEY} if step == "sign_in"
                                        else {})).status_code == 303
            assert list(answers()["secrets"]) == ["oidc_client_secret"]


# ---- pasted keys ----

def paste_everything(c: TestClient) -> None:
    """Google and three providers, so that each kind of key field is used."""
    save(c, "organization")
    r = c.post("/setup/sign_in", data={**SIGN_INS["google"][0], "paste_client_secret": KEY,
                                       "paste_service_account_json": ACCOUNT})
    assert r.status_code == 303, r.text
    c.post("/setup/people", data=GOOGLE_PEOPLE)
    save(c, "extras")
    for name, row, pasted in (
            ("a", "anthropic", {"paste_api_key": KEY}),
            ("b", "bedrock keys", {"paste_aws_access_key_id": f"{KEY}1",
                                   "paste_aws_secret_access_key": f"{KEY}2"}),
            ("c", "vertex file", {"paste_service_account_json": ACCOUNT})):
        r = c.post("/setup/providers",
                   data={"action": "add", "name": name, **PROVIDERS[row][0], **pasted})
        assert r.status_code == 303, r.text


@requires_db
def test_a_pasted_key_is_only_in_its_file(first_run, caplog):
    caplog.set_level(logging.DEBUG)
    with client() as c:
        unlock(c)
        paste_everything(c)
        saved = answers()["secrets"]
        assert set(saved) == {"oidc_client_secret", "google_service_account", "provider_a_key",
                              "provider_b_key_id", "provider_b_secret_key", "provider_c_key"}
        assert missing_secrets(answers()) == []
        files = {f.name for f in first_run.iterdir()}
        assert files == set(saved.values())
        assert (first_run / saved["provider_b_secret_key"]).read_text() == f"{KEY}2"
        assert json.loads((first_run / saved["google_service_account"]).read_text())
        created = SecretFiles(first_run).list()[0].created
        pages = [c.get(f"/setup/{p}").text for p in (
            *STEPS, "finish", "providers?edit=a", "providers?edit=b", "providers?edit=c")]
        assert pages[1].count(f"saved on {created:%Y-%m-%d}") == 2
        assert "saved on" in pages[-1]
        for text in (*pages, json.dumps(answers()), caplog.text, str(dict(c.cookies))):
            assert KEY not in text
        with psycopg.connect(TEST_DB) as conn:
            for table in ("setup", "audit_events", "config_versions"):
                assert KEY not in str(conn.execute(
                    f"SELECT * FROM control_plane.{table}").fetchall())

        # Blank keeps the file, and a new key gets a new one.
        assert location(c.post("/setup/sign_in", data={
            **SIGN_INS["google"][0], "client_id": "other-client", "paste_client_secret": " ",
            "paste_service_account_json": ""})) == "/setup/people"
        assert answers()["secrets"] == saved
        c.post("/setup/sign_in", data={**SIGN_INS["google"][0], "paste_client_secret": f"{KEY}3"})
        after = answers()["secrets"]
        assert after["oidc_client_secret"] != saved["oidc_client_secret"]
        assert after["google_service_account"] == saved["google_service_account"]


@requires_db
def test_a_key_goes_to_the_new_address_that_it_was_pasted_with(first_run):
    """The check drops a key whose server changed, so the page must save the new one after it."""
    with client() as c:
        unlock(c)
        save(c, "sign_in", paste_client_secret=KEY)
        old = answers()["secrets"]["oidc_client_secret"]
        save(c, "sign_in", issuer="https://other.example.com", paste_client_secret=f"{KEY}2")
        new = answers()["secrets"]["oidc_client_secret"]
        assert new != old and (first_run / new).read_text() == f"{KEY}2"
        save(c, "sign_in", issuer="https://id.example.com")
        assert answers()["secrets"] == {}


@requires_db
def test_another_sign_in_provider_starts_with_a_blank_form(first_run):
    with client() as c:
        unlock(c)
        save(c, "sign_in", paste_client_secret=KEY)
        same = c.get("/setup/sign_in?preset=entra").text
        assert "example-client" in same and "saved on" in same
        other = c.get("/setup/sign_in?preset=google").text
        assert "example-client" not in other and "saved on" not in other


@requires_db
@pytest.mark.parametrize("old, new, address, stays", [
    ("other", "pocket_id", "https://id.example.com", True),
    ("pocket_id", "other", "https://id.example.com", True),
    ("other", "keycloak", "https://id.example.com/realms/staff", True),
    ("other", "keycloak", "https://id.example.com", False),    # no Keycloak has this address
    ("okta_org", "pocket_id", "https://id.example.com", False)])
def test_another_name_for_the_same_service_keeps_its_address(first_run, old, new, address, stays):
    """A repair shows Pocket ID as Another provider."""
    with client() as c:
        unlock(c)
        blank = {"scopes": "", "groups_claim": ""} if old == "other" else {}
        r = save(c, "sign_in", preset=old, issuer=address, paste_client_secret=KEY, **blank)
        assert r.status_code == 303
        page = c.get(f"/setup/sign_in?preset={new}").text
        assert (f'value="{address}"' in page) == stays
        assert ('value="example-client"' in page) == stays
        assert ("saved on" in page) == stays     # the same address keeps the saved secret


@requires_db
@pytest.mark.parametrize("old, more, shown", [
    ("pocket_id", {}, ["openid profile email offline_access groups"]),
    ("okta_org", {}, ["openid profile email offline_access groups", " checked"]),
    ("keycloak", {"issuer": "https://id.example.com/realms/staff",
                  "groups_claim": "/realm_access/roles"}, ["/realm_access/roles"]),
    ("google", {"issuer": "https://accounts.google.com", "admin_email": "admin@example.com"},
     ['"openid profile email"'])])
def test_another_provider_shows_what_the_named_service_had(first_run, old, more, shown):
    """Without them, the gateway would get no groups and refuse the admin."""
    with client() as c:
        unlock(c)
        r = save(c, "sign_in", **{"preset": old, "issuer": "https://id.example.com", **more})
        assert r.status_code == 303
        page = c.get("/setup/sign_in?preset=other").text
        fields = "".join(re.findall(
            r'<input[^>]* name="(?:scopes|groups_claim|userinfo_fallback)"[^>]*>', page))
        assert all(text in fields for text in shown)


@requires_db
@pytest.mark.parametrize("address, stays", [
    ("https://id.example.com/other", True), ("http://login.example.net", False)])
def test_a_refused_address_on_another_server_does_not_promise_the_secret(
        finished, monkeypatch, address, stays):
    reopen(monkeypatch)
    kept = "keep the one that the gateway uses now"
    with client() as c:
        unlock(c)
        r = save(c, "sign_in", issuer="https://new.example.com", client_id="")
        assert r.status_code == 422 and kept not in r.text
        r = save(c, "sign_in", preset="pocket_id", issuer="https://id.example.com",
                 paste_client_secret=KEY)
        assert r.status_code == 303
        r = save(c, "sign_in", preset="pocket_id", issuer=address, client_id="")
        assert r.status_code == 422 and ("saved on" in r.text) == stays and kept not in r.text
        r = save(c, "sign_in", preset="other", issuer=address, client_id="",
                 scopes="openid typed", groups_claim="")
        assert r.status_code == 422 and "openid typed" in r.text and address in r.text


@requires_db
def test_the_box_to_leave_settings_out_names_those_of_the_chosen_service(finished, monkeypatch):
    changed = newest()
    changed["gateway"]["oidc"].update(issuer="https://id.example.com/oauth2/default",
                                      scope_on_refresh=True)
    with client() as c:
        publish_as_person(c, changed)
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        assert 'name="leave_out"' not in c.get("/setup/sign_in").text
        page = c.get("/setup/sign_in?preset=other").text
        assert 'name="leave_out"' in page and "scope_on_refresh" in page


@requires_db
def test_a_repair_shows_that_another_name_keeps_the_gateways_secret(finished, monkeypatch):
    changed = newest()
    changed["gateway"]["oidc"].update(issuer="https://id.example.com", scopes=["openid", "groups"])
    with client() as c:
        publish_as_person(c, changed)
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/sign_in?preset=pocket_id").text
        assert 'value="https://id.example.com"' in page
        assert "keep the one that the gateway uses now" in page


@requires_db
@pytest.mark.parametrize("origin, public_url, status", [
    ("http://console.example.com", LOCAL, 403),
    ("http://console.example.com", "http://console.example.com", 422),
])
def test_a_key_over_plain_http_is_refused_before_a_file_is_written(
        first_run, monkeypatch, origin, public_url, status):
    """A proxy that rewrites Host makes the request look local."""
    with client("http://127.0.0.1:8080", "http://127.0.0.1:8080") as c:
        unlock(c)
        monkeypatch.setattr(main.settings, "public_url", public_url)
        r = c.post("/setup/sign_in", data={**SIGN_IN, "paste_client_secret": KEY},
                   headers={"Origin": origin})
        assert r.status_code == status and KEY not in r.text
        if status == 422:                        # without a key, the answers are welcome
            assert "plain HTTP" in refused(r) and "again" not in refused(r)
            assert c.post("/setup/sign_in", data=SIGN_IN,
                          headers={"Origin": origin}).status_code == 303
    assert list(first_run.iterdir()) == []


@requires_db
@pytest.mark.parametrize("base_url, public_url, folder, shown", [
    (LOCAL, LOCAL, True, True), ("http://127.0.0.1:8080", LOCAL, True, True),
    ("http://console.example.com", "http://console.example.com", True, False),
    ("http://console.example.com", "https://console.example.com", True, True),
    (LOCAL, LOCAL, False, False)])
def test_when_the_page_asks_for_a_key(first_run, monkeypatch, base_url, public_url, folder, shown):
    monkeypatch.setattr(main.settings, "public_url", public_url)
    if not folder:
        monkeypatch.setattr(main.settings, "secrets_dir", "")
    with client(base_url, public_url if "console" in base_url else base_url) as c:
        unlock(c)
        page = c.get("/setup/sign_in?preset=entra").text
        assert ('name="paste_client_secret"' in page) == shown
        assert ("data-insecure-only hidden" in page) == shown       # the script decides again
        if shown:
            field = re.search(r'<input[^>]*name="paste_client_secret"[^>]*>', page)[0]
            assert 'autocomplete="off"' in field and "value=" not in field
        else:
            assert ("SECRETS_DIR" in page) == (not folder)
            assert ("plain HTTP" in page) == folder


@requires_db
@pytest.mark.parametrize("step, more, message", [
    ("sign_in", {"paste_client_secret": "Correct"}, "at least 8 characters"),
    ("providers", {**PROVIDERS["vertex file"][0], "paste_service_account_json": KEY},
     "JSON object"),
    ("providers", {**PROVIDERS["vertex file"][0], "paste_service_account_json": f'["{KEY}"]'},
     "JSON object"),
    ("providers", {**PROVIDERS["vertex file"][0], "paste_service_account_json": "[" * 90_000},
     "JSON object"),
    ("providers", {**PROVIDERS["bedrock"][0], "paste_aws_access_key_id": KEY}, "doesn't use"),
    ("providers", {"paste_other": KEY}, "doesn't use"),
    ("people", {"paste_client_secret": KEY}, "doesn't use"),
])
def test_a_key_that_can_not_work_is_refused(first_run, step, more, message):
    form = {**STEP_FORMS[step], **more}
    if step == "providers" and "provider" in more:
        form = {"action": "add", "name": "main", **more}
    with client() as c:
        unlock(c)
        r = c.post(f"/setup/{step}", data=form)
        assert message in refused(r) and "Correct" not in r.text
    assert answers() == {} and list(first_run.iterdir()) == []


@requires_db
@pytest.mark.skipif(os.geteuid() == 0, reason="root writes to any folder")
def test_a_key_that_can_not_be_written_saves_nothing(first_run, monkeypatch, caplog):
    form = {"action": "add", "name": "main", **PROVIDERS["bedrock keys"][0],
            "paste_aws_access_key_id": KEY, "paste_aws_secret_access_key": KEY}
    with client() as c:
        unlock(c)
        first_run.chmod(stat.S_IRUSR | stat.S_IXUSR)
        r = c.post("/setup/providers", data=form)
        first_run.chmod(stat.S_IRWXU)
        assert r.status_code == 422 and "nothing was saved" in r.text and KEY not in r.text
        assert "PermissionError: Permission denied" in caplog.text and KEY not in caplog.text

        write, calls = SecretFiles.write, []

        def second_fails(self, name, value):
            calls.append(name)
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            return write(self, name, value)
        monkeypatch.setattr(SecretFiles, "write", second_fails)
        assert c.post("/setup/providers", data=form).status_code == 422
        assert len(calls) == 2
        assert answers() == {} and list(first_run.iterdir()) == []

        def busy(self, file):
            raise OSError(16, "Resource busy")
        calls.clear()
        monkeypatch.setattr(SecretFiles, "delete", busy)
        assert c.post("/setup/providers", data=form).status_code == 422
        left, = first_run.iterdir()
        assert f"{left.name} could not be removed: OSError: Resource busy" in caplog.text
        assert answers() == {} and KEY not in caplog.text


@requires_db
def test_without_a_folder_the_page_lists_the_variables(first_run, monkeypatch):
    monkeypatch.setattr(main.settings, "secrets_dir", "")
    with client() as c:
        unlock(c)
        save(c, "organization")
        c.post("/setup/sign_in", data=SIGN_INS["google"][0])
        c.post("/setup/people", data=GOOGLE_PEOPLE)
        save(c, "providers")
        save(c, "extras")
        assert location(c.get("/setup")) == "/setup/finish"      # nothing here can see a variable
        page = c.get("/setup/secrets").text
        assert "data-insecure-only hidden" not in page
        template = re.search(r'<pre[^>]*id="key-template"[^>]*>(.*?)</pre>', page, re.S)[1]
        names = {"OIDC_CLIENT_SECRET", "GOOGLE_SERVICE_ACCOUNT", "PROVIDER_MAIN_KEY",
                 "GATEWAY_JWT_SECRET", "GATEWAY_POSTGRES_URL"}
        values = yaml.safe_load(html.unescape(template))["stringData"]
        assert set(values) == names
        assert "postgresql://&lt;user&gt;:" in template and "<" not in template
        # Too short for the gateway, so nobody runs with the example.
        assert len(values["GATEWAY_JWT_SECRET"]) < 32 and "at least 32" in page
        assert "install.sh" in page and "install.sh sets these two" in template
        # Every variable of the document is there.
        document = json.dumps(build_document(answers()))
        assert set(re.findall(r"\$\{([A-Z_]+)\}", document)) == names
        r = save(c, "sign_in", paste_client_secret=KEY)
        assert r.status_code == 422 and "SECRETS_DIR" in r.text


@requires_db
def test_the_list_of_providers_shows_the_address_of_a_proxy(first_run):
    """A forgotten address would send the proxy's key to Anthropic."""
    def rows(c) -> str:
        return c.get("/setup/providers").text.split("Your providers")[1].split("</ol>")[0]

    with client() as c:
        unlock(c)
        save(c, "providers", base_url="")
        assert "Anthropic's own API" in html.unescape(rows(c))
        save(c, "providers", base_url="https://models.example.com")
        assert "https://models.example.com" in rows(c) and "own API" not in rows(c)


@requires_db
def test_the_secrets_step_leads_to_the_field_of_a_missing_key(first_run):
    with client() as c:
        unlock(c)
        save(c, "organization")
        save(c, "sign_in")
        save(c, "providers")
        page = c.get("/setup/secrets").text
        for there in ("sign_in", "providers?edit=main#provider-form"):
            assert f'href="/setup/{there}" aria-label="Paste' in page
        # Only for a browser whose connection isn't safe, which the script finds out.
        assert re.search(r"data-insecure-only hidden>\s*<p>Set each name.*key-template", page,
                         re.S)
        save(c, "sign_in", paste_client_secret=KEY)
        save(c, "providers", paste_api_key=KEY)
        page = c.get("/setup/secrets").text
        assert "Nothing is missing" in page
        # Nobody can paste these two. Whoever used install.sh has nothing left to do.
        assert "If you didn't start Lockkeep with" in page
        assert "GATEWAY_JWT_SECRET" in page and "GATEWAY_POSTGRES_URL" in page


# ---- the summary, the saved keys and the database ----

@requires_db
@pytest.mark.parametrize("gone", ["the file", "the folder", "the setting"])
def test_a_key_whose_file_is_gone_is_missing(first_run, monkeypatch, caplog, gone):
    """The database can outlive the folder, as when a container without a volume is replaced."""
    with client() as c:
        unlock(c)
        save(c, "organization")
        save(c, "sign_in", paste_client_secret=KEY)
        save(c, "people")
        save(c, "providers", paste_api_key=KEY)
        save(c, "extras")
        assert location(c.get("/setup")) == "/setup/finish"
        assert "All saved" in c.get("/setup/finish").text
        if gone == "the file":
            (first_run / answers()["secrets"]["oidc_client_secret"]).unlink()
        elif gone == "the folder":
            monkeypatch.setattr(main.settings, "secrets_dir", str(first_run / "none"))
        else:
            monkeypatch.setattr(main.settings, "secrets_dir", "")
        there = "finish" if gone == "the setting" else "secrets"     # then variables do it
        assert location(c.get("/setup")) == f"/setup/{there}"
        for step in ("finish", "secrets"):
            page = c.get(f"/setup/{step}").text
            assert "OIDC_CLIENT_SECRET" in page
            assert ("PROVIDER_MAIN_KEY" in page) == (gone != "the file")
            assert "All saved" not in page and "Nothing is missing" not in page
        assert "saved on" not in c.get("/setup/sign_in").text
        assert ("can't be read: FileNotFoundError: No such file" in caplog.text) == (
            gone == "the folder")
        # A save of another step keeps only what is there. A folder that can't be read says nothing
        # about that, and it may come back.
        before, r = answers(), save(c, "extras", telemetry_url="https://otel.example.com")
        if gone == "the folder":
            assert "can't read" in refused(r) and "https://otel.example.com" in r.text
            assert answers() == before and len(before["secrets"]) == 2
            monkeypatch.setattr(main.settings, "secrets_dir", str(first_run))
            assert "All saved" in c.get("/setup/finish").text
        else:
            assert r.status_code == 303
            left = ["provider_main_key"] if gone == "the file" else []
            assert list(answers()["secrets"]) == left


@requires_db
def test_two_saves_at_once_keep_both_answers(first_run, monkeypatch):
    with client() as c:
        unlock(c)
        store = c.app.state.store
        read = store.get_setup

        async def slowly():
            row = await read()
            await asyncio.sleep(0.2)
            return row
        monkeypatch.setattr(store, "get_setup", slowly)
        with ThreadPoolExecutor() as pool:
            results = list(pool.map(lambda step: save(c, step), ("organization", "people",
                                                                 "extras")))
        assert [r.status_code for r in results] == [303] * 3
    assert set(answers()) == {"organization", "people", "extras"}


@requires_db
def test_a_save_that_waited_for_the_end_of_the_setup_saves_nothing(first_run):
    with client() as c, ThreadPoolExecutor() as pool:
        unlock(c)
        state = c.app.state
        c.portal.call(state.setup_lock.acquire)
        waiting = pool.submit(save, c, "people")
        time.sleep(0.3)
        assert not waiting.done()
        state.setup_state = "closed"
        c.portal.call(state.setup_lock.release)
        assert waiting.result().status_code == 404
    assert answers() == {}


@requires_db
def test_the_summary_shows_every_answer(first_run):
    with client() as c:
        unlock(c)
        save(c, "organization")
        c.post("/setup/sign_in", data=SIGN_INS["other"][0])
        for row in ("anthropic proxy", "vertex", "foundry"):
            c.post("/setup/providers", data={"action": "add", "name": "", **PROVIDERS[row][0]})
        page = c.get("/setup/finish").text
        for text in ("openid email", "roles", "Also ask the userinfo endpoint",
                     "https://models.example.com", "global", "example-prod", "example-foundry"):
            assert text in page, text
        c.post("/setup/sign_in", data=SIGN_INS["google"][0])
        page = c.get("/setup/finish").text
        assert "admin@example.com" in page and "Also ask the userinfo endpoint" not in page


@requires_db
def test_the_summary_offers_to_paste_only_where_that_works(first_run, monkeypatch):
    with client() as c:
        unlock(c)
        page = c.get("/setup/finish").text
        assert "data-secure-only>Paste it" in page
        assert "data-insecure-only hidden>Set it on the gateway" in page
        monkeypatch.setattr(main.settings, "secrets_dir", "")
        page = c.get("/setup/finish").text
        assert "Paste it" not in page and "data-insecure-only>Set it on the gateway" in page


@requires_db
@pytest.mark.parametrize("row, more, warned", [
    ("foundry", {}, True), ("bedrock", {}, False), ("vertex", {}, False), ("anthropic", {}, False),
    ("bedrock", {"region": "eu-central-1"}, True), ("bedrock", {"region": "us-gov-west-1"}, True)])
def test_the_summary_warns_about_a_provider_that_serves_no_model(first_run, row, more, warned):
    form = {"action": "add", "name": "main", **PROVIDERS[row][0], **more}
    model = {"action": "add_model", "id": "claude-example", "label": "Example"}
    with client() as c:
        unlock(c)
        c.post("/setup/providers", data=form)
        page = c.get("/setup/finish")
        assert ("No model for main" in page.text) == warned
        # An ID for another provider doesn't help.
        save(c, "providers", name="second")
        c.post("/setup/providers", data={**model, "model_main": "", "model_second": "x"})
        assert ("No model for main" in c.get("/setup/finish").text) == warned
        c.post("/setup/providers", data={**model, "model_main": "y", "model_second": ""})
        assert "No model for main" not in c.get("/setup/finish").text


@requires_db
def test_a_database_error_after_a_key_was_written(first_run, monkeypatch, caplog):
    with client() as c:
        unlock(c)
        save(c, "organization")
        before = answers()

        async def fail(new):
            raise psycopg.OperationalError("connection <lost>")
        monkeypatch.setattr(c.app.state.store, "save_setup_answers", fail)
        r = save(c, "sign_in", paste_client_secret=KEY)
        assert r.status_code == 503 and answers() == before
        assert "OperationalError: connection &lt;lost&gt;" in r.text
        assert "no-store" in r.headers["cache-control"]
        # A link sends a GET, which not every address of a form has.
        assert 'href="/setup">Try again' in r.text
        assert len(list(first_run.iterdir())) == 1
        assert KEY not in r.text and KEY not in caplog.text


@requires_db
def test_a_database_error_gives_a_person_a_page(first_run, monkeypatch):
    async def fail():
        raise psycopg.errors.UndefinedTable("relation with a secret")
    with client() as c:
        unlock(c)
        monkeypatch.setattr(c.app.state.store, "get_setup", fail)
        monkeypatch.setattr(c.app.state.store, "get_active", fail)
        for path in ("/setup", "/setup/people", "/setup/finish"):
            r = c.get(path)
            assert r.status_code == 500 and "<h1>" in r.text, path
            assert "SQLSTATE 42P01" in r.text and "a secret" not in r.text
            assert f'href="{path}">Try again' in r.text
        r = c.get("/internal/config/active", headers={
            "Authorization": "Bearer test-supervisor-token"})
        assert r.status_code == 500 and r.json() == {"detail": "control plane database error"}


@requires_db
def test_the_sign_in_page_says_what_belongs_to_the_provider(first_run):
    with client() as c:
        unlock(c)
        save(c, "organization")
        pages = {p: c.get(f"/setup/sign_in?preset={p}").text for p in SIGN_IN_PRESETS}
        local = {p for p, page in pages.items() if "CLAUDE_GATEWAY_ALLOW_LOOPBACK" in page}
        assert local == {"keycloak", "pocket_id", "other"}
        scope = "https://www.googleapis.com/auth/admin.directory.group.readonly"
        assert {p for p, page in pages.items() if scope in page} == {"google"}
        # Both start with an unverified address, and the gateway refuses the sign-in.
        assert {p for p, page in pages.items() if "verified" in page} == {"keycloak", "pocket_id"}
        assert all("keep a secret" in page for page in pages.values())
        assert "platform.claude.com" in c.get("/setup/providers?provider=anthropic").text
        # The setup would end with such a group, so no later page can warn.
        assert "Never enter one that everybody has" in c.get("/setup/people").text


def test_every_choice_has_a_name_on_the_page():
    assert set(setup_routes.PRESETS) == set(SIGN_IN_PRESETS)
    assert set(setup_routes.PROVIDERS) == set(PROVIDER_FIELDS)
    assert set(setup_routes.STEP_NAMES) == set(STEPS)
    choices = {(p, a) for p, spec in PROVIDER_FIELDS.items() for a in spec["auth"]}
    assert set(setup_routes.AUTH_CHOICES) == choices


# ---- publish, prove and lock ----

SUPERVISOR = {"Authorization": "Bearer test-supervisor-token"}
NO_LIMITS = {"data": []}


@pytest.fixture
def gateway(first_run, monkeypatch):
    """The gateway's admin API gives `answer`, and the console reads the real admin groups."""
    fake = types.SimpleNamespace(answer=lambda: httpx.Response(200, json=NO_LIMITS), bearers=[])

    async def handle(self, request):
        assert request.url.path == "/v1/organizations/spend_limits"
        fake.bearers.append(request.headers["authorization"])
        return fake.answer()
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    monkeypatch.setattr(auth, "admin_groups_of", real_admin_groups_of)
    return fake


def refusal(status: int, message: str = "not allowed"):
    return lambda: httpx.Response(status, json={
        "error": {"type": "authentication_error", "message": message}})


def answer_all(c: TestClient, **people) -> None:
    unlock(c)
    for step in STEPS[:-1]:
        pasted = {"sign_in": {"paste_client_secret": KEY}, "providers": {"paste_api_key": KEY},
                  "people": people}
        assert save(c, step, **pasted.get(step, {})).status_code == 303


def publish(c: TestClient) -> None:
    assert location(c.post("/setup/publish")) == "/setup/finish#gateway"


def poll(c: TestClient, what: str = "candidate"):
    return c.get(f"/internal/config/{what}", params={"pod": "p"}, headers=SUPERVISOR)


def report(c: TestClient, version: int, failure: str | None = None) -> int:
    return c.post(f"/internal/config/{version}/report", headers=SUPERVISOR,
                  json={"pod": "p", "ok": failure is None, "failure": failure}).status_code


def canary(c: TestClient, failure: str | None = None) -> int:
    """What the supervisor does with a version. Gives its ID."""
    poll(c, "active")
    version = poll(c).json()["id"]
    assert report(c, version, failure) == 200
    return version


def start_sign_in(c: TestClient) -> str:
    """Gives the page with the code."""
    async def start(self):
        url = "https://gateway.example.com/device"
        return DeviceAuthorization("device", "ABCD", url, url, 600, 5)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(GatewayClient, "start_device_authorization", start)
        r = c.post("/signin/start")
    assert r.status_code == 200
    return r.text


def sign_in(c: TestClient, *groups: str, **claims) -> str:
    """Sign in at the gateway. Gives the page that follows."""
    start_sign_in(c)
    return finish_sign_in(c, *groups, **claims)


def finish_sign_in(c: TestClient, *groups: str, issued: float = 60, **claims) -> str:
    """The gateway issues the token `issued` seconds from now."""
    async def token(self, device_code):
        return {"access_token": gateway_token({
            "sub": "person-1", "groups": list(groups), "iat": time.time() + issued, **claims})}
    with pytest.MonkeyPatch.context() as m:
        m.setattr(GatewayClient, "poll_token", token)
        r = c.post("/signin/poll", json={"device_code": "device"}).json()
    assert r["status"] == "complete"
    return r["redirect"]


def rows(columns: str, table: str) -> list[tuple]:
    with psycopg.connect(TEST_DB) as conn:
        return conn.execute(f"SELECT {columns} FROM control_plane.{table} ORDER BY id").fetchall()


def states() -> list[tuple]:
    return rows("id, state, created_by", "config_versions")


def status(c: TestClient) -> dict:
    return c.get("/setup/status").json()


def assert_open(c: TestClient) -> None:
    assert c.get("/setup/finish").status_code == 200 and answers()
    assert "setup_complete" not in [action for action, in rows("action", "audit_events")]


@requires_db
def test_the_setup_publishes_its_answers(gateway):
    with client() as c:
        answer_all(c)
        assert c.get("/setup/status").status_code == 404
        assert 'action="/setup/publish"' in c.get("/setup/finish").text
        publish(c)
        assert states() == [(1, "candidate", "setup")]
        assert rows("actor, action, version_id", "audit_events") == [("setup", "publish", 1)]
        assert rows("document", "config_versions")[0][0] == build_document(answers())
        assert KEY not in str(rows("*", "config_versions"))
        assert status(c) == {"state": "no_gateway", "version": 1, "failure": None,
                             "is_settled": True}
        poll(c, "active")
        assert status(c) == {"state": "waiting", "version": 1, "failure": None,
                             "is_settled": True}
        page = c.get("/setup/finish").text
        assert "data-setup-wait" in page and "Check again" in page
        assert 'action="/signin/start"' not in page and "data-setup-silent hidden" in page
        assert "data-setup-offline hidden" in page
        canary(c)
        assert status(c) == {"state": "active", "version": 1, "failure": None,
                             "is_settled": True}
        page = c.get("/setup/finish").text
        assert 'action="/signin/start"' in page and "data-setup-wait" not in page
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.pod_status SET seen_at = now() - interval '3 min'")
        assert status(c)["state"] == "active"
        publish(c)
        assert status(c)["state"] == "no_gateway"


@requires_db
def test_a_replica_that_tries_a_version_is_not_silent(gateway):
    """It doesn't poll during the try, and a try can take longer than the limit for silence."""
    with client() as c:
        answer_all(c)
        publish(c)
        poll(c, "active")
        assert poll(c).json()["id"] == 1
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.pod_status SET seen_at = now() - interval '3 min'")
        assert status(c)["state"] == "waiting"


@requires_db
@pytest.mark.parametrize("seconds, state", [(90, "waiting"), (150, "no_gateway")])
def test_a_gateway_counts_as_gone_two_minutes_after_its_last_poll(gateway, seconds, state):
    with client() as c:
        answer_all(c)
        publish(c)
        poll(c, "active")
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.pod_status "
                         "SET seen_at = now() - make_interval(secs => %s)", (seconds,))
        assert status(c)["state"] == state


@requires_db
def test_a_gateway_that_died_during_a_try_can_be_started_again(gateway):
    def offer() -> tuple:
        page = c.get("/setup/finish").text
        assert page.count('action="/setup/publish"') == 1
        block = page[page.index("data-setup-silent"):page.index("<noscript>")]
        return block.startswith("data-setup-silent hidden"), 'action="/setup/publish"' in block

    with client() as c:
        answer_all(c)
        publish(c)
        poll(c, "active")
        poll(c)
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.pod_status SET seen_at = now() - interval '6 min'")
            conn.execute("UPDATE control_plane.config_versions "
                         "SET state_at = now() - interval '4 min'")
            assert status(c)["state"] == "waiting" and offer() == (True, True)
            conn.execute("UPDATE control_plane.config_versions "
                         "SET state_at = now() - interval '6 min'")
        assert status(c)["state"] == "no_gateway" and offer() == (False, True)
        save(c, "people", admin_groups="other")
        assert offer() == (False, False)              # the page has one button, not two
        publish(c)
        assert canary(c) == 2


@requires_db
@pytest.mark.parametrize("seconds, shown", [(5, False), (70, True)])
def test_a_silent_gateway_gets_a_list_of_what_to_check(gateway, seconds, shown):
    with client() as c:
        answer_all(c)
        publish(c)
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.config_versions "
                         "SET state_at = now() - make_interval(secs => %s)", (seconds,))
        page = c.get("/setup/finish").text
        block = re.search(r'<div[^>]*data-setup-silent( hidden)?>(.*?)</div>', page, re.S)
        assert (block[1] is None) == shown
        assert "CONTROL_PLANE_URL" in block[2] and "CONTROL_PLANE_TOKEN" in block[2]


@requires_db
@pytest.mark.parametrize("problem, message", [
    ("no key", "OIDC_CLIENT_SECRET"), ("no answer", "People"),
    ("no folder", "can't read its folder")])
def test_an_unfinished_setup_publishes_nothing(first_run, gateway, monkeypatch, problem, message):
    with client() as c:
        answer_all(c)
        if problem == "no key":
            (first_run / answers()["secrets"]["oidc_client_secret"]).unlink()
        elif problem == "no answer":
            left = {k: v for k, v in answers().items() if k != "people"}
            with psycopg.connect(TEST_DB, autocommit=True) as conn:
                conn.execute("UPDATE control_plane.setup SET answers = %s", (json.dumps(left),))
        else:
            monkeypatch.setattr(main.settings, "secrets_dir", str(first_run / "none"))
        text = refused(c.post("/setup/publish"))
        assert message in text and "PROVIDER_MAIN_KEY" not in text
    assert states() == [] and rows("action", "audit_events") == []


@requires_db
def test_an_answer_that_no_longer_fits_is_named_with_the_reason(gateway):
    with client() as c:
        answer_all(c)
        c.post("/setup/sign_in", data={**SIGN_INS["google"][0], "paste_client_secret": KEY,
                                       "paste_service_account_json": ACCOUNT})
        why = "must be email addresses, because Google names a group by its email address"
        text = refused(c.post("/setup/publish"))
        assert f'The step People isn\'t finished: "Who may change settings" {why}.' in text
        assert why in c.get("/setup/finish").text
        assert "admins" not in text
    assert states() == []


@requires_db
@pytest.mark.parametrize("why", ["no folder", "plain HTTP"])
def test_keys_from_variables_are_left_to_the_gateway(gateway, monkeypatch, why):
    origin = LOCAL
    if why == "no folder":
        monkeypatch.setattr(main.settings, "secrets_dir", "")
    else:
        origin = "http://console.example.com"
        monkeypatch.setattr(main.settings, "public_url", origin)
    with client(origin=origin) as c:
        unlock(c)
        for step in STEPS[:-1]:
            save(c, step)
        publish(c)
        failure = "claude gateway: undefined env var in config: OIDC_CLIENT_SECRET"
        canary(c, failure)
        page = c.get("/setup/finish").text
        assert failure in page and "variable" in page


@requires_db
def test_a_second_publish_cancels_the_waiting_version(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        assert poll(c).json()["id"] == 1               # a replica tries it already
        save(c, "people", admin_groups="other")
        assert "doesn't have your last change" in c.get("/setup/finish").text
        publish(c)
        assert states() == [(1, "draft", "setup"), (2, "candidate", "setup")]
        assert rows("actor, action, version_id", "audit_events") == [
            ("setup", "publish", 1), ("supervisor:p", "canary_claim", 1), ("setup", "cancel", 1),
            ("setup", "publish", 2)]
        assert report(c, 1) == 409
        assert status(c)["version"] == 2 and canary(c) == 2
        assert "doesn't have your last change" not in c.get("/setup/finish").text


@requires_db
def test_a_publish_works_when_the_gateway_has_just_finished_the_waiting_version(
        gateway, monkeypatch):
    with client() as c:
        answer_all(c)
        publish(c)
        store = c.app.state.store
        cancel = store.cancel_candidate

        async def too_late(version_id):
            await store.claim_candidate("p")
            await store.report_candidate(version_id, "p", True, None)
            return await cancel(version_id)
        monkeypatch.setattr(store, "cancel_candidate", too_late)
        publish(c)
    assert states() == [(1, "active", "setup"), (2, "candidate", "setup")]
    assert "cancel" not in [action for action, in rows("action", "audit_events")]


@requires_db
def test_a_waiting_version_of_somebody_else_is_left_alone(gateway):
    async def other():
        s = await Store.open(TEST_DB)
        await s.create_version({"x": "private"}, "x", "sha", "oidc:other", "")
        await s.submit_candidate(1)
        await s.close()
    asyncio.run(other())
    with client() as c:
        answer_all(c)
        text = refused(c.post("/setup/publish"))
        assert "Another version" in text and "private" not in text and "oidc:other" not in text
        assert c.get("/setup/status").status_code == 404
        assert states() == [(1, "candidate", "oidc:other")]
        # One that is active isn't the setup's, so nobody can finish with it.
        canary(c)
        assert sign_in(c, "admins") == "/setup/proof"
        assert "doesn't run your answers" in refused(c.get("/setup/proof"))
        assert gateway.bearers == []
        assert_open(c)


@requires_db
def test_a_failed_version_shows_the_reason_and_can_be_corrected(gateway):
    failure = "claude gateway: expected 200 OK, got: 404 Not Found\n<script>x</script>"
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c, failure)
        assert status(c) == {"state": "failed", "version": 1, "failure": failure,
                             "is_settled": True}
        page = c.get("/setup/finish").text
        assert html.escape(failure) in page and "<script>x" not in page
        assert "sign-in provider" in page and 'action="/setup/publish"' in page
        assert 'action="/signin/start"' not in page
        assert set(answers()) == {*STEPS}
        changed = "doesn't have your last change"
        assert changed not in page
        save(c, "sign_in", issuer="https://id.example.com/right", paste_client_secret=KEY)
        assert changed in c.get("/setup/finish").text
        publish(c)
        assert canary(c) == 2 and status(c)["state"] == "active"


@requires_db
def test_a_failure_without_its_text_says_where_to_look(first_run, gateway, monkeypatch):
    with client() as c:
        answer_all(c)
        publish(c)
        monkeypatch.setattr(main.settings, "secrets_dir", str(first_run / "none"))
        canary(c, "claude gateway: something new")
        page = c.get("/setup/finish").text
        assert "The gateway&#39;s log has it" in page and "the console&#39;s log names" in page
        assert "Correct this" not in page and "What the gateway said" not in page
        assert 'action="/setup/publish"' in page


@pytest.mark.parametrize("failure, known", [
    ("claude gateway: getaddrinfo ENOTFOUND id.example.com", "address"),
    ("claude gateway: connect ECONNREFUSED 192.0.2.10:443", "address"),
    ("claude gateway: outgoing request timed out after 3500ms", "address"),
    ("claude gateway: expected 200 OK, got: 404 Not Found", "address"),
    ("claude gateway: could not connect to Postgres: Failed", "GATEWAY_POSTGRES_URL"),
    ("claude gateway: ENOENT: no such file or directory, open '/secrets/x.1'", "SECRETS_DIR"),
    # In a repair, the folder is right, and the file is lost.
    ("claude gateway: ENOENT: no such file or directory, open '/secrets/x.1'",
     'first line below that starts with "claude gateway: ENOENT"'),
    ("claude gateway: ENOENT: no such file or directory, open '/secrets/x.1'",
     "Bring back a lost"),
    ("claude gateway: expected 200 OK, got: 502 Bad Gateway", None),
    ("claude gateway: expected 200 OK, got: 503 Service Unavailable", None),
    ("claude gateway: undefined env var in config: X", "variable"),
    ("claude gateway: undefined env var in config: X\n--- restore stderr (last lines) ---\n"
     "claude gateway: could not connect to Postgres: Failed",
     'first line below that starts with "claude gateway: undefined env var"'),
    ("claude gateway: something new", None),
    ("[gateway] info: expected 200 OK, got: 404", None),
    ("did not become ready\n--- restore stderr (last lines) ---\n"
     "claude gateway: undefined env var in config: X", None),
])
def test_only_a_known_failure_gets_a_plain_sentence(failure, known):
    said = setup_routes.plain_failure(f"gateway exited with status 1\nfirst line\n{failure}")
    assert (known in said) if known else said is None


@requires_db
def test_the_proof_finishes_the_setup_for_good(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        assert "test message to a model" in c.get("/setup/finish").text
        assert sign_in(c, "admins", "other") == "/setup/proof"
        assert_finished(c.get("/setup/proof"))
        assert gateway.bearers == [f"Bearer {gateway_token_of(c)}"]
        assert auth.SESSION_KEY_UNLOCK not in session_of(c)
        with psycopg.connect(TEST_DB) as conn:
            row = conn.execute("SELECT answers, completed_by, proven_sign_in, completed_at "
                               "FROM control_plane.setup").fetchone()
        document = rows("document", "config_versions")[0][0]
        assert row[:3] == ({}, "oidc:person-1", setup_routes.sign_in_digest(document)) and row[3]
        assert rows("actor, action", "audit_events")[-1] == ("oidc:person-1", "setup_complete")
        for path in ("", "/finish", "/status", "/proof", "/publish", "/unlock", *(
                f"/{step}" for step in STEPS)):
            assert c.get(f"/setup{path}").status_code == 404, path
            assert c.post(f"/setup{path}").status_code in (404, 405), path
        assert c.get("/config").status_code == 200
    with client() as c:                                # a restart
        assert c.get("/setup").status_code == 404


def session_of(c: TestClient) -> dict:
    return json.loads(auth._b64url_decode(c.cookies["session"].split(".")[0]))


def gateway_token_of(c: TestClient) -> str:
    return session_of(c)[auth.SESSION_KEY_TOKEN]


def test_the_digest_covers_what_decides_a_sign_in_and_nothing_else():
    oidc = {"issuer": "https://id.example.com", "client_id": "é"}
    listen = {"public_url": "https://gateway.example.com", "port": 8080}
    digest = setup_routes.sign_in_digest({"gateway": {"oidc": oidc, "listen": listen}})
    assert re.fullmatch("[0-9a-f]{64}", digest)
    for same in ({"oidc": dict(reversed(oidc.items())), "listen": listen, "admin": 1},
                 {"oidc": oidc, "listen": {**listen, "port": 1, "trusted_proxies": ["x"]}}):
        assert setup_routes.sign_in_digest({"gateway": same, "site": 1}) == digest
    for other in ({"oidc": {**oidc, "scopes": []}, "listen": listen}, {"oidc": oidc},
                  {"oidc": oidc, "listen": {"public_url": "https://other.example.com"}}):
        assert setup_routes.sign_in_digest({"gateway": other}) != digest


@requires_db
def test_two_proofs_at_once_finish_it_once(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        with ThreadPoolExecutor() as pool:
            found = list(pool.map(lambda _: c.get("/setup/proof").status_code, range(3)))
        assert sorted(found) == [303, 404, 404]
        assert [a for a, in rows("action", "audit_events")].count("setup_complete") == 1


@pytest.mark.parametrize("group", ["staff", "00000000-0000-4000-8000-000000000001"])
def test_a_version_without_a_readable_admin_group_asks_for_one(monkeypatch, group):
    """The only entry can be a ${NAME} reference, which the console leaves out."""
    monkeypatch.setattr("app.auth._admin_groups", [])
    said = setup_routes._refusal(auth.SignedInAdmin("sub", None, [group], "token"))
    assert "names no admin group" in said["hint"] and "on People" in said["hint"]


A, B = (f"00000000-0000-4000-8000-00000000000{n}" for n in (1, 2))


@pytest.mark.parametrize("groups, wanted, said", [
    ([A], [B], "Join an admin group"),
    (["staff"], [B], "Join an admin group"),
    ([A], ["admins", B], "Join an admin group"),
    (["staff", "Admins"], ["admins", "owners"], "upper and lower case"),
    (["Everyone"], ["everyone"], "never one that everybody has"),
    (["staff", A], ["admins"], "Don't guess from this list"),
    ([], ["admins"], "whether you are in one"),
])
def test_the_hint_fits_the_two_lists(monkeypatch, groups, wanted, said):
    monkeypatch.setattr("app.auth._admin_groups", wanted)
    hint = setup_routes._refusal(auth.SignedInAdmin("sub", None, groups, "token"))["hint"]
    # The list can hold a group that everybody has, so no hint may send somebody there.
    assert said in hint and "Enter one of" not in hint


@requires_db
@pytest.mark.parametrize("preset, group, nested", [
    ("entra", "object ID", "a group inside it count too"),
    ("keycloak", "a role that you created", "leave out nested groups"),
])
def test_people_says_which_group_to_enter(first_run, preset, group, nested):
    with client() as c:
        unlock(c)
        save(c, "organization")
        save(c, "sign_in", **SIGN_INS[preset][0])
        page = c.get("/setup/people").text
        assert group in page and nested in page


@requires_db
@pytest.mark.parametrize("status_code", [401, 403])
@pytest.mark.parametrize("groups, wanted, hint", [
    (["staff", "<b>x</b>"], "admins", "never one that everybody has"),
    (["Admins"], "admins", "upper and lower case"),
    (["00000000-0000-4000-8000-000000000001"], "admins", "guess from this list"),
    ([], "admins", "found no groups"),
    (["admins"], "admins", "The gateway refused"),
])
def test_a_refused_person_sees_both_lists(gateway, status_code, groups, wanted, hint):
    gateway.answer = refusal(status_code, "<i>no</i>")
    with client() as c:
        answer_all(c, admin_groups=wanted)
        publish(c)
        canary(c)
        assert sign_in(c, *groups) == "/setup/proof"
        r = c.get("/setup/proof")
        assert refused(r)
        lists = re.search(r'id="your-groups">(.*?)</dl>', r.text, re.S)[1]
        for group in (*groups, wanted):
            assert html.escape(group) in lists
        assert "<b>x" not in r.text and "<i>no" not in r.text
        assert hint in r.text
        # Without groups, or in the right one, another name on People corrects nothing.
        assert ("change the group on" in r.text) == (groups not in ([], [wanted]))
        assert_open(c)
        # The corrected group works after a new publish and a new sign-in.
        gateway.answer = lambda: httpx.Response(200, json=NO_LIMITS)
        save(c, "people", admin_groups="right")
        publish(c)
        canary(c)
        sign_in(c, "right", issued=120)
        assert_finished(c.get("/setup/proof"))


@requires_db
@pytest.mark.parametrize("groups", [("new",), ("admins",), ("admins", "new")])
def test_nobody_finishes_while_a_version_waits(gateway, groups):
    """The gateway already runs the waiting version, or will soon, with other groups."""
    with client() as c:
        answer_all(c)
        publish(c)
        assert sign_in(c, *groups) == "/setup/proof"
        assert "doesn't run your answers" in refused(c.get("/setup/proof"))
        canary(c)
        save(c, "people", admin_groups="new")
        publish(c)
        poll(c)
        sign_in(c, *groups)
        r = c.get("/setup/proof")
        assert "Wait" in refused(r) and "data-setup-wait" in r.text
        assert_open(c)
        canary(c)
        sign_in(c, *groups)
        done = c.get("/setup/proof").status_code == 303
        assert done == ("new" in groups)


@requires_db
def test_a_sign_in_from_before_the_publish_proves_nothing(gateway):
    """The new version may have a client secret that lets nobody in, and a token outlives it."""
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins", issued=-60)
        r = c.get("/setup/proof")
        assert "before the gateway started with these answers" in refused(r)
        assert "clock differs from the clock of the database or of the console" in refused(r)
        assert 'action="/signin/start"' in r.text and gateway.bearers == []
        assert_open(c)


@requires_db
def test_the_proof_uses_the_groups_of_the_active_version(gateway):
    """A poll that read the row before the promotion can put the older list back."""
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        auth.set_admin_groups(["older"])
        assert_finished(c.get("/setup/proof"))


@requires_db
def test_a_token_without_its_time_is_left_to_the_gateway(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins", iat=None)
        assert_finished(c.get("/setup/proof"))
        assert len(gateway.bearers) == 1


@requires_db
@pytest.mark.parametrize("person", ["admin", "old sign-in", "signed out"])
@pytest.mark.parametrize("change", ["saved", "failed", "failed and taken back"])
def test_nobody_finishes_with_a_change_that_the_gateway_does_not_have(gateway, change, person):
    """The end of the setup drops the answers, so the change would be lost."""
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        if person != "signed out":
            sign_in(c, "admins", issued=60 if person == "admin" else -60)
        save(c, "people", admin_groups="new")
        if change != "saved":
            publish(c)
            canary(c, "claude gateway: something new")
        if change == "failed and taken back":
            save(c, "people")
        before, r = answers(), c.get("/setup/proof")
        text = refused(r)
        assert "doesn't have your last change" in text and "Start the gateway again" in text
        assert "at the end of this page" not in text
        assert 'action="/setup/publish"' in r.text and 'action="/signin/start"' not in r.text
        assert gateway.bearers == [] and answers() == before
        assert_open(c)
        publish(c)
        canary(c)
        sign_in(c, "admins", "new", issued=120)
        assert_finished(c.get("/setup/proof"))


@requires_db
def test_the_proof_names_a_folder_for_keys_that_can_not_be_read(first_run, gateway, monkeypatch):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        monkeypatch.setattr(main.settings, "secrets_dir", str(first_run / "none"))
        r = c.get("/setup/proof")
        assert "can't read its folder" in refused(r) and "your last change" not in r.text
        assert "runs with your answers" not in r.text          # nobody can tell
        assert_open(c)
        monkeypatch.setattr(main.settings, "secrets_dir", str(first_run))
        assert_finished(c.get("/setup/proof"))


@requires_db
@pytest.mark.parametrize("method, path, data", [
    ("GET", "/setup/proof", None), ("GET", "/setup", None), ("POST", "/setup/publish", None),
    ("POST", "/setup/people", PEOPLE),
    ("POST", "/setup/sign_in", {**SIGN_IN, "paste_client_secret": KEY})])
def test_the_setup_ends_when_the_database_stored_its_end_and_lost_the_answer(
        first_run, gateway, monkeypatch, method, path, data):
    """Whatever a person did on the finished row would end up in a console without an admin."""
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        store, files = c.app.state.store, set(first_run.iterdir())
        complete = store.complete_setup

        async def lose(*args):
            await complete(*args)
            raise psycopg.OperationalError("connection lost")
        monkeypatch.setattr(store, "complete_setup", lose)
        r = c.get("/setup/proof")
        assert r.status_code == 503 and 'href="/setup/proof">Try again' in r.text
        monkeypatch.setattr(store, "complete_setup", complete)
        assert_finished(c.request(method, path, data=data))
        assert auth.SESSION_KEY_UNLOCK not in session_of(c)
        assert c.get("/setup").status_code == 404
        assert c.get("/config").status_code == 200         # the person who has proven it is in
    assert answers() == {} and states() == [(1, "active", "setup")]
    assert set(first_run.iterdir()) == files
    assert [a for a, in rows("action", "audit_events")].count("setup_complete") == 1


@requires_db
@pytest.mark.parametrize("answer", ["refused", "error", "busy"])
def test_a_gateway_that_does_not_answer_refuses_nobody(gateway, answer):
    def fail():
        raise httpx.ConnectError("connection refused")
    gateway.answer = {"refused": fail, "error": refusal(502, "bad <gateway>"),
                      "busy": refusal(429)}[answer]
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        r = c.get("/setup/proof")
        assert "didn't refuse you" in refused(r) and 'id="your-groups"' not in r.text
        assert 'href="/setup/proof"' in r.text and "<gateway>" not in r.text
        assert_open(c)
        gateway.answer = lambda: httpx.Response(200, json=NO_LIMITS)
        assert_finished(c.get("/setup/proof"))


@requires_db
def test_only_somebody_with_the_code_can_finish(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        with TestClient(main.app, base_url=LOCAL, follow_redirects=False) as other:
            assert sign_in(other, "admins") == "/spend/dashboard"
            assert location(other.get("/spend/dashboard")) == "/setup"
            for path in ("/setup/proof", "/setup/status", "/setup/finish"):
                assert location(other.get(path)) == "/setup"
            assert location(other.post("/setup/publish", headers={"Origin": LOCAL})) == "/setup"


@requires_db
def test_the_proof_needs_a_sign_in_that_has_not_ended(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        assert "sign in" in refused(c.get("/setup/proof")).lower()
        sign_in(c, "admins", exp=time.time() - 1)
        assert "sign in" in refused(c.get("/setup/proof")).lower()
        assert gateway.bearers == []
        assert_open(c)


@requires_db
@pytest.mark.parametrize("path", ["publish", "proof"])
def test_what_waited_for_the_end_of_the_setup_does_nothing(gateway, path):
    with client() as c, ThreadPoolExecutor() as pool:
        answer_all(c)
        state = c.app.state
        c.portal.call(state.setup_lock.acquire)
        waiting = pool.submit(c.request, "POST" if path == "publish" else "GET", f"/setup/{path}")
        time.sleep(0.3)
        assert not waiting.done()
        state.setup_state = "closed"
        c.portal.call(state.setup_lock.release)
        assert waiting.result().status_code == 404
    assert states() == []


@requires_db
def test_a_database_error_of_the_publish_leads_back_to_it(gateway, monkeypatch):
    async def fail(*args):
        raise psycopg.OperationalError("connection lost")
    with client() as c:
        answer_all(c)
        monkeypatch.setattr(c.app.state.store, "create_version", fail)
        r = c.post("/setup/publish")
        assert r.status_code == 503 and 'href="/setup/finish">Try again' in r.text


@requires_db
def test_a_database_error_of_the_way_back_leads_back_to_the_list(finished, monkeypatch):
    async def fail(*args):
        raise psycopg.OperationalError("connection lost")
    with client() as c:
        publish_as_person(c, with_mistakes(newest(), ADDRESS))
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        monkeypatch.setattr(c.app.state.store, "create_version", fail)
        r = go_back(c, 1)
        assert r.status_code == 503 and 'href="/setup/finish">Try again' in r.text


def _session(c: TestClient) -> dict:
    return json.loads(base64.b64decode(c.cookies["session"].split(".")[0]))


@requires_db
def test_the_setup_goes_on_with_a_sign_in_of_the_same_version(first_run, monkeypatch):
    from app import main
    given = []

    async def start(self):
        given.append(f"CODE-{len(given) + 1}")
        url = "https://gateway.example.com/device"
        return main.DeviceAuthorization(given[-1].lower(), given[-1], url, url, 600, 5)
    monkeypatch.setattr(GatewayClient, "start_device_authorization", start)
    with client() as c:
        unlock(c)
        assert "CODE-1" in c.post("/signin/start").text
        page = c.post("/signin/start").text
        assert "CODE-1" in page and "setTimeout(poll, 0)" in page
        monkeypatch.setattr(main, "_run", lambda version: "another version")
        assert "CODE-2" in c.post("/signin/start").text      # the first one would prove nothing


@requires_db
def test_the_sign_in_pages_help_during_the_setup(first_run, monkeypatch):
    async def start(self):
        return types.SimpleNamespace(
            device_code="device", user_code="ABCD", expires_in=600, interval=5,
            verification_uri="https://gateway.example.com/device",
            verification_uri_complete="https://gateway.example.com/device?user_code=ABCD")

    async def busy(self):
        raise GatewayError(429, "slow_down", "too many", None)
    with client() as c:
        monkeypatch.setattr(GatewayClient, "start_device_authorization", start)
        assert "client secret" not in c.post("/signin/start").text
        assert "pending_sign_in" in _session(c)
        unlock(c)
        assert list(_session(c)) == ["setup_unlocked"]       # both may not fit beside a token
        page = c.post("/signin/start").text
        assert "client secret" in page and "Who may use Claude" in page
        assert 'href="/setup/finish"' in page and "10 codes" in page
        assert "“Sign in to finish” again" in html.unescape(page)
        assert "marks your email address as unverified" in page
        monkeypatch.setattr(GatewayClient, "start_device_authorization", busy)
        page = c.post("/signin/start", data={"new_code": "1"}).text
        assert "too many sign-ins" in page and 'href="/setup/finish"' in page
        assert 'http-equiv="refresh"' not in page


# ---- a finished setup that is opened again ----

DAY = "2026-12-24"
REPAIR_PAGES = ("sign_in", "people", "finish")


@pytest.fixture
def finished(first_run, gateway):
    """A console whose first setup has ended with version 1. Gives the folder for keys."""
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        assert_finished(c.get("/setup/proof"))
    gateway.bearers.clear()
    return first_run


def reopen(monkeypatch, value: str = DAY) -> None:
    monkeypatch.setattr(main.settings, "setup_reopen", value)


def setup_row(columns: str) -> tuple:
    with psycopg.connect(TEST_DB) as conn:
        return conn.execute(f"SELECT {columns} FROM control_plane.setup").fetchone()


def newest() -> dict:
    return rows("document", "config_versions")[-1][0]


def change_active(path: str, value) -> None:
    """What `psql` does: a change of the active version that no page made."""
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.config_versions SET document = "
                     "jsonb_set(document::jsonb, %s, %s)::json WHERE state = 'active'",
                     (path, json.dumps(value)))


@requires_db
def test_a_new_value_opens_the_finished_setup_for_a_repair(finished, monkeypatch, caplog):
    before = newest()
    reopen(monkeypatch, f" {DAY} ")
    with client() as c:
        assert "SETUP_REOPEN" in caplog.text and "isn't set up yet" not in caplog.text
        assert CODE not in caplog.text and "SETUP_TOKEN" in caplog.text
        # Everybody else keeps working.
        c.cookies.set("session", session_cookie({"sub": "u", "groups": ["admins"]}),
                      domain="localhost.local")
        assert c.get("/config").status_code == 200
        assert location(c.get("/")) == "/spend/dashboard"
        assert "Repair" in c.get("/setup").text
        unlock(c)
        assert location(c.get("/setup")) == "/setup/finish"
        for step in set(STEPS) - {"sign_in", "people"}:
            assert c.get(f"/setup/{step}").status_code == 404
            assert save(c, step).status_code == 404
        pages = {p: c.get(f"/setup/{p}") for p in REPAIR_PAGES}
        for name, page in pages.items():
            assert page.status_code == 200, name
            for step in set(STEPS) - {"sign_in", "people"}:
                assert f"/setup/{step}" not in page.text, (name, step)
            assert "Every other setting stays" in page.text, name
            assert "for good" not in page.text and "first setup" not in page.text.lower()
        assert 'value="example-client"' in pages["sign_in"].text
        assert "https://gateway.example.com/oauth/callback" in pages["sign_in"].text
        assert "admins</textarea>" in pages["people"].text
        assert "example-client" in pages["finish"].text and "admins" in pages["finish"].text

        assert answers() == {}
        r = save(c, "sign_in", issuer="https://id.example.com", client_id="right-client")
        assert location(r) == "/setup/people"
        assert set(answers()) == {"sign_in", "people"}
        assert location(save(c, "people", admin_groups="right")) == "/setup/finish"
        assert "doesn't have your last change" in c.get("/setup/finish").text
        publish(c)
        assert rows("id, state, created_by, note", "config_versions")[-1] == (
            2, "candidate", "setup", "setup reopened")
        new = newest()
        assert new["gateway"]["oidc"] == {**before["gateway"]["oidc"],
                                          "client_id": "right-client"}
        assert new["gateway"]["admin"] == {"admin_groups": ["right"]}
        assert {k: json.dumps(v) for k, v in new.items() if k != "gateway"} == {
            k: json.dumps(v) for k, v in before.items() if k != "gateway"}
        assert "data-setup-wait" in c.get("/setup/finish").text
        canary(c)
        assert sign_in(c, "right") == "/setup/proof"
        assert location(c.get("/setup/proof")) == "/spend/dashboard"
        assert setup_row("answers, reopened_with, proven_sign_in, completed_by") == (
            {}, DAY, setup_routes.sign_in_digest(new), "oidc:person-1")
        assert c.get("/setup").status_code == 404
    caplog.clear()
    with client() as c:                                # the same value again
        assert c.get("/setup").status_code == 404 and "SETUP_REOPEN" not in caplog.text
    reopen(monkeypatch, "2026-12-25")
    with client() as c:
        assert c.get("/setup").status_code == 200


@requires_db
def test_a_restart_before_the_proof_opens_the_repair_again_with_its_answers(
        finished, monkeypatch, caplog):
    reopen(monkeypatch)
    for start in range(2):
        with client() as c:
            unlock(c)
            if not start:
                save(c, "people", admin_groups="right")
            assert "right</textarea>" in c.get("/setup/people").text
    assert caplog.text.count("SETUP_REOPEN") == 2
    # An abandoned repair must not come back later, over newer settings.
    reopen(monkeypatch, "")
    with client() as c:
        assert c.get("/setup").status_code == 404
    assert answers() == {}


@requires_db
def test_a_repair_without_a_set_code_logs_a_new_one(finished, monkeypatch, caplog):
    monkeypatch.setattr(main.settings, "setup_token", "")
    reopen(monkeypatch)
    with client() as c:
        code = re.search(r"setup code: (\S+)", caplog.text)[1]
        assert location(unlock(c, code)) == "/setup"
        assert "isn't set up yet" not in caplog.text


@requires_db
def test_without_an_active_version_there_is_nothing_to_repair(first_run, monkeypatch, caplog):
    set_completed("now()")
    reopen(monkeypatch)
    with client() as c:
        assert c.get("/setup").status_code == 404
    assert "SETUP_REOPEN" in caplog.text and "no version is active" in caplog.text


@requires_db
def test_the_first_run_uses_the_value_up(first_run, gateway, monkeypatch):
    reopen(monkeypatch)
    with client() as c:
        assert location(c.get("/config")) == "/setup"
        answer_all(c)
        publish(c)
        canary(c)
        sign_in(c, "admins")
        assert_finished(c.get("/setup/proof"))
    with client() as c:
        assert c.get("/setup").status_code == 404
    assert setup_row("reopened_with") == (DAY,)


@requires_db
def test_a_way_in_that_was_repaired_at_the_provider_needs_only_a_new_sign_in(
        finished, gateway, monkeypatch):
    """Also when a person made the active version."""
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.config_versions SET created_by = 'oidc:x', "
                     "published_at = now() - interval '1 hour'")
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/finish").text
        assert 'action="/signin/start"' in page and 'action="/setup/publish"' not in page
        sign_in(c, "admins", issued=-60)               # after the publish, before the repair
        r = c.get("/setup/proof")
        assert "before" in refused(r) and "opened again" in refused(r) and gateway.bearers == []
        assert setup_row("reopened_with") == (None,)
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"
    assert setup_row("reopened_with") == (DAY,) and states() == [(1, "active", "oidc:x")]


@requires_db
def test_a_failed_version_of_a_person_does_not_hold_a_repair_up(finished, monkeypatch):
    async def fails():
        s = await Store.open(TEST_DB)
        v = await s.get_active()
        await s.create_version(v["document"], v["rendered"], "sha", "oidc:other", "")
        await s.submit_candidate(2)
        await s.claim_candidate("p")
        await s.report_candidate(2, "p", False, "claude gateway: of a person")
        await s.record_pod("p", v["rendered_sha"], v["id"])       # it went back
        await s.close()
    asyncio.run(fails())
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/finish").text
        assert "of a person" not in page and 'action="/signin/start"' in page
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"


@requires_db
def test_the_sign_in_of_a_repair_does_not_promise_the_old_session(finished, monkeypatch):
    """It replaces the session, also the one of an admin."""
    reopen(monkeypatch)
    with client() as c:
        c.cookies.set("session", session_cookie({"sub": "u", "groups": ["admins"]}),
                      domain="localhost.local")
        assert "You stay signed in" in start_sign_in(c)
        unlock(c)
        page = start_sign_in(c)
        assert "Back to the setup" in page and "You stay signed in" not in page


@requires_db
def test_a_sign_in_from_before_the_repaired_version_proves_nothing(finished, gateway, monkeypatch):
    reopen(monkeypatch)
    with client() as c:
        c.app.state.setup_opened_at -= 3600
        unlock(c)
        save(c, "people", admin_groups="right")
        publish(c)
        canary(c)
        sign_in(c, "right", issued=-60)
        assert "before" in refused(c.get("/setup/proof")) and gateway.bearers == []
        sign_in(c, "right")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"


def replica_q(c: TestClient, version: int) -> None:
    """A second replica says that it runs this version."""
    sha = dict(rows("id, rendered_sha", "config_versions"))[version]
    c.get("/internal/config/active", params={"pod": "q", "current_sha": sha}, headers=SUPERVISOR)


@requires_db
@pytest.mark.parametrize("behind", ["all along", "at the start", "at the end", "at the proof"])
def test_a_repair_needs_a_sign_in_that_every_replica_would_have_taken(
        finished, gateway, monkeypatch, behind):
    """The sign-in may have gone through the replica that still has the old settings."""
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        replica_q(c, 1)
        save(c, "sign_in", client_id="wrong-client")
        publish(c)
        assert canary(c) == 2
        page = c.get("/setup/finish").text
        assert "confirm yet that every replica runs this version" in page
        assert 'action="/signin/start"' not in page and 'href="/setup/finish">Check' in page
        assert 'data-setup-wait="active"' in page and status(c)["is_settled"] is False
        assert "data-setup-offline" in page      # without it, the script stops asking
        if behind in ("at the end", "at the proof"):
            replica_q(c, 2)
        start_sign_in(c)
        replica_q(c, 2 if behind in ("at the start", "at the proof") else 1)
        finish_sign_in(c, "admins")
        if behind != "all along":
            replica_q(c, 1 if behind == "at the proof" else 2)
        said = refused(c.get("/setup/proof"))
        assert ("confirm yet that every replica runs this version" in said) == (
            behind in ("all along", "at the proof"))
        assert ("You signed in before" in said) == (behind in ("at the start", "at the end"))
        assert gateway.bearers == [] and setup_row("reopened_with") == (None,)
        replica_q(c, 2)
        assert status(c)["is_settled"] is True
        page = c.get("/setup/finish").text
        assert 'action="/signin/start"' in page and "data-setup-wait" not in page
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"


@requires_db
def test_the_first_setup_does_not_wait_for_every_replica(gateway):
    with client() as c:
        answer_all(c)
        publish(c)
        canary(c)
        c.get("/internal/config/active", params={"pod": "q"}, headers=SUPERVISOR)
        assert 'action="/signin/start"' in c.get("/setup/finish").text
        sign_in(c, "admins")
        assert_finished(c.get("/setup/proof"))


@requires_db
def test_a_mistake_in_a_setting_that_no_page_shows_can_be_repaired(finished, monkeypatch):
    before = newest()
    change_active("{gateway,oidc,allowed_email_domains}", ["private.example"])
    change_active("{gateway,oidc,email_claim}", "private-claim")
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/sign_in").text
        box = re.search(r'<input type="checkbox"[^>]*name="leave_out"[^>]*>', page)[0]
        assert "checked" not in box and "more people can sign in" in page
        assert "allowed_email_domains, email_claim" in page
        assert "private.example" not in page and "private-claim" not in page
        assert "Other settings that stay" in c.get("/setup/finish").text
        assert location(save(c, "sign_in", leave_out="on")) == "/setup/people"
        assert answers()["sign_in"]["leave_out"] is True
        assert " checked" in re.search(r'<input[^>]*name="leave_out"[^>]*>',
                                       c.get("/setup/sign_in").text)[0]
        page = c.get("/setup/finish").text
        assert "Other settings that stay" not in page
        assert "allowed_email_domains, email_claim" in page and "more people can sign in" in page
        assert "another provider" not in page and "private" not in page
        publish(c)
        canary(c)
        assert newest() == before
        assert 'name="leave_out"' not in c.get("/setup/sign_in").text
        assert "allowed_email_domains" not in c.get("/setup/finish").text
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"


@requires_db
def test_an_admin_group_that_locks_everybody_out_can_be_repaired(finished, monkeypatch):
    change_active("{gateway,admin,admin_groups}", ["${ADMINS}"])
    before = newest()
    reopen(monkeypatch)
    with client() as c:
        assert sign_in(c, "admins") == "/not-authorized"
        unlock(c)
        assert location(c.get("/setup")) == "/setup/people"
        assert "${ADMINS}</textarea>" in c.get("/setup/people").text
        assert "must not hold" in refused(c.post("/setup/publish"))
        save(c, "people")
        publish(c)
        canary(c)
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"
        assert c.get("/config").status_code == 200
    before["gateway"]["admin"]["admin_groups"] = ["admins"]
    assert newest() == before


@requires_db
def test_a_repair_starts_from_the_version_that_is_active_when_it_publishes(finished, monkeypatch):
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        save(c, "people", admin_groups="right")
        change_active("{gateway,session,ttl_hours}", 3)   # an admin publishes meanwhile
        publish(c)
    assert newest()["gateway"]["session"]["ttl_hours"] == 3
    assert newest()["gateway"]["admin"] == {"admin_groups": ["right"]}


@requires_db
def test_a_repair_waits_for_the_version_of_a_person(finished, gateway, monkeypatch):
    reopen(monkeypatch)

    async def other():
        s = await Store.open(TEST_DB)
        v = await s.get_active()
        await s.create_version(v["document"], v["rendered"], "sha", "oidc:other", "")
        await s.submit_candidate(2)
        await s.close()
    asyncio.run(other())
    with client() as c:
        unlock(c)
        sign_in(c, "admins")
        assert "Wait" in refused(c.get("/setup/proof")) and gateway.bearers == []
        save(c, "people", admin_groups="right")
        assert "Another version waits" in refused(c.post("/setup/publish"))


@requires_db
def test_a_refused_repair_can_not_be_finished_with_the_old_version(
        finished, gateway, monkeypatch):
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        save(c, "people", admin_groups="right")
        publish(c)
        canary(c, "claude gateway: something new")
        assert "something new" in c.get("/setup/finish").text
        save(c, "people")                              # as in the active version
        sign_in(c, "admins")
        assert "doesn't have your last change" in refused(c.get("/setup/proof"))
        assert gateway.bearers == [] and setup_row("reopened_with") == (None,)


@requires_db
def test_a_pasted_client_secret_replaces_a_certificate_and_the_page_says_so(
        finished, monkeypatch):
    change_active("{gateway,oidc,client_assertion}", {
        "private_key_pem": "${KEY_PEM}", "certificate_pem": "${CERT_PEM}"})
    change_active("{gateway,oidc,token_endpoint_auth_method}", "private_key_jwt")
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.config_versions SET document = "
                     "(document::jsonb #- '{gateway,oidc,client_secret}')::json")
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        assert "replaces the certificate" not in c.get("/setup/finish").text
        assert "paste here replaces the certificate" in c.get("/setup/sign_in").text
        assert location(save(c, "sign_in", paste_client_secret=KEY)) == "/setup/people"
        page = c.get("/setup/finish").text
        assert "replaces the certificate" in page and "another provider" not in page
        assert "If you need one of them" not in page     # one alone would be refused
        assert "client_assertion, token_endpoint_auth_method" in page
        publish(c)
        assert canary(c) == 2
        oidc = newest()["gateway"]["oidc"]
        assert "client_secret" in oidc and "client_assertion" not in oidc
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"


@requires_db
def test_a_new_server_needs_its_own_key_and_the_page_says_what_goes(
        finished, gateway, monkeypatch):
    old = newest()["gateway"]["oidc"]["client_secret"]
    change_active("{gateway,oidc,groups_jsonpath}", "$.x")
    change_active("{gateway,oidc,allowed_email_domains}", ["example.com"])
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/finish").text
        assert "groups_jsonpath" in page and "don't fit" not in html.unescape(page)
        assert "keep the one that the gateway uses" in c.get("/setup/sign_in").text
        assert "All saved" not in page and "OIDC_CLIENT_SECRET" not in page
        save(c, "sign_in", issuer="https://new.example.com")
        page = html.unescape(c.get("/setup/finish").text)
        assert re.search(r"don't fit.*groups_jsonpath", page)
        assert "OIDC_CLIENT_SECRET" in page and 'href="/setup/sign_in"' in page
        assert "keep the one that the gateway uses" not in c.get("/setup/sign_in").text
        assert location(c.get("/setup")) == "/setup/sign_in"
        assert "OIDC_CLIENT_SECRET" in refused(c.post("/setup/publish"))
        save(c, "sign_in", issuer="https://new.example.com", paste_client_secret=KEY)
        assert "All saved" not in c.get("/setup/finish").text
        publish(c)
        new = newest()["gateway"]["oidc"]
        assert new["client_secret"] != old and new["client_secret"].startswith("${file:")
        assert "groups_jsonpath" not in new and new["allowed_email_domains"] == ["example.com"]


@requires_db
def test_a_repair_without_a_folder_names_the_variable(finished, gateway, monkeypatch):
    monkeypatch.setattr(main.settings, "secrets_dir", "")
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/sign_in").text
        assert "OIDC_CLIENT_SECRET" in page and "/setup/secrets" not in page
        save(c, "sign_in", issuer="https://new.example.com")
        assert "OIDC_CLIENT_SECRET" in c.get("/setup/finish").text
        publish(c)
        assert newest()["gateway"]["oidc"]["client_secret"] == "${OIDC_CLIENT_SECRET}"


@requires_db
@pytest.mark.parametrize("method, path, data", [
    ("GET", "/setup/proof", None), ("GET", "/setup", None), ("POST", "/setup/publish", None),
    ("POST", "/setup/people", PEOPLE)])
def test_a_repair_ends_when_the_database_stored_its_end_and_lost_the_answer(
        finished, monkeypatch, method, path, data):
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        store = c.app.state.store
        complete = store.complete_setup

        async def lose(*args):
            await complete(*args)
            raise psycopg.OperationalError("connection lost")
        monkeypatch.setattr(store, "complete_setup", lose)
        sign_in(c, "admins")
        assert c.get("/setup/proof").status_code == 503
        assert location(c.request(method, path, data=data)) == "/spend/dashboard"
        assert c.get("/setup").status_code == 404
    assert answers() == {} and states() == [(1, "active", "setup")]


@requires_db
@pytest.mark.parametrize("group, status_code", [("other", 200), ("admins", 403)])
def test_a_person_whom_the_gateway_refuses_does_not_end_a_repair(
        finished, gateway, monkeypatch, group, status_code):
    if status_code != 200:
        gateway.answer = refusal(status_code)
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        sign_in(c, group)
        r = c.get("/setup/proof")
        assert refused(r) and 'id="your-groups"' in r.text
        assert c.get("/setup/people").status_code == 200
    assert setup_row("reopened_with") == (None,)


# ---- a repair that goes back to an earlier version ----

ADDRESS = ("listen", {"public_url": "https://typo.example.com"})
NETWORK = ("access_control", {"allow_cidrs": ["203.0.113.0/24"]})


def with_mistakes(document: dict, *mistakes) -> dict:
    gateway = dict(document["gateway"])
    for section, change in mistakes:
        gateway[section] = {**gateway.get(section, {}), **change}
    return {**document, "gateway": gateway}


def publish_as_person(c: TestClient, document: dict, note: str = "", runs: bool = True) -> int:
    """A version of a person, which the gateway then runs. Gives its ID."""
    rendered = render_checked(document)

    async def put() -> int:
        store = c.app.state.store
        v = await store.create_version(document, rendered, sha256_of(rendered), "oidc:other", note)
        await store.submit_candidate(v["id"])
        return v["id"]
    version = c.portal.call(put)
    if runs:
        assert canary(c) == version
    return version


def go_back(c: TestClient, version) -> httpx.Response:
    return c.post("/setup/back", data={"version": str(version)})


def offered(c: TestClient) -> list[int]:
    return [int(n) for n in re.findall(r'name="version" value="(\d+)"',
                                       c.get("/setup/finish").text)]


@requires_db
@pytest.mark.parametrize("mistakes", [(ADDRESS,), (NETWORK,), (ADDRESS, NETWORK)])
def test_a_repair_goes_back_to_an_earlier_version(finished, monkeypatch, mistakes):
    good = newest()
    with client() as c:
        assert publish_as_person(c, with_mistakes(good, *mistakes)) == 2
    with psycopg.connect(TEST_DB, autocommit=True) as conn:     # as an older release wrote it
        conn.execute("UPDATE control_plane.config_versions SET rendered = rendered || "
                     "'# older\n' WHERE id = 1")
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        save(c, "people", admin_groups="typed-before")
        assert offered(c) == [1]
        assert location(go_back(c, 1)) == "/setup/finish#gateway"
        assert answers() == {}                         # or the next start would publish them
        page = c.get("/setup/finish").text
        assert "Waiting for the gateway to try version 3 (setup reopened: copy of v1)" in page
        assert "your last change" not in page and 'action="/setup/publish"' not in page
        assert "Wait" in refused(c.get("/setup/proof"))
        assert canary(c) == 3 and newest() == good
        page = c.get("/setup/finish").text
        assert "Sign in to finish" in page
        assert "with these settings, as version 3." in page
        assert setup_row("reopened_with") == (None,)
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"
        assert c.get("/setup").status_code == 404
    copies = rows("rendered, rendered_sha", "config_versions")
    assert copies[2] == copies[0]
    assert states()[2] == (3, "active", "setup")
    assert rows("note", "config_versions")[2] == ("setup reopened: copy of v1",)
    assert ("setup", "rollback", 3, {"from_version": 1}) in rows(
        "actor, action, version_id, detail", "audit_events")


@requires_db
def test_the_last_version_with_a_proven_sign_in_comes_first(finished, monkeypatch):
    good = newest()
    with client() as c:
        for _ in range(2):
            publish_as_person(c, with_mistakes(good, ADDRESS), "<b>of a person</b>")
        publish_as_person(c, with_mistakes(good, ADDRESS, NETWORK))
        for _ in range(setup_routes.EARLIER_SHOWN):
            publish_as_person(c, with_mistakes(good, ADDRESS))
    last = 4 + setup_routes.EARLIER_SHOWN
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        assert offered(c) == [1, *range(last - 1, last - 1 - setup_routes.EARLIER_SHOWN, -1)]
        page = c.get("/setup/finish").text
        assert page.count("sign-in settings that worked") == 1
        assert "<b>of a person" not in page and "of a person" not in page    # versions 2 and 3
        assert "can't go back" in refused(go_back(c, 2))    # it ran, but the page doesn't offer it


@requires_db
def test_only_a_repair_offers_earlier_versions_and_only_those(finished, monkeypatch):
    good = newest()
    with client() as c:
        assert go_back(c, 1).status_code == 404
    reopen(monkeypatch)
    with client() as c:
        assert location(go_back(c, 1)) == "/setup"          # without the code
        unlock(c)
        assert 'id="earlier"' not in c.get("/setup/finish").text
        publish_as_person(c, good)
        for version in (2, 9, "x", "", "1" * 40, "٣"):
            assert "can't go back" in refused(go_back(c, version)), version
        assert c.post("/setup/back", data={"version": "1"},
                      headers={"Origin": "https://other.example.com"}).status_code == 403
        assert len(states()) == 2


@requires_db
def test_the_first_setup_offers_no_earlier_version(gateway):
    with client() as c:
        answer_all(c)
        for _ in range(2):
            publish(c)
            canary(c)
        assert 'id="earlier"' not in c.get("/setup/finish").text
        assert go_back(c, 1).status_code == 422 and len(states()) == 2


@requires_db
def test_a_version_that_can_not_run_says_why_and_is_refused(finished, monkeypatch):
    good = newest()
    with client() as c:
        publish_as_person(c, with_mistakes(good, ADDRESS))
        publish_as_person(c, with_mistakes(good, NETWORK))
    with psycopg.connect(TEST_DB, autocommit=True) as conn:     # from before a rule existed
        conn.execute("UPDATE control_plane.config_versions SET rendered = rendered || "
                     "'\nx: ${CONTROL_PLANE_TOKEN}\n' WHERE id = 2")
    for file in SecretFiles(finished).list():
        if file.name == "oidc_client_secret":
            SecretFiles(finished).delete(file.file)
    publish_error = "The key file is gone for oidc_client_secret"
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        save(c, "people", admin_groups="typed-before")
        assert offered(c) == []
        page = html.unescape(c.get("/setup/finish").text)
        assert publish_error in page and "CONTROL_PLANE_TOKEN" in page
        assert publish_error in refused(go_back(c, 1))
        assert "CONTROL_PLANE_TOKEN" in refused(go_back(c, 2))
        assert len(states()) == 3 and answers()["people"]["admin_groups"] == ["typed-before"]


@requires_db
def test_the_question_names_the_keys_that_go_back(finished, monkeypatch):
    good = newest()
    old = good["gateway"]["oidc"]["client_secret"]
    new = SecretFiles(finished).write("oidc_client_secret", KEY).ref
    assert old != new
    with client() as c:
        publish_as_person(c, with_mistakes(good, ("oidc", {"client_secret": new})))
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        page = c.get("/setup/finish").text
        question = re.search(r'action="/setup/back"[^>]*data-confirm="([^"]*)"', page)[1]
        assert question.startswith("Go back to version 1? Everything") and KEY not in page
        assert "These keys go back" in question and "oidc_client_secret" in question
        assert "changes on these pages are dropped" in question


@requires_db
def test_going_back_waits_for_a_version_of_a_person_but_replaces_its_own(finished, monkeypatch):
    good = newest()
    with client() as c:
        publish_as_person(c, with_mistakes(good, ADDRESS))
        publish_as_person(c, good, runs=False)
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        save(c, "people", admin_groups="typed-before")
        assert "Another version waits" in refused(go_back(c, 1))
        assert len(states()) == 3 and answers()["people"]["admin_groups"] == ["typed-before"]
        canary(c, "claude gateway: of a person")
        go_back(c, 1)
        assert location(go_back(c, 1)) == "/setup/finish#gateway"
        assert [state for _, state, _ in states()][3:] == ["draft", "candidate"]


@requires_db
def test_a_failed_way_back_leaves_the_others(finished, monkeypatch):
    good = newest()
    with client() as c:
        publish_as_person(c, with_mistakes(good, ADDRESS))
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        go_back(c, 1)
        canary(c, "claude gateway: something new")
        page = c.get("/setup/finish").text
        assert "something new" in page and "Go back to another version" in page
        assert "Check again" in page               # the sign-in comes when the replica is back
        assert offered(c) == [1]


@requires_db
def test_the_way_back_ends_with_a_config_that_the_pages_can_not_show(finished, monkeypatch):
    """It asks for no `openid`, and no answer may do that."""
    odd = with_mistakes(newest(), ("oidc", {"scopes": ["email"]}))
    with client() as c:
        publish_as_person(c, odd)
        publish_as_person(c, with_mistakes(odd, ADDRESS))
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        go_back(c, 2)
        canary(c)
        page = c.get("/setup/finish").text
        assert "Sign in to finish" in page and "Correct this before" in page
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"


@requires_db
def test_after_a_failed_way_back_the_active_version_can_still_end_the_repair(
        finished, monkeypatch):
    """Such as when the mistake was at the provider. The pages can't publish this version again."""
    odd = with_mistakes(newest(), ("oidc", {"scopes": ["email"]}))
    with client() as c:
        publish_as_person(c, odd)
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        go_back(c, 1)
        canary(c, "claude gateway: something new")
        page = c.get("/setup/finish").text
        assert 'action="/setup/publish"' not in page          # it would start version 2 again
        assert 'action="/signin/start"' not in page            # the replica may still try the copy
        assert 'data-setup-wait="failed"' in page and "data-setup-offline" in page
        sign_in(c, "admins")
        assert "confirm yet that every replica" in refused(c.get("/setup/proof"))
        sha = rows("rendered_sha", "config_versions")[1][0]
        c.get("/internal/config/active", headers=SUPERVISOR,
              params={"pod": "p", "current_sha": sha, "current_id": 2})
        page = c.get("/setup/finish").text
        assert "still runs the active version" in page and 'action="/signin/start"' in page
        sign_in(c, "admins")
        assert location(c.get("/setup/proof")) == "/spend/dashboard"
    assert [state for _, state, _ in states()] == ["superseded", "active", "failed"]


@requires_db
def test_a_step_can_not_be_saved_while_the_gateway_tries_the_copy(finished, monkeypatch):
    """The pages still have the sign-in of the version that the repair leaves."""
    good = newest()
    with client() as c:
        publish_as_person(c, with_mistakes(good, ("oidc", {"client_id": "wrong"})))
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        go_back(c, 1)
        assert "has tried version 3" in refused(save(c, "people", admin_groups="more"))
        assert "has tried version 3" in refused(c.post("/setup/publish"))      # of an old page
        assert answers() == {}
        canary(c)
        save(c, "people", admin_groups="more")
        publish(c)
    assert newest()["gateway"]["oidc"] == good["gateway"]["oidc"]
    assert newest()["gateway"]["admin"] == {"admin_groups": ["more"]}


@pytest.fixture
def mistaken(finished, monkeypatch):
    """A repair whose active version 2 has a wrong address, and version 1 before it."""
    with client() as c:
        publish_as_person(c, with_mistakes(newest(), ADDRESS))
    reopen(monkeypatch)
    return finished


@requires_db
def test_the_list_shows_what_ran_the_last_one_first(finished, monkeypatch):
    good = newest()
    with client() as c:
        for _ in range(3):
            publish_as_person(c, with_mistakes(good, ADDRESS), "<i>of a person")
        draft = publish_as_person(c, good, runs=False)
        c.portal.call(c.app.state.store.cancel_candidate, draft)
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.config_versions SET published_at = CASE id "
                     "WHEN 1 THEN NULL WHEN 2 THEN timestamptz '2026-01-03 12:00Z' "
                     "ELSE timestamptz '2026-01-02 12:00Z' END WHERE id < 4")
        conn.execute("UPDATE control_plane.setup SET proven_sign_in = NULL")
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        assert offered(c) == [2, 3, 1]
        page = c.get("/setup/finish").text
        assert "Started 2026-01-03" in page and "No start date" in page
        assert page.count("&lt;i&gt;of a person") == 2      # version 4 is the active one
        assert "These keys go back" not in page             # each has the keys of the active one


@requires_db
def test_the_copy_of_a_persons_version_belongs_to_the_setup(finished, monkeypatch):
    good = newest()
    with client() as c:
        publish_as_person(c, good)
        publish_as_person(c, with_mistakes(good, ADDRESS))
    reopen(monkeypatch)
    with client() as c:
        unlock(c)
        go_back(c, 2)
        assert "Waiting for the gateway to try version 4" in c.get("/setup/finish").text
        assert states()[3] == (4, "candidate", "setup")


@requires_db
def test_going_back_is_over_when_the_repair_has_ended(mistaken):
    with client() as c:
        unlock(c)
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.setup SET reopened_with = %s", (DAY,))
        assert location(go_back(c, 1)) == "/spend/dashboard" and len(states()) == 2


@requires_db
def test_a_refused_change_of_a_repair_can_be_started_again(mistaken):
    with client() as c:
        unlock(c)
        save(c, "people", admin_groups="right")
        publish(c)
        canary(c, "claude gateway: something new")
        page = c.get("/setup/finish").text
        assert 'action="/setup/publish"' in page and "Correct this, then start it again" in page


@requires_db
def test_without_the_folder_for_keys_nobody_goes_back(mistaken, monkeypatch):
    monkeypatch.setattr(main.settings, "secrets_dir", str(mistaken / "none"))
    with client() as c:
        unlock(c)
        page = html.unescape(c.get("/setup/finish").text)
        assert "You can't go back to it: The console can't read its folder" in page
        assert "nothing changed" not in page
        assert "can't read its folder" in refused(go_back(c, 1)) and len(states()) == 2


@requires_db
def test_a_lost_race_of_the_way_back_says_so(mistaken, monkeypatch):
    async def lost(*args):
        raise StoreError("another version became the candidate first")
    with client() as c:
        unlock(c)
        monkeypatch.setattr(c.app.state.store, "submit_candidate", lost)
        assert "became the candidate first" in refused(go_back(c, 1))


def test_a_form_of_the_last_page_opened_without_its_form_says_so(first_run):
    with client() as c:
        for form in ("publish", "back"):
            assert location(c.get(f"/setup/{form}")) == "/setup"      # locked
        unlock(c)
        for form in ("publish", "back"):
            r = c.get(f"/setup/{form}")
            assert r.status_code == 422 and "Nothing was saved." in r.text, form
