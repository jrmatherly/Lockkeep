"""The one check that keeps the forms of other sites out. The setup and Keys have a stricter one
of their own, with tests beside theirs."""
import html

import pytest
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import main
from app.auth import from_another_site
from tests.conftest import requires_db
from tests.test_routes import MINIMAL, _store_run, signed_in

CONSOLE = "https://console.example.com"
SIBLING = "https://other.example.com"
FROM_SIBLING = {"Origin": SIBLING, "Sec-Fetch-Site": "same-site"}
SAFE = {"GET", "HEAD", "OPTIONS"}
REFUSED = "This form didn't come from the console's own address"


def form_routes() -> list[tuple[str, str]]:
    return sorted((method, route.path) for route in iter_route_contexts(main.app.routes)
                  for method in (getattr(route, "methods", None) or set()) - SAFE)


OWN_ROUTES = [(m, p) for m, p in form_routes() if not p.startswith("/internal/")]


def address(path: str) -> str:
    return path.replace("{", "").replace("}", "")


@pytest.mark.parametrize("headers, host, public_url, refused", [
    # A browser that says where the form came from. A wrong PUBLIC_URL doesn't matter then.
    ({"Sec-Fetch-Site": "same-origin", "Origin": CONSOLE}, "console:8080", SIBLING, False),
    ({"Sec-Fetch-Site": "none"}, "console.example.com", CONSOLE, False),
    ({"Sec-Fetch-Site": "same-site", "Origin": SIBLING}, "console.example.com", CONSOLE, True),
    ({"Sec-Fetch-Site": "cross-site", "Origin": SIBLING}, "console.example.com", CONSOLE, True),
    ({"Sec-Fetch-Site": "same-site", "Origin": "http://localhost:3000"}, "localhost:8090",
     "http://localhost:8090", True),
    ({"Sec-Fetch-Site": "cross-site"}, "console.example.com", CONSOLE, True),
    ({"Sec-Fetch-Site": "cross-site", "Origin": CONSOLE}, "console.example.com", CONSOLE, True),
    ({"Sec-Fetch-Site": "something-new", "Origin": CONSOLE}, "console.example.com", CONSOLE, True),
    # An old browser, or one that opened the console over plain HTTP by its name.
    ({"Origin": "http://console.example.com:8090"}, "console.example.com:8090", CONSOLE, False),
    ({"Origin": CONSOLE}, "console.example.com", SIBLING, False),
    ({"Origin": CONSOLE}, "console.example.com:443", SIBLING, False),
    ({"Origin": CONSOLE}, "console:8080", CONSOLE, False),
    ({"Origin": SIBLING}, "console.example.com", CONSOLE, True),
    ({"Origin": f"{CONSOLE}:8443"}, "console.example.com", CONSOLE, True),
    ({"Origin": "http://localhost:3000"}, "localhost:8090", "http://localhost:8090", True),
    ({"Origin": "http://localhost:8090"}, "localhost:8090", CONSOLE, False),
    # A program on the admin's own computer, at the port of a console that is elsewhere.
    ({"Origin": "http://localhost:8090"}, "console.example.com:8090", CONSOLE, True),
    ({"Origin": "null"}, "console.example.com", CONSOLE, True),
    ({"Origin": ""}, "", "", True),
    ({"Origin": "https://x:y"}, "x:y", CONSOLE, True),
    # A program and no browser.
    ({}, "console.example.com", CONSOLE, False),
])
def test_where_a_form_came_from(monkeypatch, headers, host, public_url, refused):
    monkeypatch.setattr(main.settings, "public_url", public_url)
    raw = [(k.lower().encode(), v.encode()) for k, v in {"Host": host, **headers}.items()]
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert from_another_site(
            Request({"type": "http", "method": method, "path": "/", "headers": raw})) is refused
    for method in SAFE:
        assert not from_another_site(
            Request({"type": "http", "method": method, "path": "/", "headers": raw}))


def test_the_list_has_the_routes_of_every_router():
    assert {p for _, p in OWN_ROUTES} >= {
        "/signin/start", "/signin/poll", "/spend/limits/create", "/models/test", "/config/import",
        "/config/versions/{version_id}/publish", "/config/secrets/delete", "/setup/{step}"}
    assert {p for _, p in form_routes()} - {p for _, p in OWN_ROUTES} == {
        "/internal/config/{version_id}/report"}


@pytest.mark.parametrize("method, path", OWN_ROUTES)
def test_no_route_takes_a_form_of_another_site(method, path):
    with TestClient(main.app, follow_redirects=False) as c:
        r = c.request(method, address(path), headers=FROM_SIBLING)
        assert r.status_code == 403 and REFUSED in html.unescape(r.text)
        is_page = r.headers["content-type"].startswith("text/html")
        assert is_page == (path != "/signin/poll")


@pytest.mark.parametrize("method, path", OWN_ROUTES)
def test_every_route_takes_a_form_of_its_own_page(monkeypatch, method, path):
    monkeypatch.setattr(main.settings, "public_url", "https://wrong.example.com")
    with TestClient(main.app, follow_redirects=False) as c:
        r = c.request(method, address(path), json={},
                      headers={"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"})
        assert r.status_code != 403


def test_the_supervisor_has_its_token_and_not_this_check():
    with TestClient(main.app) as c:
        r = c.post("/internal/config/1/report", json={"pod": "p", "ok": True},
                   headers=FROM_SIBLING)
        assert r.status_code == 401


@pytest.mark.parametrize("path, status", [
    ("//internal/config/import", 403), ("/internal", 403), ("/internalconfig", 403),
    ("/Internal/config/1/report", 403), ("/config/import/internal/", 403),
    ("/config%2Fimport", 403),
    # The router sees the same text, so this leads to no form.
    ("/internal/%2E%2E/config/import", 404), ("/internal/..%2Fconfig/import", 404)])
def test_an_odd_path_is_no_way_around(path, status):
    with TestClient(main.app, follow_redirects=False) as c:
        r = c.post(f"http://testserver{path}", headers=FROM_SIBLING)
        assert r.status_code == status


def test_the_refusal_is_a_page_that_says_what_to_do():
    with TestClient(main.app) as c:
        r = c.post("/spend/limits/create", headers=FROM_SIBLING)
    page = html.unescape(r.text)
    assert r.status_code == 403 and "<h1>" in page and "cloudscape.css" in page
    assert "PUBLIC_URL" in page and '<a class="btn btn--primary" href="/">' in page
    assert "set-cookie" not in r.headers


def test_the_waiting_sign_in_page_gets_a_reason_that_it_can_show():
    """Its script reads JSON. With a page, it would try again for ever."""
    with TestClient(main.app) as c:
        r = c.post("/signin/poll", json={"device_code": "x"}, headers=FROM_SIBLING)
    assert r.status_code == 403
    assert r.json()["status"] == "error" and REFUSED in r.json()["message"]


@requires_db
def test_a_sibling_host_changes_nothing_and_a_wrong_public_url_stops_nobody(
        truncate_db, monkeypatch):
    monkeypatch.setattr(main.settings, "public_url", "https://wrong.example.com")
    config = {"yaml": MINIMAL.read_text(), "note": ""}
    own = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    with signed_in() as c:
        assert c.post("/config/import", data=config, headers=FROM_SIBLING).status_code == 403
        assert _store_run(lambda s: s.list_versions()) == []
        assert c.post("/config/import", data=config, headers=own).status_code == 200
        c.post("/config/versions/1/publish", headers=FROM_SIBLING)
        assert [v["state"] for v in _store_run(lambda s: s.list_versions())] == ["draft"]
        c.post("/config/versions/1/publish", headers=own)
    assert [v["state"] for v in _store_run(lambda s: s.list_versions())] == ["candidate"]
