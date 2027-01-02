"""The served-vs-active check. Every test fakes the gateway
with httpx.MockTransport -- never a live call. There is NO pytest-asyncio in this project
(the dev dependency-group is pytest alone), so async
calls are driven with asyncio.run, exactly as tests/test_internal_api.py does."""

import asyncio

import httpx
import pytest

from app.gateway_client import GatewayClient, GatewayError
from tests.conftest import FIXTURE_GROUPS, requires_db
from tests.test_mcp import MCP
from tests.test_mcp_routes import seed_active
from tests.test_policy_routes import signed_in


def _call(handler, method: str):
    c = GatewayClient(base_url="https://gw.test", bearer_token="t")
    c._transport = httpx.MockTransport(handler)   # see the implementation note below
    return asyncio.run(getattr(c, method)())


def test_get_managed_settings_returns_the_body():
    def handler(request):
        assert request.url.path == "/managed/settings"
        assert request.headers["authorization"] == "Bearer t"
        return httpx.Response(200, json={"policies": [{"match": {}}]})
    body = _call(handler, "get_managed_settings")
    assert body["policies"][0]["match"] == {}


def test_get_user_bootstrap_returns_the_body():
    def handler(request):
        assert request.url.path == "/user/bootstrap"
        return httpx.Response(200, json={"managedMcpServers": [{"name": "learn"}]})
    body = _call(handler, "get_user_bootstrap")
    assert [s["name"] for s in body["managedMcpServers"]] == ["learn"]


def test_a_404_surfaces_the_gateways_own_message():
    # /user/bootstrap 404s when the caller's policy carries no desktop key. That is an
    # ANSWER, not an outage -- but the message must be the gateway's, never ours.
    def handler(request):
        return httpx.Response(404, json={"error": {"type": "not_found",
                                                   "message": "no desktop policy"}})
    with pytest.raises(GatewayError) as e:
        _call(handler, "get_user_bootstrap")
    assert e.value.status_code == 404
    assert e.value.message == "no desktop policy"


class _FakeClient:
    """Stands in for GatewayClient inside routes.py. Set the class attributes per
    test; the route constructs it with a bearer kwarg, so __init__ swallows kwargs."""
    settings_body: dict = {}
    bootstrap_body: dict = {}
    settings_error: Exception | None = None
    bootstrap_error: Exception | None = None

    def __init__(self, *a, **kw):
        pass

    async def get_managed_settings(self):
        if type(self).settings_error:
            raise type(self).settings_error
        return type(self).settings_body

    async def get_user_bootstrap(self):
        if type(self).bootstrap_error:
            raise type(self).bootstrap_error
        return type(self).bootstrap_body


@pytest.fixture
def fake_gateway(monkeypatch):
    import app.control_plane.routes as sr
    _FakeClient.settings_body = {}
    _FakeClient.bootstrap_body = {}
    _FakeClient.settings_error = None
    _FakeClient.bootstrap_error = None
    monkeypatch.setattr(sr, "GatewayClient", _FakeClient)
    return _FakeClient


@requires_db
def test_served_page_diffs_against_the_active_version(truncate_db, fake_gateway):
    seed_active(MCP)
    fake_gateway.settings_body = {"policies": [{"match": {}}]}
    fake_gateway.bootstrap_body = {"managedMcpServers": [{"name": "learn"}]}
    with signed_in() as c:
        r = c.get("/config/served")
    assert r.status_code == 200
    assert "learn" in r.text


@requires_db
def test_gateway_error_renders_the_message(truncate_db, fake_gateway):
    seed_active(MCP)
    fake_gateway.bootstrap_error = GatewayError(403, "permission_error",
                                                "not entitled", "req-1")
    with signed_in() as c:
        r = c.get("/config/served")
    assert r.status_code == 200
    assert "not entitled" in r.text          # the gateway's own words, never a generic string


def test_page_is_admin_gated():
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        r = c.get("/config/served", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/signin"


@requires_db
def test_managed_settings_error_surfaces_its_own_message(truncate_db, fake_gateway):
    """The two catches are SEPARATE code paths; only the bootstrap one had a test, so a
    typo in this one (str(e) instead of e.message, or a swallowed exception) was invisible."""
    seed_active(MCP)
    fake_gateway.settings_error = GatewayError(403, "permission_error", "settings denied", "r")
    fake_gateway.bootstrap_body = {"managedMcpServers": [{"name": "learn"}]}
    with signed_in() as c:
        r = c.get("/config/served")
    assert r.status_code == 200
    assert "settings denied" in r.text


@requires_db
def test_one_surface_failing_leaves_the_other_rendered(truncate_db, fake_gateway):
    """Partial-failure isolation: a dead surface must not blank the live one."""
    seed_active(MCP)
    fake_gateway.settings_error = GatewayError(500, "api_error", "settings boom", "r")
    fake_gateway.bootstrap_body = {"managedMcpServers": [{"name": "learn"}]}
    with signed_in() as c:
        body = c.get("/config/served").text
    assert "settings boom" in body          # the failed surface reports
    assert "Not available." in body         # ...and shows empty
    assert "learn" in body                  # the healthy surface still renders


@requires_db
def test_bootstrap_404_is_an_answer_not_an_error_banner(truncate_db, fake_gateway):
    """A 404 means the caller's matched policy has no `desktop` key. Rendering it in a red
    banner beside real 403s/5xx trains an admin to ignore the banner -- which is how a
    genuine outage gets missed. It must render as an informational note instead."""
    seed_active(MCP)
    fake_gateway.bootstrap_error = GatewayError(404, "not_found", "no desktop policy", "r")
    with signed_in() as c:
        body = c.get("/config/served").text
    assert "not an outage" in body
    assert 'banner--error">/user/bootstrap' not in body


@requires_db
def test_an_unreachable_gateway_still_shows_the_active_version(truncate_db, monkeypatch):
    """The active-version block needs no gateway at all."""
    async def refuse(self, request):
        raise httpx.ConnectError("connection refused")
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", refuse)
    seed_active(MCP)
    with signed_in() as c:
        r = c.get("/config/served")
    assert r.status_code == 200 and "learn" in r.text
    for path in ("/managed/settings", "/user/bootstrap"):
        assert f"{path}: The console couldn&#39;t reach the gateway" in r.text


def test_served_key_sources_names_the_page_that_set_each_key():
    """The /config/served legend. Precedence mirrors apply_lane (a lane desktop `set` beats
    the fleet projection); a refused fleet key is NOT attributed (the gateway never serves
    it); the old attribution spelling is canonicalized like project_desktop does."""
    from app.control_plane.model import served_key_sources
    doc = {
        "gateway": {"models": [{"id": "claude-sonnet-5"}]},
        "policy": {"base": {"requiredMinimumVersion": "2.1.261"},
                   "security": {"permissions": {"deny": []}}, "mcp": {}, "otel": {},
                   "gateway_env": {"X": "y"}, "api_key_helper": {"linux": "h"},
                   "claude_md": "# org",
                   "lanes": {"gateway": {"cli": {"set": {"autoUpdatesChannel": "latest",
                                                         "companyAnnouncements": ["a"]}},
                                         "desktop": {"set": {"chatTabEnabled": True}}}}},
        "mcp": {"catalog": {}, "grants": [{"group": "g", "servers": []}]},
        "fleet": {"policy": {"banner": "b", "chatTabEnabled": False,
                             "otlpEndpoint": "u", "enduserAttribution": True}},
    }
    s = served_key_sources(doc)
    assert s["desktop"]["banner"].startswith("Fleet lane")
    assert s["desktop"]["endUserAttribution"].startswith("Fleet lane")
    assert s["desktop"]["chatTabEnabled"].startswith("Managed policy - Lanes (raw)")
    assert "otlpEndpoint" not in s["desktop"]          # refused on this lane: gateway-injected
    assert s["desktop"]["inferenceModels"].startswith("Model catalog")
    assert s["cli"]["permissions"] == "Managed policy - 20-security (raw)"
    assert s["cli"]["env"] == "Managed policy - 10-gateway env (raw)"
    # The form Gateway lane has the announcements, and no field for the channel.
    assert s["cli"]["autoUpdatesChannel"] == "Managed policy - Lanes (raw), cli set"
    assert s["cli"]["companyAnnouncements"] == "Managed policy - Gateway lane"
    assert served_key_sources({"gateway": {}}) == {"cli": {}, "desktop": {}}
    # a served key the active version does not carry: a page key is DRIFT, a binary-derived
    # key is the gateway's own
    from app.control_plane.model import SOURCE_DRIFT, SOURCE_GATEWAY, served_key_default
    assert served_key_default("desktop", "autoModeEnabled") == SOURCE_DRIFT
    assert served_key_default("desktop", "chatTabEnabled") == SOURCE_DRIFT
    assert served_key_default("desktop", "expiresAt") == SOURCE_GATEWAY
    assert served_key_default("cli", "permissions") == SOURCE_DRIFT


def served_doc(gateway=None, security=None, lane_cli=None) -> dict:
    return {"gateway": gateway or {}, "fleet": {"policy": {}},
            "policy": {"base": {}, "security": security or {}, "mcp": {}, "otel": {},
                       "lanes": {"gateway": {"cli": lane_cli or {}, "desktop": {}}}}}


SANDBOX = {"sandbox": {"enabled": True, "network": {"allowedDomains": ["github.com"]}}}
PUSHED = {"telemetry": {"forward_to": [{"url": "https://otel.example.com"}]},
          "listen": {"public_url": "https://gateway.example.com"}}


@pytest.mark.parametrize("surface, key, doc, source", [
    ("cli", "modelPricing", served_doc({"pricing": {"multiplier": 1.2}}), "the gateway itself"),
    ("cli", "env", served_doc(PUSHED), "the gateway itself"),
    ("cli", "env", served_doc(lane_cli={"set_env": {"X": "y"}}),
     "Managed policy - Lanes (raw), cli set_env"),
    ("cli", "env", served_doc(lane_cli={"set_env": {"OTEL_RESOURCE_ATTRIBUTES": "a=b"}}),
     "Managed policy - Gateway lane"),
    # The render always writes `env`, and the gateway serves it empty.
    ("cli", "env", served_doc({"telemetry": PUSHED["telemetry"]}), "Managed policy (no variables"),
    ("cli", "env", served_doc({"listen": PUSHED["listen"]}), "Managed policy (no variables"),
    ("desktop", "disabledBuiltinTools",
     served_doc(security={"permissions": {"deny": ["Read(**/.env)", "WebFetch"]}}),
     "Managed policy - permissions.deny"),
    ("desktop", "coworkEgressAllowedHosts", served_doc(security=SANDBOX),
     "Managed policy - 20-security (raw)"),
    ("desktop", "coworkEgressAllowedHosts",
     {**served_doc(security=SANDBOX), "fleet": {"policy": {"coworkEgressAllowedHosts": ["*"]}}},
     "Fleet lane"),
])
def test_a_key_the_gateway_derives_from_the_active_version_is_not_drift(
        surface, key, doc, source):
    from app.control_plane.model import served_key_sources
    assert served_key_sources(doc)[surface].get(key, "drift").startswith(source)


@pytest.mark.parametrize("surface, key, doc", [
    ("cli", "modelPricing", served_doc()),
    # The gateway turns only a built-in tool's bare name into a disabled tool.
    ("desktop", "disabledBuiltinTools",
     served_doc(security={"permissions": {"deny": ["Read(**/.env)", "Bash(*)", "mcp__x"]}})),
    # Without a fleet section, or without `desktop` in an import, no Desktop settings are served.
    ("desktop", "disabledBuiltinTools",
     {**served_doc(security={"permissions": {"deny": ["WebFetch"]}}), "fleet": None}),
    ("desktop", "disabledBuiltinTools", {"gateway": {"managed": {"policies": [
        {"match": {}, "cli": {"permissions": {"deny": ["WebFetch"]}}}]}}}),
    ("desktop", "coworkEgressAllowedHosts", served_doc(security={"sandbox": {"enabled": True}})),
    ("desktop", "coworkEgressAllowedHosts", {**served_doc(security=SANDBOX), "fleet": None}),
])
def test_a_derived_key_without_its_source_is_still_drift(surface, key, doc):
    from app.control_plane.model import served_key_sources
    assert key not in served_key_sources(doc)[surface]


def test_two_pages_that_both_disable_tools_are_both_named():
    # The gateway serves the union, so a tool can stay off after a change on one page.
    from app.control_plane.model import served_key_sources
    doc = served_doc(security={"permissions": {"deny": ["WebFetch"]}})
    doc["fleet"] = {"policy": {"disabledBuiltinTools": ["WebSearch"]}}
    source = served_key_sources(doc)["desktop"]["disabledBuiltinTools"]
    assert "Fleet lane" in source and "permissions.deny" in source


@pytest.mark.parametrize("doc", [
    served_doc(PUSHED, lane_cli={"set_env": {"X": "y"}}),
    {"gateway": {**PUSHED, "managed": {"policies": [{"match": {}, "cli": {"env": {"X": "y"}}}]}}},
])
def test_env_names_both_sources_because_the_gateway_merges_them(doc):
    from app.control_plane.model import SOURCE_GATEWAY, served_key_sources
    source = served_key_sources(doc)["cli"]["env"]
    assert source.endswith(f" + {SOURCE_GATEWAY}") and not source.startswith(SOURCE_GATEWAY)


def test_env_names_every_page_that_sets_a_variable():
    from app.control_plane.model import served_key_sources
    doc = served_doc(PUSHED, lane_cli={"set_env": {"A": "1"}})
    doc["policy"].update(otel={"env": {"B": "2"}}, gateway_env={"C": "3"})
    source = served_key_sources(doc)["cli"]["env"]
    for part in ("40-otel", "10-gateway env", "set_env", "the gateway itself"):
        assert part in source


def test_an_import_with_a_group_policy_first_is_labelled_whole():
    from app.control_plane.model import served_key_sources
    s = served_key_sources({"gateway": {"managed": {"policies": [
        {"match": {"groups": ["g"]}, "desktop": {"managedMcpServers": []}},
        {"match": {}, "cli": {"permissions": {}}}]}}})
    assert s == {"cli": {"permissions": "Gateway config (managed)"},
                 "desktop": {"managedMcpServers": "Gateway config (managed)"}}


def test_an_authored_model_pricing_replaces_the_rates_of_the_gateway():
    from app.control_plane.model import served_key_sources
    doc = {"gateway": {"pricing": {"multiplier": 1.2}, "managed": {"policies": [
        {"match": {}, "cli": {"modelPricing": {}}}]}}}
    assert served_key_sources(doc)["cli"]["modelPricing"] == "Gateway config (managed)"


@pytest.mark.parametrize("doc", [{}, {"gateway": None}, {"gateway": []}, {"gateway": "x"}])
def test_a_document_without_a_usable_gateway_section_gives_no_labels(doc):
    from app.control_plane.model import served_key_sources
    assert served_key_sources(doc) == {"cli": {}, "desktop": {}}


@pytest.mark.parametrize("block", ["cli", "code", "settings"])
def test_an_imported_managed_block_is_named_when_there_is_no_policy_section(block):
    from app.control_plane.model import served_key_sources
    s = served_key_sources({"gateway": {
        "pricing": {"multiplier": 1.2}, "models": [{"id": "claude-sonnet-5"}],
        "managed": {"policies": [{"match": {}, "desktop": {"banner": {}},
                                  block: {"permissions": {"deny": ["WebFetch"]},
                                          "sandbox": {"network": {"allowedDomains": ["a"]}}}}
                                 ]}}})
    assert s["cli"]["permissions"] == s["desktop"]["banner"] == "Gateway config (managed)"
    assert s["cli"]["modelPricing"].startswith("the gateway itself")
    assert s["desktop"]["inferenceModels"].startswith("Model catalog")
    assert s["desktop"]["disabledBuiltinTools"] == "Gateway config (managed)"
    assert s["desktop"]["coworkEgressAllowedHosts"] == "Gateway config (managed)"


@pytest.mark.parametrize("settings", [
    {"permissions": {"deny": 5}}, {"permissions": {"deny": [1, None]}}, {"permissions": "x"},
    {"sandbox": True}, {"sandbox": {"network": "x"}},
])
def test_a_malformed_imported_block_is_labelled_not_raised(settings):
    from app.control_plane.model import served_key_sources
    doc = {"gateway": {"managed": {"policies": [{"match": {}, "cli": settings}]}}}
    assert served_key_sources(doc) == {
        "cli": dict.fromkeys(settings, "Gateway config (managed)"), "desktop": {}}


@pytest.mark.parametrize("policies", [
    5, "x", {"a": 1}, [None], [3], ["x"], [{"cli": 5}], [{"cli": "ab"}], [{"cli": [["a"]]}],
    [{"desktop": 5}], [{"desktop": "ab"}]])
def test_malformed_imported_policies_give_no_labels(policies):
    from app.control_plane.model import served_key_sources
    assert served_key_sources({"gateway": {"managed": {"policies": policies}}}) == {
        "cli": {}, "desktop": {}}


@requires_db
def test_served_page_legend_attributes_each_served_key(truncate_db, fake_gateway):
    from app.control_plane.model import SOURCE_GATEWAY
    mine = FIXTURE_GROUPS[1]
    seed_active({**MCP, "grants": [{"group": mine, "servers": ["learn"]}]})
    fake_gateway.settings_body = {"checksum": "c", "uuid": "u",
                                  "settings": {"permissions": {"deny": []}}}
    fake_gateway.bootstrap_body = {"managedMcpServers": [{"name": "learn"}], "expiresAt": 1}
    with signed_in() as c:
        body = c.get("/config/served").text
    assert "MCP catalog + Who gets what (your row)" in body
    assert SOURCE_GATEWAY in body                       # expiresAt: no page sets it by name
    assert "Managed policy - 20-security (raw)" in body
    assert "<td class=\"mono\">checksum</td>" not in body   # the envelope is not a policy key


def test_get_managed_settings_surfaces_a_non_200():
    def handler(request):
        return httpx.Response(403, json={"error": {"type": "permission_error",
                                                   "message": "nope"}})
    with pytest.raises(GatewayError) as e:
        _call(handler, "get_managed_settings")
    assert e.value.status_code == 403 and e.value.message == "nope"


def test_a_base_setting_names_the_form_that_has_it():
    from app.control_plane.model import served_key_sources
    from app.control_plane.policy.keys import KNOWN_KEYS
    from app.control_plane.policy.sections import SECTIONS
    doc = served_doc()
    doc["policy"]["base"] = dict.fromkeys(KNOWN_KEYS["base"], "x")
    labels = served_key_sources(doc)["cli"]
    typed = {"requiredMinimumVersion", "minimumVersion", "autoUpdatesChannel",
             "companyAnnouncements"}
    for key in KNOWN_KEYS["base"]:
        section = SECTIONS["base" if key in typed else "base_raw"]
        assert labels[key] == f"Managed policy - {section.title}", key
