"""A stored version may hold any shape, for example after a restore or a change by hand. Every
config page still opens, and every save answers with a reason instead of an error page."""
from urllib.parse import unquote

import pytest
from psycopg.types.json import Json

from tests.conftest import requires_db
from app.control_plane.policy.sections import FIELDS
from app.control_plane.routes import AUDIENCE_FORMS, router
from tests.test_fleet import MCP_TEXT, POLICY_TEXT
from tests.test_fleet_routes import INFERENCE_FORM, _import, _publish, entry_form
from tests.test_policy_routes import seed_active_with_policy, signed_in
from tests.test_routes import _store_run
from tests.test_site import MINIMAL, ORG

NO_GATEWAY = "has no gateway part"
BAD_FLEET = "the fleet section is damaged"
FORM = {**entry_form(name="a", label="b"), **INFERENCE_FORM, **ORG, "key": "disableAutoUpdates",
        "value": "true", "model_id": "m", "group": "g", "names": "a", "catalog": "{}",
        "grants": "[]", "models_json": "[]", "mcp_json": MCP_TEXT, "policy_json": POLICY_TEXT,
        "yaml": MINIMAL.read_text(), "json": "{}"}
FORM |= {field: "" for fields in FIELDS.values() for field in fields} | {"settings_under": "cli"}
FORM |= dict.fromkeys(FIELDS["protection"], "off") | {"tier": "Company"}
FORM |= {"row": "g", "note": "", "servers": "", "direction": "up"}
PLACES = {"{section}": ("security", *FIELDS), "{action}": AUDIENCE_FORMS}
SAVES = sorted(r.path.replace(place, name) for r in router.routes
               if "POST" in r.methods and "{version_id}" not in r.path
               for place in [next((p for p in PLACES if p in r.path), "")]
               for name in PLACES.get(place, ("",)))
PAGES = sorted(r.path for r in router.routes if "GET" in r.methods and "{" not in r.path)


def _damage(change) -> int:
    """The active version, with a policy, a fleet and a site section, after `change`."""
    seed_active_with_policy()
    with signed_in() as c:
        _publish(c, _import(c))
    active = _store_run(lambda s: s.get_active())
    document = {**active["document"], "site": {"organization": ORG}}
    change(document)

    async def store(s):
        async with s._pool.connection() as conn:
            await conn.execute("UPDATE control_plane.config_versions SET document = %s "
                               "WHERE id = %s", (Json(document), active["id"]))
    _store_run(store)
    return active["id"]


def _without(*sections):
    return lambda d: [d.pop(s, None) for s in sections]


def _part(name, **parts):
    return lambda d: d[name].update(parts)


def _fleet(**parts):
    return _part("fleet", **parts)


BYO = {"catalog": {"a": {"label": "b", "url": "https://mcp.example.com", "oauth": True}},
       "grants": {"g": ["a"]}}
DAMAGE = {
    "no-gateway": _without("gateway"),
    "no-gateway-or-fleet": _without("gateway", "fleet"),
    "only-site": _without("gateway", "policy", "mcp", "fleet"),
    "gateway-null": lambda d: d.update(gateway=None),
    "gateway-null-without-policy": lambda d: [_without("policy", "mcp")(d),
                                              d.update(gateway=None)],
    "gateway-number-without-policy": lambda d: [_without("policy", "mcp")(d),
                                                d.update(gateway=5)],
    "models-number": lambda d: [d["gateway"].update(models=5),
                                d["fleet"]["policy"].update(autoModeClassifierModel="m")],
    "models-of-nulls": lambda d: [d["gateway"].update(models=[None]),
                                  d["fleet"]["policy"].update(autoModeClassifierModel="m")],
    "sign-in-groups-number": lambda d: d["gateway"].update(oidc={"allowed_groups": 5}),
    "mcp-nulls": lambda d: d.update(mcp={"catalog": None, "grants": None}),
    "mcp-catalog-list": lambda d: d.update(mcp={"catalog": [None], "grants": []}),
    **{f"mcp-row-{i}": lambda d, row=row: d.update(mcp={"catalog": {}, "grants": [row]})
       for i, row in enumerate((
           {"group": "g", "servers": [], "settings": 3},
           {"group": "g", "servers": [], "settings": {"claude": 3, "desktop": None}},
           {"group": "g", "settings": {"claude": {"permissions": {"ask": 3}, "sandbox": 3}}}))},
    "mcp-everyone-number": lambda d: d.update(mcp={"catalog": {}, "grants": [], "everyone": 3}),
    "mcp-everyone-of-objects": lambda d: d.update(
        mcp={"catalog": {}, "grants": [], "everyone": [{}]}),
    "mcp-without-parts": lambda d: d.update(mcp={"x": None}),
    "policy-text": lambda d: d.update(policy="x"),
    "policy-parts-missing": lambda d: d.update(policy={"base": {}}),
    **{f"policy-{key}-null": _part("policy", **{key: None})
       for key in ("base", "gateway_env", "security", "mcp", "lanes")},
    "fleet-of-nulls": lambda d: d.update(fleet={"policy": None}),
    "fleet-of-nulls-without-policy": lambda d: [_without("policy", "mcp")(d),
                                                d.update(fleet={"policy": None})],
    "fleet-policy-null": _fleet(policy=None),
    "fleet-mcp-null": _fleet(mcp=None),
    "fleet-catalog-null": _fleet(mcp={"catalog": None, "grants": None}),
    "fleet-entry-null": _fleet(mcp={"catalog": {"a": None}, "grants": {"g": ["a"]}}),
    "fleet-grant-null": _fleet(mcp={"catalog": {}, "grants": {"g": None}}),
    "fleet-grant-of-objects": _fleet(mcp={"catalog": {}, "grants": {"g": [{}]}}),
    "fleet-inference-null": _fleet(inference=None),
    "fleet-sign-in-nulls": _fleet(mcp=BYO, inference={
        "oidc_issuer": None, "oidc_client_id": "x", "oidc_scopes": None}),
    **{f"fleet-{key}-number": _fleet(mcp=BYO, inference={"oidc_client_id": "x", key: 5})
       for key in ("oidc_issuer", "oidc_scopes")},
}


@requires_db
@pytest.mark.parametrize("change", DAMAGE.values(), ids=DAMAGE)
def test_every_page_opens_and_every_save_gives_a_reason(truncate_db, change):
    vid = _damage(change)
    with signed_in() as c:
        for path in [*PAGES, "/config/fleet?groups=g", "/config/audiences?groups=g&row=1",
                     *(f"/config/versions/{vid}{p}" for p in ("", "/export.tar", "/site.yaml"))]:
            r = c.get(path, follow_redirects=False)
            assert r.status_code == 200 or "error=" in r.headers["location"], path
        for path in SAVES:
            location = c.post(path, data=FORM, follow_redirects=False).headers["location"]
            assert "error=" in location or "success=" in location, path


@requires_db
@pytest.mark.parametrize("path", ["/config/site/organization", "/config/fleet/policy",
                                  "/config/mcp/catalog", "/config/policy/security"])
def test_a_save_says_that_the_gateway_part_is_missing(truncate_db, path):
    _damage(_without("gateway"))
    with signed_in() as c:
        assert NO_GATEWAY in unquote(c.post(path, data=FORM,
                                            follow_redirects=False).headers["location"])


@requires_db
def test_an_import_replaces_a_damaged_fleet_section(truncate_db):
    _damage(_fleet(policy=None))
    with signed_in() as c:
        page = c.get("/config/fleet").text
        assert BAD_FLEET in page and "carries no" not in page
        assert 'action="/config/fleet/import' in page and "/config/fleet/start" not in page
        r = c.post("/config/fleet/policy", data=FORM, follow_redirects=False)
        assert BAD_FLEET in unquote(r.headers["location"])
        assert BAD_FLEET not in c.get(f"/config/fleet?version={_import(c)}").text


@requires_db
@pytest.mark.parametrize("policy", [{}, {"base": None}])
def test_managed_policy_offers_no_start_on_a_damaged_section(truncate_db, policy):
    _damage(lambda d: d.update(policy=policy))
    with signed_in() as c:
        page = c.get("/config/policy").text
    assert "the policy section is damaged" in page
    assert "/config/policy/start" not in page and "no policy section" not in page


@requires_db
def test_managed_policy_shows_no_tier_beside_a_damaged_fleet_section(truncate_db):
    _damage(_fleet(policy=None))
    with signed_in() as c:
        page = c.get("/config/policy").text
    assert "Tier: the policy or fleet section is damaged" in page and "<h2>Tier</h2>" not in page
    assert 'action="/config/policy/security' in page


@requires_db
def test_managed_policy_offers_the_start_when_the_section_is_no_section(truncate_db):
    _damage(lambda d: d.update(policy="x"))
    with signed_in() as c:
        assert "/config/policy/start" in c.get("/config/policy").text


@requires_db
def test_mcp_catalog_shows_only_the_error_of_a_damaged_section(truncate_db):
    _damage(lambda d: d.update(mcp={"catalog": None, "grants": None}))
    with signed_in() as c:
        page = c.get("/config/mcp").text
    assert "the mcp section is damaged" in page
    assert "No MCP catalog" not in page and 'action="/config/mcp/' not in page


@requires_db
@pytest.mark.parametrize("damage", [
    "mcp-nulls", "mcp-catalog-list", "mcp-row-0", "mcp-row-1", "mcp-row-2", "mcp-everyone-number",
    "policy-parts-missing", "policy-lanes-null", "fleet-policy-null"])
def test_who_gets_what_shows_only_the_error_of_a_damaged_section(truncate_db, damage):
    _damage(DAMAGE[damage])
    with signed_in() as c:
        page = c.get("/config/audiences?groups=g&row=1").text
    assert "Who gets what: " in page and "no policy section" not in page
    assert 'action="/config/audiences' not in page and "No row fits" not in page


@requires_db
def test_mcp_catalog_may_lack_a_part(truncate_db):
    _damage(lambda d: d.update(mcp={"grants": []}))
    with signed_in() as c:
        page = c.get("/config/mcp").text
    assert "damaged" not in page and 'action="/config/mcp/catalog' in page


@requires_db
def test_served_config_calls_nothing_drift_when_it_cannot_read_the_version(truncate_db, caplog,
                                                                           monkeypatch):
    async def served(self):
        return {"permissions": {}}
    monkeypatch.setattr("app.gateway_client.GatewayClient.get_managed_settings", served)
    monkeypatch.setattr("app.gateway_client.GatewayClient.get_user_bootstrap", served)
    _damage(_part("policy", lanes=None))
    with signed_in() as c:
        page = c.get("/config/served").text
    assert "the policy or fleet section is damaged" in page
    assert "NOT in the active version - " not in page
    assert "served_key_sources" in caplog.text


@requires_db
@pytest.mark.parametrize("policy", [{}, {"base": None}])
def test_the_export_says_that_the_version_is_damaged(truncate_db, monkeypatch, policy):
    monkeypatch.setattr("app.config.settings.control_plane_export_token", "test-export-token")
    vid = _damage(lambda d: d.update(policy=policy))
    with signed_in() as c:
        r = c.get(f"/internal/config/versions/{vid}/export",
                  headers={"Authorization": "Bearer test-export-token"})
    assert r.status_code == 409 and "the policy section is damaged" in r.json()["detail"]
