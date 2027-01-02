from pathlib import Path

import pytest
import yaml

from app.control_plane import strict_json, validate_gateway_config
from app.control_plane.model import (
    ConfigError,
    import_gateway_yaml,
    render_gateway_yaml,
    sha256_of,
    validate_gateway,
)
from app.control_plane.policy.validate import policy_warnings

FIXTURE = Path(__file__).parent / "fixtures" / "gateway.full.yaml"

MINIMAL = """\
listen:
  public_url: https://gw.example.test
oidc:
  issuer: https://login.microsoftonline.com/tenant/v2.0
  client_id: abc
  client_secret: ${GATEWAY_OIDC_CLIENT_SECRET}
session:
  jwt_secret: ${GATEWAY_JWT_SECRET}
  ttl_hours: 8
store:
  postgres_url: ${GATEWAY_POSTGRES_URL}
upstreams:
  - provider: anthropic
    base_url: https://gateway.example.test/claude
    auth:
      api_key: ${GATEWAY_UPSTREAM_KEY}
"""


def test_import_minimal():
    doc = import_gateway_yaml(MINIMAL)
    assert doc["gateway"]["session"]["ttl_hours"] == 8


def test_round_trip_is_semantically_identical():
    text = FIXTURE.read_text()
    doc = import_gateway_yaml(text)
    rendered = render_gateway_yaml(doc)
    assert yaml.safe_load(rendered) == yaml.safe_load(text)
    # Render is deterministic: same document, same bytes, same sha.
    assert sha256_of(rendered) == sha256_of(render_gateway_yaml(import_gateway_yaml(rendered)))


def test_round_trip_keeps_secret_references():
    rendered = render_gateway_yaml(import_gateway_yaml(FIXTURE.read_text()))
    assert "${GATEWAY_POSTGRES_URL}" in rendered


def test_missing_required_section_is_rejected():
    without_store = MINIMAL.replace("store:\n  postgres_url: ${GATEWAY_POSTGRES_URL}\n", "")
    with pytest.raises(ConfigError, match="missing required sections: store"):
        import_gateway_yaml(without_store)


def test_literal_secret_is_rejected():
    leaked = MINIMAL.replace("${GATEWAY_JWT_SECRET}", "hunter2hunter2hunter2hunter2hunter2")
    with pytest.raises(ConfigError, match="literal secret at session.jwt_secret"):
        import_gateway_yaml(leaked)


def test_secret_shaped_value_anywhere_is_rejected():
    leaked = MINIMAL + "admin: {blocked_message: 'use sk-abcdefghijklmnop'}\n"
    with pytest.raises(ConfigError, match="admin.blocked_message"):
        import_gateway_yaml(leaked)


def test_validate_gateway_on_a_stored_document():
    doc = import_gateway_yaml(MINIMAL)
    validate_gateway(doc["gateway"])  # no raise
    doc["gateway"]["session"]["jwt_secret"] = "literal-value-that-must-not-pass"
    with pytest.raises(ConfigError):
        validate_gateway(doc["gateway"])


def test_invalid_yaml_is_rejected():
    with pytest.raises(ConfigError, match="not valid YAML"):
        import_gateway_yaml("listen: [unclosed")


def test_non_mapping_is_rejected():
    with pytest.raises(ConfigError, match="mapping"):
        import_gateway_yaml("- a\n- b\n")


@pytest.mark.parametrize("literal", ["123456789012", "${X}-literal", "true", "${X} ${Y}"])
def test_non_string_or_partial_ref_under_secret_key_is_rejected(literal):
    with pytest.raises(ConfigError, match="session.jwt_secret"):
        import_gateway_yaml(MINIMAL.replace("${GATEWAY_JWT_SECRET}", literal))


@pytest.mark.parametrize("key,shown", [("signing_key", r"\(hidden\)"), ("password", "password"),
                                       ("hunterpass_token", r"\(hidden\)")])
def test_any_key_named_like_a_credential_needs_a_ref(key, shown):
    with pytest.raises(ConfigError, match=f"literal secret at admin.{shown};"):
        import_gateway_yaml(MINIMAL + f"admin: {{{key}: literal-value-here}}\n")


def test_secret_key_with_env_ref_or_nested_value_passes():
    import_gateway_yaml(MINIMAL + "admin: {write_keys: [{id: a, key: '${K}'}], token_ttl: 5}\n")


@pytest.mark.parametrize("value", ["[literal-value-here, '${X}']", "{a: literal-value-here}",
                                   "[]", "null"])
def test_a_literal_inside_a_list_or_mapping_under_a_secret_key_is_rejected(value):
    with pytest.raises(ConfigError, match="literal secret at session.jwt_secret"):
        import_gateway_yaml(MINIMAL.replace("${GATEWAY_JWT_SECRET}", value))


def test_a_list_of_references_under_a_secret_key_passes():
    import_gateway_yaml(MINIMAL.replace("${GATEWAY_JWT_SECRET}", "['${NEW}', '${OLD}']"))


def test_render_ignores_the_fleet_section():
    from app.control_plane.model import render_gateway_yaml
    from tests.test_fleet import fleet_fixture
    from tests.test_policy_model import FIXTURE
    d = import_gateway_yaml(FIXTURE.read_text())
    before = render_gateway_yaml(d)
    d["fleet"] = fleet_fixture()
    assert render_gateway_yaml(d) == before
    assert "fleet" not in before


def test_fleet_settings_that_the_gateway_does_not_serve_get_a_warning():
    from app.control_plane.model import attach_policy, document_warnings
    from tests.test_policy_merge import fleet_section, policy_with_lane

    def warned(doc):
        return any("the gateway doesn't serve the Fleet lane settings" in w
                   for w in document_warnings(doc, render_gateway_yaml(doc)))
    plain = import_gateway_yaml(FIXTURE.read_text())
    fleet = fleet_section()
    assert warned({**plain, "fleet": fleet})
    assert not warned(plain)
    assert not warned(attach_policy(plain, policy_with_lane(), fleet=fleet))


@pytest.mark.parametrize("line,problem", [
    ("  client_secret: 'hunter2-secret' oops", "expected <block end>"),
    ("  client_secret: @hunter2-secret", "cannot start any token"),
    ("  client_secret: *hunter2-secret", "found undefined alias"),
    ("  client_secret: !hunter2-secret x", "could not determine a constructor for the tag"),
    ("  client_secret: !<%3Chunter2> y", "could not determine a constructor for the tag"),
    ("  client_secret: !hunter2-secret!x y", "found undefined tag handle"),
    ("  client_secret: hunter2-secret\x07", "unacceptable character"),
    ("  client_secret: !!int hunter2-secret", "a value that cannot be read"),
    ("  client_secret: !!bool hunter2-secret", "a value that cannot be read"),
])
def test_a_yaml_error_names_the_place_and_never_the_text(line, problem):
    text = f"listen: {{}}\noidc:\n{line}\n"
    with pytest.raises(ConfigError, match="not valid YAML") as e:
        import_gateway_yaml(text)
    for message in (str(e.value), *validate_gateway_config.validate_text(text)):
        assert problem in message
        assert "hunter2" not in message
        assert "line 3" in message or "cannot be read" in message


def test_a_config_that_contains_itself_is_refused():
    text = MINIMAL + "limits: &a {b: *a}\n"
    with pytest.raises(ConfigError) as e:
        import_gateway_yaml(text)
    assert str(e.value) in validate_gateway_config.validate_text(text)


def test_a_json_error_never_shows_a_refused_number():
    with pytest.raises(ValueError, match="a 13-character number is not JSON") as e:
        strict_json.loads('{"client_secret": 7e91234567890}')
    assert "7e9123" not in str(e.value)


@pytest.mark.parametrize("text,line", [
    ('{"spareName": 1, "spareName": 2}', 1),
    ('{\n "b": {"spareName": 1},\n "a": [\n  {"spareName": 1, "c": {}, "spareName": {}}]}', 4),
    ('{"spareName":\n {"a": 1},\n "a": 2, "spareName": 3}', 1),
])
def test_a_json_object_may_not_hold_the_same_name_twice(text, line):
    """Python keeps the last one, so an MCP server or a policy key would disappear silently."""
    with pytest.raises(ValueError, match="holds the same name twice") as e:
        strict_json.loads(text)
    assert e.value.lineno == line and "spare" not in e.value.msg


def test_json_objects_may_share_names():
    text = '{"a": {"x": 1}, "b": {"x": 1}, "c": [{"x": {"x": "x"}}, {"x": 2}]}'
    assert strict_json.loads(text)["c"][1] == {"x": 2}


def _imported_warnings(*policies):
    from app.control_plane.model import document_warnings
    doc = {"gateway": {"managed": {"policies": list(policies)}}}
    return [w for w in document_warnings(doc, render_gateway_yaml(doc)) if "2026-12-17" in w]


def test_an_imported_desktop_block_gets_the_warnings_for_ended_keys():
    found = _imported_warnings({"match": {}, "desktop": {
        "chatTabEnabled": False, "sessionRetentionHold": True}})
    assert len(found) == 2 and all("managed.policies[0].desktop" in w for w in found)
    # Fleet lane isn't served without a policy section, so the advice must not name it.
    assert "in the same block" in found[0] and "Fleet lane" not in found[0]


def test_the_warning_names_the_catch_all_policy_of_an_import():
    found = _imported_warnings(
        {"match": {"groups": ["g"]}, "desktop": {"managedMcpServers": []}},
        {"match": {}, "desktop": {"chatTabEnabled": False}})
    assert len(found) == 1 and "managed.policies[1].desktop.chatTabEnabled" in found[0]


def test_the_warning_names_a_group_s_policy_that_has_the_key_itself():
    row = {"match": {"groups": ["g"]}, "desktop": {"chatTabEnabled": False}}
    [found] = _imported_warnings(row, {"match": {}, "desktop": {}})
    assert "managed.policies[0].desktop.chatTabEnabled" in found
    assert _imported_warnings(row, {"match": {}, "desktop": {"desktopHome": "off"}}) == []


def test_an_import_with_desktop_home_gets_no_tab_warning():
    assert _imported_warnings({"match": {}, "desktop": {
        "chatTabEnabled": False, "desktopHome": "off"}}) == []


@pytest.mark.parametrize("policies", [[], {"a": 1}, 5, "x"])
def test_malformed_policies_give_no_error_in_the_warnings(policies):
    from app.control_plane.model import document_warnings
    doc = {"gateway": {"managed": {"policies": policies}}}
    assert isinstance(document_warnings(doc, render_gateway_yaml(doc)), list)


def test_a_lane_row_that_ended_reaches_the_version_page():
    from app.control_plane.model import attach_policy, document_warnings
    from tests.test_policy_merge import policy_with_lane
    policy = policy_with_lane()
    policy["lanes"]["gateway"]["desktop"]["set"] = {"chatTabEnabled": False}
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy,
                        fleet={"policy": {}, "mcp": {"catalog": {}, "grants": {}},
                               "inference": {}})
    assert [w for w in document_warnings(doc, render_gateway_yaml(doc))
            if "lanes.gateway.desktop.set.chatTabEnabled" in w]


@pytest.mark.parametrize("lock", ["allowManagedHooksOnly", "allowManagedPermissionRulesOnly"])
def test_locks_that_do_not_reach_the_code_tab_get_a_warning(lock):
    from app.control_plane.model import attach_policy, document_warnings
    from app.control_plane.starter import starter_sections

    def warned(doc):
        return ("policy: the locks for Claude Code don't reach Claude Desktop's Code tab, because "
                "these settings apply to the terminal and editors only. Change that under "
                "Gateway lane") in document_warnings(doc, render_gateway_yaml(doc))
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), **starter_sections({}))
    assert not warned(doc)                              # the recommended settings have no lock
    security, lane = doc["policy"]["security"], doc["policy"]["lanes"]["gateway"]
    security[lock] = False
    assert not warned(doc)
    security[lock] = True
    assert warned(doc)
    assert not warned({key: value for key, value in doc.items() if key != "fleet"})
    lane["cli"] = {"drop_keys": [lock]}
    assert not warned(doc)                              # the gateway doesn't serve it
    assert policy_warnings({**doc["policy"], "lanes": {"gateway": {"cli": {"drop_keys": 3}}}}, {})
    lane["cli"] = {}
    lane["settings_under"] = "code"
    assert not warned(doc)


def test_an_empty_desktop_home_doesnt_hide_the_warning():
    found = _imported_warnings({"match": {}, "desktop": {
        "chatTabEnabled": False, "desktopHome": None}})
    assert len(found) == 1 and "chatTabEnabled" in found[0]


def test_a_malformed_imported_block_gives_no_error_in_the_warnings():
    for junk in (None, 3, "x", [], {"desktop": 3}, {"desktop": {"chatTabEnabled": {}}}):
        assert isinstance(_imported_warnings(junk), list)


def test_a_key_of_the_admin_s_own_row_names_the_row():
    from app.control_plane.model import served_key_sources
    from tests.test_served import served_doc
    doc = served_doc(security={"permissions": {"deny": []}, "disableAutoMode": "disable"})
    doc["fleet"]["policy"] = {"banner": {}, "autoModeEnabled": False}
    doc["mcp"] = {"catalog": {}, "grants": [
        {"group": "lab", "servers": [], "settings": {
            "claude": {"allowManagedHooksOnly": False, "disableAutoMode": None,
                       "permissions": {"deny": ["WebFetch"]},
                       "sandbox": {"network": {"allowedDomains": ["example.com"]}}},
            "desktop": {"banner": {}, "autoModeEnabled": None}}},
        {"group": "staff", "servers": []}]}
    row = "Who gets what (your row)"
    both = f"Managed policy - 20-security (raw) + {row}"
    mine = served_key_sources(doc, ["staff", "lab"])
    assert mine["cli"]["allowManagedHooksOnly"] == row == mine["desktop"]["banner"]
    assert mine["cli"]["permissions"] == both                  # the gateway adds these up
    assert mine["desktop"]["disabledBuiltinTools"] == row
    assert mine["desktop"]["coworkEgressAllowedHosts"] == row
    assert "disableAutoMode" not in mine["cli"] and "autoModeEnabled" not in mine["desktop"]
    assert served_key_sources(doc, ["staff"]) == served_key_sources(doc)
    assert row not in str(served_key_sources(doc))
    assert mine["cli"]["sandbox"] == row                       # everybody has none
    without = served_key_sources({**doc, "fleet": None}, ["lab"])
    assert without["cli"]["allowManagedHooksOnly"] == row and row not in str(without["desktop"])


@pytest.mark.parametrize("value", [None, [], [{"serverName": "own"}]])
def test_a_value_from_the_row_and_from_everybody_names_both(value):
    from app.control_plane.model import served_key_sources
    from tests.test_tiers import claude, rows
    settings = claude(allowedMcpServers=value, deniedMcpServers=[{"serverName": "b"}],
                      sandbox={"autoAllowBashIfSandboxed": False})
    doc = rows("Company", {"group": "lab", "servers": [], "settings": settings})
    doc["policy"]["mcp"] |= {"allowedMcpServers": [{"serverName": "a"}],
                             "deniedMcpServers": [{"serverName": "c"}]}
    row = "Who gets what (your row)"
    mine = served_key_sources(doc, ["lab"])["cli"]
    assert mine["sandbox"] == f"Managed policy - 20-security (raw) + {row}"
    both = f"Managed policy - 30-mcp (raw) + {row}"
    assert mine["deniedMcpServers"] == both
    assert mine["allowedMcpServers"] == (row if value else both)
    doc["policy"]["mcp"]["allowedMcpServers"] = []
    mine = served_key_sources(doc, ["lab"])["cli"]
    assert mine.get("allowedMcpServers") == (None if value is None else row)


def test_servers_for_everybody_have_a_source():
    from app.control_plane.model import served_key_sources
    from tests.test_served import served_doc

    def source(everyone=(), **row) -> str | None:
        doc = {**served_doc(), "mcp": {"catalog": {}, "everyone": list(everyone),
                                       "grants": [{"group": "lab", "servers": [], **row}]}}
        return served_key_sources(doc, ["lab"])["desktop"].get("managedMcpServers")
    everybody = "MCP catalog + Who gets what (servers for everybody)"
    mine = "MCP catalog + Who gets what (your row)"
    assert source(["a"]) == everybody == source(["a"], settings={"claude": {}})
    assert source(servers=["a"]) == mine == source(["a"], servers=["b"])
    assert source() is None and source(group="staff", servers=["a"]) is None
