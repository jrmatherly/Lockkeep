"""The Desktop MCP catalog + per-group grants."""

import json

import pytest
import yaml

from app.control_plane.mcp import (
    MCP_CONNECTORS,
    MCP_ENTRY_KEYS,
    MCP_REFUSED_KEYS,
    MCP_REFUSED_TRANSPORTS,
    MCP_TRANSPORTS,
    TOOL_POLICY_VALUES,
    tool_policy_problem,
    effective_grant,
    explain,
    grant_policies,
    render_entry,
    ungranted,
    validate_catalog,
    validate_mcp,
)
from app.control_plane.model import (
    ConfigError,
    attach_policy,
    document_mcp,
    import_gateway_yaml,
    render_gateway_yaml,
    render_served_block,
    validate_document,
)
from app.control_plane.policy.fragments import PolicyError
from app.control_plane.policy.merge import render_managed_block
from app.control_plane.validate_gateway_config import validate_text
from tests.test_policy_merge import fleet_section, policy_with_lane
from tests.test_policy_model import FIXTURE


def _doc(mcp=None):
    """A document with a policy section and the full fixture's gateway half. Built from
    the same pieces tests/test_policy_routes.py:seed_active_with_policy uses."""
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
    if mcp is not None:
        doc["mcp"] = mcp
    return doc


GOOD_REMOTE = {"transport": "http", "url": "https://learn.mcp.example.com/sse"}
GOOD_CONNECTOR = {"server": "microsoft365", "clientId": "cid", "tenantId": "tid",
                  "toolPolicy": {"*": "ask"}}


def test_registries_list_what_is_allowed_and_refused():
    # stdio is refused, and BY NAME so the message can say why.
    assert "stdio" in MCP_REFUSED_TRANSPORTS
    assert "stdio" not in MCP_TRANSPORTS
    assert MCP_TRANSPORTS == {"http", "sse"}
    assert MCP_CONNECTORS == {"microsoft365", "websearch", "github"}
    # headers is refused by name, with the other device-executable keys.
    assert "headers" not in MCP_ENTRY_KEYS
    assert MCP_REFUSED_KEYS == {"headers", "headersHelper", "envHelper", "command"}
    assert not (MCP_REFUSED_KEYS & MCP_ENTRY_KEYS)


def test_refuses_device_executable_keys_by_decision():
    for key in ("headersHelper", "envHelper", "command"):
        with pytest.raises(PolicyError) as e:
            validate_catalog({"x": {**GOOD_REMOTE, key: "/opt/org/bin/token"}})
        assert f"mcp.catalog (entry 1).{key} is refused" in str(e.value)


def test_websearch_custom_requires_customurl_and_hosted_providers_refuse_it():
    with pytest.raises(PolicyError, match="customUrl"):
        validate_catalog({"ws": {"server": "websearch", "provider": "custom"}})
    validate_catalog({"ws": {"server": "websearch", "provider": "custom",
                             "customUrl": "https://search.example.com/v1/search"}})
    for bad in ("http://search.example.com/v1/search", "https://localhost/search"):
        with pytest.raises(PolicyError, match="customUrl"):
            validate_catalog({"ws": {"server": "websearch", "provider": "custom",
                                     "customUrl": bad}})
    with pytest.raises(PolicyError, match="customUrl"):
        validate_catalog({"ws": {"server": "websearch", "provider": "brave",
                                 "customUrl": "https://search.example.com/v1/search"}})
    with pytest.raises(PolicyError, match="provider"):   # unhashable: a banner, never a 500
        validate_catalog({"ws": {"server": "websearch", "provider": ["custom"]}})


def test_github_connector_needs_a_client_id_and_bounds_its_fields():
    # The entry shape BOOTS on gateway 2.1.272 and later.
    with pytest.raises(PolicyError) as e:
        validate_catalog({"gh": {"server": "github"}})
    assert "clientId" in str(e.value)
    validate_catalog({"gh": {"server": "github", "clientId": "Iv1.abc", "readOnly": True,
                             "toolsets": "context,repos,pull_requests",
                             "host": "https://github.example.com", "scope": "repo read:org",
                             "toolPolicy": {"merge_pull_request": "blocked"}}})
    for field, value in (("readOnly", "true"), ("toolsets", ["repos"]),
                         ("host", "http://gh.example"), ("host", "https://127.0.0.1"),
                         ("host", "https://[::1"),             # urlsplit raises: banner, not 500
                         ("host", "https://gh.example.com/api/v3"),   # device keeps the ORIGIN
                         ("host", "https://gh.example.com/?x=1"),
                         ("clientId", ""), ("clientId", "  "),  # boots, then fails on-device
                         ("clientId", 5), ("clientId", ["Iv1.abc"]), ("clientId", None),
                         ("provider", "brave")):                 # websearch-only key
        with pytest.raises(PolicyError, match=rf"mcp\.catalog \(entry 1\)\.{field}"):
            validate_catalog({"gh": {"server": "github", "clientId": "Iv1.abc", field: value}})
    validate_catalog({"gh": {"server": "github", "clientId": "Iv1.abc",
                             "host": "https://gh.example.com:8443/"}})   # a bare "/" is fine
    with pytest.raises(PolicyError, match=r"\(entry 1\)\.tenantId must be a non-empty"):
        validate_catalog({"m": {"server": "microsoft365", "clientId": "c", "tenantId": ""}})


def test_connector_only_keys_are_refused_on_every_other_entry_type():
    # render_entry serves an entry verbatim, so a github- or websearch-only field on another
    # entry type would reach devices without the https/non-loopback checks.
    for entry in ({**GOOD_REMOTE, "customUrl": "http://evil.example"},
                  {**GOOD_REMOTE, "host": "http://127.0.0.1"},
                  {**GOOD_REMOTE, "readOnly": "yes"},
                  {**GOOD_CONNECTOR, "host": "https://github.example.com"},
                  {"server": "github", "clientId": "Iv1.abc",
                   "customUrl": "https://search.example.com/q"},
                  {"server": "websearch", "provider": "custom",
                   "customUrl": "https://search.example.com/q", "toolsets": "repos"},
                  {**GOOD_REMOTE, "provider": "custom"},
                  {**GOOD_REMOTE, "tenantId": "tid"},
                  {"server": "github", "clientId": "Iv1.abc", "azureCloud": "AzurePublic"}):
        with pytest.raises(PolicyError, match="belongs only on"):
            validate_catalog({"x": entry})


def test_tool_policy_values_are_allow_ask_blocked_and_ask_session_is_refused():
    assert TOOL_POLICY_VALUES == {"allow", "ask", "blocked"}
    validate_catalog({"x": {**GOOD_REMOTE, "toolPolicy": {"*": "blocked", "read_*": "allow",
                                                          "delete_document": "ask"}}})
    for bad in ({"search": "ask-session"}, {"search": "deny"}, {"": "allow"}, {"a": True},
                ["allow"], {"search": ["ask"]}, {"search": {"x": 1}}):  # unhashable: no 500
        with pytest.raises(PolicyError, match="toolPolicy"):
            validate_catalog({"x": {**GOOD_REMOTE, "toolPolicy": bad}})
    assert "2026-10-07" in tool_policy_problem({"search": "ask-session"})


def test_accepts_remote_and_connector_entries():
    validate_catalog({"learn": GOOD_REMOTE, "m365": GOOD_CONNECTOR})


def test_accepts_empty_catalog():
    validate_catalog({})


def test_refuses_stdio_by_decision():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"local": {"transport": "stdio", "command": "/usr/bin/thing"}})
    assert "mcp.catalog (entry 1)" in str(e.value)
    assert "is refused" in str(e.value)
    with pytest.raises(PolicyError, match="names a command that runs on the device"):
        validate_catalog({"local": {"transport": "stdio"}})


def test_refuses_headers_on_any_entry():
    entry = {**GOOD_REMOTE, "headers": {"Authorization": "Bearer x"}}
    with pytest.raises(PolicyError) as e:
        validate_catalog({"learn": entry})
    assert "mcp.catalog (entry 1).headers" in str(e.value)


def test_refuses_unknown_entry_key():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"learn": {**GOOD_REMOTE, "bogus": 1}})
    assert "mcp.catalog (entry 1) has an unknown key" in str(e.value)


def test_refuses_unknown_transport():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"x": {"transport": "grpc", "url": "https://a.example/sse"}})
    assert "mcp.catalog (entry 1).transport" in str(e.value)


def test_refuses_unknown_connector():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"x": {"server": "sharepoint"}})
    assert "mcp.catalog (entry 1).server" in str(e.value)


@pytest.mark.parametrize("bad", [[], ["http"], {}, {"a": 1}, 3, True])
def test_a_transport_or_a_server_that_is_not_a_name_is_refused(bad):
    for entry, field in (({"transport": bad, "url": "https://a.example/sse"}, "transport"),
                         ({"server": bad}, "server"),
                         ({**GOOD_CONNECTOR, "transport": bad}, "transport")):
        with pytest.raises(PolicyError, match=rf"\(entry 1\)\.{field} must be one of"):
            validate_catalog({"x": entry})
    with pytest.raises(PolicyError, match=r"grants\[0\]\.servers\[0\] is not in mcp\.catalog"):
        validate_mcp({**MCP, "grants": [{"group": "g", "servers": [bad]}]}, None)


def test_refuses_entry_that_is_neither_remote_nor_connector():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"x": {"description": "nothing else"}})
    assert "mcp.catalog (entry 1)" in str(e.value)


@pytest.mark.parametrize("url", [
    "http://learn.mcp.example.com/sse",       # not https
    "https://127.0.0.1/sse",                 # loopback
    "https://localhost/sse",
    "https://[::1]/sse",
    "https://[::1/sse",                      # unclosed bracket: urlsplit raises ValueError
])
def test_refuses_bad_urls(url):
    # The client drops these silently, so the console refuses them loudly.
    with pytest.raises(PolicyError) as e:
        validate_catalog({"x": {"transport": "http", "url": url}})
    assert "mcp.catalog (entry 1).url" in str(e.value)


def test_refuses_non_mapping_entry():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"x": ["not", "a", "mapping"]})
    assert "mcp.catalog (entry 1)" in str(e.value)


G_FIRST = "00000000-0000-4000-8000-000000000003"
G_SECOND = "00000000-0000-4000-8000-000000000002"
G_OTHER = "00000000-0000-4000-8000-000000000001"
ALLOWED = [G_OTHER, G_SECOND, G_FIRST]

MCP = {
    "catalog": {"learn": GOOD_REMOTE, "m365": GOOD_CONNECTOR},
    "grants": [
        {"group": G_FIRST, "servers": ["learn", "m365"], "note": "Research"},
        {"group": G_SECOND, "servers": ["learn"], "note": "Support"},
    ],
}


def test_accepts_a_well_formed_mcp_section():
    validate_mcp(MCP, ALLOWED)


def test_refuses_grant_on_a_group_the_gateway_cannot_match():
    # The gateway signs in only the groups in allowed_groups, so a grant on another one
    # silently never fires.
    bad = {**MCP, "grants": [{"group": "00000000-0000-0000-0000-000000000000",
                              "servers": ["learn"]}]}
    with pytest.raises(PolicyError) as e:
        validate_mcp(bad, ALLOWED)
    assert "allowed_groups" in str(e.value)


def test_a_grant_may_name_a_sign_in_group_that_is_written_with_spaces():
    """The gateway cuts them at the sign-in, and a grant matches the name without them."""
    validate_mcp({**MCP, "grants": [{"group": "lab", "servers": ["learn"]}]}, [" lab\n"])


@pytest.mark.parametrize("none_set", [None, []])
def test_any_group_may_be_granted_when_the_config_sets_no_sign_in_groups(none_set):
    plain = {**MCP, "grants": [{"group": "authors", "servers": ["learn"]}]}
    validate_mcp(plain, none_set)
    for bad in ("", " ", 7, None):
        with pytest.raises(PolicyError, match="must be a non-empty group name"):
            validate_mcp({**MCP, "grants": [{"group": bad, "servers": ["learn"]}]}, none_set)


@pytest.mark.parametrize("name", ["design-token", "api-key", "monkey"])
def test_an_entry_name_is_not_a_secret_key(name):
    validate_mcp({"catalog": {name: GOOD_REMOTE}, "grants": []}, None)
    with pytest.raises(PolicyError, match="literal secret"):
        validate_mcp({"catalog": {name: {**GOOD_REMOTE, "api_key": "literal"}}}, None)


def test_refuses_duplicate_group():
    bad = {**MCP, "grants": [{"group": G_SECOND, "servers": ["learn"]},
                             {"group": G_SECOND, "servers": ["m365"]}]}
    with pytest.raises(PolicyError) as e:
        validate_mcp(bad, ALLOWED)
    assert "mcp.grants[1].group" in str(e.value)


def test_refuses_grant_naming_an_unknown_server():
    bad = {**MCP, "grants": [{"group": G_SECOND, "servers": ["nope"]}]}
    with pytest.raises(PolicyError) as e:
        validate_mcp(bad, ALLOWED)
    assert "mcp.grants[0].servers" in str(e.value)


def test_refuses_a_literal_secret_in_a_catalog_entry():
    # NOTHING else scans `mcp`: validate_gateway covers document["gateway"] and
    # validate_policy covers document["policy"]; validate_mcp is the third _secret_paths call
    # site, because neither reaches `mcp`. A leak here reaches devices.
    bad = {"catalog": {"x": {**GOOD_REMOTE, "oauth": {"mode": "byo",
                                                      "clientId": "sk-abcdefgh12345"}}},
           "grants": []}
    with pytest.raises(PolicyError) as e:
        validate_mcp(bad, ALLOWED)
    assert "literal secret at mcp." in str(e.value)
    assert "sk-abcdefgh12345" not in str(e.value)   # names a path, never a value


def test_refuses_grants_that_are_not_a_list():
    with pytest.raises(PolicyError) as e:
        validate_mcp({"catalog": {}, "grants": {"a": 1}}, ALLOWED)
    assert "mcp.grants" in str(e.value)


def test_effective_grant_is_first_match_in_document_order():
    # A user in BOTH granted groups gets the FIRST grant's list, never a union, and
    # the order of the user's own claim is irrelevant.
    assert effective_grant(MCP, [G_FIRST, G_SECOND])["note"] == "Research"
    assert effective_grant(MCP, [G_SECOND, G_FIRST])["note"] == "Research"


def test_effective_grant_none_when_no_group_matches():
    assert effective_grant(MCP, [G_OTHER]) is None
    assert effective_grant(MCP, []) is None


def test_explain_names_the_row_that_counts_and_what_the_others_had():
    strict = {"claude": {"disableAutoMode": "disable", "allowManagedHooksOnly": False,
                         "permissions": {"ask": ["Bash"], "defaultMode": "plan"}},
              "desktop": {"autoModeEnabled": False}}
    first = {"group": G_FIRST, "servers": ["learn"], "settings": {
        "claude": {"permissions": {"defaultMode": "plan"}}}}
    second = {"group": G_SECOND, "servers": ["learn", "m365"], "settings": strict}
    doc = _doc({**MCP, "grants": [{"group": G_OTHER, "servers": ["m365"]}, first, second]})
    doc["fleet"] = fleet_section()
    found = explain(doc, [G_SECOND, G_FIRST])
    assert (found["number"], found["row"], found["servers"]) == (2, first, ["learn"])
    [hidden] = found["hidden"]
    assert (hidden["number"], hidden["row"], hidden["servers"]) == (3, second, ["m365"])
    # Not the start mode, which is the same, and not the hooks, where off means not set.
    assert hidden["settings"] == ["disableAutoMode", "permissions.ask", "autoModeEnabled"]


def test_explain_names_what_a_hidden_row_would_have_left_as_it_is_for_everybody():
    """A row without settings can be the stricter one, because everybody is."""
    own = {"group": G_FIRST, "servers": [], "settings": {"claude": {"disableAutoMode": None}}}
    doc = _doc({**MCP, "grants": [own, {"group": G_SECOND, "servers": ["learn"]}]})
    doc["policy"]["security"]["disableAutoMode"] = "disable"
    assert explain(doc, [G_FIRST, G_SECOND])["hidden"][0]["settings"] == ["disableAutoMode"]


@pytest.mark.parametrize("key", ["allowUnsandboxedCommands", "autoAllowBashIfSandboxed"])
def test_explain_knows_where_off_is_not_the_same_as_not_set(key):
    own = {"group": G_SECOND, "servers": [], "settings": {"claude": {"sandbox": {key: False}}}}
    doc = _doc({**MCP, "grants": [{"group": G_FIRST, "servers": ["learn"]}, own]})
    doc["policy"]["security"]["sandbox"] = {"enabled": True}
    [name] = explain(doc, [G_FIRST, G_SECOND])["hidden"][0]["settings"]
    assert name in (f"sandbox.{key}", "Sandboxed commands run without asking")


def test_explain_says_who_cannot_sign_in():
    doc = {**_doc({**MCP, "everyone": ["m365"]}), "fleet": fleet_section()}
    oidc = doc["gateway"]["oidc"]
    for groups, signs_in in (([G_OTHER], True), (["Lab"], False), ([], False)):
        assert explain(doc, groups)["can_sign_in"] is signs_in, groups
    oidc["allowed_groups"] = [" lab", "staff"]                  # the gateway cuts the spaces
    assert explain(doc, ["lab"])["can_sign_in"] and not explain(doc, ["LAB"])["can_sign_in"]
    oidc["allowed_groups"] = ["${STAFF}"]                       # only the gateway knows the name
    assert explain(doc, ["lab"])["can_sign_in"]
    del oidc["allowed_groups"]
    assert explain(doc, [])["can_sign_in"]


def test_explain_counts_the_servers_for_everybody():
    doc = {**_doc({**MCP, "everyone": ["m365"]}), "fleet": fleet_section()}
    assert explain(doc, [G_SECOND])["servers"] == ["m365", "learn"]
    assert explain(doc, [G_OTHER]) == {"can_sign_in": True, "number": None, "row": None,
                                       "servers": ["m365"], "hidden": []}


def test_explain_knows_that_settings_without_claude_desktop_bring_no_servers():
    row = {"group": G_FIRST, "servers": ["learn"]}
    assert explain(_doc({**MCP, "grants": [row]}), [G_FIRST])["servers"] == ["learn"]
    own = {**row, "settings": {"claude": {"allowManagedHooksOnly": True}}}
    assert explain(_doc({**MCP, "grants": [own]}), [G_FIRST])["servers"] == []


def test_ungranted_lists_staged_catalog_entries():
    mcp = {"catalog": {"learn": GOOD_REMOTE, "staged": GOOD_CONNECTOR},
           "grants": [{"group": G_SECOND, "servers": ["learn"]}]}
    assert ungranted(mcp) == ["staged"]
    assert ungranted({**mcp, "everyone": ["staged"]}) == []


def test_render_entry_remote_shape():
    assert render_entry("learn", GOOD_REMOTE) == {
        "name": "learn", "transport": "http", "url": "https://learn.mcp.example.com/sse",
    }


def test_render_entry_drops_description_but_keeps_policy_and_oauth():
    entry = {**GOOD_REMOTE, "description": "docs", "oauth": {"mode": "dcr"},
             "toolPolicy": {"*": "ask"}}
    out = render_entry("learn", entry)
    assert "description" not in out          # console-only prose, never served
    assert out["oauth"] == {"mode": "dcr"}
    assert out["toolPolicy"] == {"*": "ask"}


def test_render_entry_connector_shape():
    assert render_entry("m365", GOOD_CONNECTOR) == {
        "name": "m365", "server": "microsoft365", "clientId": "cid", "tenantId": "tid",
        "toolPolicy": {"*": "ask"},
    }


def test_grant_policies_are_in_grant_order_and_carry_only_their_mcp_list():
    pols = grant_policies(MCP)
    assert [p["match"] for p in pols] == [{"groups": [G_FIRST]}, {"groups": [G_SECOND]}]
    # A grant policy carries ONLY its MCP list; everything else comes from the base.
    # validate_gateway_config.py asserts exactly this shape, so change both together.
    assert set(pols[0]) == {"match", "desktop"}
    assert set(pols[0]["desktop"]) == {"managedMcpServers"}
    assert [s["name"] for s in pols[0]["desktop"]["managedMcpServers"]] == ["learn", "m365"]


def test_grant_policies_of_nothing_is_empty():
    assert grant_policies(None) == []
    assert grant_policies({"catalog": {}, "grants": []}) == []


def test_merge_render_managed_block_holds_only_the_base_policy():
    block = render_managed_block(policy_with_lane(), None)
    assert [p["match"] for p in block["policies"]] == [{}]


def test_served_block_puts_grants_ahead_of_the_base():
    block = render_served_block(_doc(MCP))
    assert [p["match"] for p in block["policies"]] == [
        {"groups": [G_FIRST]}, {"groups": [G_SECOND]}, {}]
    # The base policy is byte-identical to the no-mcp render.
    assert block["policies"][-1] == render_served_block(_doc())["policies"][0]


def test_served_block_without_mcp_is_exactly_one_base_policy():
    assert [p["match"] for p in render_served_block(_doc())["policies"]] == [{}]


def test_rendered_yaml_carries_the_grant_policies_first():
    rendered = yaml.safe_load(render_gateway_yaml(_doc(MCP)))
    assert rendered["managed"]["policies"][0]["match"] == {"groups": [G_FIRST]}
    assert rendered["managed"]["policies"][-1]["match"] == {}


def test_served_block_is_json_serialisable():
    json.dumps(render_served_block(_doc(MCP)))


def test_document_without_mcp_is_unchanged():
    doc = _doc()
    assert document_mcp(doc) is None
    validate_document(doc)
    assert "groups" not in yaml.safe_load(render_gateway_yaml(doc))["managed"]["policies"][0][
        "match"]


def test_document_with_mcp_validates_and_renders_grant_policies():
    doc = _doc(MCP)
    validate_document(doc)
    rendered = yaml.safe_load(render_gateway_yaml(doc))
    assert rendered["managed"]["policies"][0]["match"] == {"groups": [G_FIRST]}
    assert rendered["managed"]["policies"][-1]["match"] == {}


def test_document_mcp_is_validated_against_the_gateways_own_allowed_groups():
    doc = _doc({"catalog": {"learn": GOOD_REMOTE},
                "grants": [{"group": "00000000-0000-4000-8000-000000000017",
                            "servers": ["learn"]}]})
    with pytest.raises(ConfigError) as e:
        validate_document(doc)
    assert "allowed_groups" in str(e.value)


def test_a_document_without_sign_in_groups_accepts_a_plain_group_name():
    doc = _doc({"catalog": {"learn": GOOD_REMOTE},
                "grants": [{"group": "authors", "servers": ["learn"]}]})
    del doc["gateway"]["oidc"]["allowed_groups"]
    validate_document(doc)
    assert validate_text(render_gateway_yaml(doc)) == []
    doc["gateway"]["oidc"] = 3                    # refused by the text check, not a crash here
    validate_document(doc)


def test_literal_secret_anywhere_in_mcp_is_refused():
    # validate_mcp owns this scan -- validate_gateway and validate_policy do not reach mcp.
    doc = _doc({"catalog": {"learn": {**GOOD_REMOTE, "oauth": {"mode": "byo",
                                                               "clientId": "sk-abcdefgh12345"}}},
                "grants": []})
    with pytest.raises(ConfigError):
        validate_document(doc)


def test_mcp_is_validated_even_without_a_policy_section():
    """The regression guard for an early return in validate_document: it must not
    return as soon as `policy` is absent, or an mcp section on such a document is
    stored unvalidated. A route happens to refuse that combination today -- the model
    must not depend on a route guard."""
    doc = {"gateway": import_gateway_yaml(FIXTURE.read_text())["gateway"],
           "mcp": {"catalog": {"x": {"transport": "stdio", "command": "/bin/sh"}},
                   "grants": []}}
    assert "policy" not in doc
    with pytest.raises(ConfigError) as e:
        validate_document(doc)
    assert "is refused" in str(e.value)


def test_refuses_a_microsoft365_connector_without_its_ids():
    # The gateway refuses a bare microsoft365 entry at boot --
    # "tenantId: Invalid input: expected string, received undefined; clientId: ...".
    # Refuse it at author time instead of letting the canary be the gate.
    with pytest.raises(PolicyError) as e:
        validate_catalog({"m365": {"server": "microsoft365"}})
    assert "mcp.catalog (entry 1)" in str(e.value)
    assert "clientId" in str(e.value) and "tenantId" in str(e.value)


def test_accepts_a_fully_specified_microsoft365_connector():
    validate_catalog({"m365": {"server": "microsoft365", "clientId": "c", "tenantId": "t",
                               "toolPolicy": {"*": "ask"}}})


def test_refuses_a_websearch_connector_without_a_provider():
    # The gateway: "provider: Invalid option: expected one of brave|tavily|exa|custom".
    with pytest.raises(PolicyError) as e:
        validate_catalog({"ws": {"server": "websearch"}})
    assert "provider" in str(e.value)


def test_refuses_an_unknown_websearch_provider():
    with pytest.raises(PolicyError) as e:
        validate_catalog({"ws": {"server": "websearch", "provider": "google"}})
    assert "mcp.catalog (entry 1).provider" in str(e.value)


def test_accepts_a_valid_websearch_connector():
    validate_catalog({"ws": {"server": "websearch", "provider": "brave"}})


def test_refuses_an_env_ref_under_a_credential_named_key():
    """STRICTER than _secret_paths, deliberately. That guard ALLOWS a whole ${ENV} under a
    credential-named key -- the right shape everywhere else in the document. But the
    gateway fills in the reference here too, so every matching device would receive the secret.
    `headers` is refused for the same reason."""
    bad = {"catalog": {"x": {**GOOD_REMOTE,
                             "oauth": {"mode": "byo", "clientSecret": "${MCP_SECRET}"}}},
           "grants": []}
    with pytest.raises(PolicyError) as e:
        validate_mcp(bad, ALLOWED)
    assert "send its value to every matching device" in str(e.value)


def test_refuses_a_file_reference_under_a_credential_named_key():
    bad = {"catalog": {"x": {**GOOD_REMOTE, "oauth": {
        "mode": "byo", "clientSecret": "${file:/secrets/mcp_key.f5807c2f}"}}}, "grants": []}
    with pytest.raises(PolicyError, match="literal secret at mcp.*clientSecret"):
        validate_mcp(bad, ALLOWED)


def test_env_ref_elsewhere_in_the_document_is_still_fine():
    """The stricter rule is scoped to mcp; gateway.yaml still uses ${ENV} everywhere."""
    validate_document(_doc())          # the fixture is full of ${REF}s under secret keys


def test_refuses_mcp_without_a_policy_section():
    """An mcp-only document would validate and then render ZERO grant policies, because
    render_gateway_yaml derives `managed:` only when a policy section exists."""
    doc = {"gateway": import_gateway_yaml(FIXTURE.read_text())["gateway"],
           "mcp": {"catalog": {"learn": GOOD_REMOTE},
                   "grants": [{"group": G_OTHER, "servers": ["learn"]}]}}
    with pytest.raises(ConfigError) as e:
        validate_document(doc)
    assert "without policy" in str(e.value)


def test_refuses_a_non_mapping_mcp_on_the_document():
    doc = _doc()
    doc["mcp"] = ["not", "a", "mapping"]
    with pytest.raises(ConfigError) as e:
        validate_document(doc)
    assert "must be a mapping" in str(e.value)


def test_without_settings_in_a_row_nothing_changes():
    """Each policy for a group has its servers and nothing else, before the one for everybody."""
    doc = _doc(MCP)
    learn, m365 = ({"name": name, **entry} for name, entry in MCP["catalog"].items())
    expected = {**doc["gateway"], "managed": {"policies": [
        {"match": {"groups": [G_FIRST]}, "desktop": {"managedMcpServers": [learn, m365]}},
        {"match": {"groups": [G_SECOND]}, "desktop": {"managedMcpServers": [dict(learn)]}},
        *render_managed_block(doc["policy"], None)["policies"]]}}
    assert render_gateway_yaml(doc) == yaml.safe_dump(expected, sort_keys=False,
                                                      allow_unicode=True, width=1000)


def _row(settings=None, servers=("learn",), fleet=True, **mcp) -> dict:
    row = {"group": G_FIRST, "servers": list(servers)}
    if settings is not None:
        row["settings"] = settings
    doc = _doc({**MCP, "grants": [{"group": G_SECOND, "servers": ["learn"]}, row], **mcp})
    return {**doc, "fleet": fleet_section()} if fleet else doc


def test_a_row_may_have_settings_and_no_servers():
    validate_document(_row({}, servers=()))
    validate_document(_row({"claude": {"disableAutoMode": "disable", "sandbox": {}},
                            "desktop": {"autoModeEnabled": None}}))
    validate_document(_row(everyone=["m365"]))


TYPED = "sk-abcdefgh12345"


@pytest.mark.parametrize("doc, message", [
    (_row(3), r"mcp\.grants\[1\]\.settings must be a mapping with `claude` and `desktop`"),
    (_row(None, servers=()), r"mcp\.grants\[1\]\.servers must be a non-empty list"),
    (_row({"claude": []}), r"settings\.claude must be a mapping"),
    (_row({"cli": {}}), "settings must be a mapping with `claude` and `desktop`"),
    (_row({"claude": {TYPED: 1}}), r"settings\.claude has an unknown key"),
    (_row({"claude": {"claudeMd": "x"}}), r"settings\.claude has an unknown key"),
    (_row({"claude": {"sandbox": None}}), r"settings\.claude\.sandbox can't be null"),
    (_row({"claude": {"permissions": {"ask": None}}}),
     r"settings\.claude\.permissions can't hold a null"),
    (_row({"claude": {"sandbox": {"network": {"allowedDomains": None}}}}),
     r"settings\.claude\.sandbox can't hold a null"),
    (_row({"claude": {"allowedMcpServers": [{"serverName": None}]}}),
     r"settings\.claude\.allowedMcpServers can't hold a null"),
    (_row({"claude": {"allowManagedHooksOnly": "yes"}}),
     r"mcp\.grants\[1\]\.settings: security\.allowManagedHooksOnly may only be true or false"),
    (_row({"claude": {"env": {"DISABLE_TELEMETRY": TYPED}}}),
     r"literal secret at mcp\.grants\[1\]\.settings\..*users or devices receive this text"),
    (_row({"desktop": {"nonsense": 1}}), r"settings\.desktop has an unknown key"),
    (_row({"desktop": {"managedMcpServers": []}}),
     r"settings\.desktop can't hold managedMcpServers"),
    (_row({"desktop": {"banner": None}}), r"settings\.desktop\.banner can't be null"),
    (_row({"desktop": {"autoModeEnabled": "yes"}}),
     r"mcp\.grants\[1\]\.settings: fleet\.policy\.autoModeEnabled: must be true or false"),
    (_row({"desktop": {"autoUpdaterEnforcementHours": 9999}}),
     r"mcp\.grants\[1\]\.settings: fleet\.policy\.autoUpdaterEnforcementHours: "),
    (_row({"desktop": {"isLocalDevMcpEnabled": "yes"}}),
     r"mcp\.grants\[1\]\.settings: .*isLocalDevMcpEnabled"),
    (_row({"desktop": {"builtinToolPolicy": {"Task": "ask-session"}}}),
     r"mcp\.grants\[1\]\.settings: fleet\.policy\.builtinToolPolicy: every value must be"),
    (_row({"desktop": {"builtinToolPolicy": {}}}),
     r"mcp\.grants\[1\]\.settings: fleet\.policy\.builtinToolPolicy: every value must be"),
    (_row(everyone=["learn", "typed"]), r"mcp\.everyone\[1\] is not in mcp\.catalog"),
    (_row(everyone="learn"), r"mcp\.everyone must be a list of catalog names"),
    (_row(everyone=["learn", "m365", "learn"]), r"mcp\.everyone\[2\] is there twice"),
    (_row(everyone=["learn"], fleet=False), r"mcp\.everyone needs a fleet section"),
])
def test_a_row_that_cannot_work_is_refused(doc, message):
    with pytest.raises(ConfigError, match=message) as e:
        validate_document(doc)
    assert TYPED not in str(e.value) and "typed" not in str(e.value)
