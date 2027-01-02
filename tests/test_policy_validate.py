import copy
import itertools

import pytest

from app.control_plane.fleet import validate_fleet
from app.control_plane.model import attach_policy, import_gateway_yaml, render_checked
from app.control_plane.policy.fragments import AGENTS, PolicyError, render_fragments
from app.control_plane.policy.keys import MODEL_VARS
from app.control_plane.policy.merge import LANE_SETTABLE, merge_fragments, render_managed_block
from app.control_plane.policy.validate import (_check_served_desktop, policy_warnings,
                                               validate_policy)
from app.control_plane.validate_gateway_config import warn_text
from tests.test_policy_merge import (fleet_policy_fixture, fleet_section,
                                     policy_with_desktop_rows, policy_with_lane)
from tests.test_policy_model import FIXTURE

SIGNATURE = "isDesktopExtensionSignatureRequired"


def test_a_policy_without_an_overlay_is_valid():
    p = policy_with_lane()
    assert not [section for section in p if "overlay" in section]
    validate_policy(p)


def test_a_policy_with_an_overlay_is_refused():
    p = policy_with_lane()
    p["overlay"] = {"chatTabEnabled": True}
    with pytest.raises(PolicyError, match="policy has an unknown section"):
        validate_policy(p)


def test_a_fable_default_may_be_served():
    p = policy_with_lane()
    p["gateway_env"]["ANTHROPIC_DEFAULT_FABLE_MODEL"] = "claude-fable-5[1m]"
    validate_policy(p)


@pytest.mark.parametrize("suffix", ["_NAME", "_DESCRIPTION"])
def test_a_fable_default_must_carry_its_own_version_in_the_text(suffix):
    var = "ANTHROPIC_DEFAULT_FABLE_MODEL"
    p = policy_with_lane()
    p["gateway_env"].update({var: "claude-fable-5-2[1m]", var + suffix: "Fable 5.1"})
    with pytest.raises(PolicyError, match=f"gateway_env.{var}{suffix} breaks the triple"):
        validate_policy(p)
    p["gateway_env"][var + suffix] = "Fable 5.2"
    validate_policy(p)


def test_a_fable_name_without_a_model_is_refused():
    p = policy_with_lane()
    p["gateway_env"]["ANTHROPIC_DEFAULT_FABLE_MODEL_NAME"] = "Fable 5.2"
    with pytest.raises(PolicyError, match="FABLE_MODEL_NAME is set without"):
        validate_policy(p)


def mutate(path: str, value):
    p = policy_with_lane()
    node = p
    parts = path.split(".")
    for part in parts[:-1]:
        node = node[part]
    if value is ...:
        del node[parts[-1]]
    else:
        node[parts[-1]] = value
    return p


@pytest.mark.parametrize("path,value,match", [
    ("security.forceLoginMethod", "gateway", "forbidden key"),
    ("mcp.policyHelper", "/x", "forbidden key"),
    ("base.model", "claude-opus-5", "must not ship"),
    ("base.availableModels", ["x"], "must not ship"),
    ("gateway_env.ANTHROPIC_DEFAULT_OPUS_MODEL_NAME", "Opus 4.8", "triple"),
    ("gateway_env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1", "NONESSENTIAL"),
    ("base.parentSettingsBehavior", "overwrite", "may only be merge or first-wins"),
    ("base.parentSettingsBehavior", ["merge"], "may only be merge or first-wins"),
    ("base.wslInheritsWindowsSettings", "false", "may only be true or false"),
    ("mcp.allowManagedMcpServersOnly", 1, "may only be true or false"),
    ("security.permissions.disableBypassPermissionsMode", "allow", "may only be disable"),
    ("base.requiredMinimumVersion", "two", "must be a version such as 2.1.323"),
    ("base.minimumVersion", "2.1", "must be a version such as 2.1.323"),
    ("base.requiredMaximumVersion", 3, "must be a version such as 2.1.323"),
    ("api_key_helper.windows", "C:/helper.cmd", "%USERPROFILE%"),
    ("api_key_helper.linux", "/opt/helper.sh", "must contain .HOME"),
    ("api_key_helper.macos", ["$HOME/helper.sh"], "must contain .HOME"),
    ("api_key_helper.linux", "", "must contain .HOME"),
    ("api_key_helper.window", "%USERPROFILE%/helper.cmd", "takes only linux, macos, windows"),
    ("api_key_helper", "$HOME/helper.sh", "api_key_helper must be a mapping"),
    ("base.totallyNewKey", 1, "unknown key"),
    ("gateway_env.ANTHROPIC_DEFAULT_OPUS_MODLE", "claude-opus-5[1m]", "unknown env var"),
    ("otel.env.OTEL_EXPORTER_OTLP_ENDPOIN", "https://otel.example.com", "unknown env var"),
    ("lanes.gateway.cli.set_env.DISABLE_LOGIN_COMAND", "0", "unknown env var"),
    ("lanes.gateway.cli.drop_env", ["OTEL_LOGS_EXPORTR"], "unknown env var"),
    ("gateway_env.ANTHROPIC_API_KEY", "x", "literal secret"),
    ("gateway_env.ANTHROPIC_API_KEY", "${file:/secrets/key.f5807c2f}", "literal secret"),
    ("gateway_env.ANTHROPIC_API_KEY", "${ANTHROPIC_API_KEY}", "never ship"),
    ("lanes.gateway.cli.set_env.ANTHROPIC_AUTH_TOKEN", "${T}", "never ship"),
    ("gateway_env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1", "turns off automatic updates"),
    ("lanes.gateway.desktop.set_env", {"DO_NOT_TRACK": "1"}, "takes only `set`"),
    ("lanes.gateway.desktop.drop", ["chatTabEnabled"], "takes only `set`"),
    ("lanes.gateway.cli.drop_keys", "apiKeyHelper", "list of key names"),
    ("lanes.gateway.desktop.set", ["x"], "must be a mapping"),
    *[("lanes.gateway.settings_under", bad, "lanes.gateway.settings_under may only be cli or code")
      for bad in ("settings", "", 3)],
    # Wrong-typed leaves through the raw JSON editors: a named path, never an AttributeError.
    ("gateway_env.ANTHROPIC_DEFAULT_OPUS_MODEL", 5, "must be a string"),
    ("otel.env", "oops", "otel.env must be a mapping"),
    ("gateway_env", "oops", "gateway_env must be a mapping"),
    ("security.permissions", [], "must be a mapping"),
    ("security.permissions.ask", "Bash(x)", "list of rule strings"),
    ("mcp.allowedMcpServers", "notalist", "must be a list"),
    ("mcp.allowedMcpServers", [{"serverUrlPattern": "https://x/*"}], r"allowedMcpServers\[0\]"),
    # serverName is matched EXACTLY: each of these is a row that
    # validates as a well-formed entry and then never fires on a single device.
    ("mcp.allowedMcpServers", [{"serverName": "db-*"}], "no wildcards"),
    ("mcp.allowedMcpServers", [{"serverName": "db-?rod"}], "no wildcards"),
    ("mcp.allowedMcpServers", [{"serverName": " serena"}], "whitespace"),
    ("mcp.allowedMcpServers", [{"serverName": "serena\t"}], "whitespace"),
    ("mcp.allowedMcpServers", [{"serverName": ""}], "non-empty string"),
    ("mcp.allowedMcpServers", [{"serverName": 5}], "non-empty string"),
    ("gateway_env.ANTHROPIC_DEFAULT_HAIKU_MODEL", "", "HAIKU_MODEL is empty; remove it"),
    ("gateway_env.ANTHROPIC_CUSTOM_MODEL_OPTION", " ", "MODEL_OPTION is empty; remove it"),
    ("lanes.gateway.cli", "oops", "lanes.gateway.cli must be a mapping"),
    ("lanes.gateway.cli.set_env", ["x"], "set_env must be a mapping"),
    ("lanes.gateway.cli.set_env", {"DO_NOT_TRACK": 1}, "set_env values must be strings"),
    ("base.companyAnnouncements", "x", "base.companyAnnouncements must be a list"),
    ("security.permissions.extra", 1, "unknown key in security.permissions"),
    ("security.permissions.defaultMode", "bypassPermissions", "defaultMode may only be default"),
    ("security.permissions.defaultMode", "manual", "defaultMode may only be default"),
    ("security.permissions.defaultMode", ["plan"], "defaultMode may only be default"),
    ("security.permissions.blockReadsOutsideWorkingDirectories", "yes",
     "may only be true or false"),
    ("lanes.gateway.cli.set.permissions", {"defaultMode": "bypassPermissions"}, "content key"),
    ("base.minimumVersion", "٢.١.٣٢٣", "must be a version such as 2.1.323"),
    ("security.disableAutoMode", "off", "security.disableAutoMode may only be disable"),
    ("security.disableAutoMode", False, "security.disableAutoMode may only be disable"),
    ("security.allowManagedPermissionRulesOnly", "true", "may only be true or false"),
    ("security.allowManagedHooksOnly", 1, "may only be true or false"),
    ("mcp.disableSideloadFlags", "yes", "may only be true or false"),
    ("base.cleanupPeriodDays", 0, "base.cleanupPeriodDays must be a whole number of at least 1"),
    ("base.cleanupPeriodDays", "30", "must be a whole number of at least 1"),
    ("base.cleanupPeriodDays", True, "must be a whole number of at least 1"),
    ("security.sandbox", [], "security.sandbox must be a mapping"),
])
def test_rules(path, value, match):
    with pytest.raises(PolicyError, match=match):
        validate_policy(mutate(path, value))


@pytest.mark.parametrize("path,value", [
    ("security.disableAutoMode", "disable"),
    ("security.allowManagedPermissionRulesOnly", True),
    ("security.allowManagedHooksOnly", True),
    ("mcp.disableSideloadFlags", True),
    ("base.cleanupPeriodDays", 1),
    ("base.cleanupPeriodDays", 3650),
    ("security.sandbox", {"enabled": True, "allowUnsandboxedCommands": False}),
    ("security.sandbox", {"credentials": {"files": [{"path": "~/.aws/credentials",
                                                     "mode": "deny"}]}}),
])
def test_a_lock_is_served_as_it_was_set(path, value):
    policy = mutate(path, value)
    validate_policy(policy)
    served = render_managed_block(policy, None)["policies"][-1]["cli"]
    assert served[path.rsplit(".", 1)[-1]] == value


def test_a_long_claude_md_warns_and_a_short_one_is_fine():
    p = policy_with_lane()
    for lines, warned in ((0, False), (1, False), (40, False), (41, True), (60, True)):
        p["claude_md"] = "\n".join(f"- line {i}" for i in range(lines)) + "\n"
        validate_policy(p)
        assert sum(f"claude_md has {lines} lines" in w
                   for w in policy_warnings(p, None)) == warned, lines
    p["claude_md"] = "- a\n<!--\n" + "note\n" * 60 + "-->\n"       # comments don't ship
    assert not any("claude_md" in w for w in policy_warnings(p, None))


def test_secret_shaped_value_is_rejected_in_policy():
    """Everything here reaches users, and the gateway would fill in a reference, so the message
    must not advise one."""
    with pytest.raises(PolicyError, match="literal secret.*receive this text, so remove it") as e:
        validate_policy(mutate("otel.env.OTEL_EXPORTER_OTLP_HEADERS", "Bearer abcdef"))
    assert "${" not in str(e.value) and "ENV_NAME" not in str(e.value)


def test_lane_present_and_wellformed():
    p = policy_with_lane()
    p["lanes"]["gateway"]["cli"]["set"]["companyAnnouncements"] = "not a list"
    with pytest.raises(PolicyError, match="companyAnnouncements"):
        validate_policy(p)


def test_missing_section_names_it():
    p = policy_with_lane()
    del p["otel"]
    with pytest.raises(PolicyError, match="missing otel"):
        validate_policy(p)


def test_a_claude_md_in_any_language_is_accepted():
    p = policy_with_lane()
    p["claude_md"] = "# Правила — 规则\n- snow ☃\n"
    validate_policy(p)
    assert render_fragments(p)[AGENTS].endswith("# Правила -- 规则\n- snow ☃\n")
    assert render_managed_block(p, None)["policies"][0]["cli"]["claudeMd"] == p["claude_md"]


def test_lane_cannot_smuggle_past_served_block_invariants():
    """A lane drop/set must not bypass a rule the fragments satisfy: the validator
    re-checks the RENDERED served block."""
    cases = [
        (lambda lane: lane["cli"]["drop_keys"].remove("apiKeyHelper"), "apiKeyHelper"),
        (lambda lane: lane["cli"]["drop_env"].append("ANTHROPIC_DEFAULT_OPUS_MODEL"),
         "served env.ANTHROPIC_DEFAULT_OPUS_MODEL_NAME is set without"),
        (lambda lane: lane["cli"]["set_env"].update(ANTHROPIC_DEFAULT_OPUS_MODEL=""),
         "served env.ANTHROPIC_DEFAULT_OPUS_MODEL is empty"),
        (lambda lane: lane["cli"]["set_env"].update(
            ANTHROPIC_DEFAULT_OPUS_MODEL_NAME="Opus 4.8"),
         "served env.ANTHROPIC_DEFAULT_OPUS_MODEL_NAME breaks the triple"),
        (lambda lane: lane["cli"]["set_env"].update(
            ANTHROPIC_DEFAULT_FABLE_MODEL="claude-fable-5-2[1m]",
            ANTHROPIC_DEFAULT_FABLE_MODEL_NAME="Fable 5.1"),
         "served env.ANTHROPIC_DEFAULT_FABLE_MODEL_NAME breaks the triple"),
        (lambda lane: lane["cli"]["set_env"].update(
            CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"), "NONESSENTIAL"),
        (lambda lane: lane["cli"]["drop_keys"].append("permissions"), "block lost permissions"),
        (lambda lane: lane["cli"]["drop_keys"].append("claudeMd"), "block lost claudeMd"),
        (lambda lane: lane["cli"]["drop_keys"].append("env"), "block lost env"),
    ]
    for (mutate_lane, match), key in itertools.product(cases, ("cli", "code")):
        p = policy_with_lane()
        p["lanes"]["gateway"]["settings_under"] = key
        mutate_lane(p["lanes"]["gateway"])
        with pytest.raises(PolicyError, match=match):
            validate_policy(p)


def test_known_env_covers_every_name_the_fixture_ships():
    from app.control_plane.policy.keys import KNOWN_ENV
    p = policy_with_lane()
    shipped = set(p["gateway_env"]) | set(p["otel"]["env"]) | \
        set(p["lanes"]["gateway"]["cli"]["set_env"])
    assert shipped <= KNOWN_ENV
    assert "ANTHROPIC_DEFAULT_OPUS_MODEL_DESCRIPTION" in KNOWN_ENV


def test_dropping_a_refused_env_name_is_allowed():
    p = policy_with_lane()
    p["lanes"]["gateway"]["cli"]["drop_env"].append("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
    validate_policy(p)   # the safe direction


def test_desktop_refused_keys_cannot_enter_by_any_door():
    """project_desktop filters refused keys out, a lane may not SET one, and the served block is
    checked once more for a key that got past both."""
    from app.control_plane.fleet import (GATEWAY_DESKTOP_REFUSED, POLICY_KEY_ALIASES,
                                         project_desktop)
    assert set(GATEWAY_DESKTOP_REFUSED).isdisjoint(LANE_SETTABLE["desktop"])

    # An ALIAS is excluded from the sweep and asserted separately below. It is refused as the
    # raw key someone typed, but project_desktop canonicalizes it to a key the gateway
    # ACCEPTS -- that is a rename, not a leak, and folding it into the sweep would force the
    # test to demand attribution be dropped.
    refused = set(GATEWAY_DESKTOP_REFUSED) - set(POLICY_KEY_ALIASES)
    assert refused, "the sweep must not be emptied by the alias exclusion"
    leaked = project_desktop({k: "x" for k in refused})
    assert leaked == {}, leaked

    with pytest.raises(PolicyError, match="desktop.otlpEndpoint would be refused by the gateway"):
        _check_served_desktop({"otlpEndpoint": "x"})

    # The alias half, stated rather than skipped.
    assert project_desktop({"enduserAttribution": "x"}) == {"endUserAttribution": "x"}


def test_a_desktop_row_without_a_fleet_section_is_refused():
    """No desktop block is served without a fleet section, so the rows would be lost silently."""
    with pytest.raises(PolicyError, match="desktop.set needs a fleet section"):
        validate_policy(policy_with_desktop_rows())


def test_a_served_tool_policy_must_be_a_mapping():
    with pytest.raises(PolicyError, match="must be a mapping"):
        validate_policy(policy_with_lane(), {**fleet_policy_fixture(), "builtinToolPolicy": "ask"})


@pytest.mark.parametrize("key,value", [
    ("builtinToolPolicy", {"Task": "allow"}), ("coworkEgressAllowedHosts", ["a.example"]),
    ("disableAutoUpdates", True), ("autoUpdaterEnforcementHours", 24),
    *((key, False) for key in ("isDesktopExtensionEnabled", SIGNATURE,
                               "disableNonessentialTelemetry", "otlpTracesEnabled",
                               "toolSearchEnabled", "endUserAttribution"))])
def test_a_desktop_value_is_the_operators_choice_and_may_be_left_out(key, value):
    fleet_policy = {**fleet_policy_fixture(), key: value}
    validate_policy(policy_with_lane(), fleet_policy)
    del fleet_policy[key]
    validate_policy(policy_with_lane(), fleet_policy)


def test_no_desktop_key_is_required():
    validate_policy(policy_with_lane(), {})
    assert render_managed_block(policy_with_lane(), {})["policies"][0]["desktop"] == {}


def test_a_legacy_spelling_document_still_serves_attribution_on_the_desktop_lane():
    """project_desktop canonicalizes. Without it, a document storing the old
    `enduserAttribution` (the fixture does; /config/import can bring one in) would project to a
    block with NO attribution key."""
    fleet_policy = fleet_policy_fixture()
    fleet_policy["enduserAttribution"] = fleet_policy.pop("endUserAttribution", True)
    validate_policy(policy_with_lane(), fleet_policy=fleet_policy)     # must not raise
    served = render_managed_block(policy_with_lane(), fleet_policy)["policies"][0]["desktop"]
    assert served["endUserAttribution"] is True


@pytest.mark.parametrize("key,value,wrong", [
    ("coworkEgressAllowedHosts", ["a.example"], "a.example"),
    ("otlpTracesEnabled", False, "false"),
    ("disableAutoUpdates", True, "true"), ("autoUpdaterEnforcementHours", 24, 73),
    ("toolSearchEnabled", False, 0), (SIGNATURE, False, "false")])
def test_a_lane_row_sets_a_key_only_where_fleet_policy_does_not(key, value, wrong):
    fleet_policy = fleet_policy_fixture()
    p = policy_with_desktop_rows()
    rows = p["lanes"]["gateway"]["desktop"]["set"]
    rows[key] = value
    with pytest.raises(PolicyError, match=rf"desktop.set \['{key}'\] would override fleet.policy"):
        validate_policy(p, fleet_policy)
    del fleet_policy[key]
    validate_policy(p, fleet_policy)
    rows[key] = wrong                            # fleet.policy's own check doesn't see a lane row
    with pytest.raises(PolicyError, match=f"desktop.set.{key}: must be"):
        validate_policy(p, fleet_policy)


def test_a_lane_set_may_not_shadow_a_fleet_policy_key():
    """fleet.policy feeds both bootstrap servers. apply_lane applies the lane
    `set` AFTER the projection, so a row naming a fleet.policy key would serve the lane's value
    at the gateway and the fleet.policy value at the Office service -- one key, two values --
    while /config/fleet badges it "Both lanes". 10 of LANE_SETTABLE["desktop"] are permitted
    policy keys, so this is reachable, not theoretical."""
    fp = fleet_policy_fixture()
    assert "chatTabEnabled" in fp and "chatTabEnabled" in LANE_SETTABLE["desktop"]
    p = policy_with_desktop_rows()
    p["lanes"]["gateway"]["desktop"]["set"]["chatTabEnabled"] = True
    with pytest.raises(PolicyError, match="would override fleet.policy"):
        validate_policy(p, fleet_policy=fp)


def test_desktop_rows_that_fleet_policy_does_not_carry_are_valid():
    validate_policy(policy_with_desktop_rows(), fleet_policy_fixture())


def test_serverurl_patterns_keep_their_wildcards():
    """The trap in the serverName guard: serverUrl is a PATTERN and some fixture rows carry
    `*`. If the wildcard check ever migrates onto serverUrl, the fixture's allowlist
    stops validating. This fails if it does."""
    p = policy_with_lane()
    assert any("*" in e.get("serverUrl", "") for e in p["mcp"]["allowedMcpServers"])
    p["mcp"]["allowedMcpServers"] = [{"serverUrl": "https://tools.example.com/*"},
                                     {"serverName": "serena"}]
    validate_policy(p)


# ---- choices that are yours ------------------------------------------------------------------

@pytest.mark.parametrize("var", MODEL_VARS)
def test_a_model_default_is_optional_in_the_policy_and_in_the_lane(var):
    names = (var, f"{var}_NAME", f"{var}_DESCRIPTION")
    p = policy_with_lane()
    for name in names:
        del p["gateway_env"][name]
    validate_policy(p)
    p = policy_with_lane()
    p["lanes"]["gateway"]["cli"]["drop_env"].extend(names)
    validate_policy(p)
    for name in names[1:]:
        p = policy_with_lane()
        del p["gateway_env"][var]
        del p["gateway_env"][({*names[1:]} - {name}).pop()]
        with pytest.raises(PolicyError, match=f"gateway_env.{name} is set without {var}"):
            validate_policy(p)


def test_the_helper_for_an_api_key_is_optional():
    p = policy_with_lane()
    p["api_key_helper"] = {"macos": "$HOME/key.sh"}
    validate_policy(p)
    assert merge_fragments(p, "macos")["apiKeyHelper"] == "$HOME/key.sh"
    assert "apiKeyHelper" not in merge_fragments(p, "linux")
    assert "apiKeyHelper" not in merge_fragments(p, "windows")
    for absent in ({}, None):
        p["api_key_helper"] = absent
        if absent is None:
            del p["api_key_helper"]
        validate_policy(p)
        assert not [o for o in ("linux", "macos", "windows")
                    if "apiKeyHelper" in merge_fragments(p, o)]


def test_the_telemetry_endpoint_and_protocol_are_optional():
    p = policy_with_lane()
    p["otel"] = {"env": {}}
    validate_policy(p)
    p["otel"] = {}
    validate_policy(p)
    p["otel"] = {"env": {"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc",
                         "OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.other.example:4318/v1"}}
    validate_policy(p)


@pytest.mark.parametrize("var", ["ANTHROPIC_BASE_URL", "OTEL_EXPORTER_OTLP_ENDPOINT"])
@pytest.mark.parametrize("where", ["gateway_env", "otel.env", "lanes.gateway.cli.set_env"])
def test_a_served_address_must_be_https(where, var):
    for good in ("https://a.example", "https://a.example:8443/x", "http://localhost:4318",
                 "http://127.0.0.1:8080/v1"):
        validate_policy(mutate(f"{where}.{var}", good))
    for bad in ("http://a.example", "http://localhost.a.example", "http://localhost@a.example",
                "https://user:pw@a.example", "a.example", "", "ftp://a.example", "https://",
                "https://${HOST}/x", "https://a.example/ b", "http://169.254.169.254/"):
        with pytest.raises(PolicyError, match=rf"{where}.{var} must be an https:// URL|literal"):
            validate_policy(mutate(f"{where}.{var}", bad))


def warnings_of(policy: dict, fleet_policy: dict | None = None) -> list[str]:
    """Every warning a save would show, from both sources."""
    validate_policy(policy, fleet_policy)
    fleet = None if fleet_policy is None else {**fleet_section(), "policy": fleet_policy}
    if fleet:
        validate_fleet(fleet)
    rendered = render_checked(attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy,
                                            fleet=fleet))
    return warn_text(rendered) + policy_warnings(policy, fleet_policy)


@pytest.mark.parametrize("path,value,name", [
    ("security.permissions.disableBypassPermissionsMode", ..., "disableBypassPermissionsMode"),
    ("mcp.allowManagedMcpServersOnly", False, "allowManagedMcpServersOnly"),
    ("mcp.allowManagedMcpServersOnly", ..., "allowManagedMcpServersOnly"),
    ("base.parentSettingsBehavior", "first-wins", "parentSettingsBehavior"),
    ("base.parentSettingsBehavior", ..., "parentSettingsBehavior"),
    ("lanes.gateway.cli.set.parentSettingsBehavior", "first-wins", "parentSettingsBehavior"),
    ("base.wslInheritsWindowsSettings", False, "wslInheritsWindowsSettings"),
    ("base.wslInheritsWindowsSettings", ..., "wslInheritsWindowsSettings"),
])
def test_a_less_strict_choice_is_shown_exactly_once(path, value, name):
    before = warnings_of(policy_with_lane())
    assert not [w for w in before if name in w]
    after = warnings_of(mutate(path, value))
    assert len([w for w in after if name in w]) == 1 and len(after) == len(before) + 1, after


def test_a_lane_that_drops_a_strict_choice_is_shown():
    p = policy_with_lane()
    p["lanes"]["gateway"]["cli"]["drop_keys"] += ["allowManagedMcpServersOnly",
                                                  "parentSettingsBehavior"]
    after = warnings_of(p)
    assert len([w for w in after if "allowManagedMcpServersOnly" in w]) == 1
    assert len([w for w in after if "parentSettingsBehavior" in w]) == 1


def test_a_task_policy_that_does_not_ask_is_shown_exactly_once():
    fleet_policy = fleet_policy_fixture()
    assert not [w for w in warnings_of(policy_with_lane(), fleet_policy) if "Task" in w]
    fleet_policy["builtinToolPolicy"]["Task"] = "allow"
    assert len([w for w in warnings_of(policy_with_lane(), fleet_policy) if "Task" in w]) == 1


def test_a_strict_policy_has_no_warnings_of_its_own():
    assert policy_warnings(policy_with_lane(), None) == []
    assert policy_warnings(policy_with_desktop_rows(), fleet_policy_fixture()) == []


def test_unsigned_extensions_allowed_by_a_lane_row_are_shown():
    p, fleet_policy = policy_with_desktop_rows(), fleet_policy_fixture()
    rows = p["lanes"]["gateway"]["desktop"]["set"]
    del fleet_policy[SIGNATURE], fleet_policy["isDesktopExtensionEnabled"]
    assert policy_warnings(p, fleet_policy) == []            # extensions are off by default
    for change in ({SIGNATURE: False}, {"isDesktopExtensionEnabled": True}):
        rows.update(change)
        assert len([w for w in policy_warnings(p, fleet_policy) if SIGNATURE in w]) == 1
        for key in change:
            del rows[key]
    rows.update({SIGNATURE: True, "isDesktopExtensionEnabled": True})
    assert policy_warnings(p, fleet_policy) == []
    # fleet_warnings reports what fleet.policy itself allows
    assert policy_warnings(policy_with_lane(), {**fleet_policy_fixture(), SIGNATURE: False}) == []


def test_an_ended_tab_key_on_the_gateway_lane_is_shown_as_a_warning():
    p, fleet_policy = policy_with_lane(), fleet_policy_fixture()
    del fleet_policy["chatTabEnabled"]      # a key may be set in only one of the two places
    p["lanes"]["gateway"]["desktop"]["set"] = {"chatTabEnabled": False}
    validate_policy(p, fleet_policy)
    assert len(found := policy_warnings(p, fleet_policy)) == 1
    assert "lanes.gateway.desktop.set.chatTabEnabled" in found[0] and "desktopHome" in found[0]
    assert policy_warnings(p, {**fleet_policy, "desktopHome": "standard"}) == []


def test_a_fleet_lane_problem_is_not_reported_for_the_gateway_lane_too():
    fleet_policy = {**fleet_policy_fixture(), "sessionRetentionHold": True,
                    "chatSessionRetentionDays": 90, "coworkTabEnabled": False}
    assert policy_warnings(policy_with_desktop_rows(), fleet_policy) == []


JUNK = (None, 3, 1.5, True, "x", "", [], [None], ["x"], {}, {"x": None}, {None: 1}, (1,), {1})


def test_warnings_never_raise():
    whole = policy_with_desktop_rows()

    def paths(node, path=()):
        yield path
        for key, child in node.items() if isinstance(node, dict) else ():
            yield from paths(child, (*path, key))
    for junk in JUNK:
        assert isinstance(policy_warnings(junk, junk), list)
        assert isinstance(policy_warnings(whole, junk), list)
        for path in list(paths(whole))[1:]:
            changed = copy.deepcopy(whole)
            node = changed
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = junk
            assert isinstance(policy_warnings(changed, fleet_policy_fixture()), list)


@pytest.mark.parametrize("mode", ["default", "acceptEdits", "plan", "auto", "dontAsk"])
def test_every_other_starting_mode_is_allowed_with_or_without_the_lock(mode):
    p = mutate("security.permissions.defaultMode", mode)
    validate_policy(p)
    del p["security"]["permissions"]["disableBypassPermissionsMode"]
    warnings_of(p)


def test_the_starting_modes_are_the_ones_desktop_may_start_in():
    from app.control_plane.fleet import _GROUP6_ENUM
    from app.control_plane.validate_gateway_config import DEFAULT_MODES, DESKTOP_MODES
    desktop = _GROUP6_ENUM["codeDefaultPermissionMode"]
    assert DESKTOP_MODES == desktop
    assert DEFAULT_MODES == tuple({"manual": "default"}.get(m, m) for m in desktop)


@pytest.mark.parametrize("model,name", [
    ("my-opus", "Opus 5.6"), ("us.anthropic.claude-opus-5-5-v1:0", "Our Opus 4.1"),
    ("claude-3-5-sonnet-20241022", "Sonnet"), ("claude-opus-5-5", "Opus"),
    ("claude-opus-5-5[1m]", "Best for long work, 1M context, up to 200K out, runs 10 agents"),
    ("claude-haiku-4-5-20251001", "Haiku 4.5"), ("claude-opus-4-20250514", "Opus 4"),
    ("claude-opus-5-5", "Opus 5-5"), ("claude-opus-5-5", "2.5x faster"),
    ("claude-opus-5", "$4.50 per million"), ("claude-opus-5-5", "Opus5.5"),
    ("claude-opus-5-5", "Opus version 5.5"), ("claude-opus-5-5", "Opus v5.5."),
    ("claude-opus-5-5", "Opus 1M"), ("claude-opus-5-5", "Opus 200K"),
    ("claude-opus-5-5", "Opus 2.5x faster"), ("claude-opus-5-5", "Costs more than Sonnet 5.6"),
    ("claude-opus-5-5", "Opus 5.5, better than Opus 5"), ("claude-opus-5-5", "The 5.6 model")])
def test_a_name_without_a_version_or_an_id_of_another_form_passes(model, name):
    p = policy_with_lane()
    var = "ANTHROPIC_DEFAULT_OPUS_MODEL"
    p["gateway_env"].update({var: model, f"{var}_NAME": name, f"{var}_DESCRIPTION": name})
    validate_policy(p)


@pytest.mark.parametrize("model,name", [
    ("claude-opus-5-5", "Opus 5.6"), ("claude-opus-5-5[1m]", "opus 5"),
    ("claude-opus-5", "Opus 5.5"), ("claude-opus-5-5", "Opus5.6"),
    ("claude-opus-5-5", "Opus v5.6"),
    ("claude-opus-5-5", "Opus version 6"), ("claude-opus-5-5", "Opus 5-6"),
    ("claude-opus-5-5", "Opus 5."), ("claude-opus-5-5", "claude-opus-5-6"),
    ("claude-opus-4-5-20251101", "Opus 5.5")])
def test_a_name_with_another_version_than_the_id_is_refused(model, name):
    var = "ANTHROPIC_DEFAULT_OPUS_MODEL"
    for suffix in ("_NAME", "_DESCRIPTION"):
        p = policy_with_lane()
        p["gateway_env"].update({var: model, f"{var}_NAME": "Opus", f"{var}_DESCRIPTION": "Opus"})
        p["gateway_env"][var + suffix] = name
        with pytest.raises(PolicyError, match=f"{var}{suffix} breaks the triple"):
            validate_policy(p)


@pytest.mark.parametrize("path,value,message", [
    ("base.companyAnnouncements", [1], "base.companyAnnouncements must be a list of texts"),
    ("lanes.gateway.cli.set.companyAnnouncements", ["a", None],
     "lanes.gateway.cli.set.companyAnnouncements must be a list of texts"),
    ("base.autoUpdatesChannel", 3, "base.autoUpdatesChannel must be text"),
])
def test_a_raw_section_cannot_store_what_the_forms_cannot_show(path, value, message):
    with pytest.raises(PolicyError, match=message):
        validate_policy(mutate(path, value))


def test_the_warning_about_wsl_says_where_the_setting_counts():
    [warning] = [w for w in policy_warnings(mutate("base.wslInheritsWindowsSettings", False), None)
                 if "wslInheritsWindowsSettings" in w]
    assert "exported files" in warning and "ignores it from the gateway" in warning
