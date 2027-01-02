import json
from pathlib import Path

import pytest

from app.control_plane.model import (attach_policy, import_gateway_yaml, render_served_block,
                                     validate_document)
from app.control_plane.policy.sections import (PROTECTION, TEMPLATE_SWITCHES, TEMPLATES,
                                               apply_section, section_form)
from app.control_plane.starter import starter_sections
from app.control_plane.tiers import (HELD_OUT_ASK, HELD_OUT_CLAUDE, HELD_OUT_DESKTOP, TIERS,
                                     apply_tier, differences, row_settings, tier_of)

MINIMAL = (Path(__file__).parent / "fixtures/gateway.minimal.yaml").read_text()
SERVER = {"serverName": "example"}


def document() -> dict:
    return attach_policy(import_gateway_yaml(MINIMAL), **starter_sections({}))


def served(doc: dict, part: str = "cli") -> dict:
    return render_served_block(doc)["policies"][-1][part]


def without_desktop(doc: dict) -> dict:
    return {key: value for key, value in doc.items() if key != "fleet"}


def test_the_tiers_hold_the_same_keys_and_only_a_held_out_one_may_be_unset():
    assert list(TIERS) == ["Personal", "Team", "Company", "Regulated"]
    for half, held_out in (("claude", HELD_OUT_CLAUDE), ("desktop", HELD_OUT_DESKTOP)):
        values = [getattr(tier, half) for tier in TIERS.values()]
        assert all(set(v) == set(values[0]) for v in values)
        assert {k for v in values for k in v if v[k] is None} == set(held_out)
    assert [tier.claude_md for tier in TIERS.values()] == [False, True, True, True]


def test_the_tiers_have_the_values_of_the_guide():
    def values(half: str, key: str) -> list:
        return [getattr(tier, half)[key] for tier in TIERS.values()]
    for key in ("allowManagedPermissionRulesOnly", "allowManagedHooksOnly",
                "allowManagedMcpServersOnly"):
        assert values("claude", key) == [False, False, True, True], key
    assert values("claude", "disableAutoMode") == [None, None, "disable", "disable"]
    for key, expected in {
            "autoModeEnabled": [None, None, False, False],
            "isLocalDevMcpEnabled": [True, True, False, False],
            "userPluginMarketplacesEnabled": [True, False, False, False],
            "userPluginUploadsEnabled": [True, False, False, False],
            # Off when unset. False would also stop the bundles of the organization's own plugins.
            "isDesktopExtensionEnabled": [None] * 4,
            "autoUpdaterEnforcementHours": [None, None, 24, 24]}.items():
        assert values("desktop", key) == expected, key


@pytest.mark.parametrize("name", TIERS)
def test_a_tier_that_is_applied_is_recognized_valid_and_served(name):
    doc = apply_tier(document(), name)
    validate_document(doc)
    assert tier_of(doc) == name and differences(doc, name) == []
    policy = render_served_block(doc)["policies"][-1]
    assert policy["desktop"].get("autoModeEnabled") == TIERS[name].desktop["autoModeEnabled"]
    assert policy["cli"]["allowManagedHooksOnly"] is TIERS[name].claude["allowManagedHooksOnly"]


@pytest.mark.parametrize("name", TIERS)
def test_a_tier_serves_each_value_of_its_table(name):
    doc = apply_tier(document(), name)
    cli, desktop = served(doc), served(doc, "desktop")
    for key, value in TIERS[name].claude.items():
        node = cli
        for part in key.split("."):
            node = node.get(part)
        assert node == value, key
    assert {key: desktop.get(key) for key in TIERS[name].desktop} == TIERS[name].desktop
    form = section_form(doc["policy"], "protection")
    on = tuple(field for field in TEMPLATE_SWITCHES if form[field] == "on")
    assert on == TEMPLATES[TIERS[name].template]
    # The floor.
    assert cli["permissions"]["disableBypassPermissionsMode"] == "disable"
    assert cli["parentSettingsBehavior"] == "merge" and form["desktop_tools"] == "on"
    assert desktop["disableBypassPermissionsMode"] is True
    assert desktop["builtinToolPolicy"] == {"Task": "ask"}


def test_applying_a_tier_changes_neither_the_document_nor_the_table():
    doc = document()
    before = json.dumps([doc, TIERS])
    new = apply_tier(doc, "Company")
    new["policy"]["mcp"]["allowedMcpServers"].append(SERVER)
    row_settings("Company")["claude"]["allowedMcpServers"].append(SERVER)
    assert json.dumps([doc, TIERS]) == before


def test_choosing_a_tier_again_keeps_what_the_organization_wrote():
    doc = document()
    doc["policy"]["claude_md"] = "# Ours\n"
    doc["policy"]["security"]["permissions"]["ask"].append("Bash(git push *)")
    doc["policy"]["security"]["sandbox"]["network"] = {"allowedDomains": ["example.com"]}
    doc["fleet"]["policy"]["builtinToolPolicy"]["WebFetch"] = "ask"
    new = apply_tier(apply_tier(doc, "Regulated"), "Personal")
    security = new["policy"]["security"]
    assert new["policy"]["claude_md"] == "# Ours\n" and "disableAutoMode" not in security
    assert "Bash(git push *)" in security["permissions"]["ask"]
    assert security["sandbox"]["network"] == {"allowedDomains": ["example.com"]}
    assert new["fleet"]["policy"]["builtinToolPolicy"] == {"WebFetch": "ask", "Task": "ask"}
    assert "autoModeEnabled" not in new["fleet"]["policy"]


@pytest.mark.parametrize("name", TIERS)
def test_a_tier_changes_only_the_settings_of_its_table(name):
    doc = document()
    doc["site"] = {"organization": {"name": "Example"}}
    policy = doc["policy"]
    policy["gateway_env"] = {"DISABLE_TELEMETRY": "1"}
    policy["otel"] = {"env": {"OTEL_LOG_USER_PROMPTS": "0"}}
    policy["mcp"]["deniedMcpServers"] = [SERVER]
    security = policy["security"]
    security["hooks"] = {"Stop": []}
    security["sandbox"]["excludedCommands"] = ["docker *"]
    security["permissions"]["allow"] = ["Bash(ls)"]
    security["permissions"]["deny"] += PROTECTION["powershell_blocks"].rules
    lane = policy["lanes"]["gateway"]
    lane |= {"settings_under": "code", "cli": {"drop_env": ["A"], "set_env": {"B": "1"}}}
    doc["fleet"]["policy"]["chatTabEnabled"] = False

    new = apply_tier(doc, name)
    after = new["policy"]
    assert new["site"] == doc["site"]
    assert [after[part] for part in ("gateway_env", "otel")] == [
        policy[part] for part in ("gateway_env", "otel")]
    assert after["mcp"]["deniedMcpServers"] == [SERVER]
    assert after["security"]["hooks"] == {"Stop": []}
    assert after["security"]["sandbox"]["excludedCommands"] == ["docker *"]
    assert "Bash(ls)" in after["security"]["permissions"]["allow"]
    assert section_form(after, "protection")["powershell_blocks"] == "on"
    assert after["lanes"]["gateway"]["settings_under"] == "code"
    assert after["lanes"]["gateway"]["cli"] == lane["cli"]
    assert new["fleet"]["policy"]["chatTabEnabled"] is False


def test_a_setting_that_a_tier_leaves_unset_counts_when_it_is_stored():
    doc = apply_tier(document(), "Personal")
    doc["fleet"]["policy"] |= {"autoModeEnabled": False, "autoUpdaterEnforcementHours": 24}
    assert differences(doc, "Personal") == ["autoModeEnabled", "autoUpdaterEnforcementHours"]


def deny_rules(doc: dict) -> list[str]:
    return doc["policy"]["security"]["permissions"]["deny"]


@pytest.mark.parametrize("at", [0, 5, 99])
def test_a_tier_does_not_undo_a_rule_of_the_organization(at):
    doc = document()
    deny = deny_rules(doc)
    deny.remove("Read(!**/.env.example)")
    deny.insert(at, "Read(**/.env.example)")
    deny.remove("Read(~/.netrc)")                       # so that the tier has something to add
    new = apply_tier(doc, "Company")
    assert deny_rules(new) == ["Read(~/.netrc)", *deny] and tier_of(new) == "Company"


def test_an_exception_still_counts_for_a_rule_that_a_tier_adds():
    doc = document()
    deny_rules(doc).remove("Read(**/.env.*)")
    after = deny_rules(apply_tier(doc, "Company"))
    assert after.index("Read(!**/.env.example)") > after.index("Read(**/.env.*)")


def test_a_tier_does_not_bring_an_exception_into_effect():
    doc = document()
    deny = deny_rules(doc)
    deny.insert(0, "Read(!**/example.pem)")             # without effect before its rule
    after = deny_rules(apply_tier(doc, "Company"))
    assert after.index("Read(!**/example.pem)") < after.index("Read(**/*.pem)")


def test_a_repository_could_turn_on_what_is_not_stored_as_off():
    doc = apply_tier(document(), "Personal")
    del doc["policy"]["security"]["sandbox"]["autoAllowBashIfSandboxed"]
    assert differences(doc, "Personal") == ["Sandboxed commands run without asking"]


def test_a_key_that_the_lane_leaves_out_twice_is_served_again():
    doc = document()
    doc["policy"]["lanes"]["gateway"]["cli"] = {"drop_keys": ["sandbox", "sandbox"]}
    assert tier_of(apply_tier(doc, "Company")) == "Company"


def test_a_key_that_the_lane_leaves_out_does_not_hide_the_tier():
    doc = document()
    doc["policy"]["lanes"]["gateway"]["cli"] = {"drop_keys": ["sandbox", "allowManagedHooksOnly"]}
    cli = served(apply_tier(doc, "Company"))
    assert cli["allowManagedHooksOnly"] is True and cli["sandbox"]["enabled"] is True


def test_a_value_of_the_lane_does_not_hide_the_tier():
    doc = document()
    lane = doc["policy"]["lanes"]["gateway"]
    lane["cli"] = {"drop_keys": ["cleanupPeriodDays"],
                   "set": {"parentSettingsBehavior": "first-wins", "minimumVersion": "2.1.345"}}
    lane["desktop"] = {"set": {"isDesktopExtensionEnabled": True, "toolSearchEnabled": True}}
    new = apply_tier(doc, "Team")
    validate_document(new)
    assert tier_of(new) == "Team"
    lane = new["policy"]["lanes"]["gateway"]
    assert lane["cli"] == {"drop_keys": ["cleanupPeriodDays"],
                           "set": {"minimumVersion": "2.1.345"}}
    assert lane["desktop"] == {"set": {"toolSearchEnabled": True, "isLocalDevMcpEnabled": True}}


@pytest.mark.parametrize("lane, name", [
    ({"cli": {"drop_keys": ["allowManagedHooksOnly"]}}, "allowManagedHooksOnly"),
    ({"cli": {"set": {"parentSettingsBehavior": "first-wins"}}}, "parentSettingsBehavior"),
])
def test_a_tier_that_the_lane_does_not_serve_is_not_recognized(lane, name):
    doc = apply_tier(document(), "Company")
    doc["policy"]["lanes"]["gateway"] |= lane
    assert differences(doc, "Company") == [name] and tier_of(doc) == "Custom"


def test_the_tier_is_recognized_when_the_settings_reach_the_code_tab():
    doc = apply_tier(document(), "Regulated")
    doc["policy"]["lanes"]["gateway"]["settings_under"] = "code"
    assert tier_of(doc) == "Regulated" == tier_of(apply_tier(doc, "Regulated"))


def test_personal_lets_people_add_mcp_servers_and_company_does_not():
    assert "allowedMcpServers" not in served(apply_tier(document(), "Personal"))
    assert served(apply_tier(document(), "Company"))["allowedMcpServers"] == []


@pytest.mark.parametrize("name", TIERS)
def test_a_list_of_mcp_servers_that_an_admin_wrote_stays(name):
    doc = document()
    doc["policy"]["mcp"]["allowedMcpServers"] = [SERVER]
    new = apply_tier(doc, name)
    assert new["policy"]["mcp"]["allowedMcpServers"] == [SERVER] and tier_of(new) == name


@pytest.mark.parametrize("name", ["Personal", "Team"])
def test_a_list_of_mcp_servers_that_the_lane_leaves_out_stays_left_out(name):
    doc = document()
    doc["policy"]["mcp"]["allowedMcpServers"] = [SERVER]
    doc["policy"]["lanes"]["gateway"]["cli"] = {"drop_keys": ["allowedMcpServers"]}
    new = apply_tier(doc, name)
    assert "allowedMcpServers" not in served(new) and tier_of(new) == name
    assert served(apply_tier(new, "Company"))["allowedMcpServers"] == [SERVER]


def test_the_mcp_allowlist_differs_only_by_being_empty_or_missing():
    personal, company = (apply_tier(document(), name) for name in ("Personal", "Company"))
    personal["policy"]["mcp"]["allowedMcpServers"] = []
    del company["policy"]["mcp"]["allowedMcpServers"]
    assert differences(personal, "Personal") == ["MCP allowlist"]
    assert differences(company, "Company") == ["MCP allowlist"]


def test_a_tier_brings_the_floor_back():
    doc = document()
    doc["policy"]["security"]["permissions"] = {"deny": ["Read(//srv/**/.env)"]}
    doc["policy"]["base"], doc["fleet"]["policy"] = {}, {}
    assert tier_of(doc) == "Custom"
    new = apply_tier(doc, "Regulated")
    deny = new["policy"]["security"]["permissions"]["deny"]
    assert tier_of(new) == "Regulated" and {"Read(//srv/**/.env)", "Read(**/.env)"} <= set(deny)


def test_each_part_of_the_floor_is_checked_by_its_name():
    doc = apply_tier(document(), "Team")
    permissions = doc["policy"]["security"]["permissions"]
    permissions["deny"].remove("Read(**/.env)")
    del permissions["allow"], permissions["disableBypassPermissionsMode"]
    del doc["policy"]["base"]["parentSettingsBehavior"]
    del doc["fleet"]["policy"]["disableBypassPermissionsMode"]
    doc["fleet"]["policy"]["builtinToolPolicy"]["Task"] = "allow"
    assert differences(doc, "Team") == [
        "Claude Desktop's own tools run without asking", "Permissions: Never allow",
        "permissions.disableBypassPermissionsMode", "parentSettingsBehavior",
        "disableBypassPermissionsMode", "builtinToolPolicy.Task"]


def test_a_switch_that_goes_on_and_off_again_keeps_the_tier():
    doc = apply_tier(document(), "Personal")
    for value, expected in (("on", "Custom"), ("off", "Personal")):
        form = {**section_form(doc["policy"], "protection"), "reads_blocked": value}
        doc = {**doc, "policy": apply_section(doc["policy"], "protection", form)}
        assert tier_of(doc) == expected


def test_the_differences_have_the_names_that_the_pages_use():
    """The recommended settings fit no tier, because they allow auto mode and lock the servers."""
    doc = document()
    assert tier_of(doc) == "Custom"
    assert differences(doc, "Personal") == [
        "Sandboxed commands run without asking", "Retries outside the sandbox always ask",
        "Bash always asks", "Claude Desktop's own tools run without asking",
        "allowManagedMcpServersOnly", "MCP allowlist",
        "isLocalDevMcpEnabled", "userPluginMarketplacesEnabled", "userPluginUploadsEnabled",
        "disableNonessentialServices"]
    assert differences(apply_tier(doc, "Company"), "Regulated") == [
        "Claude can't read outside of the session's folder", "disableNonessentialServices"]


@pytest.mark.parametrize("name", TIERS)
def test_a_version_without_claude_desktop_gets_only_the_claude_code_half(name):
    doc = apply_tier(without_desktop(document()), name)
    validate_document(doc)
    assert "fleet" not in doc and doc["policy"]["lanes"]["gateway"]["desktop"] == {}
    assert differences(doc, name) == []
    # These two differ only in Claude Desktop, so here they are the same.
    assert tier_of(doc) == ("Personal" if name == "Team" else name)


@pytest.mark.parametrize("damage", [
    {"policy": {"security": []}, "fleet": 3}, {}, {"policy": None}, {"policy": {"base": {}}},
])
def test_a_damaged_document_has_no_tier(damage):
    assert tier_of(damage) == "Custom"


@pytest.mark.parametrize("fleet", [3, None, {}, {"policy": None}, {"policy": 3}])
def test_a_damaged_part_for_claude_desktop_has_no_tier(fleet):
    assert tier_of({**apply_tier(document(), "Team"), "fleet": fleet}) == "Custom"


@pytest.mark.parametrize("name, ask, auto", [
    ("Team", ["Bash(dangerouslyDisableSandbox:true)", "PowerShell"], False),
    ("Regulated", ["PowerShell", "Bash"], True),
])
def test_the_settings_for_a_row_hold_every_key_of_the_tier(name, ask, auto):
    """A missing key means the same as the default, so a row names each one, also as null."""
    tier, row = TIERS[name], row_settings(name)
    claude = {key: value for key, value in tier.claude.items() if "." not in key}
    assert row == {"desktop": tier.desktop, "claude": {
        **claude,
        "sandbox": {"enabled": True, "autoAllowBashIfSandboxed": auto,
                    "allowManagedExcludedCommandsOnly": True},
        "permissions": {"ask": ask, "defaultMode": "default",
                        "blockReadsOutsideWorkingDirectories": name == "Regulated"}}}
    assert set(ask) <= set(HELD_OUT_ASK) and len(HELD_OUT_ASK) == 3
