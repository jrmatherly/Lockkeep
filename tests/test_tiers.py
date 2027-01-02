import copy
import json
import re
from pathlib import Path

import pytest
import yaml

from app.control_plane.model import (ConfigError, attach_policy, document_warnings,
                                     drop_rendered_groups, import_gateway_yaml, render_checked,
                                     render_gateway_yaml, render_served_block, validate_document)
from app.control_plane.policy.sections import (PROTECTION, TEMPLATE_SWITCHES, TEMPLATES,
                                               apply_section, section_form)
from app.control_plane.starter import starter_sections
from app.control_plane.tiers import (_LOCKS, HELD_OUT_ASK, HELD_OUT_CLAUDE, HELD_OUT_DESKTOP, SAME,
                                     TIERS, apply_tier, differences, held_out, looser_above,
                                     row_settings, row_tier, tier_of, validate_rows)
from app.control_plane.validate_gateway_config import _effective

MINIMAL = (Path(__file__).parent / "fixtures/gateway.minimal.yaml").read_text()
SERVER = {"serverName": "example"}


def document() -> dict:
    return attach_policy(import_gateway_yaml(MINIMAL), **starter_sections({}))


def served(doc: dict, part: str = "cli") -> dict:
    return render_served_block(doc)["policies"][-1][part]


def without_desktop(doc: dict) -> dict:
    doc = json.loads(json.dumps(doc))
    del doc["fleet"]
    doc["policy"]["lanes"]["gateway"]["desktop"] = {}
    return doc


def test_the_tiers_hold_the_same_keys_and_only_a_held_out_one_may_be_unset():
    assert list(TIERS) == ["Personal", "Team", "Company", "Regulated"]
    for half, unset in (("claude", HELD_OUT_CLAUDE), ("desktop", HELD_OUT_DESKTOP)):
        values = [getattr(tier, half) for tier in TIERS.values()]
        assert all(set(v) == set(values[0]) for v in values)
        assert {k for v in values for k in v if v[k] is None} == set(unset)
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


CATALOG = {name: {"transport": "http", "url": f"https://{name}.example.com/mcp"}
           for name in ("a", "b")}
OPS = {"group": "ops", "servers": [],
       "settings": {"claude": {}, "desktop": {"userPluginUploadsEnabled": True}}}


def grant(group: str, tier: str, *servers: str) -> dict:
    return {"group": group, "servers": list(servers), "settings": row_settings(tier)}


def claude(**values) -> dict:
    return {"claude": values}


def desktop(**values) -> dict:
    return {"desktop": values}


def rows(default: str, *grants: dict, everyone=(), **oidc) -> dict:
    """A document with a tier for everybody, and these rows."""
    doc = apply_tier(document(), default)
    doc["policy"]["lanes"]["gateway"]["settings_under"] = "code"
    for key in ("allowed_groups", "allowed_email_domains"):
        doc["gateway"]["oidc"].pop(key, None)
    doc["gateway"]["oidc"] |= oidc
    doc["mcp"] = {"catalog": CATALOG, "grants": list(grants), "everyone": list(everyone)}
    return doc


def looser(default: str, row: dict, change=lambda doc: doc) -> list[str]:
    """The settings that the refusal names when nothing can name everybody else."""
    try:
        validate_document(change(rows(default, row)))
    except ConfigError as e:
        return re.search(r"looser than the default in (.*), and the gateway can't",
                         str(e))[1].split(", ")
    return []


def policies(doc: dict) -> list[dict]:
    """What the gateway gets, after every check."""
    validate_document(doc)
    render_checked(doc)
    return render_served_block(doc)["policies"]


def warned(doc: dict, text: str) -> list[str]:
    """The warnings of the version that hold this text."""
    return [w for w in document_warnings(doc, render_checked(doc)) if text in w]


def test_a_stricter_row_needs_no_sign_in_groups_and_leaves_the_default_whole():
    doc = rows("Personal", grant("legal", "Regulated"))
    legal, base = policies(doc)
    assert legal["match"] == {"groups": ["legal"]} and base["match"] == {}
    assert legal["code"]["disableAutoMode"] == "disable"
    assert legal["desktop"]["autoModeEnabled"] is False
    del doc["mcp"]
    assert policies(doc) == [base]


def test_a_looser_row_moves_the_held_out_settings_up():
    served = policies(rows("Company", grant("lab", "Personal"), allowed_groups=["lab", "staff"]))
    assert [p["match"] for p in served] == [{"groups": ["lab"]}, {"groups": ["lab", "staff"]}, {}]
    lab, staff, base = (p["code"] for p in served)
    for key in ("disableAutoMode", "allowedMcpServers"):
        assert key not in lab and key not in base
    assert lab["permissions"]["ask"] == ["Bash(dangerouslyDisableSandbox:true)", "PowerShell"]
    assert staff == {"disableAutoMode": "disable", "allowedMcpServers": [],
                     "permissions": {"ask": ["PowerShell", "Bash"]}}
    assert "ask" not in base["permissions"] and base["permissions"]["deny"]
    assert base["allowManagedHooksOnly"] is True                      # the rest stays
    lab, staff, base = (p["desktop"] for p in served)
    assert staff == {"autoModeEnabled": False, "autoUpdaterEnforcementHours": 24}
    assert not set(staff) & (set(lab) | set(base))
    assert lab["isLocalDevMcpEnabled"] is True and base["isLocalDevMcpEnabled"] is False


@pytest.mark.parametrize("default", TIERS)
def test_a_group_gets_its_own_tier_and_everybody_else_the_whole_default(default):
    """Whatever the rows are, and as the gateway puts a policy on the one for everyone."""
    alone = policies(rows(default))[0]
    *served, staff, base = policies(rows(default, *(grant(name, name) for name in TIERS),
                                         allowed_groups=[*TIERS, "staff"]))
    if default in ("Personal", "Team"):                   # no row is looser
        served, staff = [*served, staff], {"match": {}}
    everybody = _effective(base, staff)
    for part, own in (("code", alone["code"]), ("desktop", alone["desktop"])):
        assert in_any_order(everybody[part]) == in_any_order(own)
    for name, policy in zip(TIERS, served, strict=True):
        got, own = _effective(base, policy), row_settings(name)
        permissions, asks = got["code"]["permissions"], own["claude"]["permissions"].pop("ask")
        assert permissions["deny"] == alone["code"]["permissions"]["deny"]
        assert set(asks) <= set(permissions["ask"])
        if looser(default, grant(name, name)):
            assert set(permissions["ask"]) == set(asks)
        for key, value in own["claude"].pop("permissions").items():
            assert permissions[key] == value
        assert {key: got["code"].get(key) for key in own["claude"]} == own["claude"]
        assert {key: got["desktop"].get(key) for key in own["desktop"]} == own["desktop"]


def in_any_order(settings: dict) -> dict:
    permissions = settings.get("permissions", {})
    return {**settings, "permissions": {**permissions, "ask": set(permissions.get("ask", []))}}


def test_what_is_held_out_is_what_the_gateway_would_serve():
    """The lane leaves a key out or sets it, and `Bash(*)` is another way to write `Bash`. A rule
    that isn't a shell rule stays for everybody."""
    doc = rows("Company", grant("lab", "Personal"), allowed_groups=["lab"])
    doc["policy"]["security"]["permissions"]["ask"] = ["Bash(*)", "Bash(git push *)", "PowerShell"]
    lane = doc["policy"]["lanes"]["gateway"]
    lane["cli"]["drop_keys"] = ["disableAutoMode"]
    lane["desktop"]["set"]["isDesktopExtensionEnabled"] = False
    _, staff, base = policies(doc)
    assert staff["code"] == {"allowedMcpServers": [],
                             "permissions": {"ask": ["Bash(*)", "PowerShell"]}}
    assert base["code"]["permissions"]["ask"] == ["Bash(git push *)"]
    assert staff["desktop"]["isDesktopExtensionEnabled"] is False
    assert "isDesktopExtensionEnabled" not in base["desktop"]


def test_holding_out_changes_nothing_else():
    default = render_served_block(rows("Company"))["policies"][-1]
    before = json.dumps(default)
    rest, held = held_out(default)
    assert json.dumps(default) == before and set(held) == {"code", "desktop"}
    assert set(rest["code"]) | set(held["code"]) == set(default["code"])
    assert {**rest["desktop"], **held["desktop"]} == default["desktop"]
    assert held_out({"match": {}, "cli": {"env": {}}}) == ({"match": {}, "cli": {"env": {}}}, {})


def test_a_row_with_one_key_keeps_every_lock_of_the_default():
    doc = rows("Company", OPS, allowed_groups=["ops", "lab"])
    assert looser("Company", OPS) == []
    assert policies(doc)[0] == {"match": {"groups": ["ops"]},
                                "desktop": {"userPluginUploadsEnabled": True}}
    doc = rows("Company", OPS, grant("lab", "Personal"), allowed_groups=["ops", "lab"])
    ops, _, staff, _ = policies(doc)
    assert ops["code"] == staff["code"]
    assert ops["desktop"] == {**staff["desktop"], "userPluginUploadsEnabled": True}


def test_a_row_with_only_deny_rules_keeps_the_shell_rules_beside_a_looser_row():
    row = {"group": "ops", "servers": [], "settings": claude(permissions={"deny": ["WebFetch"]})}
    ops, _, everybody, _ = policies(rows("Company", row, grant("lab", "Personal"),
                                         allowed_groups=["ops", "lab"]))
    assert ops["code"]["permissions"] == {**everybody["code"]["permissions"], "deny": ["WebFetch"]}


def test_a_row_that_is_looser_only_in_the_shell_rules_moves_them_up():
    row = {"group": "ops", "servers": [], "settings": claude(
        permissions={"ask": ["Bash(dangerouslyDisableSandbox:true)"]})}
    ops, everybody, base = policies(rows("Company", row, allowed_groups=["ops", "lab"]))
    assert ops["code"]["permissions"]["ask"] == ["Bash(dangerouslyDisableSandbox:true)"]
    assert everybody["code"]["permissions"] == {"ask": ["PowerShell", "Bash"]}
    assert "ask" not in base["code"]["permissions"]


def test_a_row_with_only_servers_is_not_looser_than_the_default():
    plain = {"group": "ops", "servers": ["a"]}
    doc = rows("Company", plain, grant("lab", "Team"), allowed_groups=["ops", "lab"])
    assert looser("Company", plain) == []
    ops, _, staff, _ = policies(doc)
    assert ops["code"] == staff["code"]
    assert ops["desktop"] == {**staff["desktop"],
                              "managedMcpServers": [{"name": "a", **CATALOG["a"]}]}


@pytest.mark.parametrize("default, ask, is_looser", [
    (["PowerShell", "Bash"], ["Bash"], True),
    (["PowerShell", "Bash"], [], True),
    (["PowerShell", "Bash"], ["PowerShell(*)", "Bash(*)"], False),
    (["PowerShell(*)", "Bash(*)"], ["PowerShell", "Bash"], False),
    (["Bash(dangerouslyDisableSandbox:true)"], ["Bash"], False),
    (["Bash"], ["Bash(dangerouslyDisableSandbox:true)"], True),
    (["Bash(git push *)", "WebFetch"], [], False),           # these stay for everybody
])
def test_a_bare_name_covers_every_rule_of_its_tool(default, ask, is_looser):
    row = {"group": "lab", "servers": [], "settings": {"claude": {"permissions": {"ask": ask}}}}

    def change(doc: dict) -> dict:
        doc["policy"]["security"]["permissions"]["ask"] = default
        return doc
    assert looser("Company", row, change) == (["permissions.ask"] if is_looser else [])


def test_a_setting_is_looser_only_if_the_default_has_it():
    row = grant("lab", "Personal")
    assert looser("Team", row) == []
    assert looser("Company", row) == [
        "disableAutoMode", "allowedMcpServers", "permissions.ask", "autoModeEnabled",
        "autoUpdaterEnforcementHours"]
    assert looser("Company", row, without_desktop) == [
        "disableAutoMode", "allowedMcpServers", "permissions.ask"]


def test_a_row_writes_the_whole_sandbox_block():
    row = {"group": "lab", "servers": [], "settings": {"claude": {"sandbox": {
        "autoAllowBashIfSandboxed": False, "network": {"allowedDomains": ["example.org"]}}}}}
    doc = rows("Company", row)
    doc["policy"]["security"]["sandbox"] |= {
        "excludedCommands": ["docker *"],
        "network": {"allowedDomains": ["example.com"], "allowManagedDomainsOnly": True}}
    assert policies(doc)[0]["code"]["sandbox"] == {
        "enabled": True, "autoAllowBashIfSandboxed": False,
        "allowManagedExcludedCommandsOnly": True, "excludedCommands": ["docker *"],
        "network": {"allowedDomains": ["example.org"], "allowManagedDomainsOnly": True}}


@pytest.mark.parametrize("default", TIERS)
def test_a_row_keeps_the_servers_that_an_admin_listed_for_everybody(default):
    """A tier's own value, null or an empty list, would drop them or block them."""
    own, unset = {"serverName": "own"}, {"claude": {"allowedMcpServers": None}}
    doc = rows(default, *(grant(name, name) for name in TIERS),
               {"group": "unset", "servers": [], "settings": unset},
               {"group": "own", "servers": [], "settings": claude(allowedMcpServers=[own])},
               allowed_groups=[*TIERS, "unset", "own"])
    doc["policy"]["mcp"]["allowedMcpServers"] = [SERVER]
    *served, base = policies(doc)
    got = [_effective(base, policy)["code"].get("allowedMcpServers") for policy in served]
    assert got == [[SERVER]] * 5 + [[own]] + [[SERVER]] * (len(served) - 6)


def test_without_a_list_for_everybody_null_is_not_set_and_an_empty_one_blocks():
    for default in ("Personal", "Company"):
        lab, legal, *_ = policies(rows(
            default, grant("lab", "Personal"), grant("legal", "Company"),
            allowed_groups=["lab", "legal"]))
        assert "allowedMcpServers" not in lab["code"]
        assert legal["code"]["allowedMcpServers"] == []


def test_a_list_for_everybody_makes_no_row_looser():
    def listed(doc: dict) -> dict:
        doc["policy"]["mcp"]["allowedMcpServers"] = [SERVER]
        return doc
    for name in TIERS:
        assert looser(name, grant("lab", name), listed) == []
    unset = {"group": "lab", "servers": [], "settings": {"claude": {"allowedMcpServers": None}}}
    assert looser("Company", unset, listed) == []
    assert looser("Company", unset) == ["allowedMcpServers"]


def test_servers_for_everybody_are_in_each_row_once():
    def names(policy: dict) -> list[str]:
        return [server["name"] for server in policy["desktop"]["managedMcpServers"]]
    doc = rows("Personal", grant("lab", "Team", "b", "a"), {"group": "ops", "servers": ["b"]},
               grant("staff", "Team"), everyone=["a"])
    lab, ops, staff, base = policies(doc)
    assert (names(lab), names(ops), names(base)) == (["b", "a"], ["a", "b"], ["a"])
    assert "managedMcpServers" not in staff["desktop"]           # the same as for everybody


def upstreams(doc: dict) -> list[dict]:
    """What the gateway gets, after every check."""
    validate_document(doc)
    return yaml.safe_load(render_checked(doc))["upstreams"]


def test_beside_a_looser_row_only_the_sign_in_groups_reach_a_model():
    """Somebody whose group left the list keeps a session for a while, and gets the policy for
    everyone without the settings that moved out of it."""
    doc = rows("Company", grant("lab", "Personal"), allowed_groups=[" lab", "staff "])
    own = doc["gateway"]["upstreams"]
    own.append({**own[0], "name": "for-staff", "groups": ["staff"]})
    stored = copy.deepcopy(own)
    *others, for_staff = upstreams(doc)
    assert others == [{**upstream, "groups": ["lab", "staff"]} for upstream in stored[:-1]]
    assert for_staff == stored[-1]
    assert doc["gateway"]["upstreams"] == stored                 # only the render has the list


def test_one_looser_row_among_others_is_enough_for_the_lists():
    """Also beside a list of email domains, which then limits the sign-in too."""
    doc = rows("Company", grant("ops", "Company"), grant("lab", "Personal"),
               allowed_groups=["ops", "lab"], allowed_email_domains=["example.com"])
    assert [upstream["groups"] for upstream in upstreams(doc)] == [["ops", "lab"]] * 2


def test_a_foreign_group_on_a_later_upstream_is_refused_with_its_place():
    doc = rows("Company", grant("lab", "Personal"), allowed_groups=["lab"])
    doc["gateway"]["upstreams"][1]["groups"] = ["typed-group"]
    with pytest.raises(ConfigError, match=r"upstreams\[1\]\.groups can only hold"):
        validate_document(doc)


def test_without_a_looser_row_the_upstreams_stay_as_they_are():
    doc = rows("Personal", grant("lab", "Regulated"), allowed_groups=["lab"])
    assert upstreams(doc) == doc["gateway"]["upstreams"]
    doc["gateway"]["upstreams"][0]["groups"] = ["typed-group"]
    assert upstreams(doc) == doc["gateway"]["upstreams"]


def pasted_over(base: dict, change, rendered=None) -> tuple[list, list]:
    """The names that an import reports, and the lists that it keeps, after somebody copied the
    YAML of `base` and changed it."""
    text = yaml.safe_load(render_checked(base))
    change(text)
    named = drop_rendered_groups(text, {"document": base, "rendered":
                                        rendered or render_checked(base)})
    return named, [upstream.get("groups") for upstream in text["upstreams"]]


def beside_a_looser_row() -> dict:
    return rows("Company", grant("lab", "Personal"), allowed_groups=["lab", "staff"])


@pytest.mark.parametrize("change", [
    lambda text: text["oidc"]["allowed_groups"].append("new"),
    lambda text: text["upstreams"][0].update(name="renamed"),
    # Copied from a later draft, whose lists already have its new group.
    lambda text: (text["oidc"]["allowed_groups"].append("new"),
                  [u.update(groups=["lab", "staff", "new"]) for u in text["upstreams"]])])
def test_an_import_takes_out_the_lists_that_the_console_wrote(change):
    named, kept = pasted_over(beside_a_looser_row(), change)
    assert len(named) == 2 and kept == [None, None]


def test_an_import_keeps_every_other_list():
    base = beside_a_looser_row()
    assert pasted_over(base, lambda text: text["upstreams"][0].update(groups=["lab"])) == (
        ["bedrock"], [["lab"], None])
    base["gateway"]["upstreams"][0]["groups"] = ["lab", "staff"]        # stored by an admin
    assert pasted_over(base, lambda text: None) == (["bedrock"], [["lab", "staff"], None])


def test_an_import_keeps_a_list_beside_a_stored_one_if_the_console_wrote_none():
    everybody = ["lab", "staff"]
    base = rows("Company", allowed_groups=everybody)
    base["gateway"]["upstreams"][0]["groups"] = everybody
    assert pasted_over(base, lambda text: text["upstreams"][1].update(groups=everybody)) == (
        [], [everybody, everybody])


def test_an_import_keeps_a_list_on_an_upstream_that_had_one():
    base = beside_a_looser_row()
    base["gateway"]["upstreams"][0]["groups"] = ["lab"]
    everybody = ["lab", "staff"]
    assert pasted_over(base, lambda text: text["upstreams"][0].update(groups=everybody)) == (
        ["bedrock"], [everybody, None])


def test_a_damaged_gateway_of_the_base_costs_only_the_lists_of_the_console():
    base = beside_a_looser_row()
    base["gateway"]["upstreams"][0]["groups"] = ["lab"]
    text = render_checked(base)
    pasted = yaml.safe_load(text)
    named = drop_rendered_groups(pasted, {"document": {"gateway": None}, "rendered": text})
    assert len(named) == 1
    assert [u.get("groups") for u in pasted["upstreams"]] == [["lab"], None]


@pytest.mark.parametrize("rendered", ["a: 2024-99-99", "a: !!int x", "[" * 3000, "5", "a: ["])
def test_a_damaged_text_of_the_base_does_not_stop_an_import(rendered):
    assert pasted_over(beside_a_looser_row(), lambda text: None, rendered)[0] == []


@pytest.mark.parametrize("own", [["lab", "typed-group"], ["${LAB}"], "lab", [["lab"]], [], None])
def test_beside_a_looser_row_an_upstream_serves_no_other_group(own):
    doc = rows("Company", grant("lab", "Personal"), allowed_groups=["lab"])
    doc["gateway"]["upstreams"][0]["groups"] = own
    with pytest.raises(ConfigError, match=r"upstreams\[0\]\.groups can only hold") as e:
        validate_document(doc)
    assert "disableAutoMode" in str(e.value) and "typed-group" not in str(e.value)


def test_a_looser_row_that_keeps_prices_from_claude_code_says_so():
    """The gateway sends no price for a model whose first upstream has a list of groups."""
    doc = rows("Company", grant("ops", "Company"), grant("lab", "Personal"),
               allowed_groups=["ops", "lab"])
    assert not warned(doc, "pricing.overrides")
    doc["gateway"]["pricing"] = {"overrides": [{
        "upstream": "anthropic", "model": "claude-sonnet-5", "input": 1, "output": 2,
        "cache_read": 1, "cache_write": 1}]}
    assert len(warned(doc, "pricing.overrides")) == 1
    doc["mcp"]["grants"] = [grant("lab", "Regulated")]
    assert not warned(doc, "pricing.overrides")


@pytest.mark.parametrize("fleet", [None, "x", {}])
def test_a_damaged_fleet_section_still_renders(fleet):
    doc = rows("Personal")
    doc["fleet"] = fleet
    assert render_gateway_yaml(doc)


@pytest.mark.parametrize("damaged", [None, "x", [None], ["x"]])
def test_a_damaged_upstream_beside_a_looser_row_is_a_refusal(damaged):
    doc = rows("Company", grant("lab", "Personal"), allowed_groups=["lab"])
    doc["gateway"]["upstreams"] = damaged
    with pytest.raises(ConfigError):
        validate_document(doc)
        render_checked(doc)


def test_sign_in_groups_are_named_as_their_members_have_them():
    """The gateway cuts the spaces from `allowed_groups` at the sign-in, and not from a match."""
    doc = rows("Company", grant("lab", "Personal"),
               allowed_groups=[" lab", "staff ", "\ufeffops", "\x85legal"])
    lab, everybody, _ = policies(doc)
    assert lab["match"] == {"groups": ["lab"]}
    assert everybody["match"] == {"groups": ["lab", "staff", "ops", "\x85legal"]}


@pytest.mark.parametrize("limit", [{}, {"allowed_email_domains": ["example.com"]}])
def test_a_looser_row_without_sign_in_groups_is_refused(limit):
    """An upstream takes a list of groups and none of email domains."""
    doc = rows("Company", OPS, grant("lab", "Personal"), **limit)
    with pytest.raises(ConfigError, match="disableAutoMode") as e:
        validate_document(doc)
    assert str(e.value).startswith("mcp.grants[1].settings: a row is looser than the default in ")
    assert "Set oidc.allowed_groups, or make the default looser" in str(e.value)
    assert "oidc.allowed_email_domains isn't enough" in str(e.value)
    with pytest.raises(ConfigError, match="the gateway can't name everybody else"):
        render_served_block(doc)                # never a render that drops the locks


def test_a_reference_in_the_sign_in_groups_is_refused_by_its_own_sentence():
    limit = {"allowed_groups": ["lab", "${STAFF}"]}
    with pytest.raises(ConfigError, match=r"so oidc\.allowed_groups can't hold a \$\{NAME\}") as e:
        validate_document(rows("Company", grant("lab", "Personal"), **limit))
    assert "STAFF" not in str(e.value)
    validate_document(rows("Personal", grant("lab", "Company"), **limit))


def test_a_row_without_claude_desktop_has_only_its_claude_code_half():
    """With a `desktop` block, this group alone would get into Claude Desktop."""
    doc = without_desktop(rows("Company", grant("lab", "Personal", "a"), allowed_groups=["lab"]))
    served = policies(doc)
    assert len(served) == 3 and not any("desktop" in policy for policy in served)
    found = "Who gets what, row 1 has {}, but this version has no fleet section"
    assert warned(doc, found.format("servers"))
    doc["mcp"]["grants"][0]["servers"] = []
    assert not warned(doc, "no fleet section")           # a tier always has both halves
    doc["mcp"]["grants"][0] = {**OPS, "group": "lab"}
    assert warned(doc, found.format("settings for Claude Desktop"))
    doc["mcp"]["grants"][0]["servers"] = ["a"]
    assert warned(doc, found.format("servers and settings for Claude Desktop"))


@pytest.mark.parametrize("lane", [{}, {"drop_keys": ["sandbox", "permissions"]},
                                  {"set_env": {"DISABLE_TELEMETRY": "0"}}])
def test_the_checks_of_a_row_read_what_its_group_gets(monkeypatch, lane):
    """The gateway adds some values up, merges others and replaces the rest whole."""
    settings = {"claude": {"permissions": {"deny": ["WebFetch"]},
                           "sandbox": {"network": {"allowedDomains": ["example.org"]}},
                           "extraKnownMarketplaces": {"b": {"source": {"source": "github"}}},
                           "env": {"DISABLE_TELEMETRY": "1"}, "disableAutoMode": None},
                "desktop": {"builtinToolPolicy": {"WebSearch": "ask"}, "banner": {"text": "b"},
                            "isLocalDevMcpEnabled": True}}
    doc = rows("Company", {"group": "lab", "servers": [], "settings": settings},
               allowed_groups=["lab"])
    doc["policy"]["mcp"]["extraKnownMarketplaces"] = {"a": {"source": {"source": "github"}}}
    doc["policy"]["gateway_env"]["DO_NOT_TRACK"] = "1"
    doc["fleet"]["policy"]["banner"] = {"enabled": True, "text": "a"}
    doc["policy"]["security"].pop("permissions") if lane.get("drop_keys") else None
    doc["policy"]["lanes"]["gateway"]["cli"] |= lane
    checked = []
    monkeypatch.setattr("app.control_plane.tiers.validate_document", checked.append)
    lab, *_, base = render_served_block(doc)["policies"]
    validate_rows(doc)
    served = render_served_block(checked[0])["policies"][0]
    served["code"].pop("claudeMd")
    expected = _effective(base, lab)
    expected["code"].pop("claudeMd")
    assert served == {**expected, "match": {}}
    assert list(served["code"]["extraKnownMarketplaces"]) == ["b"]


def test_the_lane_does_not_hide_a_row():
    row = {"group": "lab", "servers": [], "settings": {
        "claude": {"permissions": {"ask": ["Bash"]}, "minimumVersion": "2.1.345"},
        "desktop": {"isLocalDevMcpEnabled": False, "toolSearchEnabled": False}}}
    doc = rows("Personal", row)
    del doc["policy"]["security"]["permissions"]
    doc["policy"]["lanes"]["gateway"] |= {
        "cli": {"drop_keys": ["permissions"], "set": {"minimumVersion": "2.1.350"}},
        "desktop": {"set": {"isLocalDevMcpEnabled": True, "toolSearchEnabled": True}}}
    assert policies(doc)[0] == {"match": {"groups": ["lab"]}, "code": row["settings"]["claude"],
                                "desktop": row["settings"]["desktop"]}


def test_a_looser_row_does_not_change_the_warnings_about_the_default():
    def about_everybody(*grants, **oidc) -> list[str]:
        doc = rows("Company", *grants, **oidc)
        found = document_warnings(doc, render_checked(doc))
        return [re.sub(r"policies\[\d+\]", "policies[n]", w) for w in found
                if not grants or "policies[0]" not in w]
    limit = {"allowed_groups": ["lab", "staff"]}
    before = about_everybody(**limit)
    assert any("every command asks first" in w for w in before)
    assert about_everybody(grant("lab", "Personal"), **limit) == before


def test_a_strict_row_whose_locks_miss_the_code_tab_names_its_place():
    missed = "the locks for Claude Code don't reach Claude Desktop's Code tab"
    doc = rows("Personal", OPS, grant("legal", "Regulated"))
    assert warned(doc, missed) == []
    del doc["policy"]["lanes"]["gateway"]["settings_under"]
    [found] = warned(doc, missed)
    assert found.startswith("Who gets what, row 2: policy: ")
    assert warned(without_desktop(doc), missed) == []


def test_a_row_gets_the_other_warnings_of_the_default_too():
    row = {"group": "lab", "servers": [], "settings": {"desktop": {
        "isDesktopExtensionEnabled": True, "isDesktopExtensionSignatureRequired": False}}}
    doc = rows("Personal", row)
    assert warned(doc, "Who gets what, row 1: fleet.policy.isDesktopExtensionSignatureRequired is "
                       "not true")


@pytest.mark.parametrize("grants", [None, 3, [None], [{"settings": 3}],
                                    [{"settings": {"claude": 3}}]])
def test_damaged_rows_give_a_warning_and_no_error(grants, caplog):
    doc = rows("Personal")
    text = render_checked(doc)
    doc["mcp"]["grants"] = grants
    assert "Who gets what: the console can't check the rows of this version, so a warning about " \
           "them can be missing" in document_warnings(doc, text)
    assert "Error" in caplog.text


def test_what_a_damaged_row_holds_is_not_repeated(caplog):
    doc = rows("Personal")
    text = render_checked(doc)
    doc["mcp"]["grants"] = [{"group": "lab", "servers": ["CorrectHorse"], "settings": {}}]
    assert "can't check the rows" in str(document_warnings(doc, text))
    assert "CorrectHorse" not in str(document_warnings(doc, text)) + caplog.text
    assert "KeyError" in caplog.text


def test_an_unknown_key_of_a_row_gives_a_warning_without_its_name():
    doc = rows("Company", {"group": "lab", "servers": ["a"], "CorrectHorse": {}}, OPS,
               allowed_groups=["lab", "ops"])
    [found] = [w for w in document_warnings(doc, render_checked(doc)) if "unknown key" in w]
    assert found.startswith("Who gets what, row 1 has an unknown key") and "(hidden)" in found
    assert "CorrectHorse" not in found


@pytest.mark.parametrize("value", [None, []])
def test_a_custom_row_that_keeps_the_mcp_list_of_everybody_says_so(value):
    row = {"group": "lab", "servers": [], "settings": claude(allowedMcpServers=value)}
    doc = rows("Company", row, grant("ops", "Personal"), allowed_groups=["lab", "ops"])
    assert not warned(doc, "keeps the list")
    doc["policy"]["mcp"]["allowedMcpServers"] = [SERVER]
    assert warned(doc, "Who gets what, row 1 names no server in allowedMcpServers, so its group "
                       "keeps the list")
    assert not warned(doc, "Who gets what, row 2 names")
    row["settings"]["claude"]["allowedMcpServers"] = [{"serverName": "own"}]
    assert not warned(doc, "keeps the list")


@pytest.mark.parametrize("settings, names", [
    (claude(permissions={"ask": ["Bash(git push *)"]}),
     "Bash always asks, PowerShell always asks"),
    (claude(permissions={"ask": ["Bash"]}), "PowerShell always asks"),
    (claude(disableAutoMode=None, allowedMcpServers=None, sandbox={"enabled": False}),
     "MCP allowlist, Run shell commands in a sandbox, disableAutoMode"),
    (desktop(autoUpdaterEnforcementHours=72, userPluginUploadsEnabled=True),
     "autoUpdaterEnforcementHours, userPluginUploadsEnabled"),
    (claude(permissions={"ask": ["PowerShell", "Bash(*)"], "deny": ["WebFetch"]}), None),
    (row_settings("Personal"), None),
    (None, None),
])
def test_a_custom_row_names_the_locks_of_everybody_that_it_lacks(settings, names):
    row = {"group": "lab", "servers": ["a"]} | ({"settings": settings} if settings else {})
    doc = rows("Company", row, allowed_groups=["lab", "staff"])
    found = warned(doc, "Who gets what, row 1 takes away locks")
    assert [w.partition(": ")[2] for w in found] == ([names] if names else [])


def test_a_row_shows_the_tier_whose_values_it_has():
    assert [row_tier(grant("lab", name)) for name in TIERS] == list(TIERS)
    assert row_tier({"group": "lab", "servers": ["a"]}) == SAME
    assert row_tier({"group": "lab", "servers": [], "settings": {}}) == SAME
    assert row_tier(OPS) == "Custom"


def order(default: str, *settings) -> list:
    """`looser_above` for rows with these settings. None: the same as everybody."""
    return looser_above(rows(default, *(
        {"group": group, "servers": ["a"]} | ({"settings": own} if own is not None else {})
        for group, own in zip(("lab", "staff", "ops"), settings)),
        allowed_groups=["lab", "staff", "ops"]))


@pytest.mark.parametrize("default", TIERS)
@pytest.mark.parametrize("above", TIERS)
@pytest.mark.parametrize("below", TIERS)
def test_a_looser_tier_above_a_stricter_one_is_found(default, above, below):
    found = order(default, row_settings(above), row_settings(below))
    assert found == ([(0, [1])] if list(TIERS).index(above) < list(TIERS).index(below) else [])


@pytest.mark.parametrize("default, above, below", [
    ("Team", None, row_settings("Regulated")),
    ("Company", claude(sandbox={"allowManagedExcludedCommandsOnly": False}), None),
    ("Company", claude(sandbox={"enabled": False}), None),
    ("Company", desktop(disableBypassPermissionsMode=False), None),
    ("Company", None, claude(permissions={"deny": ["WebFetch"]})),
    ("Company", None, claude(sandbox={"allowUnsandboxedCommands": False})),
    ("Personal", desktop(autoModeEnabled=True), desktop(autoModeEnabled=False)),
    ("Personal", None, claude(permissions={"ask": ["PowerShell", "Bash"]})),
    ("Personal", claude(permissions={"ask": ["PowerShell", "Bash"]}),
     claude(permissions={"deny": ["Bash"]})),
    ("Personal", None, claude(allowedMcpServers=[])),
    ("Company", desktop(autoUpdaterEnforcementHours=72), None),
    ("Company", claude(permissions={"deny": ["WebFetch(domain:example.com)"]}),
     claude(permissions={"deny": ["WebFetch"]})),
])
def test_a_row_that_lacks_a_lock_of_a_row_below_is_found(default, above, below):
    assert order(default, above, below) == [(0, [1])]
    assert order(default, below, above) == []


@pytest.mark.parametrize("default, above, below", [
    ("Regulated", None, row_settings("Regulated")),
    ("Personal", None, desktop(autoModeEnabled=True)),
    ("Personal", claude(permissions={"deny": ["WebFetch(*)"]}),
     claude(permissions={"deny": ["WebFetch", "WebFetch(domain:example.com)"]})),
    ("Personal", claude(permissions={"deny": ["Bash"]}), claude(permissions={"ask": ["Bash"]})),
    ("Personal", None, claude(permissions={"deny": ["Read(!**/example.pem)"]})),
])
def test_a_row_that_has_every_lock_of_a_row_below_gives_no_warning(default, above, below):
    assert order(default, above, below) == []


def test_the_floor_locks_count_where_the_default_does_not_have_them():
    doc = rows("Personal", {"group": "lab", "servers": ["a"]}, {
        "group": "staff", "servers": [], "settings": {
            "claude": {"permissions": {"disableBypassPermissionsMode": "disable"}}}}, {
        "group": "ops", "servers": [], "settings": {
            "desktop": {"builtinToolPolicy": {"Task": "ask"}}}})
    del doc["policy"]["security"]["permissions"]["disableBypassPermissionsMode"]
    del doc["fleet"]["policy"]["builtinToolPolicy"]
    assert looser_above(doc) == [(0, [1, 2]), (1, [2])]


def test_the_order_of_the_rows_is_a_warning_of_the_version():
    plain = {"group": "lab", "servers": ["a"]}
    doc = rows("Company", plain, grant("staff", "Regulated"), grant("ops", "Regulated"))
    found = [w for w in document_warnings(doc, render_checked(doc)) if "less strict" in w]
    assert found == ["Who gets what, row 1 is less strict than row 2 and row 3. Somebody who "
                     "fits more than one of them gets only the first. To change that, move the "
                     "stricter row up"]
    doc["mcp"]["grants"] = [plain, {"group": "staff", "servers": ["b"]}]
    assert not [w for w in document_warnings(doc, render_checked(doc)) if "less strict" in w]


def test_every_setting_in_which_the_tiers_differ_is_a_lock():
    for half, locks in _LOCKS.items():
        values = [getattr(tier, half) for tier in TIERS.values()]
        differ = {key for key in values[0] if any(v[key] != values[0][key] for v in values)}
        assert differ - set(locks) <= {"allowedMcpServers", "autoUpdaterEnforcementHours"}
