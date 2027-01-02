"""/config/policy typed-form guards.

Only the ones where an accepted form submission is an outage: apply_section is otherwise a
plain form -> dict mapping that validate_policy re-checks."""
from __future__ import annotations

from collections import defaultdict

import pytest

from app.control_plane.policy.fragments import PolicyError
from app.control_plane.policy.sections import (SECTIONS, TEMPLATES, apply_section, section_form,
                                               template_of)
from app.control_plane.policy.validate import validate_policy
from tests.test_policy_merge import policy_with_lane


def test_saving_the_empty_mcp_allowlist_box_does_not_make_a_list():
    p = policy_with_lane()
    del p["mcp"]["allowedMcpServers"]
    assert apply_section(p, "mcp_allowlist", section_form(p, "mcp_allowlist")) == p


def test_an_empty_text_for_claude_stays_empty():
    p = {**policy_with_lane(), "claude_md": ""}
    assert apply_section(p, "claude_md", section_form(p, "claude_md")) == p
    assert apply_section(p, "claude_md", {"text": "# Ours"})["claude_md"] == "# Ours\n"


def test_clearing_the_mcp_allowlist_box_is_refused():
    """The risk: an empty allowlist denies every MCP server
    on every managed device -- and validate_policy accepts it, because a list of nothing is
    a valid list. Proven here: the guard refuses, and the value it would have written passes
    validation, so this form is the only thing standing between a cleared box and a publish."""
    p = policy_with_lane()
    assert p["mcp"]["allowedMcpServers"], "fixture must start with a populated allowlist"

    wiped = {**p, "mcp": {**p["mcp"], "allowedMcpServers": []}}
    validate_policy(wiped)          # the false green the guard exists to cover

    with pytest.raises(PolicyError, match="refusing to clear all"):
        apply_section(p, "mcp_allowlist", {"entries": "   \n\n  "})


def test_an_empty_allowlist_box_is_allowed_when_it_was_already_empty():
    """The guard refuses a WIPE, not an empty value -- otherwise a policy with no allowlist
    could never be saved from this form at all."""
    p = policy_with_lane()
    p["mcp"]["allowedMcpServers"] = []
    assert apply_section(p, "mcp_allowlist", {"entries": ""})["mcp"]["allowedMcpServers"] == []


def test_the_allowlist_round_trips_through_the_form():
    """A save that changes nothing must not trip the guard: section_form renders the rows,
    apply_section reads them back."""
    p = policy_with_lane()
    out = apply_section(p, "mcp_allowlist", section_form(p, "mcp_allowlist"))
    assert out["mcp"]["allowedMcpServers"] == p["mcp"]["allowedMcpServers"]


def pins(policy: dict, **changed: str) -> defaultdict:
    return defaultdict(str, {**section_form(policy, "model_pins"), **changed})


def test_a_blank_model_pin_is_removed():
    p = policy_with_lane()
    out = apply_section(p, "model_pins", pins(p, opus_model=" ", opus_name="", opus_description="",
                                              custom_model="", custom_name="",
                                              custom_description=""))
    validate_policy(out)
    env = out["gateway_env"]
    assert not [k for k in env if "OPUS" in k or "CUSTOM" in k]
    assert env["ANTHROPIC_DEFAULT_SONNET_MODEL"] == p["gateway_env"][
        "ANTHROPIC_DEFAULT_SONNET_MODEL"]
    assert "" not in env.values()
    again = apply_section(out, "model_pins", pins(out))       # blank stays absent on the next save
    assert again["gateway_env"] == env


def test_a_fable_pin_from_the_raw_section_is_in_the_form_and_stays():
    p = policy_with_lane()
    p["gateway_env"]["ANTHROPIC_DEFAULT_FABLE_MODEL"] = "claude-fable-5-2"
    form = pins(p)
    assert form["fable_model"] == "claude-fable-5-2"
    assert apply_section(p, "model_pins", form) == p
    out = apply_section(p, "model_pins", pins(p, fable_model=""))
    assert "ANTHROPIC_DEFAULT_FABLE_MODEL" not in out["gateway_env"]


def test_a_model_name_without_its_model_is_refused():
    p = policy_with_lane()
    with pytest.raises(PolicyError, match="HAIKU_MODEL_NAME is set without"):
        validate_policy(apply_section(p, "model_pins", pins(p, haiku_model="")))


def test_a_blank_base_field_removes_the_setting():
    p = policy_with_lane()
    form = section_form(p, "base")
    keys = {"required_minimum_version": "requiredMinimumVersion",
            "minimum_version": "minimumVersion", "auto_updates_channel": "autoUpdatesChannel",
            "company_announcements": "companyAnnouncements"}
    assert set(keys) == set(form)
    for field, key in keys.items():
        out = apply_section(p, "base", {**form, field: " "})
        validate_policy(out)
        assert out["base"] == {k: v for k, v in p["base"].items() if k != key}
        assert apply_section(out, "base", section_form(out, "base")) == out
    with pytest.raises(PolicyError, match="base.minimumVersion must be a version"):
        validate_policy(apply_section(p, "base", {**form, "minimum_version": "two"}))


@pytest.mark.parametrize("section", [n for n, s in SECTIONS.items() if s.kind == "typed"])
def test_a_field_that_is_absent_is_refused_not_cleared(section):
    """Absent isn't blank: a cut-off or stale form would remove what it doesn't mention."""
    p = policy_with_lane()
    form = {k: v for k, v in section_form(p, section).items() if not k.startswith("drop_")}
    apply_section(p, section, form)
    for field in form:
        partial = defaultdict(str, {k: v for k, v in form.items() if k != field})
        with pytest.raises(PolicyError, match=f"the form has no {field}, so nothing was saved"):
            apply_section(p, section, partial)


def test_a_blank_lane_field_removes_the_setting():
    p = policy_with_lane()
    form = section_form(p, "lane")
    out = apply_section(p, "lane", defaultdict(str, {**form, "required_minimum_version": " "}))
    validate_policy(out)
    cli = out["lanes"]["gateway"]["cli"]
    assert not {"requiredMinimumVersion", "minimumVersion"} & set(cli["set"])
    assert cli["set_env"] == p["lanes"]["gateway"]["cli"]["set_env"]
    out = apply_section(p, "lane", defaultdict(str, {**form, "resource_attributes": ""}))
    validate_policy(out)
    cli = out["lanes"]["gateway"]["cli"]
    assert "OTEL_RESOURCE_ATTRIBUTES" not in cli["set_env"]
    assert cli["set"] == p["lanes"]["gateway"]["cli"]["set"]
    assert section_form(out, "lane")["resource_attributes"] == ""
    assert apply_section(out, "lane", defaultdict(str, section_form(out, "lane"))) == out


def test_the_lane_form_sets_where_the_settings_apply():
    p = policy_with_lane()
    form = section_form(p, "lane")
    assert form["settings_under"] == "cli"
    out = apply_section(p, "lane", {**form, "settings_under": "code"})
    validate_policy(out)
    assert out["lanes"]["gateway"]["settings_under"] == section_form(out, "lane")["settings_under"]
    assert section_form(out, "lane")["settings_under"] == "code"
    assert apply_section(out, "lane", {**form, "settings_under": "cli"}) == p


def test_the_raw_base_section_sets_what_no_form_has():
    import json

    from app.control_plane.starter import starter_sections
    policy = starter_sections({})["policy"]
    value = {**policy["base"], "requiredMaximumVersion": "2.1.355"}
    saved = apply_section(policy, "base_raw", {"json": json.dumps(value)})
    assert saved["base"] == value and saved == {**policy, "base": value}
    assert json.loads(section_form(saved, "base_raw")["json"]) == value


READ = "Read(**/.env)"
BLOCKS = ["PowerShell(Select-String *)", "PowerShell(Get-Content *)", "PowerShell(Format-Hex *)",
          "PowerShell(git grep *)", "PowerShell(git diff --no-index *)"]
RERUN = "Bash(dangerouslyDisableSandbox:true)"
DESKTOP_TOOLS = ["mcp__ccd_turn__update_plan", "mcp__ccd_turn__wrap_up"]


def with_security(**security) -> dict:
    return {**policy_with_lane(), "security": security}


def switched(policy: dict, **changed: str) -> dict:
    """The security part after a save of the switches, which changes nothing else."""
    out = apply_section(policy, "protection", {**section_form(policy, "protection"), **changed})
    validate_policy(out)
    assert {**out, "security": policy["security"]} == policy
    return out["security"]


@pytest.mark.parametrize("name, security", [
    ("Rules only", {"permissions": {"deny": [READ]}}),
    ("Sandbox", {"permissions": {"deny": [READ], "ask": [RERUN, "PowerShell"]},
                 "sandbox": {"enabled": True, "autoAllowBashIfSandboxed": False}}),
    ("Sandbox, fewer questions", {
        "permissions": {"deny": [READ], "ask": ["PowerShell", "Bash"]},
        "sandbox": {"enabled": True, "autoAllowBashIfSandboxed": True}}),
    ("Ask before every command", {"permissions": {"deny": [READ], "ask": ["PowerShell", "Bash"]},
                                  "sandbox": {"autoAllowBashIfSandboxed": False}}),
])
def test_each_template_round_trips_through_the_form(name, security):
    rules_only = with_security(permissions={"deny": [READ]})
    off = section_form(rules_only, "protection")
    assert set(off.values()) == {"off"}
    form = {**off, **dict.fromkeys(TEMPLATES[name], "on")}
    saved = {**rules_only, "security": switched(rules_only, **form)}
    assert saved["security"] == security
    assert section_form(saved, "protection") == form and template_of(form) == name
    # The stored false stays: it is a lock, and it does nothing without a sandbox.
    left = {} if name.startswith(("Rules", "Sandbox,")) else {
        "sandbox": {"autoAllowBashIfSandboxed": False}}
    assert switched(saved, **off) == {**rules_only["security"], **left}


def test_a_mix_that_fits_no_template_is_custom():
    form = section_form(with_security(sandbox={"enabled": True}), "protection")
    assert form["sandbox"] == "on" and template_of(form) == "Custom"
    # The other switches work with any template.
    assert template_of({**form, "rerun_asks": "on", "powershell_asks": "on",
                        "admin_excludes": "on", "reads_blocked": "on",
                        "powershell_blocks": "on", "desktop_tools": "on"}) == "Sandbox"


def test_a_sandbox_that_asks_stores_it_so_that_a_repository_cannot_change_it():
    policy = with_security(sandbox={"enabled": True})
    assert switched(policy) == {"sandbox": {"enabled": True, "autoAllowBashIfSandboxed": False}}
    on = {"enabled": True, "autoAllowBashIfSandboxed": True}
    assert switched(policy, sandbox_auto="on") == {"sandbox": on}
    assert switched(with_security(sandbox=on), sandbox_auto="off") == switched(policy)


def test_a_repository_cannot_silence_bash_always_asks_with_a_sandbox_of_its_own():
    policy = with_security(permissions={"ask": ["Bash"]})
    lock = {"autoAllowBashIfSandboxed": False}
    assert switched(policy) == {**policy["security"], "sandbox": lock}
    # Somebody's own lock stays when the sandbox goes off.
    assert switched(with_security(sandbox={"enabled": True, **lock}), sandbox="off") == {
        "sandbox": lock}


def test_a_rule_for_the_whole_tool_may_end_in_a_star():
    policy = with_security(permissions={"ask": ["PowerShell(*)", "Bash(*)", "Bash(ls *)"]})
    form = section_form(policy, "protection")
    assert template_of(form) == "Ask before every command"
    assert switched(policy)["permissions"] == policy["security"]["permissions"]
    assert switched(policy, powershell_asks="off", bash_asks="off") == {
        "permissions": {"ask": ["Bash(ls *)"]}}


FULL_SECURITY = {
    "allowManagedHooksOnly": True,
    "permissions": {"ask": ["Bash(git push *)", RERUN, "PowerShell", "Bash", "WebFetch"],
                    "deny": [READ, *BLOCKS, "WebSearch"],
                    "allow": ["Bash(ls)", *DESKTOP_TOOLS, "Glob"],
                    "blockReadsOutsideWorkingDirectories": True},
    "sandbox": {"network": {"allowedDomains": ["example.com"]}, "enabled": True,
                "autoAllowBashIfSandboxed": True, "allowManagedExcludedCommandsOnly": True}}


@pytest.mark.parametrize("field, parent, key, left", [
    # Without the sandbox, auto-allow would only help a repository that brings its own.
    ("sandbox", "sandbox", None, {"network": {"allowedDomains": ["example.com"]},
                                  "autoAllowBashIfSandboxed": False,
                                  "allowManagedExcludedCommandsOnly": True}),
    ("sandbox_auto", "sandbox", "autoAllowBashIfSandboxed", False),
    ("rerun_asks", "permissions", "ask", ["Bash(git push *)", "PowerShell", "Bash", "WebFetch"]),
    ("powershell_asks", "permissions", "ask", ["Bash(git push *)", RERUN, "Bash", "WebFetch"]),
    ("bash_asks", "permissions", "ask", ["Bash(git push *)", RERUN, "PowerShell", "WebFetch"]),
    ("powershell_blocks", "permissions", "deny", [READ, "WebSearch"]),
    ("desktop_tools", "permissions", "allow", ["Bash(ls)", "Glob"]),
])
def test_a_switch_that_goes_off_removes_only_its_own(field, parent, key, left):
    policy = with_security(**FULL_SECURITY)
    assert set(section_form(policy, "protection").values()) == {"on"}
    left = left if key is None else {**FULL_SECURITY[parent], key: left}
    assert switched(policy, **{field: "off"}) == {**FULL_SECURITY, parent: left}


@pytest.mark.parametrize("field, parent, key", [
    ("admin_excludes", "sandbox", "allowManagedExcludedCommandsOnly"),
    ("reads_blocked", "permissions", "blockReadsOutsideWorkingDirectories"),
])
def test_a_lock_goes_off_and_on_and_keeps_the_keys_beside_it(field, parent, key):
    off = {**FULL_SECURITY, parent: {k: v for k, v in FULL_SECURITY[parent].items() if k != key}}
    assert switched(with_security(**FULL_SECURITY), **{field: "off"}) == off
    assert section_form(with_security(**off), "protection")[field] == "off"
    assert switched(with_security(**off), **{field: "on"}) == FULL_SECURITY


def test_a_switch_that_goes_on_adds_only_the_missing_rules_at_the_end():
    policy = with_security(permissions={"deny": [BLOCKS[1], READ]}, sandbox={"enabled": False})
    assert switched(policy, powershell_blocks="on", sandbox="on") == {
        "permissions": {"deny": [BLOCKS[1], READ, BLOCKS[0], *BLOCKS[2:]]},
        "sandbox": {"enabled": True, "autoAllowBashIfSandboxed": False}}


@pytest.mark.parametrize("security", [
    {}, FULL_SECURITY, {"permissions": {"ask": [], "deny": BLOCKS[:3]}},
    {"sandbox": {}}, {"sandbox": {"enabled": False, "autoAllowBashIfSandboxed": False}}])
def test_a_save_of_the_switches_without_a_change_keeps_the_policy(security):
    assert switched(with_security(**security)) == security


@pytest.mark.parametrize("value", ["", "ON", "CorrectHorseBattery"])
def test_a_switch_takes_only_on_or_off(value):
    policy = with_security()
    form = section_form(policy, "protection")
    for field in form:
        with pytest.raises(PolicyError) as e:
            apply_section(policy, "protection", {**form, field: value})
        assert str(e.value) == f"{field} may only be on or off"
