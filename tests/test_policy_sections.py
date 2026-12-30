"""/config/policy typed-form guards.

Only the ones where an accepted form submission is an outage: apply_section is otherwise a
plain form -> dict mapping that validate_policy re-checks."""
from __future__ import annotations

from collections import defaultdict

import pytest

from app.control_plane.policy.fragments import PolicyError
from app.control_plane.policy.sections import SECTIONS, apply_section, section_form
from app.control_plane.policy.validate import validate_policy
from tests.test_policy_merge import policy_with_lane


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
