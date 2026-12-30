import json
from pathlib import Path

import pytest
import yaml

from app.control_plane.policy.fragments import PolicyError, import_fragments
from app.control_plane.policy.merge import (
    apply_lane,
    deep_merge,
    merge_fragments,
    render_managed_block,
)
from tests.test_policy_fragments import read_tree

FIX = Path(__file__).parent / "fixtures"
SERVED = yaml.safe_load((FIX / "gateway.full.yaml").read_text())["managed"]


def policy_with_desktop_rows() -> dict:
    """The full fixture lane. Its Desktop rows need a fleet section to be valid."""
    p = import_fragments(read_tree())
    p["lanes"] = {"gateway": json.loads((FIX / "lanes.gateway.json").read_text())}
    return p


def policy_with_lane() -> dict:
    """The fixture policy without Desktop rows, so it is valid without a fleet section."""
    p = policy_with_desktop_rows()
    p["lanes"]["gateway"]["desktop"] = {}
    return p


def fleet_policy_fixture() -> dict:
    return json.loads((FIX / "fleet" / "policy.json").read_text())


def fleet_section() -> dict:
    return {"policy": fleet_policy_fixture(), "mcp": {"catalog": {}, "grants": {}},
            "inference": {"gateway_url": ""}}


def test_deep_merge_semantics():
    a = {"x": {"a": 1}, "l": [1, 2], "s": "old"}
    out = deep_merge(a, {"x": {"b": 2}, "l": [2, 3], "s": "new"})
    assert out == {"x": {"a": 1, "b": 2}, "l": [1, 2, 3], "s": "new"}
    assert a == {"x": {"a": 1}, "l": [1, 2], "s": "old"}   # input untouched


def test_merge_fragments_keeps_each_os_key_helper():
    p = import_fragments(read_tree())
    for os_name, marker in (("linux", "$HOME"), ("macos", "$HOME"), ("windows", "%USERPROFILE%")):
        eff = merge_fragments(p, os_name)
        assert eff["parentSettingsBehavior"] == "merge"
        assert marker in eff["apiKeyHelper"]
        assert eff["allowManagedMcpServersOnly"] is True
        assert eff["claudeMd"].startswith("#")


def test_render_managed_block_equals_the_fixture_block():
    got = render_managed_block(policy_with_desktop_rows(), fleet_policy_fixture())
    assert got == SERVED, "print(json.dumps(got, indent=1)) and diff against SERVED — a lane drift"


def test_the_settings_can_be_served_under_code_instead():
    p = policy_with_desktop_rows()
    p["lanes"]["gateway"]["settings_under"] = "code"
    [block] = render_managed_block(p, fleet_policy_fixture())["policies"]
    [before] = SERVED["policies"]
    assert block == {"match": {}, "code": before["cli"], "desktop": before["desktop"]}


def test_no_fleet_section_renders_no_desktop_block():
    assert "desktop" not in render_managed_block(policy_with_lane(), None)["policies"][0]


def test_lane_set_refuses_content_keys():
    p = policy_with_lane()
    p["lanes"]["gateway"]["cli"]["set"]["claudeMd"] = "# other"
    with pytest.raises(PolicyError, match="content key"):
        render_managed_block(p, None)


def test_apply_lane_drops_and_sets():
    cli, desk = apply_lane(
        {"a": 1, "env": {"K": "1", "G": "x"}}, {"o": 1},
        {"cli": {"drop_keys": ["a"], "drop_env": ["G"], "set": {"minimumVersion": "9"},
                 "set_env": {"K": "0", "N": "1"}},
         "desktop": {"set": {"isLocalDevMcpEnabled": False}}},
    )
    assert cli == {"env": {"K": "0", "N": "1"}, "minimumVersion": "9"}
    assert desk == {"o": 1, "isLocalDevMcpEnabled": False}


def test_desktop_is_derived_from_fleet_policy_when_present():
    policy = policy_with_lane()
    fleet_policy = {"chatTabEnabled": False, "organizationInstructions": "x",
                    "autoModeEnabled": True, "claudeInChromeEnabled": True}
    desk = render_managed_block(policy, fleet_policy=fleet_policy)["policies"][0]["desktop"]
    assert desk["chatTabEnabled"] is False
    assert desk["autoModeEnabled"] is True       # newly carried
    assert desk["organizationInstructions"] == "x"  # the gateway takes it from 2.1.272
    assert "claudeInChromeEnabled" not in desk   # gateway refuses it (1P-hosted only)


def test_lane_set_still_wins_over_the_projection():
    policy = policy_with_desktop_rows()
    policy["lanes"]["gateway"]["desktop"]["set"]["chatTabEnabled"] = True
    desk = render_managed_block(policy, fleet_policy={"chatTabEnabled": False})
    assert desk["policies"][0]["desktop"]["chatTabEnabled"] is True
