"""Fragments -> the served `managed:` block. merge = dict merge, list
union, scalar replace; what the gateway serves
differently (dropped keys + lane overrides) is DATA in policy["lanes"]["gateway"],
so a drift between the fragments and the served block is an explicit row, never a silent
hand edit."""

from __future__ import annotations

import copy

from app.control_plane.policy.fragments import (PolicyError, gateway_fragment,
                                                strip_maintainer_comments)

# Keys a lane may override. Everything else is policy CONTENT: if the served block needs a
# different value, change the fragment (one authoring surface), not the lane.
LANE_SETTABLE = {
    "cli": {"requiredMinimumVersion", "minimumVersion", "autoUpdatesChannel",
            "companyAnnouncements", "disableRemoteControl", "parentSettingsBehavior"},
    "desktop": {"modelDiscoveryEnabled", "isLocalDevMcpEnabled", "disableDeploymentModeChooser",
                "deploymentDisplayName", "deploymentDisplaySubtitle", "disableAutoUpdates",
                "autoUpdaterEnforcementHours", "toolSearchEnabled", "chatTabEnabled",
                "chatAdvancedFileAnalysisEnabled", "otlpTracesEnabled",
                "isDesktopExtensionEnabled", "isDesktopExtensionSignatureRequired",
                "coworkEgressAllowedHosts"},
}
MERGE_ORDER = ("security", "mcp", "otel")


def deep_merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = out[k] + [x for x in v if x not in out[k]]
        else:
            out[k] = copy.deepcopy(v)
    return out


def merge_fragments(policy: dict, os_name: str) -> dict:
    eff = deep_merge(policy["base"], gateway_fragment(policy, os_name))
    for name in MERGE_ORDER:
        eff = deep_merge(eff, policy[name])
    return deep_merge(eff, {"claudeMd": strip_maintainer_comments(policy["claude_md"])})


def _check_settable(section: str, keys) -> None:
    if set(keys) - LANE_SETTABLE[section]:
        raise PolicyError(f"lanes.gateway.{section}.set has a content key a lane may not set; "
                          f"allowed: {', '.join(sorted(LANE_SETTABLE[section]))}")


def apply_lane(cli_merged: dict, desktop: dict, lane: dict) -> tuple[dict, dict]:
    c, d = lane.get("cli", {}), lane.get("desktop", {})
    _check_settable("cli", c.get("set", {}))
    _check_settable("desktop", d.get("set", {}))
    drop_keys, drop_env = set(c.get("drop_keys", [])), set(c.get("drop_env", []))
    cli = {k: copy.deepcopy(v) for k, v in cli_merged.items() if k not in drop_keys}
    env = {k: v for k, v in cli.get("env", {}).items() if k not in drop_env}
    env.update(c.get("set_env", {}))
    cli["env"] = env
    cli.update(copy.deepcopy(c.get("set", {})))
    return cli, copy.deepcopy({**desktop, **d.get("set", {})})


def settings_under(lane: dict) -> str:
    """The name that the gateway gets the Claude Code settings under. Only `code` also reaches
    Claude Desktop's Code tab."""
    return lane.get("settings_under", "cli")


def render_managed_block(policy: dict, fleet_policy: dict | None) -> dict:
    """`fleet_policy` is the document's fleet.policy, or None when it has no fleet section. It is
    the only source of the desktop block, filtered to the keys the gateway accepts; without it no
    desktop block is rendered."""
    from app.control_plane.fleet import project_desktop
    lane = policy.get("lanes", {}).get("gateway")
    if lane is None:
        raise PolicyError("policy.lanes.gateway is required to render the served block")
    merged = merge_fragments(policy, "linux")   # per-OS differences are all in apiKeyHelper
    cli, desktop = apply_lane(merged, project_desktop(fleet_policy or {}), lane)
    block = {"match": {}, settings_under(lane): cli}
    if fleet_policy is not None:
        block["desktop"] = desktop
    return {"policies": [block]}
