"""The four tiers of settings: named sets of values that an admin can start from. Nothing stores a
tier's name. A version has the tier whose values the gateway would serve from it, so an edit on any
page, or a release that changes a tier, shows up as a difference.

Pure functions. They read stored documents, which may hold any shape: apply_tier and differences
then raise, and tier_of says Custom."""
from __future__ import annotations

import copy
from typing import NamedTuple

from app.control_plane.model import _at
from app.control_plane.policy.keys import KNOWN_KEYS
from app.control_plane.policy.merge import render_managed_block, settings_under
from app.control_plane.policy.sections import (PROTECTION, SECTIONS, TEMPLATE_SWITCHES, TEMPLATES,
                                               apply_section, section_form)
from app.control_plane.starter import starter_sections


class Tier(NamedTuple):
    """Every tier has the same keys, and None means that the key isn't set. A dot goes one level
    down. `claude_md` says whether a new install gets a text for everybody: no tier removes one."""
    claude: dict
    desktop: dict
    claude_md: bool
    template: str          # the shell switches, one of TEMPLATES


_PERSONAL = Tier(
    claude={
        "sandbox.allowManagedExcludedCommandsOnly": True,
        "permissions.blockReadsOutsideWorkingDirectories": False,
        "permissions.defaultMode": "default",
        "disableAutoMode": None,
        "allowManagedPermissionRulesOnly": False,
        "allowManagedHooksOnly": False,
        "allowManagedMcpServersOnly": False,
        "allowedMcpServers": None,
    },
    desktop={
        "codeDefaultPermissionMode": "manual",
        "autoModeEnabled": None,
        "isLocalDevMcpEnabled": True,
        "userPluginMarketplacesEnabled": True,
        "userPluginUploadsEnabled": True,
        "isDesktopExtensionEnabled": False,
        "disableNonessentialServices": False,
        "autoUpdaterEnforcementHours": None,
    },
    claude_md=False, template="Sandbox")
_TEAM = _PERSONAL._replace(
    desktop={**_PERSONAL.desktop, "userPluginMarketplacesEnabled": False,
             "userPluginUploadsEnabled": False},
    claude_md=True)
_COMPANY = Tier(
    claude={**_TEAM.claude, "disableAutoMode": "disable", "allowManagedPermissionRulesOnly": True,
            "allowManagedHooksOnly": True, "allowManagedMcpServersOnly": True,
            "allowedMcpServers": []},
    desktop={**_TEAM.desktop, "autoModeEnabled": False, "isLocalDevMcpEnabled": False,
             "autoUpdaterEnforcementHours": 24},
    claude_md=True, template="Sandbox, fewer questions")
_REGULATED = _COMPANY._replace(
    claude={**_COMPANY.claude, "permissions.blockReadsOutsideWorkingDirectories": True},
    desktop={**_COMPANY.desktop, "disableNonessentialServices": True})
TIERS = {"Personal": _PERSONAL, "Team": _TEAM, "Company": _COMPANY, "Regulated": _REGULATED}

# What a policy for one group can't undo once the policy for everyone has it: the gateway takes no
# null there, and adds the `ask` rules up.
HELD_OUT_CLAUDE = ("disableAutoMode", "allowedMcpServers")
HELD_OUT_DESKTOP = ("autoModeEnabled", "autoUpdaterEnforcementHours")
HELD_OUT_ASK = tuple(rule for field in ("rerun_asks", "powershell_asks", "bash_asks")
                     for rule in PROTECTION[field].rules)

# What every tier has, beside the starter's `deny` rules and the switch `desktop_tools`.
_FLOOR_CLAUDE = {"permissions.disableBypassPermissionsMode": "disable",
                 "parentSettingsBehavior": "merge"}
_FLOOR_DESKTOP = {"disableBypassPermissionsMode": True, "builtinToolPolicy.Task": "ask"}
_FLOOR_DENY = starter_sections({})["policy"]["security"]["permissions"]["deny"]

# The pages' names for the settings that have a field. The others go by their own name.
_LABELS = {f"{s.part}.{s.key}": s.label for s in PROTECTION.values() if not s.rules}
_LABELS["allowedMcpServers"] = SECTIONS["mcp_allowlist"].title


def _switches(tier: Tier) -> dict[str, str]:
    """The fields of the form `protection` that the tier's template and the floor decide."""
    return {field: "on" if field in TEMPLATES[tier.template] else "off"
            for field in TEMPLATE_SWITCHES} | {"desktop_tools": "on"}


def _set(node: dict, key: str, value) -> None:
    *parents, last = key.split(".")
    for parent in parents:
        node = node.setdefault(parent, {})
    node[last] = copy.deepcopy(value)


def _is_own_list(key: str, stored) -> bool:
    """A list of MCP servers that an admin wrote fits every tier. An empty one doesn't: it blocks
    each server that a person adds."""
    return key == "allowedMcpServers" and bool(stored)


def _with_floor(deny: list[str]) -> list[str]:
    """The `deny` rules with each missing one of the floor at its place. A `!` rule undoes only the
    rules before it. So the order stays, and a missing rule goes before the organization's own."""
    stored = [rule for rule in deny if rule in _FLOOR_DENY]
    if stored != [rule for rule in _FLOOR_DENY if rule in stored]:      # not in the floor's order
        return _FLOOR_DENY + [rule for rule in deny if rule not in _FLOOR_DENY]
    after, last = {None: []}, None       # the missing rules by the stored one that they follow
    for rule in _FLOOR_DENY:
        if rule in stored:
            last = rule
            after[last] = []
        else:
            after[last].append(rule)
    return after[None] + [new for rule in deny for new in (rule, *after.get(rule, ()))]


def row_settings(name: str) -> dict:
    """The tier for one group. It has every key, also as None, because a key that a group's
    settings leave out means the same as for everybody."""
    tier = TIERS[name]
    form = dict.fromkeys(PROTECTION, "off") | _switches(tier) | {"desktop_tools": "off"}
    claude = apply_section({"security": {}}, "protection", form)["security"]
    for key, value in tier.claude.items():
        _set(claude, key, value)
    return {"claude": claude, "desktop": copy.deepcopy(tier.desktop)}


def apply_tier(document: dict, name: str) -> dict:
    """A copy with the tier for everybody. What the organization wrote itself stays. Without a
    fleet section, only the settings for Claude Code change."""
    tier = TIERS[name]
    policy = document["policy"]
    policy = apply_section(policy, "protection",
                           section_form(policy, "protection") | _switches(tier))
    lane = policy["lanes"]["gateway"]
    lane_cli = lane.get("cli", {})
    for key, value in (_FLOOR_CLAUDE | tier.claude).items():
        top = key.split(".")[0]
        # The lane may leave a key out or replace it, and the tier wouldn't be served.
        if "drop_keys" in lane_cli:
            lane_cli["drop_keys"] = [k for k in lane_cli["drop_keys"] if k != top]
        lane_cli.get("set", {}).pop(top, None)
        node = policy[next(part for part, keys in KNOWN_KEYS.items() if top in keys)]
        if _is_own_list(key, node.get(key)):
            continue
        if value is None:
            node.pop(key, None)
        else:
            _set(node, key, value)
    permissions = policy["security"]["permissions"]
    permissions["deny"] = _with_floor(permissions.get("deny", []))
    if "fleet" not in document:
        return {**document, "policy": policy}

    fleet_policy = copy.deepcopy(document["fleet"]["policy"])
    rows = lane.setdefault("desktop", {}).setdefault("set", {})
    for key, value in (_FLOOR_DESKTOP | tier.desktop).items():
        rows.pop(key, None)
        if value is None:
            fleet_policy.pop(key, None)
        else:       # fleet.policy takes every key but one
            _set(rows if key == "isLocalDevMcpEnabled" else fleet_policy, key, value)
    return {**document, "policy": policy, "fleet": {**document["fleet"], "policy": fleet_policy}}


def differences(document: dict, name: str) -> list[str]:
    """The names of the settings that the gateway would serve differently under the tier, never
    their values. Without a fleet section, only those for Claude Code count."""
    tier = TIERS[name]
    policy = document["policy"]
    fleet_policy = document["fleet"]["policy"] if "fleet" in document else None
    served = render_managed_block(policy, fleet_policy)["policies"][0]
    cli = served[settings_under(policy["lanes"]["gateway"])]

    form = section_form({**policy, "security": cli}, "protection")
    # Off counts only if it is stored: otherwise a repository can turn it on.
    if "autoAllowBashIfSandboxed" not in (cli.get("sandbox") or {}):
        form["sandbox_auto"] = "not stored"
    names = [PROTECTION[field].label for field, value in _switches(tier).items()
             if form[field] != value]
    deny = _at(cli, "permissions", "deny") or []
    if [rule for rule in deny if rule in _FLOOR_DENY] != _FLOOR_DENY:      # in their order too
        names.append("Permissions: Never allow")
    for key, value in (_FLOOR_CLAUDE | tier.claude).items():
        stored = _at(cli, *key.split("."))
        # A switch on Managed policy that goes off removes its key, which means the same as false.
        is_off = value is False and stored is None
        if stored != value and not is_off and not _is_own_list(key, stored):
            names.append(_LABELS.get(key, key))
    if "fleet" in document:
        names += [key for key, value in (_FLOOR_DESKTOP | tier.desktop).items()
                  if _at(served["desktop"], *key.split(".")) != value]
    return names


def tier_of(document: dict) -> str:
    """The name of the tier that the document has for everybody, or Custom."""
    try:
        return next((name for name in TIERS if not differences(document, name)), "Custom")
    except Exception:                            # noqa: BLE001 -- a damaged document has no tier
        return "Custom"
