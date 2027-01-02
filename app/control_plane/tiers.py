"""The four tiers of settings: named sets of values that an admin can start from. Nothing stores a
tier's name. A version has the tier whose values the gateway would serve from it, so an edit on any
page, or a release that changes a tier, shows up as a difference.

Also the rows: groups with settings of their own, in `mcp.grants`. In `settings`, a key that is
missing means the same as for everybody, and None means not set for this group.

Pure functions. They read stored documents, which may hold any shape: most functions then raise,
tier_of says Custom, and row_warnings has nothing to say."""
from __future__ import annotations

import copy
from typing import NamedTuple

from app.control_plane.fleet import (GATEWAY_DESKTOP_ACCEPTED, PERMITTED_POLICY_KEYS,
                                     fleet_warnings)
from app.control_plane.mcp import grant_policies, render_servers
from app.control_plane.model import ConfigError, _at, document_mcp, validate_document
from app.control_plane.policy.keys import KNOWN_KEYS
from app.control_plane.policy.merge import render_managed_block, settings_under
from app.control_plane.policy.sections import (PROTECTION, SECTIONS, TEMPLATE_SWITCHES, TEMPLATES,
                                               apply_section, section_form)
from app.control_plane.policy.validate import policy_warnings
from app.control_plane.starter import starter_sections
from app.control_plane.validate_gateway_config import _effective, _settings, sign_in_names


class Tier(NamedTuple):
    """Every tier has the same keys, and None means that the key isn't set. A dot goes one level
    down. `claude_md` says whether the tier comes with a text for everybody. Nothing reads it yet,
    and no tier removes a text."""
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
        # Off when unset. False would also stop the bundles of the organization's own plugins.
        "isDesktopExtensionEnabled": None,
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
HELD_OUT_DESKTOP = ("autoModeEnabled", "isDesktopExtensionEnabled", "autoUpdaterEnforcementHours")
HELD_OUT_ASK = tuple(rule for field in ("rerun_asks", "powershell_asks", "bash_asks")
                     for rule in PROTECTION[field].rules)
_ROW_KEYS = {"claude": frozenset().union(*KNOWN_KEYS.values()),
             "desktop": GATEWAY_DESKTOP_ACCEPTED | {"isLocalDevMcpEnabled"}}

# What every tier has, beside the starter's `deny` rules and the switch `desktop_tools`.
_FLOOR_CLAUDE = {"permissions.disableBypassPermissionsMode": "disable",
                 "parentSettingsBehavior": "merge"}
_FLOOR_DESKTOP = {"disableBypassPermissionsMode": True, "builtinToolPolicy.Task": "ask"}
# A `!` rule is an exception. No tier needs one, and adding one could undo the organization's rule.
_FLOOR_DENY = [rule for rule in starter_sections({})["policy"]["security"]["permissions"]["deny"]
               if not rule.startswith("Read(!")]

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


def _section_of(key: str) -> str:
    """The part of `policy` that holds a setting for Claude Code."""
    return next(part for part, keys in KNOWN_KEYS.items() if key in keys)


def _is_own_list(key: str, stored) -> bool:
    """A list of MCP servers that an admin wrote fits every tier. An empty one doesn't: it blocks
    each server that a person adds."""
    return key == "allowedMcpServers" and bool(stored)


def row_settings(name: str) -> dict:
    """The tier for one group. It has every key, also as None, because a key that a group's
    settings leave out means the same as for everybody."""
    tier = TIERS[name]
    form = dict.fromkeys(PROTECTION, "off") | _switches(tier) | {"desktop_tools": "off"}
    claude = apply_section({"security": {}}, "protection", form)["security"]
    for key, value in tier.claude.items():
        _set(claude, key, value)
    return {"claude": claude, "desktop": copy.deepcopy(tier.desktop)}


SAME = "Same as everybody"


def row_tier(grant: dict) -> str:
    """What the settings of a row are called: a tier whose values they have, SAME or Custom."""
    settings = grant.get("settings") or {}
    if not any(settings.values()):
        return SAME
    return next((name for name in TIERS if settings == row_settings(name)), "Custom")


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
        # The lane may leave a key out or replace it, and the tier wouldn't be served. One that the
        # tier doesn't set can stay left out.
        if value is not None and "drop_keys" in lane_cli:
            lane_cli["drop_keys"] = [k for k in lane_cli["drop_keys"] if k != top]
        lane_cli.get("set", {}).pop(top, None)
        node = policy[_section_of(top)]
        if _is_own_list(key, node.get(key)):
            continue
        if value is None:
            node.pop(key, None)
        else:
            _set(node, key, value)
    permissions = policy["security"]["permissions"]
    deny = permissions.get("deny", [])
    # Before the stored ones, because an exception counts only for the rules before it.
    permissions["deny"] = [rule for rule in _FLOOR_DENY if rule not in deny] + deny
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


def _default(document: dict) -> dict:
    """The policy for everybody, as the gateway would serve it without rows."""
    fleet_policy = document["fleet"]["policy"] if "fleet" in document else None
    return render_managed_block(document["policy"], fleet_policy)["policies"][0]


def differences(document: dict, name: str) -> list[str]:
    """The names of the settings that the gateway would serve differently under the tier, never
    their values. Without a fleet section, only those for Claude Code count."""
    tier = TIERS[name]
    policy, served = document["policy"], _default(document)
    cli = served[settings_under(policy["lanes"]["gateway"])]

    form = section_form({**policy, "security": cli}, "protection")
    # Off counts only if it is stored: otherwise a repository can turn it on.
    if "autoAllowBashIfSandboxed" not in (cli.get("sandbox") or {}):
        form["sandbox_auto"] = "not stored"
    names = [PROTECTION[field].label for field, value in _switches(tier).items()
             if form[field] != value]
    if not set(_FLOOR_DENY) <= set(_at(cli, "permissions", "deny") or []):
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


def _shell_rules(claude: dict) -> list[str]:
    """The held-out rules under `ask`, as they are written."""
    return [rule for rule in _at(claude, "permissions", "ask") or []
            if rule.removesuffix("(*)") in HELD_OUT_ASK]                     # Bash(*) is Bash


def held_out(policy: dict) -> tuple[dict, dict]:
    """The policy for everybody without the settings that a row can't undo, and a policy body with
    only those."""
    rest, held = copy.deepcopy(policy), {}
    name, claude = _settings(rest)
    for part, keys in ((name, HELD_OUT_CLAUDE), ("desktop", HELD_OUT_DESKTOP)):
        if found := [key for key in keys if key in rest.get(part, {})]:
            held[part] = {key: rest[part].pop(key) for key in found}
    if shell := _shell_rules(claude):
        held.setdefault(name, {})["permissions"] = {"ask": shell}
        permissions = claude["permissions"]
        permissions["ask"] = [rule for rule in permissions["ask"] if rule not in shell]
        if not permissions["ask"]:
            del permissions["ask"]
    return rest, held


def _looser(default: dict, grant: dict) -> list[str]:
    settings = grant.get("settings", {})
    claude, desktop = settings.get("claude", {}), settings.get("desktop", {})
    served = _settings(default)[1]
    names = [key for key in HELD_OUT_CLAUDE if key in served and claude.get(key, "") is None]
    if (own := _at(claude, "permissions", "ask")) is not None:
        rules = {rule.removesuffix("(*)") for rule in own}
        if any(rules.isdisjoint((rule.removesuffix("(*)"), rule.split("(")[0]))
               for rule in _shell_rules(served)):
            names.append("permissions.ask")
    return names + [key for key in HELD_OUT_DESKTOP
                    if key in default.get("desktop", {}) and desktop.get(key, "") is None]


def looser_settings(document: dict, grant: dict) -> list[str]:
    """The names of the settings in which a row is looser than everybody else, where the gateway
    lets no group undo them: they then have to leave the policy for everyone."""
    return _looser(_default(document), grant)


def _everybody(document: dict, looser: list[str]) -> list[dict]:
    """The matches that together name everybody who can sign in, for the settings in `looser`."""
    oidc = _at(document, "gateway", "oidc")
    for key in ("allowed_groups", "allowed_email_domains"):
        if not (isinstance(names := _at(oidc, key), list) and names):
            continue
        if any("${" in str(name) for name in names):
            raise ConfigError(f"a row is looser than the default in {', '.join(looser)}, so "
                              f"oidc.{key} can't hold a ${{NAME}} reference. Write the names out")
        return ([{"groups": sign_in_names(names)}] if key == "allowed_groups"
                else [{"email_domain": name} for name in names])
    raise ConfigError(f"a row is looser than the default in {', '.join(looser)}, and the gateway "
                      "can't name everybody else. Set oidc.allowed_groups or "
                      "oidc.allowed_email_domains, or make the default looser")


def _over(below, above):
    """A copy of `above` on top of `below`, also inside mappings. A list replaces a list."""
    if isinstance(below, dict) and isinstance(above, dict):
        return copy.deepcopy(below) | {k: _over(below.get(k), v) for k, v in above.items()}
    return copy.deepcopy(above)


def _row_policy(grant: dict, policy: dict, default: dict, held: dict) -> dict:
    """`policy` has the match and the servers of the row."""
    name, served = _settings(default)
    settings = grant.get("settings", {})
    claude = _over(held.get(name, {}), settings.get("claude", {}))
    if "sandbox" in claude:                     # the gateway replaces the whole block
        claude["sandbox"] = _over(served.get("sandbox"), claude["sandbox"])
    if claude.get("allowedMcpServers") == []:   # a tier's, and it would block the admin's own list
        claude["allowedMcpServers"] = copy.deepcopy(served.get("allowedMcpServers", []))
    desktop = held.get("desktop", {}) | settings.get("desktop", {}) | policy.get("desktop", {})
    if "settings" in grant and "desktop" not in default:
        desktop = {}                # or this group alone would get into Claude Desktop
    body = {part: {key: value for key, value in values.items() if value is not None}
            for part, values in ((name, claude), ("desktop", desktop))}
    return {"match": policy["match"]} | {part: values for part, values in body.items() if values}


def render_rows(document: dict, default: dict) -> list[dict]:
    """Every policy, in the order of the gateway, which takes the first that matches: the rows,
    then the one for everybody. A looser row moves the settings that it couldn't undo from there
    into a policy between them, which names everybody."""
    mcp = document_mcp(document) or {}
    grants = mcp.get("grants", [])
    if everyone := mcp.get("everyone"):
        default["desktop"]["managedMcpServers"] = render_servers(mcp, everyone)
    rest, held, between = default, {}, []
    if looser := list(dict.fromkeys(name for g in grants for name in _looser(default, g))):
        rest, held = held_out(default)
        between = [{"match": match, **copy.deepcopy(held)}
                   for match in _everybody(document, looser)]
    rows = [_row_policy(grant, policy, default, held)
            for grant, policy in zip(grants, grant_policies(mcp))]
    return [*rows, *between, rest]


def _served_row(default: dict, grant: dict) -> dict:
    """What the group of a row gets, without its servers."""
    rest, held = held_out(default)
    return _effective(rest, _row_policy(grant, {"match": {}}, default, held))


def missed_settings(document: dict, hidden: dict, winner: dict) -> list[str]:
    """The names of the settings that the row `hidden` would give somebody with another value than
    `winner`, the row that counts for them."""
    default = _default(document)
    policies = [_served_row(default, grant) for grant in (hidden, winner)]
    served = {"claude": [_settings(policy)[1] for policy in policies],
              "desktop": [policy.get("desktop", {}) for policy in policies]}
    paths = dict.fromkeys(
        (half, key, *inner) for grant in (hidden, winner)
        for half, settings in grant.get("settings", {}).items() for key, value in settings.items()
        for inner in ([(k,) for k in value] if key in ("permissions", "sandbox") else [()]))
    names = []
    for half, *path in paths:
        theirs, mine = (_at(policy, *path) for policy in served[half])
        if half == "claude":                    # there, off means the same as not set
            theirs, mine = (None if value is False else value for value in (theirs, mine))
        if theirs != mine:
            names.append(_LABELS.get(".".join(path), ".".join(path)))
    return names


def _locks(policy: dict) -> set[str]:
    """What a policy locks, of the settings in which the strictest tier differs from the loosest,
    and the shell tools that always ask."""
    _, claude = _settings(policy)
    halves = ((claude, _PERSONAL.claude, _REGULATED.claude),
              (policy.get("desktop", {}), _PERSONAL.desktop, _REGULATED.desktop))
    locks = {key for served, loose, strict in halves for key in loose if loose[key] != strict[key]
             and _at(served, *key.split(".")) not in (None, loose[key])}
    if _at(claude, "sandbox", "enabled"):
        locks.add("sandbox")
    return locks | {rule.split("(")[0] for rule in _shell_rules(claude)}


def looser_above(document: dict) -> list[tuple[int, list[int]]]:
    """The places of the rows that lack a lock of a row below them, with the places of those.
    Somebody in both groups gets only the upper row."""
    default = _default(document)
    locks = [_locks(_served_row(default, grant)) for grant in document_mcp(document)["grants"]]
    found = [(i, [j for j in range(i + 1, len(locks)) if locks[j] - locks[i]])
             for i in range(len(locks))]
    return [(i, below) for i, below in found if below]


def _with_row(document: dict, default: dict, grant: dict) -> dict:
    """The document with what the group of a row gets as the settings for everybody, and no rows,
    so that the checks of the sections can read it. The organization's text stays out."""
    served = _served_row(default, grant)
    name, claude = _settings(served)
    lane = {"settings_under": name}
    policy = {part: {key: value for key, value in claude.items() if key in keys}
              for part, keys in KNOWN_KEYS.items()}
    policy |= {"gateway_env": {}, "claude_md": "", "lanes": {"gateway": lane}}
    new = {key: part for key, part in document.items() if key != "mcp"} | {"policy": policy}
    if "desktop" in served:
        fleet_policy, rows = {}, {}
        for key, value in served["desktop"].items():
            (fleet_policy if key in PERMITTED_POLICY_KEYS else rows)[key] = value
        lane["desktop"] = {"set": rows}
        new["fleet"] = {**document["fleet"], "policy": fleet_policy}
    return new


def _holds_null(value) -> bool:
    if isinstance(value, (dict, list)):
        return any(map(_holds_null, value.values() if isinstance(value, dict) else value))
    return value is None


def _check_shape(path: str, settings) -> None:
    if not isinstance(settings, dict) or set(settings) - set(_ROW_KEYS):
        raise ConfigError(f"{path} must be a mapping with `claude` and `desktop`")
    for half, values in settings.items():
        here = f"{path}.{half}"
        if not isinstance(values, dict):
            raise ConfigError(f"{here} must be a mapping")
        if "managedMcpServers" in values:
            raise ConfigError(f"{here} can't hold managedMcpServers. Name the servers of the "
                              "group in `servers`")
        if set(values) - _ROW_KEYS[half]:
            raise ConfigError(f"{here} has an unknown key; allowed: "
                              f"{', '.join(sorted(_ROW_KEYS[half]))}")
        for key, value in values.items():
            if value is None and key not in (*HELD_OUT_CLAUDE, *HELD_OUT_DESKTOP):
                raise ConfigError(f"{here}.{key} can't be null. Leave it out for the same value "
                                  "as everybody, or write another value")
            if value is not None and _holds_null(value):
                raise ConfigError(f"{here}.{key} can't hold a null")


def validate_rows(document: dict) -> None:
    """The settings of each row. The rest of the document is already checked."""
    default = _default(document)
    for i, grant in enumerate((document_mcp(document) or {}).get("grants", [])):
        if "settings" not in grant:
            continue
        path = f"mcp.grants[{i}].settings"
        _check_shape(path, grant["settings"])
        try:
            validate_document(_with_row(document, default, grant))
            if looser := _looser(default, grant):
                _everybody(document, looser)
        except ConfigError as e:
            raise ConfigError(f"{path}: {e}") from None


def _section_warnings(document: dict) -> list[str]:
    fleet = document.get("fleet", {})
    return policy_warnings(document["policy"], fleet.get("policy")) + fleet_warnings(fleet)


def row_warnings(document: dict) -> list[str]:
    """What the settings of a row add to the warnings that the rendered text doesn't show. It never
    raises."""
    warnings = []
    try:
        default = _default(document)
        known = _section_warnings(_with_row(document, default, {}))
        for i, grant in enumerate((document_mcp(document) or {}).get("grants", [])):
            if "settings" not in grant:
                continue
            if grant["servers"] and "fleet" not in document:
                warnings.append(f"mcp.grants[{i}] has servers, but this version has no fleet "
                                "section. A row with settings then doesn't let its group into "
                                "Claude Desktop, so nobody gets these servers")
            warnings += [f"mcp.grants[{i}].settings: {warning}" for warning in
                         _section_warnings(_with_row(document, default, grant))
                         if warning not in known]
    except Exception:                            # noqa: BLE001 -- validate_rows refuses it
        pass
    return warnings
