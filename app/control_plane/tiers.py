"""The four tiers of settings: named sets of values that an admin can start from. Nothing stores a
tier's name. A version has the tier whose values the gateway would serve from it, so an edit on any
page, or a release that changes a tier, shows up as a difference.

Also the rows: groups with settings of their own, in `mcp.grants`. In `settings`, a key that is
missing means the same as for everybody, and None means not set for this group. But a list of MCP
servers that everybody has stays, also if a row has None or an empty list there.

Pure functions. They read stored documents, which may hold any shape: most functions then raise,
tier_of says Custom, and row_warnings says that it can't check the rows."""
from __future__ import annotations

import copy
from typing import NamedTuple

from app.control_plane.fleet import (GATEWAY_DESKTOP_ACCEPTED, PERMITTED_POLICY_KEYS,
                                     _validate_policy, fleet_warnings)
from app.control_plane.mcp import grant_policies, render_servers
from app.control_plane.model import (ConfigError, _at, document_fleet, document_mcp,
                                     validate_document)
from app.control_plane.policy.fragments import PolicyError, stored_part
from app.control_plane.policy.keys import KNOWN_KEYS
from app.control_plane.policy.merge import render_managed_block, settings_under
from app.control_plane.policy.sections import (PROTECTION, SECTIONS, TEMPLATE_SWITCHES, TEMPLATES,
                                               apply_section, section_form)
from app.control_plane.policy.validate import policy_warnings
from app.control_plane.starter import starter_sections
from app.control_plane.validate_gateway_config import (_effective, _settings, shown,
                                                       sign_in_names)


class Tier(NamedTuple):
    """Every tier has the same keys, and None means that the key isn't set. A dot goes one level
    down. `claude_md` says whether a new install with the tier gets the starter's text for
    everybody. Only the setup reads it: apply_tier never removes a text."""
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
_GRANT_KEYS = ("group", "note", "servers", "settings")
_ROW_KEYS = {"claude": frozenset().union(*KNOWN_KEYS.values()),
             "desktop": GATEWAY_DESKTOP_ACCEPTED | {"isLocalDevMcpEnabled"}}

# What every tier has, beside the starter's `deny` rules and the switch `desktop_tools`.
_FLOOR_CLAUDE = {"permissions.disableBypassPermissionsMode": "disable",
                 "parentSettingsBehavior": "merge"}
_FLOOR_DESKTOP = {"disableBypassPermissionsMode": True, "builtinToolPolicy.Task": "ask"}
# A `!` rule is an exception. No tier needs one, and adding one could undo the organization's rule.
_FLOOR_DENY = [rule for rule in starter_sections({})["policy"]["security"]["permissions"]["deny"]
               if not rule.startswith("Read(!")]

# What the order of the rows is compared by, each with its strict value. _locks adds the ones that
# have more than one.
_LOCKS = {
    "claude": {"disableAutoMode": "disable", "allowManagedPermissionRulesOnly": True,
               "allowManagedHooksOnly": True, "allowManagedMcpServersOnly": True,
               "permissions.blockReadsOutsideWorkingDirectories": True,
               "permissions.disableBypassPermissionsMode": "disable",
               "sandbox.enabled": True, "sandbox.allowManagedExcludedCommandsOnly": True,
               "sandbox.allowUnsandboxedCommands": False},
    "desktop": {"autoModeEnabled": False, "isLocalDevMcpEnabled": False,
                "userPluginMarketplacesEnabled": False, "userPluginUploadsEnabled": False,
                "disableNonessentialServices": True, "disableBypassPermissionsMode": True,
                "builtinToolPolicy.Task": "ask"}}
# For Claude Code, false means the same as not set here. For other keys it can mean something.
_OFF_IS_UNSET = {key for key, strict in _LOCKS["claude"].items() if strict is True}

# The pages' names for the settings that have a field. The others go by their own name.
_LABELS = {f"{s.part}.{s.key}": s.label for s in PROTECTION.values() if not s.rules}
_LABELS["allowedMcpServers"] = SECTIONS["mcp_allowlist"].title
_LABELS |= {f"ask {rule}": s.label for s in PROTECTION.values() if s.key == "ask"
            for rule in s.rules}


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
    fleet_policy = (document_fleet(document) or {}).get("policy")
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
    names = [key for key in HELD_OUT_CLAUDE if key in served and claude.get(key, "") is None
             and not _is_own_list(key, served[key])]
    if (own := _at(claude, "permissions", "ask")) is not None:
        rules = {rule.removesuffix("(*)") for rule in own}
        if any(rules.isdisjoint((rule.removesuffix("(*)"), rule.split("(")[0]))
               for rule in _shell_rules(served)):
            names.append("permissions.ask")
    return names + [key for key in HELD_OUT_DESKTOP
                    if key in default.get("desktop", {}) and desktop.get(key, "") is None]


def _looser_rows(default: dict, grants: list[dict]) -> list[str]:
    return list(dict.fromkeys(name for grant in grants for name in _looser(default, grant)))


def _everybody(document: dict, looser: list[str]) -> list[str]:
    """The groups that together are everybody who can sign in, for the settings in `looser`."""
    gateway = document["gateway"]
    names = _at(gateway, "oidc", "allowed_groups")
    row = f"a row is looser than the default in {', '.join(looser)}, "
    if not (isinstance(names, list) and names):
        raise ConfigError(f"{row}and the gateway can't name everybody else. Set "
                          "oidc.allowed_groups, or make the default looser. "
                          "oidc.allowed_email_domains isn't enough")
    if any("${" in str(name) for name in names):
        raise ConfigError(f"{row}so oidc.allowed_groups can't hold a ${{NAME}} reference. Write "
                          "the names out")
    groups = sign_in_names(names)
    upstreams = gateway.get("upstreams")
    for i, upstream in enumerate(upstreams if isinstance(upstreams, list) else ()):
        own = upstream.get("groups", groups) if isinstance(upstream, dict) else groups
        if not (isinstance(own, list) and own) or any(name not in groups for name in own):
            raise ConfigError(f"{row}so upstreams[{i}].groups can only hold groups of "
                              "oidc.allowed_groups. If you didn't write that list, remove it")
    return groups


def limit_upstreams(document: dict) -> list | None:
    """The upstreams as the gateway gets them. Beside a looser row, each one serves only the groups
    that can sign in. The gateway checks oidc.allowed_groups only at the sign-in and the refresh.
    Until then, somebody whose group left that list would get the policy for everyone without the
    settings that moved out of it, and still reach a model."""
    upstreams = document["gateway"].get("upstreams")
    grants = (document_mcp(document) or {}).get("grants", [])
    looser = _looser_rows(_default(document), grants)
    if not looser or not isinstance(upstreams, list):
        return upstreams
    groups = _everybody(document, looser)
    return [{**upstream, "groups": upstream.get("groups", list(groups))}
            if isinstance(upstream, dict) else upstream for upstream in upstreams]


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
    # A tier's value, null or an empty list, says nothing about a list that the admin wrote.
    if not claude.get("allowedMcpServers", True) and (own := served.get("allowedMcpServers")):
        claude["allowedMcpServers"] = copy.deepcopy(own)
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
    if looser := _looser_rows(default, grants):
        rest, held = held_out(default)
        between = [{"match": {"groups": _everybody(document, looser)}, **copy.deepcopy(held)}]
    rows = [_row_policy(grant, policy, default, held)
            for grant, policy in zip(grants, grant_policies(mcp))]
    return [*rows, *between, rest]


def _served_rows(document: dict) -> list[dict]:
    """What the group of each row gets from the gateway."""
    *policies, base = render_rows(document, _default(document))
    grants = (document_mcp(document) or {}).get("grants", [])
    return [_effective(base, policy) for policy in policies[:len(grants)]]


def _value(policy: dict, half: str, key: str):
    return _at(_settings(policy)[1] if half == "claude" else policy.get("desktop"),
               *key.split("."))


def missed_settings(document: dict, hidden: int, winner: int) -> list[str]:
    """The names of the settings that the row at `hidden` would give somebody with another value
    than the one at `winner`, which counts for them."""
    grants, served = document_mcp(document)["grants"], _served_rows(document)
    keys = dict.fromkeys(
        (half, f"{key}.{inner}" if inner else key) for grant in (grants[hidden], grants[winner])
        for half, settings in grant.get("settings", {}).items() for key, value in settings.items()
        for inner in (value if key in ("permissions", "sandbox") else [""]))
    names = []
    for half, key in keys:
        theirs, mine = (_value(served[i], half, key) for i in (hidden, winner))
        if half == "claude" and key in _OFF_IS_UNSET:
            theirs, mine = theirs or None, mine or None
        if theirs != mine:
            names.append(_LABELS.get(key, key))
    return names


def _locks(policy: dict) -> set[str]:
    """What a policy locks. A rule is named with its tool first, as `deny Bash(git push *)`."""
    locks = {key for half, strict in _LOCKS.items() for key, value in strict.items()
             if _value(policy, half, key) == value}
    if _value(policy, "claude", "allowedMcpServers") is not None:
        locks.add("allowedMcpServers")
    # A lock for each number of hours from there on, so that fewer hours have more of them.
    if hours := _value(policy, "desktop", "autoUpdaterEnforcementHours"):
        locks |= {f"update within {n} hours" for n in range(hours, 73)}
    claude = _settings(policy)[1]
    # A `!` rule is an exception and locks nothing. What is denied doesn't have to ask.
    deny = [rule for rule in _at(claude, "permissions", "deny") or [] if "(!" not in rule]
    return locks | {f"{kind} {rule.removesuffix('(*)')}" for kind, rules in (
        ("deny", deny), ("ask", _shell_rules(claude) + deny)) for rule in rules}


def _lacks(locks: set[str], others: set[str]) -> list[str]:
    """The ones of `others` that aren't in `locks`. A bare tool stands for each of its rules."""
    return [lock for lock in others if locks.isdisjoint((lock, lock.split("(")[0]))]


def _lock_name(lock: str) -> str:
    """The setting of a lock, without the text of a rule that an admin wrote."""
    return _LABELS.get(lock) or {
        "deny": "permissions.deny", "ask": "permissions.ask",
        "update": "autoUpdaterEnforcementHours"}.get(lock.split()[0], lock)


def looser_above(document: dict) -> list[tuple[int, list[int]]]:
    """The places of the rows that lack a lock of a row below them, with the places of those.
    Somebody in both groups gets only the upper row."""
    locks = [_locks(policy) for policy in _served_rows(document)]
    found = [(i, [j for j in range(i + 1, len(locks)) if _lacks(locks[i], locks[j])])
             for i in range(len(locks))]
    return [(i, below) for i, below in found if below]


def _with_row(document: dict, default: dict, grant: dict) -> dict:
    """The document with what the group of a row gets as the settings for everybody, and no rows,
    so that the checks of the sections can read it. The organization's text stays out."""
    rest, held = held_out(default)
    served = _effective(rest, _row_policy(grant, {"match": {}}, default, held))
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
            # Its own values too: the gateway adds some to those for everybody, which hides them.
            _validate_policy({key: value for key, value in
                              grant["settings"].get("desktop", {}).items()
                              if value is not None and key in PERMITTED_POLICY_KEYS})
            validate_document(_with_row(document, default, grant))
            if looser := _looser(default, grant):
                _everybody(document, looser)
        except ConfigError as e:
            raise ConfigError(f"{path}: {e}") from None


def _section_warnings(document: dict) -> list[str]:
    fleet = document.get("fleet", {})
    return policy_warnings(document["policy"], fleet.get("policy")) + fleet_warnings(fleet)


def _custom_row_warnings(here: str, grant: dict, served: dict, default: dict) -> list[str]:
    """What a row that fits no tier does to the locks of everybody. The name of a tier says it."""
    warnings = []
    claude = grant["settings"].get("claude", {})
    if (not claude.get("allowedMcpServers", True)
            and _value(default, "claude", "allowedMcpServers")):
        warnings.append(f"{here} names no server in allowedMcpServers, so its group keeps the "
                        "list that everybody has")
    if lost := sorted({_lock_name(lock) for lock in _lacks(_locks(served), _locks(default))}):
        warnings.append(f"{here} takes away locks that the settings for everybody have: "
                        f"{', '.join(lost)}")
    return warnings


def row_warnings(document: dict) -> list[str]:
    """What the rows add to the warnings that the rendered text doesn't show. It never raises."""
    warnings = []
    try:
        with stored_part("policy, mcp or fleet"):
            default = _default(document)
            known = _section_warnings(_with_row(document, default, {}))
            grants = (document_mcp(document) or {}).get("grants", [])
            for i, (grant, served) in enumerate(zip(grants, _served_rows(document)), 1):
                here = f"Who gets what, row {i}"
                if unknown := [shown(key) for key in grant if key not in _GRANT_KEYS]:
                    warnings.append(f"{here} has an unknown key, which does nothing: "
                                    f"{', '.join(unknown)}. Allowed: {', '.join(_GRANT_KEYS)}")
                if "settings" not in grant:
                    continue
                is_custom = row_tier(grant) == "Custom"      # a tier always has both halves
                desktop = is_custom and grant["settings"].get("desktop")
                lost = [name for name, value in (
                    ("servers", grant["servers"]), ("settings for Claude Desktop", desktop))
                        if value]
                if lost and "fleet" not in document:
                    warnings.append(f"{here} has {' and '.join(lost)}, but this version has no "
                                    "fleet section. A row with settings then doesn't let its "
                                    "group into Claude Desktop, so nobody gets them")
                if is_custom:
                    warnings += _custom_row_warnings(here, grant, served, default)
                warnings += [f"{here}: {warning}" for warning in
                             _section_warnings(_with_row(document, default, grant))
                             if warning not in known]
            if (_at(document, "gateway", "pricing", "overrides")
                    and _looser_rows(default, grants)):
                warnings.append("Who gets what: a row is less strict than the settings for "
                                "everybody, so each upstream gets a groups list. The gateway then "
                                "doesn't send the prices of pricing.overrides to Claude Code, and "
                                "/usage shows other amounts than Effective spend")
            for i, below in looser_above(document):
                rows = " and ".join(f"row {j + 1}" for j in below)
                warnings.append(f"Who gets what, row {i + 1} is less strict than {rows}. Somebody "
                                "who fits more than one of them gets only the first. To change "
                                "that, move the stricter row up")
    except PolicyError:             # a publish or a rollback doesn't run validate_rows
        warnings.append("Who gets what: the console can't check the rows of this version, so a "
                        "warning about them can be missing")
    return warnings
