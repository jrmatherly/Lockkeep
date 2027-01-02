"""validate_policy refuses what is unsafe or can't work in the document's `policy` section: the key
and env-name registries, the secret guard, the model triples -- plus checks on the RENDERED outputs
(fragments + served block), so a lane cannot drop or set its way past a rule. policy_warnings shows
the allowed but less strict choices that the served text doesn't show; validate_gateway_config's
warn_text reports the others.
Both run on import and on every save. A message lands in a redirect URL, so it never shows a value,
and shows a key only when the name is a known one: any other key may be a pasted secret."""

from __future__ import annotations

import json
import re

from app.control_plane.fleet import (_POLICY_VALUE_CHECKS, GATEWAY_DESKTOP_REFUSED,
                                     ended_key_warnings, project_desktop, unsigned_extensions)
from app.control_plane.model import _SECRET_KEY, _at, _secret_paths
from app.control_plane.policy.fragments import PolicyError, strip_maintainer_comments
from app.control_plane.policy.keys import (
    KNOWN_ENV,
    KNOWN_KEYS,
    MODEL_VARS,
    NEVER_SHIP,
    PERMISSION_KEYS,
    REFUSED_ENV,
)
from app.control_plane.policy.merge import render_managed_block, settings_under
from app.control_plane.validate_gateway_config import (ADDRESSES, DEFAULT_MODES, FORBIDDEN_KEYS,
                                                       SEMVER, URL_RULE, _yaml, plain_url,
                                                       secret_advice)

REQUIRED = ("base", "gateway_env", "security", "mcp", "otel", "claude_md", "lanes")
ALLOWED = (*REQUIRED, "api_key_helper")
# The helper runs on the device, so it must be the user's own file.
HOME = {"linux": "$HOME", "macos": "$HOME", "windows": "%USERPROFILE%"}
CLAUDE_MD_LINES = 40
# Only the plain form: a site or a provider may name a model as it likes. A date may follow.
_ID_VERSION = re.compile(r"claude-(opus|sonnet|haiku|fable)-"
                         r"([0-9]{1,2}(?:-[0-9]{1,2})?)(?![0-9])")
# "Opus 5.5", "Opus5-5", "Opus version 5", but not the number in "Opus 1M" or "Opus 2.5x".
_NAMED_VERSION = re.compile(r"(opus|sonnet|haiku|fable)[\s_-]*(?:version|v)?[\s_-]*"
                            r"([0-9]{1,2}(?:[.-][0-9]{1,2})?)(?!\.?\w)", re.I)


def _fail(msg: str) -> None:
    raise PolicyError(msg)


def _names_another_version(text: str, model_id: str) -> bool:
    """Whether the text gives the model's family a version, and never the one in the ID."""
    model = _ID_VERSION.match(model_id)
    if not model:
        return False
    named = {version.replace("-", ".") for family, version in _NAMED_VERSION.findall(text)
             if family.lower() == model[1]}
    return bool(named) and model[2].replace("-", ".") not in named


def _check_keys(section: str, node: dict) -> None:
    for k in node:
        if k in NEVER_SHIP:
            _fail(f"{section}.{k} must not ship (model governance lives at the gateway)")
        if k not in KNOWN_KEYS[section]:
            _fail(f"unknown key in {section}; allowed: {', '.join(sorted(KNOWN_KEYS[section]))}")


def _check_env_names(section: str, env, drop: bool = False) -> None:
    """`env` is a mapping, or (drop=True) a list of names: a typo'd drop is a silent no-op too."""
    for i, k in enumerate(env, 1):
        if _SECRET_KEY.search(k):
            _fail(f"{section} (entry {i}): credential-named env vars never ship in policy "
                  "(clients get their key from apiKeyHelper)")
        if k in REFUSED_ENV:
            if drop:
                continue   # dropping a refused name is the safe direction
            _fail(f"{section}.{k} must not ship: it also turns off automatic updates")
        if k not in KNOWN_ENV:
            _fail(f"unknown env var in {section} (entry {i}); add it to policy/keys.py KNOWN_ENV "
                  "after you check it in the Claude Code documentation (Claude Code ignores "
                  "unknown names silently)")


def _check_model_triples(section: str, env: dict) -> None:
    """A default's _NAME and _DESCRIPTION may not name another version than its _MODEL. Each
    default is optional, so its text can arrive without a model, which would do nothing."""
    for var in (*MODEL_VARS, "ANTHROPIC_DEFAULT_FABLE_MODEL"):
        text = {k: env[k] for k in (f"{var}_NAME", f"{var}_DESCRIPTION") if k in env}
        if var not in env:
            for k in text:
                _fail(f"{section}.{k} is set without {var}")
            continue
        if not env[var].strip():
            _fail(f"{section}.{var} is empty; remove it instead")
        if var == "ANTHROPIC_CUSTOM_MODEL_OPTION":         # it may have any id
            continue
        for k, val in text.items():
            if _names_another_version(val, env[var]):
                _fail(f"{section}.{k} breaks the triple (it may not name another version "
                      f"than {var})")


def _check_addresses(section: str, env: dict) -> None:
    for var in ADDRESSES:
        if var in env and not plain_url(env[var]):
            _fail(f"{section}.{var} {URL_RULE}")


def _check_choice(section: str, node: dict, key: str, *allowed) -> None:
    # The type check keeps 1 from passing as true.
    if key in node and not any(type(node[key]) is type(a) and node[key] == a for a in allowed):
        _fail(f"{section}.{key} may only be {' or '.join(map(_yaml, allowed))}")


def _check_server_name(i: int, name) -> None:
    """A serverName is matched against the name the user REGISTERED the server under, and the
    match is exact -- unlike serverUrl, which is a pattern and legitimately carries `*`.
    So a `*` here is not a broad rule, it is a row that can never fire
    -- the same class control_plane/mcp.py refuses for a grant on an unmatchable group.
    No charset allowlist: what the client accepts is unknown, and inventing one
    would refuse names that work."""
    path = f"mcp.allowedMcpServers[{i}].serverName"
    if not isinstance(name, str) or not name.strip():
        _fail(f"{path} must be a non-empty string")
    if name != name.strip():
        _fail(f"{path} has leading or trailing whitespace; the match is exact, so the row "
              "could never fire")
    if bad := [c for c in "*?" if c in name]:
        _fail(f"{path} contains {' and '.join(bad)}: serverName is matched EXACTLY and takes "
              "no wildcards, so this row would never fire -- add one "
              "row per registered name, or allowlist a remote server by `url` instead")


def _check_served_desktop(desk: dict) -> None:
    """Runs on the block devices receive, after the lane rows are applied, not on fleet.policy."""
    for k in sorted(GATEWAY_DESKTOP_REFUSED):
        if k in desk:
            _fail(f"served desktop.{k} would be refused by the gateway at boot "
                  f"({GATEWAY_DESKTOP_REFUSED[k]})")
    if not isinstance(desk.get("builtinToolPolicy", {}), dict):
        _fail("served desktop.builtinToolPolicy must be a mapping")


def _is_text_list(value) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def validate_policy(policy: dict, fleet_policy: dict | None = None) -> None:
    try:
        _validate(policy, fleet_policy)
    except PolicyError:
        raise
    except Exception as e:   # a shape the guards below missed -- a flash, never a 500
        raise PolicyError(f"policy shape invalid: {type(e).__name__}") from e


def _validate(policy: dict, fleet_policy: dict | None = None) -> None:
    missing = [k for k in REQUIRED if k not in policy]
    if missing:
        _fail(f"policy is missing {', '.join(missing)}")
    # The whole text, at any depth, and first: these lock users out, which outranks
    # "unknown key".
    text = json.dumps(policy)
    for bad in FORBIDDEN_KEYS:
        if bad in text:
            _fail(f"forbidden key {bad} (it can lock every user out of Claude Code)")
    if set(policy) - set(ALLOWED):
        _fail(f"policy has an unknown section; allowed: {', '.join(sorted(ALLOWED))}")
    for section in ("base", "security", "mcp", "otel"):
        if not isinstance(policy.get(section), dict):
            _fail(f"{section} must be a mapping")
        _check_keys(section, policy[section])
    for path in _secret_paths(policy):
        # Everything here is sent under `managed`, where a reference would leak its value.
        _fail(f"literal secret at policy.{path}; {secret_advice(f'managed.{path}')}")

    base, env, sec = policy["base"], policy["gateway_env"], policy["security"]
    if not isinstance(env, dict):
        _fail("gateway_env must be a mapping")
    _check_env_names("gateway_env", env)
    for k, v in env.items():
        if not isinstance(v, str):
            _fail(f"gateway_env.{k} must be a string")
    _check_addresses("gateway_env", env)
    _check_choice("base", base, "parentSettingsBehavior", "merge", "first-wins")
    _check_choice("base", base, "wslInheritsWindowsSettings", True, False)
    for k in ("minimumVersion", "requiredMinimumVersion", "requiredMaximumVersion"):
        if k in base and not (isinstance(base[k], str) and SEMVER.fullmatch(base[k])):
            _fail(f"base.{k} must be a version such as 2.1.323")
    if not _is_text_list(base.get("companyAnnouncements", [])):
        _fail("base.companyAnnouncements must be a list of texts")
    if not isinstance(base.get("autoUpdatesChannel", ""), str):
        _fail("base.autoUpdatesChannel must be text")
    days = base.get("cleanupPeriodDays", 1)
    if type(days) is not int or days < 1:                   # True is an int too
        _fail("base.cleanupPeriodDays must be a whole number of at least 1")
    perms = sec.get("permissions", {})
    if not isinstance(perms, dict):
        _fail("security.permissions must be a mapping")
    for kind in ("allow", "ask", "deny"):
        rules = perms.get(kind, [])
        if not isinstance(rules, list) or not all(isinstance(x, str) for x in rules):
            _fail(f"security.permissions.{kind} must be a list of rule strings")
    if set(perms) - PERMISSION_KEYS:
        _fail("unknown key in security.permissions; allowed: "
              f"{', '.join(sorted(PERMISSION_KEYS))}")
    _check_choice("security.permissions", perms, "disableBypassPermissionsMode", "disable")
    _check_choice("security.permissions", perms, "defaultMode", *DEFAULT_MODES)
    _check_choice("security.permissions", perms, "blockReadsOutsideWorkingDirectories", True,
                  False)
    _check_choice("security", sec, "disableAutoMode", "disable")
    _check_choice("security", sec, "allowManagedPermissionRulesOnly", True, False)
    _check_choice("security", sec, "allowManagedHooksOnly", True, False)
    if not isinstance(sec.get("sandbox", {}), dict):        # the gateway checks what is inside
        _fail("security.sandbox must be a mapping")
    _check_choice("mcp", policy["mcp"], "allowManagedMcpServersOnly", True, False)
    _check_choice("mcp", policy["mcp"], "disableSideloadFlags", True, False)
    servers = policy["mcp"].get("allowedMcpServers", [])
    if not isinstance(servers, list):
        _fail("mcp.allowedMcpServers must be a list")
    for i, entry in enumerate(servers):
        if not isinstance(entry, dict) or not ({"serverUrl", "serverName"} & set(entry)):
            _fail(f"mcp.allowedMcpServers[{i}] needs a serverUrl or serverName")
        if "serverName" in entry:
            _check_server_name(i, entry["serverName"])
    _check_model_triples("gateway_env", env)
    otel = policy["otel"].get("env", {})
    if isinstance(otel, dict):
        _check_env_names("otel.env", otel)
    if not isinstance(otel, dict) or not all(isinstance(v, str) for v in otel.values()):
        _fail("otel.env must be a mapping of string values")
    _check_addresses("otel.env", otel)
    helpers = policy.get("api_key_helper", {})
    if not isinstance(helpers, dict):
        _fail("api_key_helper must be a mapping")
    if set(helpers) - set(HOME):
        _fail(f"api_key_helper takes only {', '.join(HOME)}")
    for os_name, helper in helpers.items():
        if not isinstance(helper, str) or HOME[os_name] not in helper:
            _fail(f"api_key_helper.{os_name} must contain {HOME[os_name]}")

    if not isinstance(policy["claude_md"], str):
        _fail("claude_md must be a string")

    lane = policy["lanes"].get("gateway") if isinstance(policy["lanes"], dict) else None
    if not isinstance(lane, dict):
        _fail("lanes.gateway is required")
    _check_choice("lanes.gateway", lane, "settings_under", "cli", "code")
    lane_cli, lane_desktop = lane.get("cli", {}), lane.get("desktop", {})
    for section, part in (("cli", lane_cli), ("desktop", lane_desktop)):
        if not isinstance(part, dict):
            _fail(f"lanes.gateway.{section} must be a mapping")
        if not isinstance(part.get("set", {}), dict):
            _fail(f"lanes.gateway.{section}.set must be a mapping")
    for k in ("drop_keys", "drop_env"):
        v = lane_cli.get(k, [])
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            _fail(f"lanes.gateway.cli.{k} must be a list of key names")
    set_env = lane_cli.get("set_env", {})
    if not isinstance(set_env, dict):
        _fail("lanes.gateway.cli.set_env must be a mapping")
    if not all(isinstance(v, str) for v in set_env.values()):
        _fail("lanes.gateway.cli.set_env values must be strings")
    _check_env_names("lanes.gateway.cli.set_env", set_env)
    _check_addresses("lanes.gateway.cli.set_env", set_env)
    _check_env_names("lanes.gateway.cli.drop_env", lane_cli.get("drop_env", []), drop=True)
    if set(lane_desktop) - {"set"}:
        _fail("lanes.gateway.desktop takes only `set`; remove the other keys")
    rows = lane_desktop.get("set", {})
    if fleet_policy is None:
        if rows:
            _fail("lanes.gateway.desktop.set needs a fleet section: without one no desktop "
                  "block is served. Import one on /config/fleet, or remove the rows")
    else:
        # A lane row would shadow fleet.policy at the gateway while the Office service keeps it.
        if shadow := sorted(set(rows) & set(project_desktop(fleet_policy))):
            _fail(f"lanes.gateway.desktop.set {shadow} would override fleet.policy at the "
                  "gateway while the Office service keeps the fleet.policy value -- one key "
                  "serving two values. Set it in fleet.policy on /config/fleet instead")
    for key, value in rows.items():              # validate_fleet sees only fleet.policy
        ok, requirement = _POLICY_VALUE_CHECKS.get(key, (None, ""))
        if ok and not ok(value):
            _fail(f"lanes.gateway.desktop.set.{key}: {requirement}")
    ann = lane_cli.get("set", {}).get("companyAnnouncements")
    if ann is not None and not _is_text_list(ann):
        _fail("lanes.gateway.cli.set.companyAnnouncements must be a list of texts")

    # Validate what is RENDERED, not only the fragments: a lane can drop or set its way past
    # the checks above.
    served = render_managed_block(policy, fleet_policy)["policies"][0]
    if "desktop" in served:
        _check_served_desktop(served["desktop"])
    cli = served[settings_under(lane)]
    served_env = cli.get("env", {})
    if "apiKeyHelper" in cli:
        _fail("the served block must never carry apiKeyHelper (lanes.gateway drops it; "
              "a $HOME helper would reach Windows devices)")
    # Dropping one of these whole would lose the deny rules, the organization's text or every
    # variable without a word. drop_env names single variables.
    for key, authored in (("permissions", perms), ("env", env or otel),
                          ("claudeMd", strip_maintainer_comments(policy["claude_md"]).strip())):
        if authored and key in lane_cli.get("drop_keys", []):
            _fail(f"the served block lost {key} (a lane drop?)")
    _check_model_triples("served env", served_env)
    _check_addresses("served env", served_env)


def policy_warnings(policy: dict, fleet_policy: dict | None) -> list[str]:
    """Allowed choices that are less strict than the starter defaults, where the served text
    doesn't show them, and Desktop keys on the Gateway lane that newer versions ignore. It never
    raises: any other type is validate_policy's to refuse."""
    warnings = []
    if _at(policy, "base", "wslInheritsWindowsSettings") is not True:
        warnings.append("base.wslInheritsWindowsSettings is not true, so Claude Code in WSL "
                        "doesn't read the Windows managed settings. It counts only in the "
                        "exported files on Windows, because Claude Code ignores it from the "
                        "gateway")
    if isinstance(text := _at(policy, "claude_md"), str):
        lines = len(strip_maintainer_comments(text).rstrip("\n").split("\n"))
        if lines > CLAUDE_MD_LINES:
            warnings.append(f"claude_md has {lines} lines. Every session reads all of it, so keep "
                            f"it to {CLAUDE_MD_LINES} or fewer")
    lane = _at(policy, "lanes", "gateway")
    dropped = _at(lane, "cli", "drop_keys")
    if (isinstance(lane, dict) and settings_under(lane) == "cli" and fleet_policy is not None
            and any(_at(policy, "security", key) is True
                    and not (isinstance(dropped, list) and key in dropped)
                    for key in ("allowManagedHooksOnly", "allowManagedPermissionRulesOnly"))):
        warnings.append("policy: the locks for Claude Code don't reach Claude Desktop's Code tab, "
                        "because these settings apply to the terminal and editors only. Change "
                        "that under Gateway lane")
    rows = _at(policy, "lanes", "gateway", "desktop", "set")
    if isinstance(rows, dict) and isinstance(fleet_policy, dict):
        served = {**project_desktop(fleet_policy), **rows}
        # fleet_warnings reports what fleet.policy allows by itself.
        if unsigned_extensions(served) and not unsigned_extensions(fleet_policy):
            warnings.append("served desktop.isDesktopExtensionSignatureRequired is not true, so "
                            "Desktop also loads extensions without a signature")
        warnings += ended_key_warnings("lanes.gateway.desktop.set", rows, served)
    return warnings
