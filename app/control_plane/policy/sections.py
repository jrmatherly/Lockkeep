"""Form -> policy mapping for /config/policy. Typed sections cover the edits where a mistake
is expensive and the shape is simple; everything else is a whole-object JSON editor.
apply_section returns a NEW policy dict; the caller validates and versions it."""

from __future__ import annotations

import copy
import json
from typing import NamedTuple

from app.control_plane import strict_json
from app.control_plane.policy.fragments import PolicyError
from app.control_plane.policy.merge import settings_under

FAMILIES = ("opus", "sonnet", "haiku", "fable")


class Section(NamedTuple):
    title: str
    kind: str          # "typed" | "json"
    help: str
    key: str | None    # policy key for json sections


SECTIONS: dict[str, Section] = {
    "base": Section("Announcements & floors", "typed",
                    "What Claude Code shows when it starts, which versions people may use, and "
                    "the update channel. Gateway lane can replace the announcements and the "
                    "versions. A blank field removes the setting",
                    None),
    "model_pins": Section("Model pins", "typed",
                          "Which model Claude Code takes for a name such as haiku. The row "
                          "custom adds one more model to its list. Claude Code in Claude Desktop "
                          "ignores these pins. Except in custom, a name or description may not "
                          "name another version than the model. Leave a row blank to remove it. "
                          "Without the ending [1m], Claude Code before 2.1.323 can use a smaller "
                          "context window for every row except haiku",
                          None),
    "permissions": Section("Permissions", "typed",
                           "What Claude Code asks about first, and what it never does. In Claude "
                           "Desktop, only a deny rule that is just a tool's name works, and turns "
                           "the tool off. Gateway lane can send the other rules to its Code tab "
                           "too. For the rest of Desktop, use disabledBuiltinTools and "
                           "builtinToolPolicy on Fleet lane",
                           None),
    "protection": Section("Shell commands and secret files", "typed",
                          "A Read rule stops a command that names the file. It doesn't stop a "
                          "search of the whole folder, such as grep -r, or a script that somebody "
                          "approved. Every way to close that has a price, and the switches say "
                          "which", None),
    "mcp_allowlist": Section("MCP allowlist", "typed",
                             "The MCP servers that people may use in Claude Code. Write "
                             "`url <pattern>` or `name <serverName>`. People can't add others "
                             "while allowManagedMcpServersOnly is on", None),
    "claude_md": Section("Org CLAUDE.md", "typed",
                         "Instructions that Claude Code gets in every session, in any language, "
                         "best kept to 40 lines. Comments in <!-- --> are left out",
                         None),
    "lane": Section("Gateway lane", "typed",
                    "What the gateway serves in place of the values above. A blank version or "
                    "telemetry field removes the replacement. The settings for Claude Desktop "
                    "are on Fleet lane, and Desktop keys under Lanes (raw) need a fleet section",
                    None),
    "base_raw": Section("Base settings (raw)", "json",
                        "Every key of Announcements & floors, and the ones without a field there: "
                        "parentSettingsBehavior, requiredMaximumVersion, cleanupPeriodDays and "
                        "wslInheritsWindowsSettings, which counts only in the exported files",
                        "base"),
    "gateway_env": Section("10-gateway env (raw)", "json",
                           "Environment variables for Claude Code, the same on each operating "
                           "system", "gateway_env"),
    "api_key_helper": Section("apiKeyHelper per OS (raw)", "json",
                              "Optional: linux, macos and windows, each with a path in the user's "
                              "home folder", "api_key_helper"),
    "security": Section("20-security (raw)", "json",
                        "The permission rules, all of sandbox, and locks without a field, such as "
                        "disableAutoMode, allowManagedPermissionRulesOnly and "
                        "allowManagedHooksOnly",
                        "security"),
    "mcp": Section("30-mcp (raw)", "json",
                   "Plugin marketplaces, the full MCP allowlist and disableSideloadFlags", "mcp"),
    "otel": Section("40-otel (raw)", "json", "", "otel"),
    "lanes": Section("Lanes (raw)", "json",
                     "Everything of Gateway lane, the settings that the gateway leaves out, and "
                     "Desktop keys", "lanes"),
}


class Switch(NamedTuple):
    """Its name on the page, and where a choice of on or off is stored in `security`: in the list
    `part.key` if it has rules, otherwise as a true there."""
    label: str
    part: str
    key: str
    rules: tuple[str, ...] = ()


PROTECTION = {
    "sandbox": Switch("Run shell commands in a sandbox", "sandbox", "enabled"),
    "sandbox_auto": Switch("Sandboxed commands run without asking", "sandbox",
                           "autoAllowBashIfSandboxed"),
    "rerun_asks": Switch("Retries outside the sandbox always ask", "permissions", "ask",
                         ("Bash(dangerouslyDisableSandbox:true)",)),
    "powershell_asks": Switch("PowerShell always asks", "permissions", "ask", ("PowerShell",)),
    "bash_asks": Switch("Bash always asks", "permissions", "ask", ("Bash",)),
    "admin_excludes": Switch("Only admins exclude commands from the sandbox", "sandbox",
                             "allowManagedExcludedCommandsOnly"),
    "reads_blocked": Switch("Claude can't read outside of the session's folder", "permissions",
                            "blockReadsOutsideWorkingDirectories"),
    "powershell_blocks": Switch("Block PowerShell commands that get around a Read rule",
                                "permissions", "deny", (
                                    "PowerShell(Select-String *)", "PowerShell(Get-Content *)",
                                    "PowerShell(Format-Hex *)", "PowerShell(git grep *)",
                                    "PowerShell(git diff --no-index *)")),
    "desktop_tools": Switch("Claude Desktop's own tools run without asking", "permissions",
                            "allow", ("mcp__ccd_turn__update_plan", "mcp__ccd_turn__wrap_up")),
}

# The switches that a template turns on, in the order of the page. It turns off the others of
# TEMPLATE_SWITCHES. Nothing stores its name.
TEMPLATE_SWITCHES = ("sandbox", "sandbox_auto", "rerun_asks", "powershell_asks", "bash_asks")
TEMPLATES = {
    "Rules only": (),
    "Sandbox": ("sandbox", "rerun_asks", "powershell_asks"),
    "Sandbox, fewer questions": ("sandbox", "sandbox_auto", "powershell_asks", "bash_asks"),
    "Ask before every command": ("powershell_asks", "bash_asks"),
}


def template_of(form: dict[str, str]) -> str:
    """The template that the switches of the form `protection` match."""
    on = tuple(f for f in TEMPLATE_SWITCHES if form[f] == "on")
    return next((name for name, switches in TEMPLATES.items() if switches == on), "Custom")


# What each typed form sends.
FIELDS = {
    "base": ("required_minimum_version", "minimum_version", "auto_updates_channel",
             "company_announcements"),
    "model_pins": tuple(f"{fam}_{part}" for fam in (*FAMILIES, "custom")
                        for part in ("model", "name", "description")),
    "permissions": ("ask", "deny"),
    "protection": tuple(PROTECTION),
    "mcp_allowlist": ("entries",),
    "claude_md": ("text",),
    "lane": ("required_minimum_version", "company_announcements", "resource_attributes",
             "settings_under"),
}


def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


def check_complete(form, fields) -> None:
    """A page sends every field, blank ones too. Absent isn't blank: blank removes a setting."""
    if missing := [f for f in fields if f not in form]:
        raise PolicyError(f"the form has no {', '.join(missing)}, so nothing was saved. Reload "
                          "the page and try again")


def _set_or_remove(node: dict, values: dict[str, str]) -> None:
    for key, value in values.items():
        if value.strip():
            node[key] = value.strip()
        else:
            node.pop(key, None)


def _is_on(security: dict, switch: Switch) -> bool:
    part = security.get(switch.part, {})
    if not switch.rules:
        return part.get(switch.key) is True
    stored = [rule.removesuffix("(*)") for rule in part.get(switch.key, [])]    # Bash(*) is Bash
    return all(rule in stored for rule in switch.rules)


def _turn(security: dict, switch: Switch, on: bool) -> None:
    part = security.setdefault(switch.part, {})
    value = on
    if switch.rules:
        stored = part.get(switch.key, [])
        value = (stored + [rule for rule in switch.rules if rule not in stored] if on
                 else [rule for rule in stored if rule.removesuffix("(*)") not in switch.rules])
    if value:
        part[switch.key] = value
    else:
        part.pop(switch.key, None)
    if not part:
        del security[switch.part]


def apply_section(policy: dict, section: str, form: dict[str, str]) -> dict:
    if section not in SECTIONS:
        raise PolicyError(f"unknown section; allowed: {', '.join(SECTIONS)}")
    p = copy.deepcopy(policy)
    spec = SECTIONS[section]
    if spec.kind == "json":
        try:
            value = strict_json.loads(form.get("json", ""))
        except json.JSONDecodeError as e:
            raise PolicyError(f"{section}: not valid JSON ({e.msg} at line {e.lineno})") from None
        if not isinstance(value, dict):
            raise PolicyError(f"{section}: must be a JSON object")
        p[spec.key] = value
        return p
    check_complete(form, FIELDS[section])
    if section == "base":
        b = p["base"]
        _set_or_remove(b, {"requiredMinimumVersion": form["required_minimum_version"],
                           "minimumVersion": form["minimum_version"],
                           "autoUpdatesChannel": form["auto_updates_channel"]})
        if ann := _lines(form["company_announcements"]):
            b["companyAnnouncements"] = ann
        else:
            b.pop("companyAnnouncements", None)
    elif section == "model_pins":
        env = p["gateway_env"]
        for fam in (*FAMILIES, "custom"):
            key = "ANTHROPIC_CUSTOM_MODEL_OPTION" if fam == "custom" else \
                f"ANTHROPIC_DEFAULT_{fam.upper()}_MODEL"
            _set_or_remove(env, {key: form[f"{fam}_model"], f"{key}_NAME": form[f"{fam}_name"],
                                 f"{key}_DESCRIPTION": form[f"{fam}_description"]})
    elif section == "permissions":
        perms = p["security"].setdefault("permissions", {})
        perms["ask"] = _lines(form["ask"])
        perms["deny"] = _lines(form["deny"])
    elif section == "protection":
        for field, switch in PROTECTION.items():
            if form[field] not in ("on", "off"):
                raise PolicyError(f"{field} may only be on or off")
            # Only a change is written, so a save keeps the rest, except the false below.
            if (on := form[field] == "on") != _is_on(p["security"], switch):
                _turn(p["security"], switch, on)
        auto = form["sandbox"] == form["sandbox_auto"] == "on"
        if not auto and "on" in (form["sandbox"], form["bash_asks"]):
            # Without a stored false, a repository can turn it on, also with a sandbox of its own,
            # and older versions do it by themselves.
            p["security"].setdefault("sandbox", {})[PROTECTION["sandbox_auto"].key] = False
    elif section == "mcp_allowlist":
        entries = []
        for n, raw in enumerate(form["entries"].splitlines(), 1):
            if not (ln := raw.strip()):
                continue
            kind, _, val = ln.partition(" ")
            if kind == "url" and val:
                entries.append({"serverUrl": val.strip()})
            elif kind == "name" and val:
                entries.append({"serverName": val.strip()})
            else:
                raise PolicyError(f"MCP allowlist: cannot parse line {n} "
                                  "(use `url …` or `name …`)")
        # An EMPTY box here is an OUTAGE, not a clear: an empty allowlist denies every MCP
        # server on every managed device, and it validates clean. Unlike
        # the lane's companyAnnouncements below, there is no fragment value to fall back to.
        # The deliberate path is the `30-mcp (raw)` editor, which writes the object whole.
        if not entries and (had := p["mcp"].get("allowedMcpServers")):
            raise PolicyError(
                f"MCP allowlist: refusing to clear all {len(had)} entries -- an empty "
                "allowlist blocks every MCP server on every managed device. Use `30-mcp (raw)` "
                "if that is the intent.")
        if entries or "allowedMcpServers" in p["mcp"]:    # without a list, people can add servers
            p["mcp"]["allowedMcpServers"] = entries
    elif section == "claude_md":
        p["claude_md"] = form["text"].replace("\r\n", "\n")
        if p["claude_md"] and not p["claude_md"].endswith("\n"):
            p["claude_md"] += "\n"
    elif section == "lane":
        lane = p.setdefault("lanes", {}).setdefault("gateway", {"cli": {}, "desktop": {}})
        cli = lane.setdefault("cli", {})
        cli.setdefault("set", {})
        cli.setdefault("set_env", {})
        floor = form["required_minimum_version"]
        _set_or_remove(cli["set"], {"requiredMinimumVersion": floor, "minimumVersion": floor})
        ann = _lines(form["company_announcements"])
        # An empty textarea only clears an EXISTING override -- it never pins a lane that had
        # no announcements override to [], which would shadow the fragment's list forever.
        if ann or "companyAnnouncements" in cli["set"]:
            cli["set"]["companyAnnouncements"] = ann
        _set_or_remove(cli["set_env"],
                       {"OTEL_RESOURCE_ATTRIBUTES": form["resource_attributes"]})
        lane["settings_under"] = form["settings_under"]
        if form["settings_under"] == "cli":
            del lane["settings_under"]                # a missing key means cli
    return p


def section_form(policy: dict, section: str) -> dict:
    """Current values for the typed forms (the template reads these)."""
    env = policy["gateway_env"]
    if section == "base":
        b = policy["base"]
        return {"required_minimum_version": b.get("requiredMinimumVersion", ""),
                "minimum_version": b.get("minimumVersion", ""),
                "auto_updates_channel": b.get("autoUpdatesChannel", ""),
                "company_announcements": "\n".join(b.get("companyAnnouncements", []))}
    if section == "model_pins":
        out = {}
        for fam in FAMILIES:
            key = f"ANTHROPIC_DEFAULT_{fam.upper()}_MODEL"
            out[f"{fam}_model"] = env.get(key, "")
            out[f"{fam}_name"] = env.get(key + "_NAME", "")
            out[f"{fam}_description"] = env.get(key + "_DESCRIPTION", "")
        out["custom_model"] = env.get("ANTHROPIC_CUSTOM_MODEL_OPTION", "")
        out["custom_name"] = env.get("ANTHROPIC_CUSTOM_MODEL_OPTION_NAME", "")
        out["custom_description"] = env.get("ANTHROPIC_CUSTOM_MODEL_OPTION_DESCRIPTION", "")
        return out
    if section == "permissions":
        perms = policy["security"].get("permissions", {})
        return {"ask": "\n".join(perms.get("ask", [])), "deny": "\n".join(perms.get("deny", []))}
    if section == "protection":
        return {field: "on" if _is_on(policy["security"], switch) else "off"
                for field, switch in PROTECTION.items()}
    if section == "mcp_allowlist":
        rows = []
        for e in policy["mcp"].get("allowedMcpServers", []):
            rows.append(f"url {e['serverUrl']}" if "serverUrl" in e else f"name {e['serverName']}")
        return {"entries": "\n".join(rows)}
    if section == "claude_md":
        return {"text": policy["claude_md"]}
    if section == "lane":
        lane = policy.get("lanes", {}).get("gateway", {})
        cli = lane.get("cli", {})
        s = cli.get("set", {})
        return {"settings_under": settings_under(lane),
                "required_minimum_version": s.get("requiredMinimumVersion", ""),
                "company_announcements": "\n".join(s.get("companyAnnouncements", [])),
                "resource_attributes": cli.get("set_env", {}).get("OTEL_RESOURCE_ATTRIBUTES", ""),
                "drop_keys": ", ".join(cli.get("drop_keys", [])),
                "drop_env": ", ".join(cli.get("drop_env", []))}
    spec = SECTIONS[section]
    return {"json": json.dumps(policy.get(spec.key, {}), indent=2, ensure_ascii=False)}
