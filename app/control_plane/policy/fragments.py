"""client-policies fragments <-> the document's `policy` section.

import_fragments() takes a client-policies fragment tree (`claude-code/`, `codex/`)
as {relative path: text}; render_fragments()
gives it back. Hand-authored JSON round-trips by content (json.loads equality); the two
GENERATED carriers (50-claudemd.json, codex/AGENTS.md) come from claude-code/CLAUDE.md and
round-trip byte for byte.
"""

from __future__ import annotations

import json
import logging
import re
import traceback
from contextlib import contextmanager

CC = "claude-code"
D = f"{CC}/managed-settings.d"
BASE = f"{CC}/managed-settings.base.json"
GATEWAY = {os_name: f"{D}/10-gateway.{os_name}.json" for os_name in ("linux", "macos", "windows")}
SECURITY, MCP, OTEL, CLAUDEMD = (f"{D}/20-security.json", f"{D}/30-mcp.json",
                                 f"{D}/40-otel.json", f"{D}/50-claudemd.json")
CLAUDE_MD, AGENTS = f"{CC}/CLAUDE.md", "codex/AGENTS.md"
FRAGMENT_PATHS = (BASE, *GATEWAY.values(), SECURITY, MCP, OTEL, CLAUDEMD, CLAUDE_MD, AGENTS)

# In both generated carriers, block comments are stripped and runs of 2+ blank lines collapse
# to one.
_XLIT = {"—": "--", "–": "-", "…": "...", "‘": "'", "’": "'",
         "“": '"', "”": '"', " ": " ", "→": "->", "≥": ">=", "≤": "<="}
_AGENTS_HEADER = (
    "<!-- GENERATED from claude-code/CLAUDE.md\n"
    "     -- never hand-edit. Advisory copy of the organization's CLAUDE.md for Codex.\n"
    "     Codex has no managed (un-excludable) tier, so this rides its native\n"
    "     AGENTS.md mechanism. -->\n\n"
)


class PolicyError(ValueError):
    """A fragment tree or policy section the console must not accept."""


@contextmanager
def stored_part(name: str):
    """Around code that reads one part of a stored version, which may hold any shape."""
    try:
        yield
    except PolicyError:
        raise
    except Exception as e:
        # A bug of ours would look the same, so the log has the stack. Not the exception's text:
        # that can quote the document.
        logging.getLogger("uvicorn.error").error(
            "can't read the %s section of a stored version: %s\n%s", name, type(e).__name__,
            "".join(traceback.format_tb(e.__traceback__)))
        raise PolicyError(f"the {name} section is damaged ({type(e).__name__}). Start from an "
                          "earlier version") from e


def strip_maintainer_comments(md: str) -> str:
    md = re.sub(r"<!--.*?-->\n?", "", md, flags=re.S)
    return re.sub(r"\n{3,}", "\n\n", md)


def render_claudemd_fragment(md: str) -> str:
    body = {"claudeMd": strip_maintainer_comments(md)}
    return json.dumps(body, indent=2, ensure_ascii=True) + "\n"


def render_agents_md(md: str) -> str:
    text = strip_maintainer_comments(md).translate({ord(k): v for k, v in _XLIT.items()})
    return _AGENTS_HEADER + text


def _load(tree: dict[str, str], path: str) -> dict:
    try:
        return json.loads(tree[path])
    except KeyError:
        raise PolicyError(f"fragment tree is missing {path}") from None
    except json.JSONDecodeError as e:
        raise PolicyError(f"{path} is not valid JSON ({e.msg} at line {e.lineno})") from None


def import_fragments(tree: dict[str, str]) -> dict:
    base = dict(_load(tree, BASE))
    base.pop("$schema", None)
    gateways = {os_name: _load(tree, path) for os_name, path in GATEWAY.items()}
    helpers = {os_name: g["apiKeyHelper"] for os_name, g in gateways.items()
               if "apiKeyHelper" in g}
    cores = {os_name: {k: v for k, v in g.items() if k != "apiKeyHelper"}
             for os_name, g in gateways.items()}
    if len({json.dumps(c, sort_keys=True) for c in cores.values()}) != 1:
        raise PolicyError("the per-OS 10-gateway fragments differ beyond apiKeyHelper")
    core = cores["linux"]
    if set(core) != {"env"}:
        raise PolicyError("a 10-gateway fragment may carry only env and apiKeyHelper")
    claude_md = tree.get(CLAUDE_MD)
    if claude_md is None:
        raise PolicyError(f"fragment tree is missing {CLAUDE_MD}")
    shipped = _load(tree, CLAUDEMD).get("claudeMd")
    if shipped != strip_maintainer_comments(claude_md):
        raise PolicyError(f"{CLAUDEMD} is stale against {CLAUDE_MD} (generate it again)")
    return {
        "base": base,
        "gateway_env": core["env"],
        "api_key_helper": helpers,
        "security": _load(tree, SECURITY),
        "mcp": _load(tree, MCP),
        "otel": _load(tree, OTEL),
        "claude_md": claude_md,
    }


def _dump(obj: dict) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def gateway_fragment(policy: dict, os_name: str) -> dict:
    out = {"env": policy["gateway_env"]}
    if helper := policy.get("api_key_helper", {}).get(os_name):
        out["apiKeyHelper"] = helper
    return out


def render_fragments(policy: dict) -> dict[str, str]:
    base = {"$schema": "https://json.schemastore.org/claude-code-settings.json", **policy["base"]}
    out = {BASE: _dump(base)}
    for os_name, path in GATEWAY.items():
        out[path] = _dump(gateway_fragment(policy, os_name))
    out[SECURITY] = _dump(policy["security"])
    out[MCP] = _dump(policy["mcp"])
    out[OTEL] = _dump(policy["otel"])
    out[CLAUDEMD] = render_claudemd_fragment(policy["claude_md"])
    out[CLAUDE_MD] = policy["claude_md"]
    out[AGENTS] = render_agents_md(policy["claude_md"])
    return out
