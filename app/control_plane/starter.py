"""The recommended `policy`, `mcp` and `fleet` sections for a new install, kept in starter.json."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from app.control_plane.model import _at

_TEXT = Path(__file__).with_name("starter.json").read_text(encoding="utf-8")

# What Claude Code uses for `haiku` and `fable` with Anthropic's API.
_NEWEST = {"haiku": "claude-haiku-5-5", "fable": "claude-fable-5-2"}


def _pins(gateway: dict) -> dict[str, str]:
    """Behind a gateway with its built-in models, Claude Code takes `haiku` as Haiku 4.5 and
    `fable` as Fable 5, even where a provider has only newer ones. Its background calls use
    `haiku`, and nobody sees them fail. So pin a model of the list. Without one, pin the newest
    only where every provider is Anthropic's API or stands in for it: others may not have it."""
    def rows(key: str) -> list[dict]:
        value = gateway.get(key)
        return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []

    ids = [str(row.get("id")).removesuffix("[1m]") for row in rows("models")]
    upstreams = rows("upstreams")
    newest = (upstreams and gateway.get("auto_include_builtin_models", True)
              and all(u.get("provider") == "anthropic" and "models" not in u for u in upstreams))
    pins = {}
    for family, model in _NEWEST.items():
        listed = [i for i in ids if i.startswith(f"claude-{family}-")]
        if listed or newest:
            pins[f"ANTHROPIC_DEFAULT_{family.upper()}_MODEL"] = listed[0] if listed else model
    if fable := pins.get("ANTHROPIC_DEFAULT_FABLE_MODEL"):   # as the validator wants
        pins["ANTHROPIC_DEFAULT_FABLE_MODEL"] = f"{fable}[1m]"
    return pins


def _deployment_id(gateway: dict) -> str | None:
    """The ID in a hand-written `managed` block, which these sections replace, or one from the
    address. Never a random one: the setup compares a new build with the stored version."""
    policies = _at(gateway, "managed", "policies")
    last = policies[-1] if isinstance(policies, list) and policies else None
    written = _at(last, "desktop", "deploymentOrganizationUuid")
    if isinstance(written, str) and written:
        return written
    url = _at(gateway, "listen", "public_url")
    if isinstance(url, str) and url and "${" not in url:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, url.rstrip("/")))
    return None


def starter_sections(gateway: dict) -> dict:
    """A fresh copy on every call, with the model pins that suit the document's `gateway`."""
    sections = json.loads(_TEXT)
    sections["policy"]["gateway_env"] = _pins(gateway)
    if deployment_id := _deployment_id(gateway):
        sections["fleet"]["policy"]["deploymentOrganizationUuid"] = deployment_id
    return sections
