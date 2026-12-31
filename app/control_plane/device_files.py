"""The files that make a device use this gateway: a Mac profile, scripts for Windows, and the
settings file for Linux. Made from a document. Nothing is stored."""

from __future__ import annotations

import io
import json
import plistlib
import uuid
import zipfile
from pathlib import Path

from app.control_plane.model import ConfigError, _at, document_site, served_gateway
from app.control_plane.site import validate_site
from app.control_plane.validate_gateway_config import (plain_url, reaches_code_tab,
                                                       serves_desktop)

SCRIPTS = Path(__file__).parent.parent / "device_scripts"


def allows_desktop(document: dict) -> bool:
    """Without it, Claude Desktop's sign-in with these files ends with HTTP 404."""
    return _ask(serves_desktop, document)


def allows_gateway_only(document: dict) -> bool:
    """With settings that don't reach the Code tab, `allowedProviders` also refuses Claude
    Desktop's own Cowork and Code sessions."""
    return _ask(reaches_code_tab, document)


def _ask(question, document: dict) -> bool:
    try:
        return question(served_gateway(document))
    except Exception as e:                      # a stored document may hold any shape
        raise ConfigError(f"the settings can't be read ({type(e).__name__})") from e


def device_files(document: dict, gateway_only: bool = False) -> dict[str, bytes]:
    """`gateway_only` also stops other providers in Claude Code and claude.ai in Desktop."""
    site = document_site(document)
    if site is None:
        raise ConfigError("fill in the organization on Site first: the files name it")
    validate_site(site)
    organization = site["organization"]
    url = _gateway_url(document)
    login = {"forceLoginMethod": "gateway", "forceLoginGatewayUrl": url,
             "parentSettingsBehavior": "merge"}
    desktop = {"bootstrapUrl": f"{url}/user/bootstrap"}
    if gateway_only:
        if not allows_gateway_only(document):
            raise ConfigError("the files for only this gateway need settings that reach Claude "
                              "Desktop's Code tab. Choose that on Managed policy, under Gateway "
                              "lane, and publish. Claude Desktop also has to be allowed, with a "
                              "section on Fleet lane")
        login["allowedProviders"] = ["gateway"]
        desktop["deploymentMode"] = "3p"
    return {
        "macos/claude.mobileconfig": plistlib.dumps(_mac_profile(organization, login, desktop)),
        "linux/managed-settings.json": (json.dumps(login, indent=2) + "\n").encode(),
        **_windows_scripts(login, desktop),
    }


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in sorted(files):
            archive.writestr(zipfile.ZipInfo(name), files[name])     # dated 1980-01-01
    return buffer.getvalue()


def _gateway_url(document: dict) -> str:
    url = _at(document, "gateway", "listen", "public_url")
    # PowerShell also ends a text at a curly quote, so only ASCII may reach the scripts.
    if not (plain_url(url, local=False) and url.isascii() and url.isprintable()
            and not {"?", "#"} & set(url)):
        raise ConfigError("listen.public_url on Gateway config must be an https:// address in "
                          "plain ASCII, without a ${NAME} reference, a ? or a #, before devices "
                          "can use it")
    return url.rstrip("/")


def _mac_profile(organization: dict, login: dict, desktop: dict) -> dict:
    name = organization["display_name"]
    identifier = f"{organization['dns_prefix']}.claude-gateway"
    return _payload("Configuration", identifier, f"Claude for {name}", {
        "PayloadScope": "System", "PayloadOrganization": name, "PayloadContent": [
            _payload("com.anthropic.claudecode", f"{identifier}.code", "Claude Code", login),
            _payload("com.anthropic.claudefordesktop", f"{identifier}.desktop", "Claude Desktop",
                     desktop)]})


def _payload(kind: str, identifier: str, name: str, values: dict) -> dict:
    # A Mac replaces a profile only when these IDs stay the same, so they
    # come from the identifier, not from the display name or the address.
    return {"PayloadType": kind, "PayloadIdentifier": identifier, "PayloadVersion": 1,
            "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, identifier)).upper(),
            "PayloadDisplayName": name, **values}


def _windows_scripts(login: dict, desktop: dict) -> dict[str, bytes]:
    settings = json.dumps({**login, "wslInheritsWindowsSettings": True}, separators=(",", ":"))
    rows = [("ClaudeCode", "Settings", settings),
            ("Claude", "bootstrapUrl", desktop["bootstrapUrl"]),
            # None removes the value, but only if our record has it.
            ("Claude", "deploymentMode", desktop.get("deploymentMode"))]
    slots = "\n".join(f"  @{{ Path = 'HKLM:\\SOFTWARE\\Policies\\{product}'; Name = '{name}'; "
                      f"Want = {_quoted(want)} }}" for product, name, want in rows)
    common = _script("common").replace("@SLOTS@", slots)
    return {f"windows/{name}.ps1": (common + _script(name.lower())).encode("ascii")
            for name in ("Set", "Detect", "Remove")}


def _quoted(value: str | None) -> str:
    return "$null" if value is None else "'" + value.replace("'", "''") + "'"


def _script(name: str) -> str:
    return (SCRIPTS / f"{name}.ps1").read_text(encoding="ascii")
