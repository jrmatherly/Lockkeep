"""The document's `site` section: the organization's details that gateway.yaml has no place for.
The gateway never sees it. `site_yaml` exports it, with what the other sections already hold."""

from __future__ import annotations

import re

import yaml

from app.control_plane.model import ConfigError, document_fleet, document_site
from app.control_plane.validate_gateway_config import _SECRET_VALUE

ORGANIZATION_KEYS = ("display_name", "short_name", "dns_prefix", "support_contact")
_LABEL = "[a-z0-9]([a-z0-9-]*[a-z0-9])?"


def _one_line(cap: int):
    return lambda v: len(v) <= cap and bool(v.strip()) and v.isprintable()


# isprintable() also refuses a no-break space and a joined emoji, so the message says "printable".
_RULES = {
    "display_name": (_one_line(64), "must be one line of printable characters, at most 64"),
    "short_name": (re.compile("[A-Za-z0-9][A-Za-z0-9-]{0,31}").fullmatch,
                   "must be letters, digits and hyphens, at most 32, and not start with a hyphen"),
    "dns_prefix": (lambda v: len(v) <= 100 and re.fullmatch(rf"{_LABEL}(\.{_LABEL})+", v),
                   "must be two or more names joined with dots, such as com.example, in lowercase "
                   "letters, digits and inner hyphens, at most 100 characters"),
    "support_contact": (_one_line(200), "must be one line of printable characters, at most 200"),
}


def validate_site(site: dict) -> None:
    if not isinstance(site, dict) or set(site) != {"organization"}:
        raise ConfigError("site must be a mapping with exactly organization")
    organization = site["organization"]
    if not isinstance(organization, dict) or set(organization) - set(ORGANIZATION_KEYS):
        raise ConfigError("site.organization must be a mapping with only "
                          f"{', '.join(ORGANIZATION_KEYS)}")
    for key, (ok, rule) in _RULES.items():
        path = f"site.organization.{key}"
        if key not in organization:
            if key == "support_contact":
                continue
            raise ConfigError(f"{path} is required")
        value = organization[key]
        if not isinstance(value, str):
            raise ConfigError(f"{path} must be text")
        # site.yaml leaves the console, so nothing fills in a reference there.
        if "${" in value or _SECRET_VALUE.search(value):
            raise ConfigError(f"{path} must not hold a credential or a ${{NAME}} reference")
        if not ok(value):
            raise ConfigError(f"{path} {rule}")


def set_organization(document: dict, values: dict[str, str]) -> dict:
    """A new document. A blank value is left out. validate_document refuses what isn't allowed."""
    organization = {k: v.strip() for k, v in values.items() if v.strip()}
    return {**document, "site": {**(document_site(document) or {}), "organization": organization}}


def _value(section, key: str):
    return section.get(key) if isinstance(section, dict) else None


def site_yaml(document: dict) -> str:
    """The file that other tools read. Computed, never stored, so it can't disagree with the
    sections it comes from."""
    data = {"format": 1, "organization": _value(document_site(document), "organization")}
    if url := _value(_value(document.get("gateway"), "listen"), "public_url"):
        data["gateway_url"] = url
    policy = _value(document_fleet(document), "policy")
    if deployment_id := _value(policy, "deploymentOrganizationUuid"):
        data["deployment_id"] = deployment_id
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)
