"""The Desktop MCP catalog + per-group grants. A grant may also hold settings for its group:
tiers.py checks and renders those.

Deliberately a SIBLING of model.py, not a member of policy/: that package is the
client-policies fragment tree (it renders the export tar), and the MCP catalog is not a
fragment. Keeping it out also keeps the tar honest.

The gateway serves `desktop.managedMcpServers` verbatim in /user/bootstrap and selects per
group by FIRST MATCHING POLICY in document order -- never a union. So this module is the
author-time gate: it refuses what a device must never
be told to do (stdio), what cannot be shipped safely (headers) and what could
never fire (a grant on a group the gateway does not match).

Pure functions, no I/O. Messages land in a redirect URL, so they never show a value or a name
from the document (either may be a pasted secret): an entry is named by its position.
PolicyError is reused rather than adding a second flash-safe error type."""

from __future__ import annotations

from urllib.parse import urlsplit

from app.control_plane.model import (_ENV_REF, _SECRET_KEY, _at, _secret_paths, document_fleet,
                                     document_mcp)
from app.control_plane.policy.fragments import PolicyError
from app.control_plane.validate_gateway_config import (MCP_REFUSED_KEYS, MCP_REFUSED_TRANSPORTS,
                                                       secret_advice, shown, sign_in_names)

# `stdio` is in MCP_REFUSED_TRANSPORTS: a stdio entry names a command that RUNS ON THE
# DEVICE, so a bootstrap response could start local processes (vendor
# claude-desktop-bootstrap.md). Refused by name so the message gives the reason rather
# than "unknown transport".
MCP_TRANSPORTS = {"http", "sse"}
# Built-in CoWork connectors, addressed by `server` instead of a url. `github` (beta) signs the
# user in by OAuth device flow against a GitHub OAuth app whose Client ID rides in the entry --
# no token to distribute; gateways from 2.1.272 boot with it.
MCP_CONNECTORS = {"microsoft365", "websearch", "github"}
# `headers` is deliberately ABSENT: every matching device receives a header's value, whether
# it is written out or filled in from a ${ENV} reference.
# Entry auth is `oauth`, or none. `customUrl` (websearch provider custom) and `host`/`toolsets`/
# `readOnly` (github) are from the vendor's configuration page.
MCP_ENTRY_KEYS = {"transport", "url", "server", "oauth", "toolPolicy", "description",
                  "clientId", "tenantId", "scope", "azureCloud", "provider",
                  "customUrl", "host", "toolsets", "readOnly"}
# MCP_REFUSED_KEYS are refused BY NAME so the message gives the reason rather than inviting an
# addition (the MCP_ENTRY_KEYS allowlist already refuses them; without this the message says
# "add it").
# `headers`: see above. The other three name an EXECUTABLE THAT RUNS ON THE DEVICE, like
# stdio. That is also why the hosted websearch providers (brave|tavily|exa) cannot be USED
# from here: their key travels only through headers or headersHelper. `custom` + customUrl is
# the usable form.
# Keys that exist only inside ONE built-in connector's object in the Desktop registry
# (1.52386.0). render_entry serves an entry verbatim, so on any other entry type these
# would reach devices without the checks their own connector branch applies below. `clientId`
# and `scope` are absent on purpose: two connectors share them (microsoft365 + github).
_CONNECTOR_ONLY_KEYS = {"customUrl": "websearch", "provider": "websearch",
                        "host": "github", "toolsets": "github", "readOnly": "github",
                        "tenantId": "microsoft365", "azureCloud": "microsoft365"}
# Required sub-keys per built-in connector, and the closed value set where there is one.
# The gateway drops an under-specified connector and FAILS BOOT, so
# these belong at author time -- refusing here is refusing before the canary has to.
CONNECTOR_REQUIRED: dict[str, set[str]] = {
    # both reported as "Invalid input: expected string, received undefined"
    "microsoft365": {"clientId", "tenantId"},
    "websearch": {"provider"},
    "github": {"clientId"},
}
WEBSEARCH_PROVIDERS = {"brave", "tavily", "exa", "custom"}
# toolPolicy values (vendor configuration page). The vendor accepted `ask-session` only until
# 2026-10-07 and REJECTS THE WHOLE ENTRY since ("that connector will be unavailable"), so it is
# refused. Keys may carry `*` wildcards; the strictest matching wildcard wins on the device.
TOOL_POLICY_VALUES = {"allow", "ask", "blocked"}


def tool_policy_problem(v) -> str | None:
    """None when `v` is a valid toolPolicy map, else the reason. Shared with fleet.py so the two
    catalogs cannot drift on the one value rule the vendor gave a deadline."""
    if not isinstance(v, dict):
        return "toolPolicy must be a mapping of tool name (wildcards allowed) -> allow|ask|blocked"
    for i, (k, val) in enumerate(v.items(), 1):
        if not isinstance(k, str) or not k.strip():
            return "toolPolicy keys must be non-empty tool names"
        if val == "ask-session":
            return ("toolPolicy value ask-session is rejected by the client after 2026-10-07 "
                    "and would remove the connector -- write ask")
        # isinstance first: a list or dict value is unhashable, and `in` on a set would raise
        # TypeError -- a bare 500 where the admin should get a banner.
        if not isinstance(val, str) or val not in TOOL_POLICY_VALUES:
            return f"toolPolicy (entry {i}) must be allow, ask or blocked"
    return None


_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


def _fail(msg: str) -> None:
    raise PolicyError(msg)


def _check_url(path: str, url, field: str = "url") -> None:
    if not isinstance(url, str) or not url:
        _fail(f"{path}.{field} must be a non-empty string")
    try:  # an unclosed IPv6 bracket ("https://[::1") raises here -- a banner, not a bare 500
        parts = urlsplit(url)
    except ValueError:
        _fail(f"{path}.{field} is not a parseable URL")
    if parts.scheme != "https":
        _fail(f"{path}.{field} must be https (the client drops every other scheme)")
    host = (parts.hostname or "").strip("[]")
    if host in _LOOPBACK or not host.strip():
        _fail(f"{path}.{field} must not be a loopback host (the client drops it silently)")
    # github `host` is reduced to its ORIGIN on the device (registry), so a path or query
    # would be discarded with no signal anywhere -- refuse it here instead.
    if field == "host" and (parts.path.strip("/") or parts.query or parts.fragment):
        _fail(f"{path}.{field} must be an origin only (scheme://host[:port]); the device "
              "discards any path or query")


def _check_entry(position: int, entry) -> None:
    path = f"mcp.catalog (entry {position})"
    if not isinstance(entry, dict):
        _fail(f"{path} must be a mapping")
    for key in sorted(MCP_REFUSED_KEYS & set(entry)):
        _fail(f"{path}.{key} is refused: it would "
              "put a credential or an executable on every matching device -- use oauth")
    if "toolPolicy" in entry and (why := tool_policy_problem(entry["toolPolicy"])):
        _fail(f"{path}.{why}")
    for key, server in _CONNECTOR_ONLY_KEYS.items():
        if key in entry and entry.get("server") != server:
            _fail(f"{path}.{key} belongs only on a `server: {server}` connector entry (on any "
                  "other entry it would be served to devices unchecked)")
    # Type checks before each `in`: a list or a mapping can't be looked up in a set.
    transport = entry.get("transport")
    if transport is not None and not isinstance(transport, str):
        _fail(f"{path}.transport must be one of {', '.join(sorted(MCP_TRANSPORTS))}")
    if transport in MCP_REFUSED_TRANSPORTS:
        _fail(f"{path}.transport '{transport}' is refused: it names a command "
              "that runs on the device")
    if set(entry) - MCP_ENTRY_KEYS:
        _fail(f"{path} has an unknown key; allowed: {', '.join(sorted(MCP_ENTRY_KEYS))}")
    if "server" in entry:
        server = entry["server"]
        if not isinstance(server, str) or server not in MCP_CONNECTORS:
            _fail(f"{path}.server must be one of {', '.join(sorted(MCP_CONNECTORS))}")
        required = CONNECTOR_REQUIRED.get(server, set())
        missing = sorted(required - set(entry))
        if missing:
            _fail(f"{path} is a {server} connector and must also set "
                  f"{', '.join(missing)} (the gateway drops an under-specified connector "
                  "and fails boot)")
        # Presence is not enough: an EMPTY string boots (it is a string) and reaches every
        # device as an OAuth app with no client id, so sign-in fails and nothing here logs it.
        for key in sorted(required):
            if not (isinstance(entry[key], str) and entry[key].strip()):
                _fail(f"{path}.{key} must be a non-empty string")
        if server == "websearch":
            if (not isinstance(entry["provider"], str)
                    or entry["provider"] not in WEBSEARCH_PROVIDERS):
                _fail(f"{path}.provider must be one of "
                      f"{', '.join(sorted(WEBSEARCH_PROVIDERS))}")
            if (entry["provider"] == "custom") != ("customUrl" in entry):
                _fail(f"{path}.customUrl is required with provider custom and refused with a "
                      "hosted provider (whose key would need headers, which are refused)")
            if "customUrl" in entry:
                _check_url(path, entry["customUrl"], "customUrl")
        if server == "github":
            # registry: host = an https URL, loopback rejected, reduced to its origin (GitHub
            # Enterprise Server base URL) -- the same rule _check_url applies.
            if "host" in entry:
                _check_url(path, entry["host"], "host")
            if "readOnly" in entry and not isinstance(entry["readOnly"], bool):
                _fail(f"{path}.readOnly must be true or false")
            if "toolsets" in entry and not isinstance(entry["toolsets"], str):
                _fail(f"{path}.toolsets must be a comma-separated string of github-mcp-server "
                      "toolsets")
        return
    if transport is None:
        _fail(f"{path} must set either `transport` + `url` (remote) or `server` "
              "(a built-in connector)")
    if transport not in MCP_TRANSPORTS:
        _fail(f"{path}.transport must be one of {', '.join(sorted(MCP_TRANSPORTS))}")
    _check_url(path, entry.get("url"))


def validate_catalog(catalog) -> None:
    if not isinstance(catalog, dict):
        _fail("mcp.catalog must be a mapping of name -> entry")
    for position, entry in enumerate(catalog.values(), 1):
        _check_entry(position, entry)


def _env_ref_paths(node, path: str = ""):
    """Credential-named keys holding a whole ${ENV} reference. `_secret_paths` deliberately
    ALLOWS these; in the mcp section they are a no-op, so we find them separately
    rather than loosening the shared guard."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{shown(key)}" if path else shown(key)
            if (_SECRET_KEY.search(str(key)) and isinstance(value, str)
                    and _ENV_REF.fullmatch(value)):
                yield here
            yield from _env_ref_paths(value, here)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _env_ref_paths(value, f"{path}[{i}]")


def _check_servers(path: str, names: list, catalog: dict) -> None:
    for i, name in enumerate(names):
        if not isinstance(name, str) or name not in catalog:
            _fail(f"{path}[{i}] is not in mcp.catalog")


def validate_mcp(mcp, allowed_groups) -> None:
    """The whole `mcp` document section. `allowed_groups` is the gateway's own
    oidc.allowed_groups: a grant outside it could never match. Without one, everybody the provider
    accepts may sign in, so any group can match.

    validate_gateway covers document["gateway"] and validate_policy covers document["policy"],
    so the secret scan of `mcp` is here. Without it a literal
    credential in a catalog entry would be stored and then served verbatim to every matching
    device -- the one place in this document where a leak leaves our reach entirely."""
    if not isinstance(mcp, dict):
        _fail("mcp must be a mapping with `catalog` and `grants`")
    for path in _secret_paths(mcp):
        if ".settings." in path:
            _fail(f"literal secret at mcp.{path}; {secret_advice(f'managed.{path}')}")
        _fail(f"literal secret at mcp.{path}; MCP entries may not carry credentials at all "
              "-- use oauth (the gateway would send the value of a ${ENV} reference to devices)")
    # STRICTER than _secret_paths on purpose. That guard permits a whole ${ENV} under a
    # credential-named key, which is the right shape everywhere else in the document
    # -- but the gateway fills in references in this block too, so every matching device would
    # receive the secret. `headers` is refused for the same reason.
    for path in _env_ref_paths(mcp):
        _fail(f"mcp.{path} is a ${{ENV}} reference under a credential-named key; the gateway "
              "would send its value to every matching device -- use oauth instead of a credential "
              "field")
    catalog = mcp.get("catalog", {})
    validate_catalog(catalog)
    everyone = mcp.get("everyone", [])
    if not isinstance(everyone, list):
        _fail("mcp.everyone must be a list of catalog names")
    _check_servers("mcp.everyone", everyone, catalog)
    for i, name in enumerate(everyone):
        if name in everyone[:i]:
            _fail(f"mcp.everyone[{i}] is there twice, and the gateway doesn't start with two "
                  "servers of one name")
    grants = mcp.get("grants", [])
    if not isinstance(grants, list):
        _fail("mcp.grants must be a list -- its ORDER is the precedence (first match wins)")
    allowed = allowed_groups if isinstance(allowed_groups, list) else []
    allowed = [*allowed, *sign_in_names(allowed)]
    seen: set[str] = set()
    for i, grant in enumerate(grants):
        path = f"mcp.grants[{i}]"
        if not isinstance(grant, dict):
            _fail(f"{path} must be a mapping")
        group = grant.get("group")
        if not isinstance(group, str) or not group.strip():
            _fail(f"{path}.group must be a non-empty group name")
        if allowed and group not in allowed:
            _fail(f"{path}.group is not in the gateway's oidc.allowed_groups, so it could "
                  "never match a token -- grant a group the gateway signs in")
        if group in seen:
            _fail(f"{path}.group is granted twice; only the FIRST would ever apply")
        seen.add(group)
        servers = grant.get("servers")
        if not isinstance(servers, list) or not (servers or "settings" in grant):
            _fail(f"{path}.servers must be a non-empty list of catalog names. Only a row with "
                  "settings may have an empty one")
        _check_servers(f"{path}.servers", servers, catalog)


def effective_grant(mcp, groups):
    """The ONE grant a user in `groups` receives. First match in document order wins;
    there is no union."""
    member = set(groups or ())
    for grant in mcp.get("grants", []):
        if grant.get("group") in member:
            return grant
    return None


def explain(document: dict, groups: list[str]) -> dict:
    """What a person in `groups` gets: the row that counts, if any, and its servers with the ones
    for everybody. `hidden` has the other rows that fit, with the servers that the person misses
    and the names of the settings that differ. Rows have the numbers of the page, from 1."""
    from app.control_plane.tiers import missed_settings
    mcp = document_mcp(document) or {}

    def servers(row: dict | None) -> list[str]:
        if row is None or ("settings" in row and document_fleet(document) is None):
            return []                            # such a group doesn't get into Claude Desktop
        return row["servers"]

    row = effective_grant(mcp, groups)
    fitting = [(i, grant) for i, grant in enumerate(mcp.get("grants", []), 1)
               if grant.get("group") in groups]
    own = servers(row)
    gets = [name for name in mcp.get("everyone", []) if name not in own] + own
    allowed = sign_in_names(_at(document, "gateway", "oidc", "allowed_groups"))
    return {"can_sign_in": not allowed or any("${" in name for name in allowed)
            or not set(groups).isdisjoint(allowed),
            "number": fitting[0][0] if fitting else None, "row": row, "servers": gets,
            "hidden": [{"number": i, "row": grant,
                        "servers": [name for name in servers(grant) if name not in gets],
                        "settings": missed_settings(document, i - 1, fitting[0][0] - 1)}
                       for i, grant in fitting[1:]]}


def ungranted(mcp) -> list[str]:
    """Catalog entries that nobody gets. Staging an entry before granting it is
    legitimate, so this is a page warning, never a refusal."""
    granted = {n for g in mcp.get("grants", []) for n in g.get("servers", [])}
    granted.update(mcp.get("everyone", []))
    return [n for n in mcp.get("catalog", {}) if n not in granted]


# `description` is console-only prose: it documents the entry for the admin and must not
# reach a device. Everything else in a validated entry is served as authored.
_NOT_SERVED = {"description"}


def render_entry(name: str, entry: dict) -> dict:
    """One `managedMcpServers` element. The gateway serves this verbatim."""
    return {"name": name, **{k: v for k, v in entry.items() if k not in _NOT_SERVED}}


def render_servers(mcp: dict, names: list[str]) -> list[dict]:
    return [render_entry(name, mcp["catalog"][name]) for name in names]


def grant_policies(mcp) -> list[dict]:
    """One gateway policy per grant, in grant order, with the match and the servers. The servers
    replace those of the policy for everyone, so they include the ones for everybody. Without any,
    the group gets the same as everybody."""
    if not mcp:
        return []
    everyone = mcp.get("everyone", [])
    policies = []
    for g in mcp.get("grants", []):
        policy = {"match": {"groups": [g["group"]]}}
        if servers := g.get("servers", []):
            policy["desktop"] = {"managedMcpServers": render_servers(
                mcp, [n for n in everyone if n not in servers] + servers)}
        policies.append(policy)
    return policies
