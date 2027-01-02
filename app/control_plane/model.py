"""The config document: the parsed gateway.yaml under a "gateway" key plus an
optional "policy" sibling (the client-policies fragments), "mcp", "fleet" and
"site". `managed:` is DERIVED from the first three at render time. Checked for
shape and for literal secrets. The gateway section stays content-faithful to the imported
source (same parsed content and key order; the re-rendered bytes
differ). Plain dicts throughout -- the store keeps order-preserving JSON, Jinja
reads keys, and the binary is the only schema authority (the canary).

Secrets never enter a document: a value under a credential-named key must
be a ${ENV} reference, or at a few keys a reference to a file that the console
wrote. No string anywhere may look like a credential.
"""

from __future__ import annotations

import hashlib

import yaml
from starlette.concurrency import run_in_threadpool

from app.control_plane import validate_gateway_config
from app.control_plane.validate_gateway_config import (  # noqa: F401 -- shared by the sections
    ADDED_LISTS, ENV_REF as _ENV_REF, MERGED_MAPS, _SECRET_KEY, _SECRET_VALUE, redact,
    secret_paths as _secret_paths)

REQUIRED_TOP_LEVEL = ("listen", "oidc", "session", "store", "upstreams")


class ConfigError(ValueError):
    """A document that must not be stored: bad YAML, wrong shape, or a literal secret."""


def validate_gateway(gateway: dict) -> None:
    """Shape + secret guard. Raises ConfigError with a one-sentence reason that is
    safe to show in a flash banner (it names a path, never a value)."""
    missing = [k for k in REQUIRED_TOP_LEVEL if k not in gateway]
    if missing:
        raise ConfigError(f"gateway.yaml is missing required sections: {', '.join(missing)}")
    try:
        path = next(_secret_paths(gateway), None)
    except RecursionError as e:
        raise ConfigError(validate_gateway_config.check_problem(e)) from None
    if path is not None:
        advice = validate_gateway_config.secret_advice(path)
        raise ConfigError(f"literal secret at {path}; {advice}")


def import_gateway_yaml(text: str) -> dict:
    try:
        data = yaml.safe_load(text)
    except Exception as e:                       # noqa: BLE001 -- not only YAMLError
        problem = validate_gateway_config.yaml_problem(e, text)
        raise ConfigError(f"not valid YAML: {problem}") from None
    if not isinstance(data, dict):
        raise ConfigError("gateway.yaml must be a mapping at the top level")
    validate_gateway(data)
    return {"gateway": data}


def drop_rendered_groups(gateway: dict, base: dict) -> list[str]:
    """Take the lists that `limit_upstreams` wrote out of a pasted `gateway`, and name their
    upstreams. Somebody who copied a version's YAML to change it didn't write them, and a stored
    list wouldn't follow oidc.allowed_groups."""
    def lists(part) -> list[tuple]:
        found = _at(part, "upstreams")
        return [(validate_gateway_config._upstream_name(upstream), upstream.get("groups"))
                for upstream in (found if isinstance(found, list) else [])
                if isinstance(upstream, dict)]

    def everybody(part) -> list[str]:
        return validate_gateway_config.sign_in_names(_at(part, "oidc", "allowed_groups"))

    try:
        rendered = yaml.safe_load(base["rendered"])
    except Exception:                   # noqa: BLE001 -- damaged, and not only a YAMLError
        return []
    own = [name for name, groups in lists(base["document"].get("gateway")) if groups is not None]
    if not any(groups and groups == everybody(rendered) and name not in own
               for name, groups in lists(rendered)):
        return []                       # the console wrote none
    dropped = []
    for upstream in gateway["upstreams"] if isinstance(gateway["upstreams"], list) else []:
        # The second one is for a text from a later draft, whose lists name the groups of that.
        if (groups := _at(upstream, "groups")) and groups in (everybody(rendered),
                                                              everybody(gateway)):
            name = validate_gateway_config._upstream_name(upstream)
            if name not in own:
                del upstream["groups"]
                dropped.append(str(name))
    return dropped


def document_gateway(document: dict) -> dict:
    """The `gateway` section, which every version needs. A stored one can be damaged."""
    gateway = document.get("gateway")
    if not isinstance(gateway, dict):
        raise ConfigError("this version has no gateway part. Start from an earlier version")
    return gateway


def document_has_policy(document: dict) -> bool:
    return isinstance(document.get("policy"), dict)


def document_mcp(document: dict) -> dict | None:
    """The optional `mcp` section."""
    mcp = document.get("mcp")
    return mcp if isinstance(mcp, dict) else None


def document_fleet(document: dict) -> dict | None:
    """The optional `fleet` section."""
    fleet = document.get("fleet")
    return fleet if isinstance(fleet, dict) else None


def document_site(document: dict) -> dict | None:
    """The optional `site` section."""
    site = document.get("site")
    return site if isinstance(site, dict) else None


def validate_document(document: dict) -> None:
    """The whole document: gateway shape + secret guard as before; when a policy section
    exists, exactly one source for `managed` and a valid policy; and when an `mcp` section
    exists, a valid catalog + grants. `fleet` and `site` are checked when they exist.

    The mcp check is deliberately NOT behind the policy early-return: a document carrying
    `mcp` without `policy` is refusable, not ignorable."""
    validate_gateway(document_gateway(document))
    # policy/ imports _secret_paths from this module; keep its imports local.
    from app.control_plane.policy.fragments import PolicyError

    if document_has_policy(document):
        if "managed" in document["gateway"]:
            raise ConfigError("document carries both gateway.managed and policy; "
                              "one source only")
        from app.control_plane.policy.validate import validate_policy
        try:
            validate_policy(document["policy"],
                            fleet_policy=(document_fleet(document) or {}).get("policy"))
        except PolicyError as e:
            raise ConfigError(str(e)) from None

    if "mcp" in document and not isinstance(document.get("mcp"), dict):
        raise ConfigError("document.mcp must be a mapping with `catalog` and `grants`")
    mcp = document_mcp(document)
    if mcp is not None:
        # Content first, so a bad entry reports its OWN reason ("stdio is refused") rather than
        # the structural complaint below.
        from app.control_plane.mcp import validate_mcp
        oidc = document["gateway"].get("oidc")
        allowed = oidc.get("allowed_groups") if isinstance(oidc, dict) else None
        try:
            validate_mcp(mcp, allowed)
        except PolicyError as e:
            raise ConfigError(str(e)) from None
        # render_gateway_yaml only derives `managed:` when a policy section exists, so an
        # mcp-only document would validate and then render ZERO grant policies. Refuse it
        # here: the route guard that makes this unreachable today is a route guard, and the
        # model must not lean on one.
        if not document_has_policy(document):
            raise ConfigError("document carries mcp without policy; grants render only "
                              "alongside a policy section")
        if mcp.get("everyone") and document_fleet(document) is None:
            raise ConfigError("mcp.everyone needs a fleet section: without one, the gateway lets "
                              "into Claude Desktop only groups whose row has servers and no "
                              "settings")

    if "fleet" in document and not isinstance(document.get("fleet"), dict):
        raise ConfigError("document.fleet must be a mapping with policy, mcp and inference")
    if document_fleet(document) is not None:
        from app.control_plane.fleet import validate_fleet
        validate_fleet(document["fleet"])
        # Here, not in validate_fleet: only the whole document sees both sections.
        model = document["fleet"]["policy"].get("autoModeClassifierModel")
        rows = document["gateway"].get("models")
        if model and model.strip() not in {str(_at(m, "id")) for m in
                                           (rows if isinstance(rows, list) else [])}:
            raise ConfigError("fleet.policy.autoModeClassifierModel is not in the model catalog, "
                              "so Desktop would count it as unset")

    if "site" in document:
        from app.control_plane.site import validate_site
        validate_site(document["site"])

    if mcp is not None:             # last, because it reads the other sections
        from app.control_plane.tiers import validate_rows
        validate_rows(document)


def attach_policy(document: dict, policy: dict, mcp: dict | None = None,
                  fleet: dict | None = None) -> dict:
    """A copy of `document` with this policy instead of `gateway.managed`. `mcp` and `fleet`
    replace those sections when they are given. Every other section stays."""
    gateway = {k: v for k, v in document["gateway"].items() if k != "managed"}
    new = {**document, "gateway": gateway, "policy": policy}
    if mcp is not None:
        new["mcp"] = mcp
    if fleet is not None:
        new["fleet"] = fleet
    validate_document(new)
    return new


def render_served_block(document: dict) -> dict:
    """The whole `managed:` block. The policies of the grants come FIRST: the gateway takes the
    first matching policy in document order and never unions, so order IS precedence.
    The single place the halves are combined -- render_gateway_yaml and the version
    page's diff both call it, so the YAML the gateway boots and the diff the admin reviews
    cannot disagree."""
    from app.control_plane.policy.merge import render_managed_block
    from app.control_plane.tiers import render_rows
    # document_fleet(), not document.get(): it type-guards a non-dict `fleet`, which would
    # otherwise AttributeError past the friendly ConfigError and reach the admin as a bare 500.
    base = render_managed_block(document["policy"],
                                (document_fleet(document) or {}).get("policy"))
    return {"policies": render_rows(document, base["policies"][0])}


SOURCE_GATEWAY = ("the gateway itself (upstreams / telemetry / session / pricing) - "
                  "Gateway config")
SOURCE_IMPORTED = "Gateway config (managed)"
SOURCE_ROW = "Who gets what (your row)"
SOURCE_EVERYBODY = "Who gets what (servers for everybody)"
SOURCE_DRIFT = ("NOT in the active version - a page key the gateway is serving from elsewhere "
                "(a pod on an older version, or drift)")


def served_key_default(surface: str, key: str) -> str:
    """The label for a served key the active document does not carry. A desktop key the
    binary derives itself is SOURCE_GATEWAY; a key a page COULD have set (an accepted fleet
    key, a lane-settable desktop key, or any /managed/settings key that served_key_sources
    doesn't name) is drift, and this page exists to show exactly that."""
    from app.control_plane.fleet import GATEWAY_DESKTOP_ACCEPTED
    from app.control_plane.policy.merge import LANE_SETTABLE
    if surface == "cli":
        return SOURCE_DRIFT
    if key in GATEWAY_DESKTOP_ACCEPTED or key in LANE_SETTABLE["desktop"]:
        return SOURCE_DRIFT
    return SOURCE_GATEWAY


def _at(node, *path):
    """The value at `path`, or None. A stored document may hold any shape."""
    for key in path:
        node = node.get(key) if isinstance(node, dict) else None
    return node


def _disables_desktop_tools(cli) -> bool:
    """Whether the gateway derives `disabledBuiltinTools` from these settings. Measured on
    2.1.358: it takes every bare name in `deny`, and no scoped rule or MCP name."""
    deny = _at(cli, "permissions", "deny")
    return isinstance(deny, list) and any(
        isinstance(rule, str) and "(" not in rule and not rule.startswith("mcp__")
        for rule in deny)


def served_key_sources(document: dict, groups=()) -> dict[str, dict[str, str]]:
    """Where the active version sets each key the gateway serves to a person in `groups` -- the
    /config/served legend.
    `desktop` covers /user/bootstrap, `cli` covers /managed/settings. A served key absent
    from the map gets served_key_default's label. It names sources and compares no values."""
    gateway = _at(document, "gateway")
    has_policy = document_has_policy(document)
    cli, desktop = _policy_sources(document) if has_policy else _imported_sources(gateway)
    if has_policy:
        _name_row(document, groups, cli, desktop)
    if _at(gateway, "pricing"):
        cli.setdefault("modelPricing", SOURCE_GATEWAY)      # an authored one replaces it whole
    if _at(gateway, "telemetry", "forward_to") and _at(gateway, "listen", "public_url"):
        cli["env"] = _both(cli.get("env"), SOURCE_GATEWAY)  # merged by variable
    elif has_policy:
        cli.setdefault("env", "Managed policy (no variables set)")     # the render writes {}
    if _at(gateway, "models"):
        desktop["inferenceModels"] = "Model catalog (gateway.models)"
    return {"cli": cli, "desktop": desktop}


def _name_row(document: dict, groups, cli: dict[str, str], desktop: dict[str, str]) -> None:
    """Put the person's own row over the labels of the settings for everybody, and name what
    gives them their MCP servers."""
    from app.control_plane.mcp import effective_grant
    from app.control_plane.tiers import _default, _value
    mcp = document_mcp(document) or {}
    row = effective_grant(mcp, groups) or {}
    has_desktop = document_fleet(document) is not None
    if row.get("servers") and (has_desktop or "settings" not in row):
        desktop["managedMcpServers"] = _both("MCP catalog", SOURCE_ROW)
    elif mcp.get("everyone") and has_desktop:
        desktop["managedMcpServers"] = _both("MCP catalog", SOURCE_EVERYBODY)
    claude = _at(row, "settings", "claude") or {}
    own = _at(row, "settings", "desktop") or {}
    halves = [(cli, claude)]
    if has_desktop:
        derived = {"disabledBuiltinTools": _disables_desktop_tools(claude),
                   "coworkEgressAllowedHosts": _at(claude, "sandbox", "network", "allowedDomains")}
        halves.append((desktop, {key: True for key, on in derived.items() if on} | own))
    for labels, settings in halves:
        for key, value in settings.items():
            keeps = (key == "allowedMcpServers" and not value
                     and _value(_default(document), "claude", key))
            if keeps or value is not None and key in (*MERGED_MAPS, *ADDED_LISTS, "sandbox",
                                                      "builtinToolPolicy"):
                labels[key] = _both(labels.get(key), SOURCE_ROW)
            elif value is None:
                labels.pop(key, None)
            else:
                labels[key] = SOURCE_ROW


def _both(first: str | None, second: str) -> str:
    return f"{first} + {second}" if first else second


def _imported_sources(gateway) -> tuple[dict[str, str], dict[str, str]]:
    """The labels for a version without a policy section, from its imported `managed` block."""
    cli: dict[str, str] = {}
    desktop: dict[str, str] = {}
    policies = _at(gateway, "managed", "policies")
    for block in policies if isinstance(policies, list) else []:
        settings = next((block[k] for k in validate_gateway_config.SETTINGS_KEYS
                         if isinstance(_at(block, k), dict)), {})
        cli.update(dict.fromkeys(settings, SOURCE_IMPORTED))
        if isinstance(for_desktop := _at(block, "desktop"), dict):
            desktop.update(dict.fromkeys(for_desktop, SOURCE_IMPORTED))
            if _disables_desktop_tools(settings):
                desktop["disabledBuiltinTools"] = SOURCE_IMPORTED
            if _at(settings, "sandbox", "network", "allowedDomains"):
                desktop["coworkEgressAllowedHosts"] = SOURCE_IMPORTED
    return cli, desktop


def _policy_sources(document: dict) -> tuple[dict[str, str], dict[str, str]]:
    """The labels for a version with a policy section. Precedence mirrors apply_lane: a lane
    desktop `set` overrides the fleet projection."""
    from app.control_plane.fleet import GATEWAY_DESKTOP_ACCEPTED, POLICY_KEY_ALIASES
    policy = document["policy"]
    cli: dict[str, str] = {}
    desktop: dict[str, str] = {}
    fleet_policy = _at(document, "fleet", "policy")
    for key in fleet_policy or {}:
        canonical = POLICY_KEY_ALIASES.get(key, key)
        if canonical in GATEWAY_DESKTOP_ACCEPTED:
            desktop[canonical] = "Fleet lane (fleet.policy, badged Both lanes)"
    lane = policy.get("lanes", {}).get("gateway", {})
    for key in lane.get("desktop", {}).get("set", {}):
        desktop[key] = "Managed policy - Lanes (raw), desktop set"
    # Without a fleet section the render has no desktop block. The gateway serves the union.
    if fleet_policy is not None and _disables_desktop_tools(policy.get("security")):
        desktop["disabledBuiltinTools"] = _both(
            desktop.get("disabledBuiltinTools"),
            "Managed policy - permissions.deny (bare tool names)")
    if fleet_policy is not None and _at(policy, "security", "sandbox", "network",
                                        "allowedDomains"):
        desktop.setdefault("coworkEgressAllowedHosts", "Managed policy - 20-security (raw)")
    for key in policy.get("base") or {}:
        in_form = key in ("requiredMinimumVersion", "minimumVersion", "autoUpdatesChannel",
                          "companyAnnouncements")
        cli[key] = "Managed policy - " + ("Announcements & floors" if in_form
                                          else "Base settings (raw)")
    for fragment, label in (("security", "20-security (raw)"), ("mcp", "30-mcp (raw)"),
                            ("otel", "40-otel (raw)")):
        for key in policy.get(fragment) or {}:
            cli[key] = f"Managed policy - {label}"
    if policy.get("gateway_env"):           # the render merges every `env`
        cli["env"] = _both(cli.get("env"), "Managed policy - 10-gateway env (raw)")
    if lane.get("cli", {}).get("set_env"):
        in_form = set(lane["cli"]["set_env"]) == {"OTEL_RESOURCE_ATTRIBUTES"}
        cli["env"] = _both(cli.get("env"), "Managed policy - " + (
            "Gateway lane" if in_form else "Lanes (raw), cli set_env"))
    if policy.get("api_key_helper"):
        cli["apiKeyHelper"] = "Managed policy - apiKeyHelper per OS (raw)"
    if policy.get("claude_md") is not None:
        cli["claudeMd"] = "Managed policy - Org CLAUDE.md"
    for key in lane.get("cli", {}).get("set", {}):
        in_form = key in ("requiredMinimumVersion", "minimumVersion", "companyAnnouncements")
        cli[key] = "Managed policy - " + ("Gateway lane" if in_form else "Lanes (raw), cli set")
    return cli, desktop


def served_gateway(document: dict) -> dict:
    """The gateway section as it is served. With a policy section, `managed:` is DERIVED from it
    and appended last, and a looser row limits who reaches the upstreams."""
    from app.control_plane.tiers import limit_upstreams
    gateway = document["gateway"]
    if document_has_policy(document):
        gateway = {**{k: v for k, v in gateway.items() if k != "managed"},
                   "upstreams": limit_upstreams(document),
                   "managed": render_served_block(document)}
    return gateway


def render_gateway_yaml(document: dict) -> str:
    """Deterministic YAML the `claude gateway` binary reads verbatim. Key order is
    the document's own (sort_keys=False) so a diff against the imported source
    reads as it was written. ${REF} and [1m] scalars stay unquoted."""
    return yaml.safe_dump(served_gateway(document), sort_keys=False, allow_unicode=True,
                          width=1000)


def check_rendered(rendered: str) -> None:
    """The text-level check on what will be stored and served. It parses the text fresh, so it
    doesn't depend on the render above. Runs on every save AND every publish."""
    failures = validate_gateway_config.validate_text(rendered)
    if failures:
        raise ConfigError("rendered gateway.yaml refused: " + "; ".join(failures))


def render_checked(document: dict) -> str:
    rendered = render_gateway_yaml(document)
    check_rendered(rendered)
    return rendered


def document_warnings(document: dict, rendered: str) -> list[str]:
    """What an admin should see before they publish this version. It never refuses one."""
    from app.control_plane.fleet import ended_key_warnings, fleet_warnings
    from app.control_plane.policy.validate import policy_warnings
    from app.control_plane.tiers import row_warnings
    warnings = validate_gateway_config.warn_text(rendered)
    fleet = document_fleet(document) or {}
    if document_has_policy(document):
        warnings += policy_warnings(document["policy"], fleet.get("policy"))
        warnings += row_warnings(document)
    else:
        if fleet.get("policy"):
            warnings.append("fleet.policy: this version has no policy section, so the gateway "
                            "doesn't serve the Fleet lane settings")
        policies = _at(document, "gateway", "managed", "policies")
        for i, policy in enumerate(policies if isinstance(policies, list) else ()):
            block = _at(policy, "desktop")
            if isinstance(block, dict):
                everyone = _at(policies[-1], "desktop")
                served = {**(everyone if isinstance(everyone, dict) else {}), **block}
                warnings += ended_key_warnings(
                    f"managed.policies[{i}].desktop", block, served,
                    home="in the same block and import it again")
    return warnings + fleet_warnings(fleet)


WARNING_COUNTS_MAX = 10_000


async def count_warnings(counts: dict[tuple, int], versions: list[dict]) -> None:
    """Set `warnings` on each version. A stored version never changes, so `counts` keeps the
    number, and the oldest entries go first. The key has the time because a restored database can
    use an ID again. A thread computes the new ones: it takes about 10 ms each, or about 0.1 s
    with 100 rows, and the event loop also answers the gateway's polls."""
    new = []
    for v in versions:
        v["warnings"] = counts.get((v["id"], v["created_at"], v["rendered_sha"]))
        if v["warnings"] is None:
            new.append(v)
    found = await run_in_threadpool(
        lambda: [len(document_warnings(v["document"], v["rendered"])) for v in new])
    for v, count in zip(new, found):
        v["warnings"] = counts[v["id"], v["created_at"], v["rendered_sha"]] = count
    while len(counts) > WARNING_COUNTS_MAX:
        del counts[next(iter(counts))]


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
