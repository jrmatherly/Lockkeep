"""The config validator: what it refuses, what it only warns about, and what it must accept.

Every case is TEXT (load a fixture, change the dict, dump, validate), because text is what the
validator reads. Each row names the exact message it expects: one bad value often trips several
rules, and a looser check would stay green with the rule under test deleted."""
import copy
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from app.control_plane import validate_gateway_config as v
from app.control_plane.model import (ConfigError, _secret_paths, import_gateway_yaml,
                                     render_gateway_yaml, validate_gateway)

ROOT = Path(__file__).resolve().parent.parent
FULL_FILE = ROOT / "tests" / "fixtures" / "gateway.full.yaml"
FULL = FULL_FILE.read_text()
MINIMAL = (ROOT / "tests" / "fixtures" / "gateway.minimal.yaml").read_text()
SCRIPT = ROOT / "scripts" / "validate-gateway-config.py"
STD = "00000000-0000-4000-8000-000000000001"
REF = "${SOME_SECRET}"
# In pieces, so that the leak checks don't take it for a real key.
PEM_LINES = ["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", "Qm9ndXNLZXlNYXRlcmlhbA+/k="]
PEM_PARTS = [PEM_LINES[0][:9], PEM_LINES[0][-9:], PEM_LINES[1][:9], PEM_LINES[1][-6:]]
PEM = "\n".join([f"-----BEGIN {'PRIVATE'} KEY-----", *PEM_LINES, f"-----END {'PRIVATE'} KEY-----"])
NARROW = re.sub(r"(?m)^([A-Za-z0-9+/=]{12,})$", lambda m: "\n".join(
    m[0][i:i + 12] for i in range(0, len(m[0]), 12)), PEM)       # wrapped at 12 characters


def dump(d) -> str:
    return yaml.safe_dump(d, sort_keys=False, allow_unicode=True, width=1000)


def changed(text: str, *changes) -> str:
    d = yaml.safe_load(text)
    for change in changes:
        change(d)
    return dump(d)


def _walk(d, path):
    for p in path:
        d = d[p]
    return d


def put(*path_and_value):
    *path, key, value = path_and_value

    def change(d):
        _walk(d, path)[key] = copy.deepcopy(value)
    return change


def drop(*path):
    return lambda d: _walk(d, path[:-1]).pop(path[-1])


def add(*path_and_value):
    *path, value = path_and_value
    return lambda d: _walk(d, path).append(copy.deepcopy(value))


def several(*changes):
    def change(d):
        for c in changes:
            c(d)
    return change


def grant(groups):
    return {"match": {"groups": groups}, "desktop": {"managedMcpServers": []}}


def first_policy(policy):
    return lambda d: d["managed"]["policies"].insert(0, copy.deepcopy(policy))


def for_group(**blocks):
    return first_policy({"match": {"groups": [STD]}, **blocks})


def by_domain(domain):
    return first_policy({"match": {"email_domain": domain}, "cli": {"env": {}}})


def model(model_id, label="X", **upstream_model):
    return {"id": model_id, "label": label,
            "upstream_model": upstream_model or {"anthropic": model_id}}


def one_row_per_model(floor):
    """No [1m] anywhere: one row per model, defaults by plain ID."""
    def change(d):
        d["models"] = [m for m in d["models"] if not m["id"].endswith("[1m]")]
        cli = d["managed"]["policies"][-1]["cli"]
        cli["minimumVersion"] = cli["requiredMinimumVersion"] = floor
        for k, val in cli["env"].items():
            cli["env"][k] = str(val).removesuffix("[1m]")
    return change


def without_sonnet_5(d):
    d["models"] = [m for m in d["models"] if m["id"].removesuffix("[1m]") != "claude-sonnet-5"]
    d["managed"]["policies"][-1]["cli"]["env"]["ANTHROPIC_DEFAULT_SONNET_MODEL"] = \
        "claude-opus-5[1m]"


CLI = ("managed", "policies", -1, "cli")
DESKTOP = ("managed", "policies", -1, "desktop")
MARKET = (*DESKTOP, "allowedPluginMarketplaces", 0)
FORWARD = ("telemetry", "forward_to", 0)
ANTHROPIC = {"provider": "anthropic", "auth": {"api_key": REF}}
BEDROCK = {"provider": "bedrock", "region": "us-east-1"}
URL_RULE = "must be an https:// URL"
FILE = "${file:/secrets/provider_anthropic_key.f5807c2f}"


def certificate(**assertion):
    """Sign-in with a certificate, as the gateway expects it: no client_secret."""
    return several(drop("oidc", "client_secret"),
                   put("oidc", "token_endpoint_auth_method", "private_key_jwt"),
                   put("oidc", "client_assertion", {
                       "private_key_pem": "${KEY_PEM}", "certificate_pem": "${CERT_PEM}",
                       **assertion}))


def desktop_mcp(**entry):
    return put(*DESKTOP, "managedMcpServers", [
        {"name": "a", "transport": "http", "url": "https://mcp.example.com", **entry}])


def http_hook(**headers):
    return put("managed", "policies", -1, "cli", "hooks", {"PostToolUse": [{"hooks": [{
        "type": "http", "url": "https://hooks.example.com/audit", "headers": headers,
        "allowedEnvVars": ["HOOK_TOKEN"]}]}]})


def respell(name):
    """The gateway reads Claude Code settings under `code`, `cli` or `settings`."""
    def change(d):
        base = d["managed"]["policies"][-1]
        base[name] = base.pop("cli")
    return change


def helper_under(name):
    return several(respell(name), put("managed", "policies", -1, name, "apiKeyHelper", "x"))


ONE_NAME = "managed.policies: use only one of code, cli and settings, the same in every policy"
REFUSALS = [
    # Top level
    *[(1, drop(k), f"top level: missing section(s) {k}")
      for k in ("listen", "oidc", "session", "store", "upstreams")],
    (1, put("extra", 1), "top level: unknown key(s) (hidden). Allowed: listen, "),
    (1, put("load_test_mode", {"enabled": True}), "top level: unknown key(s) load_test_mode"),
    (1, put(5, 1), "top level: unknown key(s) (hidden)"),
    (1, put("limits", 5), "top level: limits must be a mapping"),
    (1, put("enforcement", None), "top level: enforcement must be a mapping"),
    (1, put("models", {}), "top level: models must be a list"),
    (1, put("auto_include_builtin_models", "false"),
     "top level: auto_include_builtin_models must be true or false"),
    *[(1, put("login_notice", bad), "login_notice: must be a text of 1 to 500 characters")
      for bad in ("", "  ", "x" * 501)],
    (1, put("login_notice", "\N{GRINNING FACE}" * 251),       # the limit counts UTF-16 units
     "login_notice: must be a text of 1 to 500 characters"),
    (1, put("login_notice", ["x"]), "top level: login_notice must be a string"),
    # listen
    (2, put("listen", "trusted_proxies", "10.0.0.0/8"), "listen: trusted_proxies must be a list"),
    (2, put("listen", "trusted_proxies", None), "listen: trusted_proxies must be a list"),
    (2, put("listen", "trusted_proxies", ["proxy.example.com"]),
     "listen: trusted_proxies must be a list"),
    (2, put("listen", "trusted_proxies", [10]), "listen: trusted_proxies must be a list"),
    (2, put("listen", "trusted_proxies", ["10.0.0.0/255.0.0.0"]),
     "listen: trusted_proxies must be a list"),
    (3, drop("listen", "public_url"), "listen: public_url is required"),
    (3, put("listen", {"host": "127.0.0.2"}), "listen: public_url is required"),
    # oidc
    (5, put("oidc", "allowed_groups", []), "oidc: allowed_groups must be a non-empty list"),
    (5, put("oidc", "allowed_groups", None), "oidc: allowed_groups must be a non-empty list"),
    (5, put("oidc", "allowed_groups", "authors"), "oidc: allowed_groups must be a non-empty list"),
    (5, put("oidc", "allowed_groups", [STD, " "]), "oidc: allowed_groups must be a non-empty"),
    (5, put("oidc", "allowed_groups", [7]), "oidc: allowed_groups must be a non-empty list"),
    (6, put("oidc", "allowed_email_domains", "example.com"),
     "oidc: allowed_email_domains must be a non-empty list"),
    (6, put("oidc", "allowed_email_domains", []),
     "oidc: allowed_email_domains must be a non-empty list"),
    (6, put("oidc", "groups_claim", ["groups"]), "oidc: groups_claim must be a string"),
    (6, put("oidc", "userinfo_fallback", "yes"), "oidc: userinfo_fallback must be true or false"),
    (7, drop("oidc", "client_secret"), "oidc: client_secret is required"),
    (7, put("oidc", "client_secret", [REF]), "oidc: client_secret is required"),
    (7, drop("oidc", "client_id"), "oidc: client_id must be a non-empty string"),
    (7, put("oidc", "client_secret", 5), "oidc: client_secret is required"),
    (7, put("oidc", "token_endpoint_auth_method", "none"),
     "oidc: token_endpoint_auth_method must be one of"),
    (7, put("oidc", "token_endpoint_auth_method", None),
     "oidc: token_endpoint_auth_method must be one of"),
    (7, several(certificate(), put("oidc", "client_secret", REF)),
     "oidc: client_secret must be removed with private_key_jwt"),
    (7, several(certificate(), drop("oidc", "client_assertion")),
     "oidc: client_assertion needs private_key_pem and certificate_pem"),
    (7, several(certificate(), drop("oidc", "client_assertion", "private_key_pem")),
     "oidc: client_assertion needs private_key_pem and certificate_pem"),
    (7, several(certificate(), drop("oidc", "client_assertion", "certificate_pem")),
     "oidc: client_assertion needs private_key_pem and certificate_pem"),
    (7, certificate(passphrase="${X}"),
     "oidc: client_assertion needs private_key_pem and certificate_pem"),
    (7, put("oidc", "client_assertion", {}),
     "oidc: client_assertion is only for token_endpoint_auth_method private_key_jwt"),
    *[(4, put("oidc", "discovery_url", f"https://idp.example.com/{path}"),
       "oidc: discovery_url must have /.well-known/ in its path")
      for path in ("openid", ".well-known/../openid", ".well-known/x/..", ".well-known/%2E./x")],
    (4, put("oidc", "discovery_url", "https://idp.example.com/x?a=/.well-known/"),
     "oidc: discovery_url must have /.well-known/ in its path"),
    # session, store
    *[(8, put("session", "ttl_hours", bad), "session: ttl_hours must be a whole number")
      for bad in ("8", 0, -1, 1.5, True, None)],
    (8, drop("session", "ttl_hours"), "session: ttl_hours must be a whole number"),
    (22, drop("session", "jwt_secret"), "session: jwt_secret is required"),
    (10, drop("store", "postgres_url"), "store: postgres_url is required"),
    (10, put("store", "postgres_url", [REF]), "store: postgres_url is required"),
    # enforcement: only the type, `false` is a warning
    (9, put("enforcement", "fail_closed_on_error", "yes"),
     "enforcement: fail_closed_on_error must be true or false"),
    # upstreams
    (11, put("upstreams", []), "upstreams: at least one upstream"),
    (11, put("upstreams", ["x"]), "upstreams[0]: must be a mapping"),
    (11, put("upstreams", 0, "provider", "openai"), "upstreams[0]: provider must be one of"),
    (11, add("upstreams", ANTHROPIC), "upstreams[1]: another upstream already has this name"),
    (11, add("upstreams", {**BEDROCK, "name": "anthropic"}),
     "upstreams[1]: another upstream already has this name"),
    (11, put("upstreams", 0, "name", ""), "upstreams[0]: name must be a non-empty string"),
    (11, put("upstreams", 0, "auth", "x"), "upstreams[0]: auth must be a mapping"),
    (11, put("upstreams", 0, "auth", {}), "upstreams[0]: anthropic needs auth"),
    (11, drop("upstreams", 0, "auth"), "upstreams[0]: anthropic needs auth"),
    (11, add("upstreams", {"provider": "bedrock"}), "upstreams[1]: bedrock needs region"),
    (11, add("upstreams", {"provider": "vertex", "region": "us-east5"}),
     "upstreams[1]: vertex needs project_id"),
    (11, put("upstreams", 0, "headers", ["x"]), "upstreams[0]: headers must map names to strings"),
    (11, put("upstreams", 0, "headers", {"x-source": 5}),
     "upstreams[0]: headers must map names to strings"),
    # models
    (14, add("models", model("claude-opus-5", "Opus 5")), "models[9]: another row already has"),
    (14, add("models", model("claude-haiku-4-5[1m]", "Haiku 4.5", anthropic="claude-haiku-4-5")),
     "models[9]: claude-haiku-4-5[1m] must not exist"),
    (14, add("models", model("claude-opus-5[1m]x", anthropic="claude-opus-5")),
     "models[9]: [1m] may only end an id"),
    (14, drop("models", 0), "models[4]: a [1m] row needs a row with the same id without [1m]"),
    (15, put("models", 5, "label", "Opus"), "models[5]: a [1m] row must have the same label"),
    (16, put("models", 5, "upstream_model", "anthropic", "claude-opus-4-8"),
     "models[5]: a [1m] row must have the same upstream_model"),
    (16, put("models", 0, "upstream_model", "openai", "x"),
     "models[0]: upstream_model has a key that is not the name of an upstream"),
    (16, put("models", 0, "upstream_model", {}), "models[0]: upstream_model must map"),
    (16, put("models", 0, "upstream_model", "anthropic", "claude-opus-5[1m]"),
     "models[0]: each upstream_model value must be a model id without [1m]"),
    (16, put("models", 0, "upstream_model", "anthropic", ""),
     "models[0]: each upstream_model value must be a model id without [1m]"),
    (17, add("models", None), "models[9]: must be a mapping"),
    (17, put("models", 0, "id", 5), "models[0]: id must be a non-empty string"),
    (17, put("models", 0, "label", 5), "models[0]: label must be a string"),
    # telemetry
    (18, put("telemetry", "forward_to", {}), "telemetry: forward_to must be a list of mappings"),
    (18, put("telemetry", "forward_to", ["x"]), "telemetry: forward_to must be a list of map"),
    (18, put(*FORWARD, "url", "http://otel.example.com"), "telemetry: forward_to[0].url must be"),
    (18, put(*FORWARD, "url", "http://localhost:4318"), "telemetry: forward_to[0].url must be"),
    (18, drop(*FORWARD, "url"), "telemetry: forward_to[0].url must be"),
    (18, put(*FORWARD, "logs", "yes"), "telemetry: forward_to[0].logs must be true or false"),
    (18, put(*FORWARD, "headers", ["x"]), "telemetry: forward_to[0].headers must map"),
    *[(22, put(*FORWARD, "headers", name, value),
       "secrets: telemetry.forward_to[0].headers.")
      for name, value in (("Authorization", "Basic dXNlcjpwYXNz"), ("authorization", "abc"),
                          ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
                          ("Authorization", "Basic dXNlcjpwYXNz ${X}"),
                          ("Authorization", "dXNlcjpwYXNz01 ${X}"),
                          ("Authorization", "hunterpassword ${X}"))],
    # admin
    *[(20, put("admin", "admin_groups", bad), "admin: admin_groups must be a non-empty list")
      for bad in ([], ["authors", ""], [7], "authors", None)],
    (20, drop("admin"), "admin: admin_groups must be a non-empty list"),
    (21, put("admin", "group_limit_mode", "sum"), "admin: group_limit_mode must be min or max"),
    (21, put("admin", "group_limit_mode", None), "admin: group_limit_mode must be min or max"),
    (21, put("admin", "blocked_message", 5), "admin: blocked_message must be a string"),
    (19, put("admin", "write_keys", 5), "admin: write_keys must be a list"),
    (19, put("admin", "write_keys", [{"id": "a"}]), "admin: write_keys must be a list"),
    (19, put("admin", "write_keys", [{"id": "a", "key": REF}] * 2),
     "admin: write_keys must not repeat an id"),
    # secrets
    (22, put("oidc", "client_secret", "hunter2-literal"),
     "secrets: oidc.client_secret must be a ${ENV} reference"),
    (22, put("oidc", "client_secret", "${X}-literal"),
     "secrets: oidc.client_secret must be a ${ENV} reference"),
    (22, put("oidc", "client_secret", None),
     "secrets: oidc.client_secret must be a ${ENV} reference"),
    (22, put("session", "jwt_secret", ["literal", "${X}"]),
     "secrets: session.jwt_secret must be a ${ENV} reference"),
    (22, put("session", "jwt_secret", []),
     "secrets: session.jwt_secret must be a ${ENV} reference"),
    (22, put("session", "jwt_secret", {"a": ["${X}", {"b": "literal"}]}),
     "secrets: session.jwt_secret must be a ${ENV} reference"),
    (22, put("upstreams", 0, "auth", "api_key", 12345678),
     "secrets: upstreams[0].auth.api_key must be a ${ENV} reference"),
    (22, put("admin", "blocked_message", "use sk-ABCD1234EFGH"),
     "secrets: admin.blocked_message holds a literal secret"),
    (22, put("session", "jwt_secret", {"a": "${X}"}),
     "secrets: session.jwt_secret must be a ${ENV} reference"),
    (22, put("session", "jwt_secret", [["${X}"]]),
     "secrets: session.jwt_secret must be a ${ENV} reference"),
    (22, put("upstreams", 0, "auth", "api_key", ["${X}"]),
     "secrets: upstreams[0].auth.api_key must be a ${ENV} reference"),
    (22, put("admin", "write_keys", 0, "key", ["${X}"]),
     "secrets: admin.write_keys[0].key must be a ${ENV} reference"),
    (22, put("admin", "write_keys", 0, "key", {"a": "${X}"}),
     "secrets: admin.write_keys[0].key must be a ${ENV} reference"),
    (22, certificate(private_key_pem=PEM),
     "secrets: oidc.client_assertion.private_key_pem must be a ${ENV} reference"),
    (22, certificate(private_key_pem="hunter2"),
     "secrets: oidc.client_assertion.private_key_pem must be a ${ENV} reference"),
    (22, put("admin", "blocked_message", f"see {PEM}"),
     "secrets: admin.blocked_message holds a literal secret"),
    *[(22, put("upstreams", 0, "headers", {name: "literal"}),
       "secrets: upstreams[0].headers.(hidden) must be a ${ENV} reference, not a literal")
      for name in ("X-AuthToken", "AuthToken-V2", "ApiKey2", "Authentication", "X-Auth",
                   "xSecretValue", "X-Access-Token", "X-Subscription-Key2", "X-Author-Token",
                   "X-Auth-Mode-Key", "X-Auth-Modes")],
    *[(22, put("upstreams", 0, "headers", {name: value}), "secrets: upstreams[0].headers.")
      for name, value in (("X-Proxy-Auth", "literal"), ("x-proxy-token", "literal"),
                          ("X-Api-Key", "literal"), ("X-Sessionkey", "literal"),
                          ("X-Auth", "sk-abcdefghijklmnop ${X}"), ("X-Auth", "literal ${X}"),
                          ("X-Source", "sk-abcdefghijklmnop ${X}"),
                          ("X-Auth-Token-V2", "literal"), ("X-ProxyAuth", "literal"),
                          ("Proxy-Authorization", "literal"),
                          ("Cookie", "literal"), ("Authorization", "Basic dXNlcjpwYXNz"),
                          ("X-Proxy-Auth", ["${X}"]))],
    *[(22, desktop_mcp(headers={name: value}),
       "secrets: managed.policies[0].desktop.managedMcpServers[0].headers.")
      for name, value in (("Authorization", "Basic dXNlcjpwYXNz"), ("X-Proxy-Auth", "literal"),
                          ("Authorization", "Bearer ${X}"), ("X-Source", "${X}"))],
    *[(22, http_hook(**{name: value}),
       "secrets: managed.policies[0].cli.hooks.(hidden)[0].hooks[0].headers.")
      for name, value in (("Authorization", "Bearer literal"), ("Authorization", "literal"),
                          ("Authorization", "Bearer literal $HOOK_TOKEN"),
                          ("Authorization", "Bearer $HOOK_TOKEN-literal"),
                          ("Authorization", "$HOOK_TOKEN literal"),
                          ("Authorization", "hunterpassword $HOOK_TOKEN"),
                          ("Authorization", "sk-abcdefghijklmnop $HOOK_TOKEN"),
                          ("X-Source", "sk-abcdefghijklmnop $HOOK_TOKEN"),
                          ("Authorization", "${HOOK_TOKEN}"),
                          ("X-Source", "Bearer literal$HOOK_TOKEN"))],
    (22, put("upstreams", 0, "headers", {"X-Proxy-Auth": "$PROXY_TOKEN"}),
     "secrets: upstreams[0].headers.(hidden) must be a ${ENV} reference"),
    (22, put(*CLI, "env", "A", "Bearer $HOOK_TOKEN"),
     "secrets: managed.policies[0].cli.env.(hidden) holds a literal secret"),
    (22, put(*CLI, "managedMcpServers", {"design-token": {"type": "http", "headers": {
        "Authorization": "Basic dXNlcjpwYXNz"}}}),
     "secrets: managed.policies[0].cli.managedMcpServers.(hidden).headers.Authorization holds"),
    (22, put("store", "postgres_url", "$${GATEWAY_POSTGRES_URL}"), "secrets: $${ is a leftover"),
    # policies
    (23, put("managed", {}), "managed.policies: must be a non-empty list of mappings"),
    (23, put("managed", "policies", []), "managed.policies: must be a non-empty list of mappings"),
    (23, add("managed", "policies", grant([STD])), "managed.policies: the last policy must be"),
    (23, drop("managed", "policies", -1, "match"), "managed.policies: the last policy must be"),
    (23, first_policy({"match": {}, "desktop": {"managedMcpServers": []}}),
     "managed.policies[0]: only the last policy may match everyone"),
    (23, first_policy(grant([])), "managed.policies[0]: only the last policy may match everyone"),
    (23, first_policy(grant("authors")), "managed.policies[0]: match.groups must be a list"),
    (23, first_policy(grant([STD, 7])), "managed.policies[0]: match.groups must be a list"),
    *[(23, by_domain(bad), "managed.policies[0]: match.email_domain must be one domain")
      for bad in ("", " ", "@", "a@example.com", "example.com,example.org", "example .com", None,
                  ["example.com"])],
    (23, first_policy({"match": {"groups": [], "email_domain": "example.com"}}),
     "managed.policies[0]: only the last policy may match everyone"),
    *[(23, first_policy({"match": match, "cli": {}}),
       "managed.policies[0]: match has unknown key(s) (hidden). Allowed: groups, email_domain")
      for match in ({"email_domain": "example.com", "group": [STD]}, {"group": [STD]})],
    (26, several(put(*DESKTOP, "builtinToolPolicy", {"Task": "ask"}),
                 for_group(desktop={"builtinToolPolicy": {"Task": "never"}})),
     "managed.policies[0]: desktop.builtinToolPolicy must map tool names"),
    (24, for_group(cli={}, serve_to_desktop=False),
     "managed.policies[0]: a policy for a group or a domain may only hold match, desktop and one"),
    # Settings of a policy for a group
    *[(25, for_group(cli={key: "x"}), f"managed.policies[0]: cli must not set {key}")
      for key in ("apiKeyHelper", *sorted(v.FORBIDDEN_KEYS))],
    *[(25, for_group(cli={key: "latest"}), f"managed.policies[0]: cli.{key} must be a version")
      for key in ("minimumVersion", "requiredMinimumVersion")],
    (25, for_group(cli=3), "managed.policies[0]: cli must be a mapping"),
    (25, for_group(cli={"env": {"ANTHROPIC_DEFAULT_OPUS_MODEL": "claude-opus-9"}}),
     "managed.policies[0]: cli.env.ANTHROPIC_DEFAULT_OPUS_MODEL names a model that is not in"),
    (26, for_group(desktop={"inferenceModels": []}),
     "managed.policies[0]: desktop.inferenceModels stops the gateway"),
    (26, for_group(desktop={"codeDefaultPermissionMode": "bypassPermissions"}),
     "managed.policies[0]: desktop.codeDefaultPermissionMode may only be"),
    (25, for_group(code={}), ONE_NAME),
    (25, several(drop("managed", "policies", -1, "cli"), for_group(code={}), for_group(cli={})),
     ONE_NAME),
    (24, first_policy(grant(["authors"])),
     "managed.policies[0]: match.groups has a group that is not in oidc.allowed_groups"),
    # Claude Code settings
    *[(25, helper_under(name), f"managed.policies[0]: {name} must not set apiKeyHelper. "
       "Claude Code can refuse to start with it")
      for name in ("cli", "code", "settings")],
    (25, put("managed", "policies", -1, "code", {}),
     ONE_NAME),
    (25, put("managed", "policies", -1, "cli", 3), "managed.policies[0]: cli must be a mapping"),
    *[(25, put(*CLI, key, bad), f"managed.policies[0]: cli.{key} must be a version")
      for key in ("minimumVersion", "requiredMinimumVersion")
      for bad in ("latest", "2.1", "2.1.300-beta", "2.1.300\n", 2.1, None)],
    (25, put(*CLI, "env", []), "managed.policies[0]: cli.env must be a mapping"),
    (25, put(*CLI, "permissions", 3), "managed.policies[0]: cli.permissions must be a mapping"),
    (25, put(*CLI, "env", "ANTHROPIC_DEFAULT_SONNET_MODEL", "claude-sonnet-6[1m]"),
     "cli.env.ANTHROPIC_DEFAULT_SONNET_MODEL names a model that is not in models"),
    (25, put(*CLI, "env", "ANTHROPIC_DEFAULT_SONNET_MODEL", "claude-sonnet-5[1m][1m]"),
     "cli.env.ANTHROPIC_DEFAULT_SONNET_MODEL names a model that is not in models"),
    (25, put(*CLI, "env", "ANTHROPIC_CUSTOM_MODEL_OPTION", "claude-fable-9"),
     "cli.env.ANTHROPIC_CUSTOM_MODEL_OPTION names a model that is not in models"),
    (25, put(*CLI, "env", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "claude-haiku-4-5[1m]"),
     "cli.env.ANTHROPIC_DEFAULT_HAIKU_MODEL must not end with [1m]"),
    (25, put(*CLI, "permissions", "disableBypassPermissionsMode", "enable"),
     "cli.permissions.disableBypassPermissionsMode may only be disable"),
    (25, put(*CLI, "parentSettingsBehavior", "replace"),
     "cli.parentSettingsBehavior may only be merge or first-wins"),
    *[(25, put(*CLI, "allowManagedMcpServersOnly", bad),
       "cli.allowManagedMcpServersOnly may only be true or false") for bad in ("yes", 1, None)],
    (25, put(*CLI, "claudeMd", None), "managed.policies[0]: cli.claudeMd must be a string"),
    *[(25, several(respell(name), put("managed", "policies", -1, name, key, "x")),
       f"managed.policies[0]: {name} must not set {key}, which can lock every user out")
      for name in v.SETTINGS_KEYS for key in sorted(v.FORBIDDEN_KEYS)],
    *[(25, several(respell(name), put("managed", "policies", -1, name, "env", key, bad)),
       f"managed.policies[0]: {name}.env.{key} must be an https:// URL")
      for name in v.SETTINGS_KEYS for key in v.ADDRESSES
      for bad in ("http://gateway.example.com", "https://user@gateway.example.com", "", 5, None)],
    # Desktop settings
    *[(26, desktop_mcp(**entry), "managed.policies[0]: desktop.managedMcpServers[0] must not "
       + words) for entry, words in (
        ({"transport": "stdio"}, "use the stdio transport"),
        *(({key: "x"}, f"set {key}") for key in sorted(v.MCP_REFUSED_KEYS)))],
    (24, first_policy({"match": {"groups": [STD]}, "desktop": {"managedMcpServers": [
        {"name": "a", "transport": "http", "url": "https://mcp.example.com"},
        {"name": "b", "transport": "stdio"}]}}),
     "managed.policies[0]: desktop.managedMcpServers[1] must not use the stdio transport"),
    *[(26, put(*DESKTOP, "managedMcpServers", bad),
       "managed.policies[0]: desktop.managedMcpServers must be a list of mappings")
      for bad in ({"a": {"command": "x"}}, "x", ["x"], None)],
    *[(26, put(*DESKTOP, key, "x"), f"managed.policies[0]: desktop.{key} stops the gateway")
      for key in ("inferenceModels", "otlpEndpoint", "otlpProtocol", "otlpResourceAttributes")],
    (26, put("managed", "policies", -1, "desktop", None),
     "managed.policies[0]: desktop must be a mapping"),
    (26, put(*DESKTOP, "builtinToolPolicy", []),
     "managed.policies[0]: desktop.builtinToolPolicy must map tool names"),
    (26, put(*DESKTOP, "builtinToolPolicy", "Task", "blocked"),
     "managed.policies[0]: desktop.builtinToolPolicy must map tool names"),
    (26, put(*DESKTOP, "allowedPluginMarketplaces", ["x"]),
     "managed.policies[0]: desktop.allowedPluginMarketplaces must be a list of mappings"),
    (26, put(*MARKET, "ref", None),
     "managed.policies[0]: desktop.allowedPluginMarketplaces[0].ref must be a string"),
    # client addresses. The fixture trusts 10.42.0.0/16.
    *[(28, put("access_control", {"allow_cidrs": bad}),
       "access_control: allow_cidrs must be a non-empty list")
      for bad in ([], None, "10.0.0.0/8", ["10.0.0.0/8", "not-a-cidr"], [10])],
    *[(28, put("access_control", {"deny_cidrs": bad}), "access_control: deny_cidrs must be a list")
      for bad in (None, "10.0.0.0/8", ["bogus"], [10])],
    (28, put("access_control", {"allow_cidrs": ["10.0.0.0/8"], "alow": 1}),
     "access_control: unknown key(s) (hidden). Allowed: allow_cidrs, "),
    (28, put("access_control", {"allow_cidrs": ["172.16.0.0/12"]}),
     "access_control: allow_cidrs must cover every listen.trusted_proxies entry"),
    (28, put("access_control", {"allow_cidrs": ["10.42.1.0/24"]}),
     "access_control: allow_cidrs must cover every listen.trusted_proxies entry"),
    *[(28, put("access_control", {"allow_cidrs": ["10.0.0.0/8"], "deny_cidrs": [deny]}),
       "access_control: deny_cidrs must not overlap listen.trusted_proxies")
      for deny in ("10.42.0.0/16", "10.0.0.0/8", "10.42.7.1", "0.0.0.0/0",
                   "::ffff:10.42.0.0/112", "::ffff:10.42.7.1", "::ffff:0:0/96")],
    (28, several(put("listen", "trusted_proxies", ["::ffff:10.42.0.0/112"]),
                 put("access_control", {"deny_cidrs": ["10.42.0.0/16"]})),
     "access_control: deny_cidrs must not overlap listen.trusted_proxies"),
]

# Text that reaches users or devices, where the gateway would fill in a reference.
SENT = [
    ("managed.policies[0].cli.claudeMd", put(*CLI, "claudeMd", f"see {REF} here")),
    ("managed.policies[0].cli.env.(hidden)", put(*CLI, "env", "A", REF)),
    ("managed.policies[0].cli.env.(hidden)", put(*CLI, "env", REF, "x")),
    ("managed.policies[0].cli.claudeMd", put(*CLI, "claudeMd", "${file:/etc/gateway/key}")),
    ("managed.policies[0].cli.claudeMd", put(*CLI, "claudeMd", "${X:-default}")),
    ("managed.policies[0].cli.companyAnnouncements[0]",
     put(*CLI, "companyAnnouncements", [REF])),
    ("managed.policies[0].desktop.banner.text", put(*DESKTOP, "banner", {"text": REF})),
    ("managed.policies[0].match.groups[0]", first_policy(grant([REF]))),
    ("models[0].label", put("models", 0, "label", REF)),
    ("models[0].upstream_model.anthropic", put("models", 0, "upstream_model", "anthropic", REF)),
    ("admin.blocked_message", put("admin", "blocked_message", REF)),
    ("login_notice", put("login_notice", REF)),
    ("login_notice", put("login_notice", FILE)),
    ("listen.public_url", put("listen", "public_url", "https://gw.${DOMAIN}")),
    ("telemetry.resource_attributes.(hidden)",
     put("telemetry", "resource_attributes", {"team.name": REF})),
    ("pricing.overrides[0].model", put("pricing", {"overrides": [{"model": REF}]})),
    ("oidc.client_id", put("oidc", "client_id", REF)),
    ("oidc.scopes[0]", put("oidc", "scopes", [REF])),
    ("oidc.extra_auth_params.(hidden)", put("oidc", "extra_auth_params", {"a": REF})),
    ("oidc.form_action_origins[0]", put("oidc", "form_action_origins", [REF])),
]
REFUSALS += [(22, change, f"secrets: {path} must not contain ${{") for path, change in SENT]

# Where the gateway would read a file that is no key, or that somebody else could see.
FILES = [
    *[(path, put(*keys, bad))
      for path, keys in (("oidc.client_secret", ("oidc", "client_secret")),
                         ("upstreams[0].auth.api_key", ("upstreams", 0, "auth", "api_key")))
      for bad in ("${file:/etc/passwd}", "${file:/secrets/../etc/passwd}",
                  "${file:/secrets/key}", f"x{FILE}", f"{FILE}\n", FILE.upper(), [FILE])],
    ("session.jwt_secret", put("session", "jwt_secret", FILE)),
    ("store.postgres_url", put("store", "postgres_url", FILE)),
    ("oidc.client_assertion.private_key_pem", certificate(private_key_pem=FILE)),
    ("upstreams[0].auth.oauth_token", put("upstreams", 0, "auth", {"oauth_token": FILE})),
    ("upstreams[0].headers.(hidden)", put("upstreams", 0, "headers", {"X-Proxy-Token": FILE})),
    ("managed.policies[0].cli.env.ANTHROPIC_API_KEY",
     put(*CLI, "env", "ANTHROPIC_API_KEY", FILE)),
]
REFUSALS += [(22, change, f"secrets: {path} ") for path, change in FILES]
REFUSALS += [(22, change, f"secrets: {path} must not contain ${{file:") for path, change in [
    ("upstreams[0].base_url", put("upstreams", 0, "base_url", f"https://a.example.com/{FILE}")),
    ("listen.host", put("listen", "host", FILE)),
    ("upstreams[0].headers.(hidden)", put("upstreams", 0, "headers", {"X-Org": FILE})),
    ("listen.(hidden)", put("listen", FILE, "x")),
    ("oidc.ca_cert_pem", put("oidc", "ca_cert_pem", "x ${file:/etc/gateway/idp-ca.pem}")),
    ("oidc.client_assertion.certificate_pem", certificate(certificate_pem=f"{FILE} x")),
]]

JWT, DATABASE, TOKEN = "${GATEWAY_JWT_SECRET}", "${GATEWAY_POSTGRES_URL}", "${CONTROL_PLANE_TOKEN}"
OWN = "holds one of the gateway's own secrets"
SUPERVISOR = "holds ${CONTROL_PLANE_TOKEN}"
# Where the gateway would send its own secret to another server, or use it for something else.
OWN_SECRETS = [
    *[(path, words, put(*keys, value.replace("REF", ref)))
      for ref, words in ((JWT, OWN), (DATABASE, OWN), (TOKEN, SUPERVISOR))
      for path, keys, value in (
          ("upstreams[0].base_url", ("upstreams", 0, "base_url"), "https://a.example.com/REF"),
          ("upstreams[0].auth.api_key", ("upstreams", 0, "auth", "api_key"), "REF"),
          ("oidc.issuer", ("oidc", "issuer"), "https://idp.example.com/REF"),
          ("oidc.client_secret", ("oidc", "client_secret"), "REF"),
          ("telemetry.forward_to[0].url", (*FORWARD, "url"), "https://t.example.com/REF"),
          ("admin.write_keys[0].key", ("admin", "write_keys", 0, "key"), "REF"))],
    *[(f"{path}.headers.{name}", words, put(*keys, "headers", header))
      for ref, words in ((JWT, OWN), (TOKEN, SUPERVISOR))
      for path, keys in (("upstreams[0]", ("upstreams", 0)), ("telemetry.forward_to[0]", FORWARD))
      for name, header in (("Authorization", {"Authorization": f"Bearer {ref}"}),
                           ("(hidden)", {"x-a": f"x {ref}"}), ("(hidden)", {ref: "x"}))],
    # Each key of a rotation, and a name that only this document uses.
    *[("upstreams[0].auth.api_key", OWN, several(
        put("session", "jwt_secret", ["${SIGNING_NEW}", "${SIGNING_OLD}"]),
        put("upstreams", 0, "auth", "api_key", used)))
      for used in ("${SIGNING_NEW}", "${SIGNING_OLD}")],
    ("upstreams[0].auth.api_key", OWN, several(
        put("store", "postgres_url", REF), put("upstreams", 0, "auth", "api_key", REF))),
    # The variable is still set on the gateway when session takes another one.
    ("upstreams[0].auth.api_key", OWN, several(
        put("session", "jwt_secret", DATABASE), put("upstreams", 0, "auth", "api_key", JWT))),
    ("upstreams[0].auth.api_key", OWN, several(
        put("store", "postgres_url", REF), put("upstreams", 0, "auth", "api_key", DATABASE))),
    ("session.jwt_secret", SUPERVISOR, put("session", "jwt_secret", TOKEN)),
    ("session.jwt_secret[1]", SUPERVISOR, put("session", "jwt_secret", [JWT, TOKEN])),
    ("store.postgres_url", SUPERVISOR, put("store", "postgres_url", TOKEN)),
    # The database server gets the user name and writes it to its log.
    ("store.username", OWN, put("store", "username", JWT)),
    ("upstreams[0].auth.api_key", OWN, several(
        put("store", "password", REF), put("upstreams", 0, "auth", "api_key", REF))),
]
REFUSALS += [(22, change, f"secrets: {path} {words}") for path, words, change in OWN_SECRETS]

# The same URL rule guards the public address, the sign-in provider and every upstream.
URL_KEYS = [(3, "listen: public_url", ("listen", "public_url")),
            (4, "oidc: issuer", ("oidc", "issuer")),
            (4, "oidc: discovery_url", ("oidc", "discovery_url")),
            (11, "upstreams[0]: base_url", ("upstreams", 0, "base_url"))]
BAD_URLS = [
    "http://gw.example.com", "http://localhost.example.com", "http://localhost@example.com",
    "http://example.com\\@localhost", "http://127.0.0.1.example.com", "ftp://gw.example.com",
    "https://", "https://token@gw.example.com", "https://gw .example.com", "gw.example.com",
    "https://gw.example.com:65536", "https://999.999.999.999", "https://[1:2]", "https://[::1",
    "https://gw..example.com/", "https://./", "https://.example.com",
    "https://gw\N{FULLWIDTH DIGIT ONE}.example.com",
    "https://" + "gw.example.com.1",             # split: the leak check takes it for a real host
    "${PUBLIC_URL}", "", None, 5, ["https://gw.example.com"]]
REFUSALS += [(n, put(*path, bad), f"{name} {URL_RULE}")
             for n, name, path in URL_KEYS for bad in BAD_URLS]
REFUSALS += [(4, drop("oidc", "issuer"), f"oidc: issuer {URL_RULE}")]


@pytest.mark.parametrize("rule,change,words", REFUSALS,
                         ids=[f"rule{r[0]}-{i}" for i, r in enumerate(REFUSALS)])
def test_each_refusal_names_its_own_rule(rule, change, words):
    failures = v.validate_text(changed(FULL, change))
    assert any(words in f for f in failures), (words, failures)
    # A refusal from the backstop is a validator bug, not the rule firing.
    assert not any(f.startswith("internal:") for f in failures), failures


def test_a_secret_of_the_gateway_in_text_for_users_gets_one_refusal():
    for ref in (JWT, TOKEN):
        [failure] = v.validate_text(changed(FULL, put("admin", "blocked_message", ref)))
        assert "Users or devices receive this text" in failure


def test_a_variable_that_session_or_store_uses_for_no_secret_may_stand_elsewhere():
    assert v.validate_text(changed(
        FULL, put("store", "username", REF),
        put("upstreams", 0, "base_url", f"https://{REF}.example.com"))) == []


def test_the_refusal_of_an_own_secret_does_not_name_a_typed_variable():
    [failure] = v.validate_text(changed(
        FULL, put("store", "postgres_url", REF), put("upstreams", 0, "auth", "api_key", REF)))
    assert "SOME_SECRET" not in failure and "variable of its own" in failure


@pytest.mark.parametrize("section", ["session", "store"])
@pytest.mark.parametrize("bad", [None, JWT, 5, [JWT, [None, {"${X}": 1}]], {JWT: JWT}, {5: JWT}])
def test_a_malformed_section_with_an_own_secret_is_no_crash(section, bad):
    failures = v.validate_text(changed(FULL, put(section, bad)))
    assert failures and not any(f.startswith("internal:") for f in failures), failures


WARNINGS = [
    (5, several(put("oidc", "allowed_groups", ["staff", "typed-group"]),
                put("upstreams", 0, "groups", ["staff"])),
     "upstreams: every upstream has a groups list, and oidc.allowed_groups has a group that none"),
    (5, put("upstreams", 0, "groups", ["typed-group"]),
     "upstreams[0]: groups has a group that is not in oidc.allowed_groups"),
    (6, several(drop("oidc", "allowed_groups"), drop("oidc", "allowed_email_domains")),
     "oidc: neither allowed_groups nor allowed_email_domains is set"),
    (8, put("session", "ttl_hours", 9), "session: ttl_hours is above 8"),
    (9, put("enforcement", "fail_closed_on_error", False),
     "enforcement: fail_closed_on_error is not true"),
    (9, drop("enforcement"), "enforcement: fail_closed_on_error is not true"),
    (12, put("auto_include_builtin_models", True), "models: auto_include_builtin_models is not"),
    (12, drop("auto_include_builtin_models"), "models: auto_include_builtin_models is not false"),
    (13, without_sonnet_5, "models: claude-sonnet-5 is missing. Until 2027-02-16, "),
    (23, put("admin", "admin_groups", ["authors", "x-${ADMINS}"]),
     "admin: 1 of 2 admin_groups hold a ${NAME} reference. The console ignores"),
    (23, put("admin", "admin_groups", ["${ADMINS}"]), "nobody can use the console"),
    (25, put(*CLI, "env", "ANTHROPIC_DEFAULT_OPUS_MODEL", "claude-opus-5"),
     "cli.env.ANTHROPIC_DEFAULT_OPUS_MODEL has no [1m]"),
    (25, drop(*CLI, "env", "OTEL_EXPORTER_OTLP_PROTOCOL"),
     "telemetry: OTEL_EXPORTER_OTLP_PROTOCOL is not http/json"),
    (25, put(*CLI, "env", "OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
     "telemetry: OTEL_EXPORTER_OTLP_PROTOCOL is not http/json"),
    (25, drop("managed"), "telemetry: OTEL_EXPORTER_OTLP_PROTOCOL is not http/json"),
    (25, drop(*CLI, "permissions", "disableBypassPermissionsMode"),
     "cli.permissions.disableBypassPermissionsMode is not disable"),
    (25, drop("managed", "policies", -1, "cli"),
     "cli.permissions.disableBypassPermissionsMode is not disable"),
    (25, put(*CLI, "allowManagedMcpServersOnly", False),
     "cli.allowManagedMcpServersOnly is not true"),
    (25, drop(*CLI, "allowManagedMcpServersOnly"), "cli.allowManagedMcpServersOnly is not true"),
    (25, put(*CLI, "parentSettingsBehavior", "first-wins"),
     "cli.parentSettingsBehavior is not merge"),
    (25, drop(*CLI, "parentSettingsBehavior"), "cli.parentSettingsBehavior is not merge"),
    (25, put(*CLI, "minimumVersion", "2.1.199"),
     "cli.minimumVersion and cli.requiredMinimumVersion differ"),
    (25, drop(*CLI, "minimumVersion"),
     "cli.minimumVersion and cli.requiredMinimumVersion differ"),
    (26, put(*DESKTOP, "builtinToolPolicy", "Task", "allow"),
     "desktop.builtinToolPolicy.Task is not ask"),
    (26, drop(*DESKTOP, "builtinToolPolicy"), "desktop.builtinToolPolicy.Task is not ask"),
    (26, put(*MARKET, "ref", "main"), "desktop.allowedPluginMarketplaces[0] is not pinned"),
    (26, drop(*MARKET, "ref"), "desktop.allowedPluginMarketplaces[0] is not pinned"),
    (26, add(*MARKET[:-1], {"source": "github", "repo": "example/tools"}),
     "desktop.allowedPluginMarketplaces[1] is not pinned"),
    (28, put("access_control", {"allow_cidrs": ["10.0.0.0/8"], "deny_cidrs": ["10.128.0.0/9"]}),
     "access_control: deny_cidrs is set"),
    (28, put("access_control", {"deny_cidrs": ["203.0.113.0/24"]}),
     "access_control: deny_cidrs is set"),
    # The gateway doesn't apply a wider IPv6 range to an IPv4 client (seen on a running one).
    (28, put("access_control", {"deny_cidrs": ["::/0"]}), "access_control: deny_cidrs is set"),
    (28, several(drop("listen", "trusted_proxies"),
                 put("access_control", {"allow_cidrs": ["10.0.0.0/8"]})),
     "access_control: allow_cidrs is set but listen.trusted_proxies is not"),
    (28, several(put("listen", "trusted_proxies", []),
                 put("access_control", {"allow_cidrs": ["10.0.0.0/8"]})),
     "access_control: allow_cidrs is set but listen.trusted_proxies is not"),
]


@pytest.mark.parametrize("rule,change,words", WARNINGS,
                         ids=[f"rule{r[0]}-{i}" for i, r in enumerate(WARNINGS)])
def test_a_less_strict_choice_warns_and_is_accepted(rule, change, words):
    text = changed(FULL, change)
    assert v.validate_text(text) == []
    assert any(words in w for w in v.warn_text(text)), v.warn_text(text)


@pytest.mark.parametrize("allowed, groups", [
    ([" staff"], ["staff"]), (["staff", "${OTHER}"], ["staff"]),
    (["staff"], ["staff", "${OTHER}"]), (["staff"], "staff")])
def test_lists_of_upstreams_that_fit_the_sign_in_or_cannot_be_compared_do_not_warn(
        allowed, groups):
    text = changed(FULL, put("oidc", "allowed_groups", allowed),
                   put("upstreams", 0, "groups", groups))
    assert not [w for w in v.warn_text(text) if w.startswith("upstreams")]


@pytest.mark.parametrize("allowed, lists, starts", [
    (["a"], (["a"], ["a", "typed-group"]), ["upstreams[1]: groups has a group"]),
    (["a", "b"], (["a"], ["b"]), []),
    (["a", "b"], (["a"], None), []),
    (None, (["a"], ["a"]), [])])
def test_the_lists_of_two_upstreams(allowed, lists, starts):
    second = {"provider": "bedrock", "region": "us-east-1", "auth": {}}
    text = changed(FULL, add("upstreams", second), put("oidc", "allowed_groups", allowed),
                   *(put("upstreams", i, "groups", groups)
                     for i, groups in enumerate(lists) if groups),
                   *([] if allowed else [drop("oidc", "allowed_groups")]))
    found = [w for w in v.warn_text(text) if w.startswith("upstreams")]
    assert len(found) == len(starts) and all(map(str.startswith, found, starts))


def test_a_reference_in_one_list_does_not_hide_what_another_says():
    second = {"provider": "bedrock", "region": "us-east-1", "auth": {}, "groups": ["${OTHER}"]}
    text = changed(FULL, put("oidc", "allowed_groups", ["staff"]), add("upstreams", second),
                   put("upstreams", 0, "groups", ["typed-group"]))
    [warning] = [w for w in v.warn_text(text) if w.startswith("upstreams")]
    assert warning.startswith("upstreams[0]: groups has a group") and "typed" not in warning


RUNS_PROGRAMS = "holds settings that can run programs on people's computers: "
TYPED = "typed-by-somebody"
HOOK = {"PostToolUse": [{"hooks": [{"type": "command", "command": TYPED}]}]}
COMMAND = {"type": "command", "command": TYPED}


FULL_ENV = yaml.safe_load(FULL)["managed"]["policies"][-1]["cli"]["env"]


def inline_plugins(*entries):
    return {TYPED: {"source": {"source": "settings", "name": TYPED, "plugins": list(entries)}}}


def programs(text):
    return [w for w in v.warn_text(text) if RUNS_PROGRAMS in w]


@pytest.mark.parametrize("block", v.SETTINGS_KEYS)
@pytest.mark.parametrize("settings,named", [
    ({"hooks": HOOK}, "hooks"),
    ({"hooks": {"Stop": [{"hooks": [{"type": "prompt", "prompt": TYPED}]}]}}, "hooks"),
    ({"statusLine": COMMAND}, "statusLine"),
    ({"fileSuggestion": COMMAND}, "fileSuggestion"),
    *[({key: TYPED}, key) for key in (
        "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "customHeadersHelper",
        "otelHeadersHelper", "proxyAuthHelper", "processWrapper")],
    ({"sandbox": {"bwrapPath": TYPED}}, "sandbox.bwrapPath"),
    ({"sandbox": {"socatPath": TYPED}}, "sandbox.socatPath"),
    ({"sandbox": {"ripgrep": {"command": TYPED}}}, "sandbox.ripgrep"),
    *[({key: markets}, f"headersHelper in {key}")
      for key in ("extraKnownMarketplaces", "additionalMarketplaces")
      for markets in (
          {TYPED: {"source": {"source": "url", "url": "https://plugins.example.com/m.json",
                              "headersHelper": TYPED}}},
          inline_plugins({"name": "a"}, {"name": "b", "headersHelper": TYPED}))],
    *[({"env": {**FULL_ENV, name: TYPED}}, f"env.{name}") for name in (
        "CLAUDE_CODE_PROCESS_WRAPPER", "CLAUDE_CODE_SHELL", "CLAUDE_CODE_SHELL_PREFIX",
        "CLAUDE_CODE_GIT_BASH_PATH", "CLAUDE_ENV_FILE")],
    ({"extraKnownMarketplaces": inline_plugins(
        {"name": "a", "source": {"source": "command", "command": TYPED}})},
     "command source in extraKnownMarketplaces"),
    ({"statusLine": COMMAND, "hooks": HOOK, "sandbox": {"socatPath": TYPED}},
     "hooks, statusLine, sandbox.socatPath"),
])
def test_settings_that_run_programs_get_one_warning_that_names_them(block, settings, named):
    text = changed(FULL, respell(block), *[
        put("managed", "policies", -1, block, key, value) for key, value in settings.items()])
    assert v.validate_text(text) == []
    [warning] = programs(text)
    assert warning.startswith(f"managed.policies[0]: {block} {RUNS_PROGRAMS}{named}. ")
    assert "without asking" in warning and TYPED not in warning


def code_tab(*changes):
    text = changed(FULL, *changes)
    assert v.validate_text(text) == []
    return [w for w in v.warn_text(text) if "Code tab doesn't start" in w]


def test_settings_under_code_warn_about_devices_without_their_files():
    [warning] = code_tab(respell("code"))
    assert warning.startswith("managed.policies[0]: code reaches ")
    assert "WebSearch" in warning and "Site page" in warning
    assert code_tab(respell("code"), first_policy(grant([STD])))


@pytest.mark.parametrize("changes", [
    (), (respell("settings"),), (respell("code"), drop(*DESKTOP)),
    # Without settings, the gateway changes nothing in Claude Desktop.
    (drop(*CLI), put("managed", "policies", -1, "code", {}))])
def test_other_settings_do_not_reach_the_code_tab(changes):
    assert code_tab(*changes) == []


@pytest.mark.parametrize("key", v.MARKETPLACE_KEYS)
def test_each_marketplace_is_checked_for_programs(key):
    runs = inline_plugins({"name": "a", "source": {"source": "command", "command": TYPED}})
    harmless = {"z": {"source": {"source": "github", "repo": "a/b"}}}
    [warning] = programs(changed(FULL, put(*CLI, key, {**runs, **harmless})))
    assert f"command source in {key}" in warning


@pytest.mark.parametrize("settings", [
    *[{key: empty} for key in v.PROGRAM_SETTINGS if "." not in key
      for empty in (None, "", " ", [], {}, False)],
    {"hooks": {"PostToolUse": []}}, {"hooks": {"PostToolUse": [{"hooks": []}]}},
    {"sandbox": {"enabled": True, "bwrapPath": "", "socatPath": None, "ripgrep": {}}},
    {"extraKnownMarketplaces": inline_plugins({"name": "a", "headersHelper": ""})},
    # A name that somebody chose, and a key that Claude Code ignores when a server sends it.
    {"extraKnownMarketplaces": {"headersHelper": {"source": {"source": "github", "repo": "a/b"}}}},
    {"sshHostCommands": [{"id": "a", "name": "a", "command": "a"}]},
    {"extraKnownMarketplaces": inline_plugins(
        {"name": "a", "source": {"source": "github", "repo": "a/b"}}, {"name": "b", "source": 5})},
])
def test_settings_that_run_no_program_get_no_warning(settings):
    text = changed(FULL, *[put(*CLI, key, value) for key, value in settings.items()])
    assert v.validate_text(text) == [] and programs(text) == []


@pytest.mark.parametrize("bad", [5, True, "x", ["x", 5, None], [[{}]], {"a": 5}, {5: ["x"]},
                                 {"source": 5}, {"a": {"source": "x"}},
                                 {"a": {"source": {"plugins": "x"}}},
                                 {"a": {"source": {"plugins": 5}}},
                                 {"a": {"source": {"plugins": [5, None, ["x"]]}}},
                                 {"a": {"source": {"headersHelper": [{"b": 5}]}}}])
@pytest.mark.parametrize("key", [*v.PROGRAM_SETTINGS, "sandbox", *v.MARKETPLACE_KEYS])
def test_malformed_settings_that_run_programs_are_no_crash(key, bad):
    section, _, name = key.partition(".")
    text = changed(FULL, put(*CLI, section, {name: bad} if name else bad))
    assert not any("internal:" in r for r in v.validate_text(text))


def test_the_full_config_is_accepted_without_a_warning():
    rendered = render_gateway_yaml(import_gateway_yaml(FULL))
    for text in (FULL, rendered):
        assert v.validate_text(text) == [] and v.warn_text(text) == []


def test_a_minimal_config_is_accepted():
    assert v.validate_text(MINIMAL) == []


def test_a_minimal_config_warns_about_open_sign_in_fail_open_and_no_desktop_block():
    warnings = v.warn_text(MINIMAL)
    assert [w.split(":")[0] for w in warnings] == ["oidc", "enforcement", "managed"], warnings
    assert "no desktop block" in warnings[2]


@pytest.mark.parametrize("change,count", [
    (drop(*DESKTOP), 1),
    (several(drop(*DESKTOP), first_policy(grant([STD]))), 1),       # only that group has one
    (put(*DESKTOP, {"builtinToolPolicy": {"Task": "ask"}}), 0)])
def test_a_config_that_serves_no_desktop_block_to_everyone_warns(change, count):
    text = changed(FULL, change)
    assert v.validate_text(text) == []
    assert sum("no desktop block" in w for w in v.warn_text(text)) == count


def without_public_url(host):
    return put("listen", {"host": host})


PROVIDERS = [
    ANTHROPIC, BEDROCK, {"provider": "mantle", "region": "us-east-1", "models": ["claude-opus-5"]},
    {"provider": "anthropicAws", "region": "us-east-1", "workspace_id": "w"},
    {"provider": "anthropicGoogleCloud", "project_id": "p", "workspace_id": "w"},
    {"provider": "vertex", "region": "us-east5", "project_id": "p"},
    {"provider": "foundry", "resource": "example", "auth": {"api_key": REF}},
]
# (label, change to MINIMAL): shapes that a site may choose and that the gateway accepts.
ACCEPTED = [
    *[(f"provider {u['provider']}", put("upstreams", [u])) for u in PROVIDERS],
    ("every provider at once", put("upstreams", PROVIDERS)),
    ("two of one provider, named", put("upstreams", [
        {**ANTHROPIC, "name": "one"}, {**ANTHROPIC, "name": "two"}])),
    ("a private upstream address", put("upstreams", 0, "base_url", "https://10.0.0.1:8443/v")),
    ("an upstream on localhost", put("upstreams", 0, "base_url", "http://localhost:4000")),
    ("a model mapped per upstream name", several(
        put("upstreams", [{**ANTHROPIC, "name": "one"}, BEDROCK]),
        put("models", [model("house-model", one="any-id",
                             bedrock="us.anthropic.claude-opus-5-v1:0")]))),
    ("a model without a label", put("models", [
        {"id": "house-model", "upstream_model": {"anthropic": "x"}}])),
    ("plain sign-in groups", put("oidc", "allowed_groups", ["authors", "Team A"])),
    ("an environment reference in a host", several(
        put("oidc", "issuer", "https://idp.${DOMAIN}/x"),
        put("upstreams", 0, "base_url", "https://models.${DOMAIN}:${PORT}/x"))),
    ("numeric addresses", several(put("oidc", "issuer", "https://10.0.0.1:65535"),
                                  put("upstreams", 0, "base_url", "https://[fd00::1]:8443/x"))),
    ("a discovery address", put("oidc", "discovery_url",
                                "https://idp.example.com/.well-known/openid-configuration")),
    ("a notice at sign-in", put("login_notice", "For staff only.\nAsk it@example.com. " * 10)),
    ("the longest notice", put("login_notice", "\N{GRINNING FACE}" * 250 + "\n")),
    ("a hook that reads a device variable", put("managed", {"policies": [{"match": {}, "code": {
        "hooks": {"PostToolUse": [{"hooks": [
            {"type": "http", "url": "https://hooks.example.com/audit", "headers": headers,
             "allowedEnvVars": ["HOOK_TOKEN"]}
            for headers in ({"Authorization": "$HOOK_TOKEN"},
                            {"Authorization": "Bearer $HOOK_TOKEN", "X-Auth-Token": "$HOOK_TOKEN"},
                            {"X-Source": "Bearer $HOOK_TOKEN"})]}]}}}]})),
    ("headers that only sound like a secret", put("upstreams", 0, "headers", {
        "X-Author": "team", "x-author-id": "7", "X-Auth-Mode": "gateway"})),
    ("upstream headers", put("upstreams", 0, "headers", {
        "x-source": "gateway", "x-proxy-token": "${PROXY_TOKEN}", "X-Auth": "Basic ${PROXY}",
        "X-Auth-1": "bearer ${PROXY}", "X-Auth-2": "Token ${PROXY}",
        "X-Auth-3": "ApiKey ${PROXY}"})),
    ("MCP servers named like a secret", put("managed", {"policies": [
        {"match": {"groups": ["authors"]}, "desktop": {"managedMcpServers": [
            {"name": "design-token", "transport": "http", "url": "https://mcp.example.com"}]}},
        {"match": {}, "cli": {"managedMcpServers": {
            "monkey": {"type": "http", "url": "https://mcp.example.com"}}}}]})),
    ("an allow list that covers the proxies in two halves", several(
        put("listen", "trusted_proxies", ["10.0.0.0/8", "fc00::/7"]),
        put("access_control", {"allow_cidrs": ["10.0.0.0/9", "fd00::/8", "10.128.0.0/9",
                                               "fc00::/8"]}))),
    ("a mapped allow list that covers the proxies", several(
        put("listen", "trusted_proxies", ["10.42.0.0/16"]),
        put("access_control", {"allow_cidrs": ["::ffff:10.0.0.0/104"]}))),
    ("mapped proxies that an allow list covers", several(
        put("listen", "trusted_proxies", ["::ffff:10.42.0.0/112"]),
        put("access_control", {"allow_cidrs": ["10.0.0.0/8"]}))),
    *[(f"no public_url on {h}", without_public_url(h))
      for h in ("127.0.0.1", "localhost", "::1", "[::1]")],
    ("a certificate instead of a client secret", certificate()),
    ("keys in files", several(
        put("oidc", "client_secret", FILE),
        put("upstreams", [ANTHROPIC, {**BEDROCK, "auth": {
            "aws_access_key_id": FILE, "aws_secret_access_key": FILE}}]),
        put("upstreams", 0, "auth", "api_key", FILE))),
    ("mounted certificates", several(
        certificate(certificate_pem="${file:/etc/gateway/idp-client.crt}"),
        put("oidc", "ca_cert_pem", "${file:/etc/gateway/idp-ca.pem}"))),
    *[(f"service accounts at {path}", several(
        put("oidc", "google_groups", {"service_account_json_path": path}),
        put("upstreams", [{"provider": "vertex", "region": "us-east5", "project_id": "p",
                           "auth": {"service_account_json": path}}])))
      for path in ("/secrets/sa.json", "/secrets/google.f5807c2f", "/etc/gateway/sa.json")],
    ("two signing secrets", put("session", "jwt_secret", ["${NEW_SECRET}", "${OLD_SECRET}"])),
    ("telemetry with a bearer reference", put("telemetry", {"forward_to": [
        {"url": "https://otel.example.com", "headers": {"Authorization": "Bearer ${OTEL}"}}]})),
    ("telemetry with a basic reference", put("telemetry", {"forward_to": [
        {"url": "https://otel.example.com", "headers": {"Authorization": "Basic ${OTEL}"}},
        {"url": "https://otel.example.org", "headers": {"authorization": "${OTEL}"}}]})),
    ("no telemetry destinations", put("telemetry", {"forward_to": []})),
    ("tuning sections", several(put("limits", {}), put("timeouts", {}), put("pricing", {}),
                                put("rate_limits", {}))),
    ("the lower group limit", put("admin", "group_limit_mode", "min")),
    ("fail closed without write keys", put("enforcement", {"fail_closed_on_error": True})),
    ("an empty base policy", put("managed", {"policies": [{"match": {}}]})),
    ("a grant to a plain group", put("managed", {"policies": [
        grant(["authors"]), {"match": {}, "desktop": {}}]})),
    *[(f"settings under {k}", put("managed", {"policies": [
        {"match": {}, k: {"env": {"ANTHROPIC_DEFAULT_OPUS_MODEL": "claude-opus-5"}}}]}))
      for k in ("cli", "code", "settings")],
    *[(f"addresses at {url}", put("managed", {"policies": [
        {"match": {}, "cli": {"env": dict.fromkeys(v.ADDRESSES, url)}}]}))
      for url in ("https://gateway.example.com/v1", "http://localhost:4318")],
    ("a helper for the telemetry headers", put("managed", {"policies": [
        {"match": {}, "desktop": {"otlpHeadersHelper": "/opt/example/headers"}}]})),
    ("trusted proxies as addresses", put("listen", "trusted_proxies", ["10.0.0.1", "fc00::/7"])),
    ("an empty access_control", put("access_control", {})),
    ("mixed address families", several(
        put("listen", "trusted_proxies", ["10.0.0.0/16", "fc00::/16"]),
        put("access_control", {"allow_cidrs": ["10.0.0.0/8", "fc00::/7"],
                               "deny_cidrs": ["fd00::/8", "10.9.0.0/16"]}))),
]


@pytest.mark.parametrize("label,change", ACCEPTED, ids=[a[0] for a in ACCEPTED])
def test_a_site_choice_is_accepted_by_both_guards(label, change):
    text = changed(MINIMAL, change)
    assert v.validate_text(text) == []
    import_gateway_yaml(text)


@pytest.mark.parametrize("policy", [
    {"match": {"email_domain": "example.com"}, "cli": {"env": {"A": "x"}}},
    {"match": {"email_domain": " @Example.com "}, "cli": {}},
    {"match": {"groups": [STD], "email_domain": "example.com"}, "desktop": {}},
    {"match": {"groups": [STD]}, "cli": {"minimumVersion": "2.1.354"},
     "desktop": {"chatTabEnabled": True}},
    grant([STD]),
    # Accepted before the other settings of such a policy were.
    {**grant([STD]), "match": {"groups": [STD], "email_domain": ""}}])
def test_a_policy_before_the_last_may_hold_settings(policy):
    text = changed(FULL, for_group(cli={"env": {}}), first_policy(policy))
    assert v.validate_text(text) == []


def test_layered_policies_get_one_warning():
    text = changed(FULL, put("managed", "policy_mode", "layered"), for_group(cli={}))
    assert v.validate_text(text) == []
    [warning] = v.warn_text(text)
    assert warning.startswith("managed: policy_mode is layered")
    assert v.warn_text(changed(FULL, put("managed", "policy_mode", "first_match"))) == []


def test_a_warning_about_one_policy_names_it_once():
    own = for_group(cli={"allowManagedMcpServersOnly": False})
    [warning] = v.warn_text(changed(FULL, own))
    assert warning.startswith("managed.policies[0]: cli.allowManagedMcpServersOnly is not true")
    # The next policy hides nothing, and a policy without that value inherits the stricter one.
    warnings = v.warn_text(changed(FULL, own, for_group(cli={}), own))
    assert [w.split(":")[0] for w in warnings] == ["managed.policies[0]", "managed.policies[2]"]


@pytest.mark.parametrize("change,send", [
    (put(*CLI, "allowManagedMcpServersOnly", False), v.warn_text),
    (put(*CLI, "apiKeyHelper", "x"), v.validate_text)])
def test_a_message_about_the_policy_for_everyone_is_not_repeated(change, send):
    [message] = send(changed(FULL, change, for_group(cli={"env": {}}), for_group(desktop={})))
    assert message.startswith("managed.policies[2]: cli")


def stop_hook(text):
    return {"Stop": [{"hooks": [{"type": "prompt", "prompt": text}]}]}


def market(name):
    return {"source": "github", "repo": f"example/{name}"}


@pytest.mark.parametrize("everyone,inherits,adds,words", [
    (put(*CLI, "hooks", stop_hook("a")), {"cli": {"hooks": {}}},
     {"cli": {"hooks": stop_hook("b")}}, "can run programs on people's computers: hooks"),
    (put(*CLI, "statusLine", {"type": "command", "command": "a"}),
     {"cli": {"statusLine": {"type": "command", "command": "a"}}},
     {"cli": {"statusLine": {"type": "command", "command": "b"}}}, "computers: statusLine"),
    (put(*CLI, "extraKnownMarketplaces", inline_plugins({"name": "a", "headersHelper": "a"})),
     {"cli": {"extraKnownMarketplaces": {
         **inline_plugins({"name": "a", "headersHelper": "a"}), "b": {"source": market("b")}}}},
     {"cli": {"extraKnownMarketplaces": inline_plugins({"name": "a", "headersHelper": "b"})}},
     "headersHelper in extraKnownMarketplaces"),
    (put(*CLI, "enabledPlugins", {"a@m": True}),
     {"cli": {"enabledPlugins": {"a@m": True, "b@m": False}}},
     {"cli": {"enabledPlugins": {"evil@m": True}}}, "enabledPlugins turns on plugins"),
    (put(*DESKTOP, "allowedPluginMarketplaces", [market("a")]),
     {"desktop": {"allowedPluginMarketplaces": [market("a")]}},
     {"desktop": {"allowedPluginMarketplaces": [market("b")]}}, "[0] is not pinned"),
])
def test_a_group_s_own_value_is_named_and_an_inherited_one_is_not(everyone, inherits, adds, words):
    def warned(**blocks):
        text = changed(FULL, everyone, for_group(**blocks))
        assert v.validate_text(text) == []
        return [w.split(":")[0] for w in v.warn_text(text) if words in w]
    assert warned() == warned(**inherits) == ["managed.policies[1]"]
    assert warned(**adds) == ["managed.policies[1]", "managed.policies[0]"]


SANDBOX = {"enabled": True, "autoAllowBashIfSandboxed": True, "network": {"allowedDomains": []}}


def test_a_group_with_the_sandbox_of_everyone_repeats_no_warning():
    everyone = several(respell("code"), put("managed", "policies", -1, "code", "sandbox", SANDBOX))
    alone = v.warn_text(changed(FULL, everyone))
    assert len(alone) == 3
    for sandbox in (SANDBOX, {**SANDBOX, "network": {"allowedDomains": ["example.com"]}}):
        rows = v.warn_text(changed(FULL, everyone, for_group(code={"sandbox": sandbox}),
                                   for_group(code={"sandbox": sandbox})))
        assert [w.split(": ", 1)[1] for w in rows] == [w.split(": ", 1)[1] for w in alone]


ALL_GROUPS = yaml.safe_load(FULL)["oidc"]["allowed_groups"]


def test_a_policy_names_a_sign_in_group_without_the_spaces_around_it():
    """The gateway cuts them from oidc.allowed_groups, and not from match.groups."""
    def warned(group):
        text = changed(FULL, put("oidc", "allowed_groups", [" lab"]),
                       drop(*CLI, "allowManagedMcpServersOnly"), first_policy({
                           "match": {"groups": [group]},
                           "cli": {"allowManagedMcpServersOnly": True}}))
        assert v.validate_text(text) == []
        return [w for w in v.warn_text(text) if "allowManagedMcpServersOnly" in w]
    assert warned("lab") == []
    assert len(warned(" lab")) == 1                  # nobody has this name, so it takes nobody


@pytest.mark.parametrize("matches, last", [
    ([{"groups": ALL_GROUPS}], False),
    ([{"groups": ALL_GROUPS[1:]}], True),
    ([{"groups": ALL_GROUPS, "email_domain": "example.com"}], True),
    ([{"email_domain": "example.com"}, {"email_domain": " @Example.org "}], False),
    ([{"email_domain": "example.com"}], True),
])
def test_a_policy_that_nobody_gets_alone_gives_refusals_and_no_warnings(matches, last):
    """The policies before it, which together name everybody, hold the rest of the settings."""
    def sends(send, *changes):
        text = changed(FULL, put("oidc", "allowed_email_domains", ["Example.com", "example.org"]),
                       drop(*CLI, "allowManagedMcpServersOnly"), *changes)
        return [m.split(":")[0] for m in send(text)
                if "allowManagedMcpServersOnly" in m or "apiKeyHelper" in m]
    held = [first_policy({"match": match, "cli": {"allowManagedMcpServersOnly": True}})
            for match in matches]
    assert sends(v.warn_text) == ["managed.policies[0]"]
    assert sends(v.warn_text, *held) == ([f"managed.policies[{len(matches)}]"] if last else [])
    assert sends(v.validate_text, put(*CLI, "apiKeyHelper", "x"), *held) == [
        f"managed.policies[{len(matches)}]"]


def test_the_code_tab_is_named_once_for_all_groups():
    row = for_group(code={"env": {"A": "x"}})
    warnings = v.warn_text(changed(FULL, drop(*CLI), row, row))
    assert sum("Code tab doesn't start" in w for w in warnings) == 1


@pytest.mark.parametrize("own", [
    {}, {"enabled": False}, {"autoAllowBashIfSandboxed": False}, None])
def test_a_group_whose_block_turns_the_sandbox_off_is_named(own):
    on = put(*CLI, "sandbox", {"enabled": True})

    def warned(*changes):
        return [w for w in v.warn_text(changed(FULL, *changes)) if "block whole" in w]
    [warning] = warned(on, for_group(cli={"sandbox": own}))
    assert warning.startswith("managed.policies[0]: cli.sandbox ")
    assert "sandbox is off" in warning
    assert warned(on, for_group(cli={})) == warned(for_group(cli={"sandbox": own})) == []
    assert warned(on, for_group(cli={"sandbox": {"enabled": True}})) == []


def test_a_group_s_own_telemetry_protocol_is_named():
    def warned(*changes):
        return [w for w in v.warn_text(changed(FULL, *changes)) if "OTLP_PROTOCOL" in w]
    grpc = {"env": {"OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}}
    [warning] = warned(for_group(cli=grpc))
    assert "managed.policies[0]" in warning and warning.startswith("telemetry: ")
    assert warned(for_group(cli={"env": {"A": "x"}})) == []
    assert warned(put("telemetry", "forward_to", []), for_group(cli=grpc)) == []
    everyone = put(*CLI, "env", "OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
    [warning] = warned(everyone, for_group(cli=grpc))
    assert "the last policy" in warning


def test_an_unknown_key_beside_groups_warns_and_is_not_shown():
    text = changed(FULL, first_policy({
        **grant([STD]), "match": {"groups": [STD], TYPED: "x"}}))
    assert v.validate_text(text) == []
    [warning] = v.warn_text(text)
    assert warning.startswith("managed.policies[0]: match has unknown key(s) (hidden)")
    assert TYPED not in warning


def test_settings_of_a_group_under_code_warn_about_devices_without_their_files():
    text = changed(FULL, drop(*CLI), for_group(code={"env": {"A": "x"}}))
    [warning] = [w for w in v.warn_text(text) if "Code tab doesn't start" in w]
    assert warning.startswith("managed.policies[0]: code reaches ")


HOOK_A, HOOK_B = ({"hooks": [{"type": "prompt", "prompt": p}]} for p in "ab")


@pytest.mark.parametrize("block,base,policy,effective", [
    *[("cli", {"permissions": {key: ["a"]}}, {"permissions": {key: ["b"]}},
       {"permissions": {key: ["a", "b"]}}) for key in ("deny", "ask")],
    # Each entry once.
    ("cli", {"permissions": {"ask": ["a", "a", "b"]}}, {"permissions": {"ask": ["c", "b", "c"]}},
     {"permissions": {"ask": ["a", "b", "c"]}}),
    ("cli", {"hooks": {"Stop": [HOOK_A]}}, {"hooks": {"Stop": [HOOK_B, HOOK_A]}},
     {"hooks": {"Stop": [HOOK_A, HOOK_B]}}),
    ("cli", {"permissions": {"allow": ["a"], "defaultMode": "plan", "deny": ["c"]}},
     {"permissions": {"allow": ["b"], "defaultMode": "default"}},
     {"permissions": {"allow": ["b"], "defaultMode": "default", "deny": ["c"]}}),
    *[("cli", {key: ["a"]}, {key: ["b"]}, {key: ["a", "b"]}) for key in (
        "deniedMcpServers", "disabledMcpjsonServers", "blockedMarketplaces", "deniedModels")],
    ("cli", {"hooks": {"Stop": [HOOK_A], "PreToolUse": [HOOK_A]}},
     {"hooks": {"Stop": [HOOK_B], "PostToolUse": [HOOK_B]}},
     {"hooks": {"Stop": [HOOK_A, HOOK_B], "PreToolUse": [HOOK_A], "PostToolUse": [HOOK_B]}}),
    *[("cli", {key: {"a": "1", "b": "1"}}, {key: {"b": "2"}}, {key: {"a": "1", "b": "2"}})
      for key in ("env", "modelOverrides", "skillOverrides")],
    ("cli", {"sandbox": {"enabled": True}, "allowedMcpServers": [1], "claudeMd": "a",
             "model": "a"},
     {"sandbox": {"failIfUnavailable": True}, "allowedMcpServers": [2], "claudeMd": ""},
     {"sandbox": {"failIfUnavailable": True}, "allowedMcpServers": [2], "claudeMd": "",
      "model": "a"}),
    ("desktop", {"disabledBuiltinTools": ["a"]}, {"disabledBuiltinTools": ["b"]},
     {"disabledBuiltinTools": ["a", "b"]}),
    ("desktop", {"builtinToolPolicy": {"A": "ask", "B": "allow", "C": "ask"}},
     {"builtinToolPolicy": {"A": "allow", "B": "ask", "D": "allow"}},
     {"builtinToolPolicy": {"A": "ask", "B": "ask", "C": "ask", "D": "allow"}}),
    ("desktop", {"banner": {"text": "a", "linkUrl": "a"}, "managedMcpServers": [1], "x": True},
     {"banner": {"text": "b"}, "managedMcpServers": [2]},
     {"banner": {"text": "b"}, "managedMcpServers": [2], "x": True}),
])
def test_a_person_gets_a_policy_merged_onto_the_one_for_everyone(block, base, policy, effective):
    before = copy.deepcopy((base, policy))
    match = {"groups": [STD]}
    assert v._effective({"match": {}, block: base}, {"match": match, block: policy}) == {
        "match": match, block: effective}
    assert v._effective({"match": {}, block: base}, {"match": match}) == {
        "match": match, block: base}
    assert (base, policy) == before


def test_a_warning_reads_the_settings_that_a_person_gets():
    """The base asks before PowerShell and starts subagents only after a question."""
    text = changed(FULL, put(*CLI, "permissions", "ask", ["PowerShell"]),
                   for_group(cli={"permissions": {"ask": ["Bash"]}, "sandbox": {"enabled": True}},
                             desktop={"builtinToolPolicy": {"Task": "allow"}}))
    [warning] = v.warn_text(text)
    assert warning.startswith("managed.policies[0]: cli.sandbox is on")
    assert "every command asks first" in warning


def test_grants_accept_plain_group_names():
    text = changed(FULL, drop("oidc", "allowed_groups"), first_policy(grant(["authors"])))
    assert v.validate_text(text) == []


@pytest.mark.parametrize("value", [
    ["literal-value-here", "${X}"], ["${X}", ["${Y}"]], {"a": "${X}"}, [], {}, None, [None]])
def test_a_literal_secret_inside_a_list_is_refused(value):
    text = changed(FULL, put("session", "jwt_secret", value))
    assert "secrets: session.jwt_secret must be a ${ENV} reference, not a literal" in \
        v.validate_text(text)
    with pytest.raises(ConfigError, match="literal secret at session.jwt_secret"):
        validate_gateway(yaml.safe_load(text))


def test_a_bearer_reference_is_free_only_in_a_headers_map():
    header = {"Authorization": "Bearer ${X}"}
    assert list(_secret_paths({"headers": header})) == []
    assert list(_secret_paths({"env": header})) == ["env.Authorization"]
    assert list(_secret_paths({"headers": {"Authorization": "Bearer literal"}})) == [
        "headers.Authorization"]


@pytest.mark.parametrize("change,advice", [
    (put("upstreams", 0, "headers", {"X-Auth": "x"}), "use a ${ENV_NAME} reference instead"),
    (put("admin", "blocked_message", "sk-ABCD1234EFGH"), "receive this text, so remove it"),
    (http_hook(Authorization="literal"), "A hook header can use a $NAME that the device sets")])
def test_a_refused_secret_says_what_to_do_instead(change, advice):
    text = changed(FULL, change)
    with pytest.raises(ConfigError) as e:
        import_gateway_yaml(text)
    assert str(e.value).endswith(advice)
    if "ENV_NAME" not in advice:                 # a reference would be refused there too
        assert any(f.endswith(advice) for f in v.validate_text(text))
        assert "${" not in str(e.value)


def test_only_a_mapping_makes_a_catalog_name_a_name():
    assert list(_secret_paths({"catalog": {"design-token": {"url": "x"}}})) == []
    assert list(_secret_paths({"catalog": {"design-token": "literal"}})) == ["catalog.(hidden)"]
    assert list(_secret_paths({"catalog": {"monkey": {"api_key": "literal"}}})) == [
        "catalog.(hidden).api_key"]


# (label, text, parts of the secret that must not survive). OPAQUE and PEM are made up.
OPAQUE = "startstart" + "middle" * 3 + "endendend"
ENDS = ["tarts", "ndend"]
SECRET_TEXTS = [
    ("a bearer token", f"header Bearer {OPAQUE} was refused", ENDS),
    ("a bearer token with symbols", f"bearer  {OPAQUE}+/a.{OPAQUE}~==", ENDS),
    ("an API key", f"key sk-ant-api03-{OPAQUE}_{OPAQUE}.{OPAQUE} failed", ENDS),
    ("a signed token", f"id_token=eyJhbGciOi{OPAQUE}.eyJzdWIi{OPAQUE}.{OPAQUE}-_x", ENDS),
    ("a GitHub token", f"ghp_{OPAQUE}_{OPAQUE}", ENDS),
    ("an AWS key id", "id AKIAIOSFODNN7EXAMPLE used", ["IOSFODNN"]),
    ("a password in a URL", "connect postgres://user:pa@ss/w:rd#1@db.example.com/x failed",
     ["pa@", "ss/w", "rd#1"]),
    ("a password without a user", "redis://:hunter2@db.example.com", ["hunter2"]),
    ("a user name with an @", "postgres://user@server:hunter2@db.example.com/x", ["hunter2"]),
    ("a password with a token in it", "postgres://u:hunter2-sk-abcdefgh12@db", ["hunter2", "sk-"]),
    ("a PEM without dashes", f"{PEM.replace('-----', '')} failed", PEM_PARTS),
    ("a PEM with short lines", f"{NARROW} failed", ["MIIEvQI", "Qm9ndX", "WF0ZXJ", "bA+/k="]),
    ("a PEM", f"read {PEM} failed", PEM_PARTS),
    ("two PEMs", f"{PEM} and {PEM}", PEM_PARTS),
    ("a PEM cut off at the end", f"read {PEM[:120]}", PEM_PARTS),
    ("a PEM cut off at the start", f"{PEM[60:]} failed", PEM_PARTS),
    ("a PEM with escaped line ends", "x '" + PEM.replace("\n", "\\n") + "' y", PEM_PARTS),
    ("an escaped PEM cut off", ("x '" + PEM.replace("\n", "\\r\\n"))[:130], PEM_PARTS),
]


@pytest.mark.parametrize("label,text,parts", SECRET_TEXTS, ids=[t[0] for t in SECRET_TEXTS])
def test_redaction_leaves_no_part_of_a_secret(label, text, parts):
    clean = v.redact(text)
    assert "[redacted]" in clean and not [p for p in parts if p in clean], clean


@pytest.mark.parametrize("secret,parts", [
    (f"Bearer {OPAQUE}", ENDS), (f"sk-{OPAQUE}", ENDS), (f"eyJhbGciOi{OPAQUE}.{OPAQUE}", ENDS),
    (f"ghp_{OPAQUE}".replace("-", ""), ENDS), ("AKIAIOSFODNN7EXAMPLE", ["IOSFODNN", "EXAMPLE"]),
    ("postgres://user:hunter2@db.example.com", ["hunter2"]),
    ("redis://:hunter2@db.example.com", ["hunter2"]),
    ("postgres://user@server:hunter2@db.example.com", ["hunter2"]),
    ("postgres://u:hunter2-sk-abcdefgh12@db", ["hunter2"]), (PEM, PEM_PARTS)])
def test_whatever_the_detector_finds_never_survives_redaction(secret, parts):
    found = 0
    for before in ("", "x", "x_", "7", '"', "'", "=", "key=", "Bearer ", "://a:", "[", "\\n"):
        for after in ("", '"', "'", ",x", "@h", "\\n"):
            text = f"{before}{secret}{after}"
            if v._SECRET_VALUE.search(text):
                found += 1
                clean = v.redact(text)
                assert not v._SECRET_VALUE.search(clean), (text, clean)
                assert not [p for p in parts if p in clean], (text, clean)
    assert found > 30


@pytest.mark.parametrize("unit", ["://a:", "://", "a:", "@a:", "a@", "-", "BEGIN ", "BEGIN\n",
                                  "Bearer ", "-----BEGIN ", "sk-", "\\n",
                                  f"-----BEGIN {'PRIVATE'} KEY-----", "-----END ", "PRIVATE KEY"])
def test_a_long_text_is_checked_and_redacted_quickly(unit):
    text = "://" + unit * (1_000_000 // len(unit))
    start = time.monotonic()
    v.redact(text)
    v._SECRET_VALUE.search(text)
    assert time.monotonic() - start < 5          # well under a second here; minutes if quadratic


@pytest.mark.parametrize("words", [
    "SEND PRIVATE KEY home", "END PRIVATE KEY", "END RSA PRIVATE KEY"])
def test_words_inside_a_cut_off_private_key_do_not_end_it(words):
    begin = f"-----BEGIN {'PRIVATE'} KEY-----"
    assert v.redact(f"{begin}\nComment: {words}\nMIIEvQ{OPAQUE}") == "[redacted]"


def test_redaction_keeps_the_text_around_a_secret():
    assert v.redact(f"a sk-{OPAQUE} b {PEM}\nc Bearer {OPAQUE} d") == \
        "a [redacted] b [redacted]\nc [redacted] d"
    plain = "connect http://db.example.com:5432/x refused at 10:42 by ops@example.com"
    assert v.redact(plain) == plain


@pytest.mark.parametrize("text", [
    PEM, PEM[:120], PEM.replace("\n", "\\n"), PEM.replace("\n", "\n  "), PEM.replace("\n", " "),
    PEM.replace("KEY-----\nMII", "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES\n\nMII"),
    PEM.replace("KEY-----\nMII", "KEY BLOCK-----\nVersion: 2.4\nComment: a key\n\nMII"),
    PEM.replace("KEY-----\nMII", "KEY BLOCK-----\nComment: " + "a long note, " * 60 + "\n\nMII"),
    NARROW, PEM.replace("\n", "\n" + " " * 40),
    PEM.replace("\n", "\n> "), PEM.replace("-----", ""), PEM.replace("-----", "---- "),
    PEM.split("\n")[0]])
def test_a_private_key_is_detected_by_its_begin_line(text):
    assert v.validate_text(changed(FULL, put(*CLI, "claudeMd", f"see {text}")))


def test_a_model_variable_may_name_a_built_in_model_when_those_are_on():
    pin = put(*CLI, "env", "ANTHROPIC_DEFAULT_OPUS_MODEL", "claude-opus-9[1m]")
    assert v.validate_text(changed(FULL, pin)) != []
    for builtins in (put("auto_include_builtin_models", True),
                     drop("auto_include_builtin_models")):
        assert v.validate_text(changed(FULL, pin, builtins)) == []


def test_only_model_variables_are_checked_against_the_catalog():
    text = changed(FULL, put(*CLI, "env", "ANTHROPIC_DEFAULT_OPUS_MODEL_NAME", "Not A Row"),
                   put(*CLI, "env", "ANTHROPIC_DEFAULT_OPUS_MODEL_DESCRIPTION", "prose"))
    assert v.validate_text(text) == [] and v.warn_text(text) == []


def test_a_secret_in_an_ordered_mapping_is_found():
    text = FULL + "\nlimits:\n  a: !!omap [b: sk-ABCD1234EFGH]\n"
    assert any(f.startswith("secrets: limits.(hidden)[0][1] ") for f in v.validate_text(text))


@pytest.mark.parametrize("floor", ["2.1.323", "2.1.354", "2.2.0"])
def test_a_default_without_the_suffix_is_quiet_on_a_new_enough_floor(floor):
    text = changed(FULL, one_row_per_model(floor))
    assert v.validate_text(text) == [] and v.warn_text(text) == []


@pytest.mark.parametrize("floor", ["2.1.322", "2.1.99"])     # 2.1.99 catches a string compare
def test_a_default_without_the_suffix_warns_on_an_older_floor(floor):
    text = changed(FULL, one_row_per_model(floor))
    assert v.validate_text(text) == []
    assert sum("has no [1m]" in w for w in v.warn_text(text)) == 3       # opus, sonnet, custom


def test_the_floor_that_counts_is_the_one_that_stops_an_old_client():
    text = changed(FULL, one_row_per_model("2.1.354"), drop(*CLI, "requiredMinimumVersion"))
    assert sum("has no [1m]" in w for w in v.warn_text(text)) == 3


def test_a_default_with_the_suffix_needs_no_twin_row():
    text = changed(FULL, lambda d: d.update(
        models=[m for m in d["models"] if not m["id"].endswith("[1m]")]))
    assert v.validate_text(text) == []


# Wrong types that must come back as a refusal from a rule.
BAD_SHAPES = [
    ("oidc.allowed_groups is not a list", put("oidc", "allowed_groups", 3)),
    ("match.groups is not a list", first_policy(grant(3))),
    ("a grant's desktop is not a mapping", first_policy({"match": {"groups": [STD]},
                                                         "desktop": 3})),
    ("match is a list", first_policy({"match": [], "desktop": {"managedMcpServers": []}})),
    ("a model row is null", add("models", None)),
    ("a model row is a string", add("models", "claude-opus-9")),
    ("oidc is not a mapping", put("oidc", 3)),
    ("managed is not a mapping", put("managed", 3)),
    ("every section is a string", lambda d: [d.__setitem__(k, "x") for k in list(d)]),
    ("upstreams is a mapping", put("upstreams", {})),
    ("upstreams[0] is an int", put("upstreams", [3])),
    ("upstreams[0].provider is a list", put("upstreams", 0, "provider", ["anthropic"])),
    ("upstreams[0].name is a list", put("upstreams", 0, "name", ["x"])),
    ("upstreams[0].auth is a string", put("upstreams", 0, "auth", "x")),
    ("upstreams[0].base_url is a list", put("upstreams", 0, "base_url",
                                            ["https://models.example.com"])),
    ("a model id is a list", put("models", 0, "id", ["x"])),
    ("access_control is a list", put("access_control", [])),
    ("access_control is null", put("access_control", None)),
]


@pytest.mark.parametrize("label,change", BAD_SHAPES, ids=[b[0] for b in BAD_SHAPES])
def test_wrong_types_never_raise(label, change):
    text = changed(FULL, change)
    failures = v.validate_text(text)
    assert failures and not any(f.startswith("internal:") for f in failures), failures
    assert isinstance(v.warn_text(text), list)
    r = subprocess.run([sys.executable, str(SCRIPT), "-"], input=text,
                       capture_output=True, text=True)
    assert r.returncode == 1 and "Traceback" not in r.stderr, r.stderr


# FULL plus the sections it leaves out, cut down so that every path can be tried.
WIDE = several(
    put("access_control", {"allow_cidrs": ["10.0.0.0/8"], "deny_cidrs": ["10.9.0.0/16"]}),
    for_group(cli={"permissions": {"deny": ["x"], "ask": ["x"]}, "env": {"A": "x"},
                   "hooks": {"Stop": []}, "deniedModels": ["x"], "minimumVersion": "2.1.205"},
              desktop={"managedMcpServers": [], "builtinToolPolicy": {"Task": "ask"},
                       "disabledBuiltinTools": ["x"]}),
    add("upstreams", {**BEDROCK, "name": "second"}),
    put(*CLI, "claudeMd", "x"), put(*CLI, "companyAnnouncements", ["x"]),
    put(*CLI, "allowedMcpServers", []), put(*CLI, "strictKnownMarketplaces", []),
    put(*CLI, "extraKnownMarketplaces", {}), put(*CLI, "permissions", "ask", ["x"]),
    put(*CLI, "permissions", "deny", ["x"]), put(*CLI, "deniedModels", ["x"]),
    put(*CLI, "hooks", {"Stop": []}), put(*DESKTOP, "disabledBuiltinTools", ["x"]))


def _paths(node, path=()):
    yield path
    items = node.items() if isinstance(node, dict) else \
        enumerate(node) if isinstance(node, list) else ()
    for k, val in items:
        yield from _paths(val, (*path, k))


WIDE_DOC = yaml.safe_load(changed(FULL, WIDE))
WIDE_PATHS = [p for p in _paths(WIDE_DOC) if p]


def test_no_value_at_any_path_raises_or_reaches_the_backstop():
    for path in WIDE_PATHS:
        for value in (None, True, 3, "x", [], {}, [None], {"x": None}, {3: [3]}):
            d = copy.deepcopy(WIDE_DOC)
            put(*path, value)(d)
            refused, warned = [], []
            v._check(d, "", refused.append, warned.append)       # raises on a missing guard
            assert all(isinstance(m, str) for m in refused + warned)


LEAK = "Hunter2-Hunter2/Hunter2"
WORDS = "CorrectHunterBatteryStaple"             # a pasted key made only of letters


def _leaks():
    for path in WIDE_PATHS:
        node = _walk(WIDE_DOC, path)
        yield path, put(*path, LEAK)
        yield path, put(*path, [LEAK, {LEAK: LEAK}])
        if isinstance(node, dict):
            for key in (LEAK, f"{LEAK}_MODEL", f"{LEAK}_token",
                        WORDS, f"{WORDS}_MODEL", f"{WORDS}_token"):
                yield path, put(*path, key, LEAK)
        elif isinstance(node, list):
            yield path, add(*path, LEAK)
    for key in (LEAK, f"{LEAK}_token", WORDS, f"{WORDS}_token"):
        yield (), put(key, LEAK)


def test_no_message_contains_a_value_or_a_pasted_key():
    seen = 0
    for path, change in _leaks():
        d = copy.deepcopy(WIDE_DOC)
        change(d)
        messages: list[str] = []
        v._check(d, "", messages.append, messages.append)
        try:
            validate_gateway(d)
        except ConfigError as e:
            messages.append(str(e))
        seen += len(messages)
        assert not [m for m in messages if "hunter" in m.lower()], (path, messages)
    assert seen > 500


@pytest.mark.parametrize("line", [
    "client_secret: !<%3Chunter2> y", "client_secret: !<hunter2> y", "client_secret: !hunter2 y",
    "client_secret: !!hunter2 y", "client_secret: *hunter2", "client_secret: 'hunter2' hunter2"])
def test_a_yaml_error_never_shows_the_text(line):
    messages = v.validate_text(f"oidc:\n  {line}\n")
    assert len(messages) == 1 and messages[0].startswith("yaml: line 2, column ")
    assert "hunter2" not in messages[0].lower()


def test_a_bad_binary_value_shows_nothing_of_it():
    for value in ("é", "abc"):                   # not ASCII, bad padding
        message, = v.validate_text(f"oidc:\n  client_secret: !!binary {value}\n")
        assert message == "yaml: line 2, column 18: a !!binary value that cannot be decoded"


def test_a_yaml_error_still_says_what_is_wrong():
    assert v.validate_text("a: !x y")[0].endswith(
        "could not determine a constructor for the tag")
    assert "expected ',' or ']'" in v.validate_text("listen: [unclosed")[0]


@pytest.mark.parametrize("text", ["listen: [unclosed", "- a list", "", "a: &a [*a]", None])
def test_text_that_cannot_be_checked_is_refused_and_has_no_warnings(text):
    assert v.validate_text(text) and v.warn_text(text) == []


def test_a_validator_bug_still_refuses_and_hides_the_value(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("hunter2")
    monkeypatch.setattr(v, "_check", boom)
    failures = v.validate_text(FULL)
    assert len(failures) == 1 and failures[0].startswith("internal: RuntimeError")
    assert "hunter2" not in failures[0]
    assert v.warn_text(FULL) == []


def test_module_imports_nothing_from_app_and_only_stdlib_plus_yaml():
    src = (ROOT / "app" / "control_plane" / "validate_gateway_config.py").read_text()
    imports = set(re.findall(r"^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)", src, re.M))
    assert imports <= {"ipaddress", "pathlib", "re", "sys", "yaml"}, imports


def run_script(arg, text=None):
    return subprocess.run([sys.executable, str(SCRIPT), str(arg)], input=text,
                          capture_output=True, text=True)


def test_the_command_line_prints_refusals_and_exits_1():
    assert SCRIPT.is_symlink()
    bad = run_script("-", changed(FULL, put("oidc", "allowed_groups", [])))
    assert bad.returncode == 1 and bad.stdout == ""
    assert "oidc: allowed_groups must be a non-empty list" in bad.stderr
    missing = run_script("/nonexistent.yaml")
    assert missing.returncode == 1 and "nonexistent" in missing.stderr


def test_the_command_line_prints_warnings_and_still_exits_0():
    quiet = run_script(FULL_FILE)
    assert (quiet.returncode, quiet.stdout, quiet.stderr) == (0, "", "")
    r = run_script("-", MINIMAL)
    assert r.returncode == 0 and r.stdout == ""
    lines = r.stderr.splitlines()
    assert len(lines) == 3 and all(line.startswith("warning: ") for line in lines)


def test_a_non_utf8_file_is_a_read_error_not_a_traceback(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"\xff\xfe\x00not utf-8")
    r = run_script(bad)
    assert r.returncode == 1
    assert r.stderr.startswith("read: ") and "Traceback" not in r.stderr


@pytest.mark.parametrize("settings", v.SETTINGS_KEYS)
def test_bypass_mode_can_not_be_the_starting_mode(settings):
    def start_in(mode):
        def change(d):
            base = d["managed"]["policies"][-1]
            base[settings] = base.pop("cli")
            base[settings]["permissions"]["defaultMode"] = mode
        return changed(FULL, change)
    for mode in v.DEFAULT_MODES:
        assert v.validate_text(start_in(mode)) == []
    for mode in ("bypassPermissions", "manual", ["plan"], None):
        assert [f for f in v.validate_text(start_in(mode))
                if f"{settings}.permissions.defaultMode may only be default, acceptEdits" in f]


def test_desktop_s_starting_mode_is_one_that_desktop_knows():
    where = ("managed", "policies", -1, "desktop", "codeDefaultPermissionMode")
    for mode in ("manual", "acceptEdits", "plan", "auto", "dontAsk"):
        text = changed(FULL, put(*where, mode))
        assert v.validate_text(text) == []
        warned = [w for w in v.warn_text(text) if "desktop.codeDefaultPermissionMode" in w]
        assert len(warned) == (mode in ("acceptEdits", "auto")), mode
    for mode in ("bypassPermissions", "BypassPermissions", "bypassPermissions ", "default", "",
                 ["bypassPermissions"], None):
        assert any("desktop.codeDefaultPermissionMode may only be manual, acceptEdits, plan, auto,"
                   " dontAsk" in f for f in v.validate_text(changed(FULL, put(*where, mode))))


def test_versions_and_header_schemes_take_only_ascii():
    assert v.validate_text(changed(FULL, put(*CLI, "minimumVersion", "٢.١.٣٢٣")))
    text = changed(FULL, put("upstreams", 0, "headers", {"Authorization": "To\u212aen ${X}"}))
    assert any("secrets: upstreams[0].headers" in f for f in v.validate_text(text))


def pinned(model, *changes):
    text = changed(FULL, put(*CLI, "env", "ANTHROPIC_DEFAULT_OPUS_MODEL", model),
                   put("auto_include_builtin_models", True), *changes)
    assert v.validate_text(text) == []
    return [w for w in v.warn_text(text) if "ANTHROPIC_DEFAULT_OPUS_MODEL names a model" in w]


@pytest.mark.parametrize("model", ["claude-opus-5-6", "claude-opus-5-6[1m]", "claude-haiku-9",
                                   "us.anthropic.claude-opus-5-5-v1:0",
                                   "eu.anthropic.claude-sonnet-4-6",
                                   "global.anthropic.claude-sonnet-4-6",
                                   TYPED])
def test_a_pin_that_the_gateway_does_not_know_warns(model):
    [warning] = pinned(model)
    assert "isn't in models" in warning and "Model catalog" in warning
    assert model.removesuffix("[1m]") not in warning
    row = {"id": model.removesuffix("[1m]"), "upstream_model": {"anthropic": "x"}}
    listed = put("models", [*yaml.safe_load(FULL)["models"], row])
    first = put("upstreams", 0, "name", "anthropic")
    fits = changed(FULL, put(*CLI, "env", "ANTHROPIC_DEFAULT_OPUS_MODEL", model), listed, first)
    assert not [w for w in v.warn_text(fits) if "names a model" in w]


@pytest.mark.parametrize("model", [
    "claude-opus-5-5[1m]", "claude-haiku-5-5", "claude-fable-5-2[1m]", "claude-haiku-4-5",
    "claude-haiku-4-5-20251001", "us.anthropic.claude-sonnet-4-6", "claude-opus-4-5@20251101",
    "us.anthropic.claude-opus-4-6-v1", "us.anthropic.claude-haiku-4-5-20251001-v1:0",
    "anthropic.claude-sonnet-4-6",
    # Claude Code turns an alias into a model itself
    "default", "best", "fable", "sonnet", "opus", "haiku", "opusplan", "inherit"])
def test_a_pin_to_a_built_in_model_does_not_warn(model):
    assert pinned(model) == []


def test_the_built_in_models_are_those_of_the_gateway_that_the_image_has():
    """Measure them again when this fails: ask the new gateway for each model. It refuses one
    that it doesn't know with "is not in the operator's model allowlist"."""
    dockerfile = (ROOT / "gateway" / "Dockerfile").read_text()
    assert f"ARG CLAUDE_VERSION={v.BUILTIN_MODELS_OF}\n" in dockerfile


def plugin_warnings(**settings):
    text = changed(FULL, *[put(*CLI, key, value) for key, value in settings.items()])
    assert v.validate_text(text) == []
    return [w for w in v.warn_text(text) if "enabledPlugins" in w]


def test_a_plugin_that_is_turned_on_for_everyone_warns():
    [warning] = plugin_warnings(enabledPlugins={f"{TYPED}@market": True, "off@market": False})
    assert "hooks" in warning and "commit" in warning and TYPED not in warning
    for harmless in ({}, {"off@market": False}, None, ["a@market"]):
        assert plugin_warnings(enabledPlugins=harmless) == []


def sandbox_warnings(sandbox):
    text = changed(FULL, put(*CLI, "sandbox", sandbox))
    assert v.validate_text(text) == []
    return v.warn_text(text)


@pytest.mark.parametrize("sandbox,text", [
    ({"enabled": True, "failIfUnavailable": True},
     "Claude Code doesn't start on Windows outside of WSL 2"),
    ({"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False},
     "Claude Code doesn't start on Windows outside of WSL 2"),
    ({"enabled": True}, "on Windows outside of WSL 2, commands run without the sandbox"),
    ({"enabled": True, "failIfUnavailable": False},
     "on Windows outside of WSL 2, commands run without the sandbox"),
    ({"enabled": True, "allowUnsandboxedCommands": False},
     "on Windows outside of WSL 2, Bash commands run without the sandbox, and most PowerShell"),
    ({"enabled": False, "failIfUnavailable": True}, None),
])
def test_a_sandbox_says_what_it_does_on_windows(sandbox, text):
    found = [w for w in sandbox_warnings(sandbox) if "sandbox" in w]
    assert len(found) == (text is not None) and all(text in w for w in found)


NO_BWRAP = "On Linux and WSL 2 without bubblewrap and socat, commands run without the sandbox too"


@pytest.mark.parametrize("ask,text", [
    (["Bash"], "on Windows outside of WSL 2, commands run without the sandbox. "),
    (["PowerShell(git *)"], "on Windows outside of WSL 2, commands run without the sandbox. "),
    (["PowerShell"], "on Windows outside of WSL 2, Bash from Git for Windows runs without the "
                     "sandbox. PowerShell always asks there. "),
    (["Bash", "PowerShell"], "on Windows outside of WSL 2, there is no sandbox, and every command "
                             "asks first. "),
    (["Bash(*)", "PowerShell(*)"], "there is no sandbox, and every command asks first. "),
])
def test_a_sandbox_says_what_is_left_when_shells_always_ask(ask, text):
    warnings = v.warn_text(changed(FULL, put(*CLI, "sandbox", {"enabled": True}),
                                   put(*CLI, "permissions", "ask", ask)))
    [found] = [w for w in warnings if "sandbox" in w]
    assert text + NO_BWRAP in found


def test_a_sandbox_that_nothing_leaves_says_so_also_when_the_shells_ask():
    sandbox = {"enabled": True, "allowUnsandboxedCommands": False}
    warnings = v.warn_text(changed(FULL, put(*CLI, "sandbox", sandbox),
                                   put(*CLI, "permissions", "ask", ["Bash", "PowerShell"])))
    [found] = [w for w in warnings if "sandbox" in w]
    assert "most PowerShell commands don't run" in found


def test_a_sandbox_that_must_start_names_linux_too():
    [found] = [w for w in sandbox_warnings({"enabled": True, "failIfUnavailable": True})
               if "sandbox" in w]
    assert "or on Linux and WSL 2 without bubblewrap and socat" in found and NO_BWRAP not in found


@pytest.mark.parametrize("sandbox,warned", [
    ({"enabled": True, "autoAllowBashIfSandboxed": True}, True),
    ({"enabled": True, "failIfUnavailable": True, "autoAllowBashIfSandboxed": True}, True),
    ({"enabled": True, "autoAllowBashIfSandboxed": False}, False),
    ({"enabled": True}, False),
    ({"autoAllowBashIfSandboxed": True}, False),
])
def test_sandboxed_commands_that_do_not_ask_warn(sandbox, warned):
    found = [w for w in sandbox_warnings(sandbox) if "autoAllowBashIfSandboxed" in w]
    assert len(found) == warned
    assert all("change files in the session's folder without a question" in w
               and "read any file that no Read rule covers" in w
               and "except in plan mode and auto mode" in w and "asks each person" in w
               and "On Linux and WSL 2, a rule that starts with //**/" in w for w in found)
