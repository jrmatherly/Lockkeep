#!/usr/bin/env python3
"""validate-gateway-config: checks the text of a gateway.yaml.

`validate_text` returns refusals: rules that protect everyone, whatever they chose. `warn_text`
returns warnings: choices that are allowed, but are less strict than the starter defaults or worth
a second look.

It parses the text fresh and imports nothing from `app`, so it is independent of the code that
rendered the text and also runs on its own: argv[1] is a path or `-`, messages go to stderr, and
the exit code is 1 only for a refusal.

A message names the key and the rule, never the value: it reaches a URL and the access logs, and a
secret may have been pasted under the wrong key.
"""
import ipaddress
import pathlib
import re
import sys

import yaml

REQUIRED_SECTIONS = ("listen", "oidc", "session", "store", "upstreams")
SECTION_TYPES = {
    **dict.fromkeys(("listen", "oidc", "session", "store", "rate_limits", "enforcement",
                     "telemetry", "admin", "managed", "access_control", "limits", "timeouts",
                     "pricing"), dict),
    "upstreams": list, "models": list, "auto_include_builtin_models": bool, "login_notice": str,
}
TYPE_NAMES = {dict: "a mapping", list: "a list", bool: "true or false", str: "a string"}
# Each provider, with the keys that the gateway won't start without.
PROVIDERS = {
    "anthropic": ("auth",),
    "bedrock": ("region",),
    "mantle": ("region", "models"),
    "anthropicAws": ("region", "workspace_id"),
    "anthropicGoogleCloud": ("project_id", "workspace_id"),
    "vertex": ("region", "project_id"),
    "foundry": ("resource", "auth"),
}
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]")
CLIENT_AUTH_METHODS = ("client_secret_basic", "client_secret_post", "private_key_jwt")
SETTINGS_KEYS = ("code", "cli", "settings")      # three names for the Claude Code settings
# How the gateway puts a policy on the one for everyone: lists that add up, and mappings that merge
# by key. `hooks` and `builtinToolPolicy` have rules of their own, and any other key is replaced.
ADDED_LISTS = frozenset({"deny", "ask", "deniedMcpServers", "disabledMcpjsonServers",
                         "blockedMarketplaces", "deniedModels", "disabledBuiltinTools"})
MERGED_MAPS = frozenset({"permissions", "env", "modelOverrides", "skillOverrides"})
DESKTOP_REFUSED = {"inferenceModels", "otlpEndpoint", "otlpProtocol", "otlpResourceAttributes"}
TOOL_POLICIES = ("allow", "ask", "ask-session")
# Not bypassPermissions: every device would start without permission checks.
DEFAULT_MODES = ("default", "acceptEdits", "plan", "auto", "dontAsk")
DESKTOP_MODES = ("manual", *DEFAULT_MODES[1:])
# Each can lock every user out of Claude Code.
FORBIDDEN_KEYS = frozenset({"forceLoginMethod", "forceLoginOrgUUID", "forceLoginGatewayUrl",
                            "policyHelper"})
# Claude Code settings that run a program on the device. Not sshHostCommands: a device ignores that
# key when a server sends it.
PROGRAM_SETTINGS = (
    "hooks", "statusLine", "fileSuggestion", "awsAuthRefresh", "awsCredentialExport",
    "gcpAuthRefresh", "customHeadersHelper", "otelHeadersHelper", "proxyAuthHelper",
    "processWrapper", "sandbox.bwrapPath", "sandbox.socatPath", "sandbox.ripgrep",
    "env.CLAUDE_CODE_PROCESS_WRAPPER", "env.CLAUDE_CODE_SHELL", "env.CLAUDE_CODE_SHELL_PREFIX",
    "env.CLAUDE_CODE_GIT_BASH_PATH", "env.CLAUDE_ENV_FILE")
MARKETPLACE_KEYS = ("extraKnownMarketplaces", "additionalMarketplaces")     # two names for one key
# Prompts, tokens and telemetry go to these, so never in the clear.
ADDRESSES = ("ANTHROPIC_BASE_URL", "OTEL_EXPORTER_OTLP_ENDPOINT")
OTLP_PROTOCOL = "OTEL_EXPORTER_OTLP_PROTOCOL"
# Every matching device gets an MCP entry as it is written. A stdio entry, a helper or a command
# runs on the device, and the value of a header is a credential.
MCP_REFUSED_TRANSPORTS = ("stdio",)
MCP_REFUSED_KEYS = frozenset({"headers", "headersHelper", "envHelper", "command"})
AUTO_MODE_MODEL = "claude-sonnet-5"
# The models that this version of the gateway serves without a row in `models`, each one measured.
BUILTIN_MODELS_OF = "2.1.358"
BUILTIN_MODELS = frozenset("""
    claude-opus-4 claude-opus-4-1 claude-opus-4-5 claude-opus-4-6 claude-opus-4-7 claude-opus-4-8
    claude-opus-5 claude-opus-5-5 claude-sonnet-4 claude-sonnet-4-5 claude-sonnet-4-6
    claude-sonnet-5 claude-sonnet-5-5 claude-haiku-4-5 claude-haiku-5-5 claude-fable-5
    claude-fable-5-1 claude-fable-5-2 claude-3-7-sonnet claude-3-5-haiku claude-3-5-sonnet
""".split())
MODEL_ALIASES = ("default", "best", "fable", "sonnet", "opus", "haiku", "opusplan", "inherit")
HAIKU = "claude-haiku-4-5"                       # a 200K model
SUFFIX = "[1m]"
# Before this Claude Code, an ID that it doesn't recognize gets a 200K window without the suffix.
# The Opus and Fable IDs that it knows have had 1M since 2.1.287, but a pin can name any ID.
BARE_DEFAULT_FLOOR = (2, 1, 323)

SHA40 = re.compile(r"[0-9a-f]{40}")
# What the gateway cuts from both ends of a name: the white space of JavaScript, not of Python.
WHITE_SPACE = ("\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
               "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")
# The gateway trims the value and drops one leading @.
EMAIL_DOMAIN = re.compile(r"\s*@?[^@\s,]+\s*")
SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
CIDR = re.compile(r"[0-9A-Fa-f:.]+(/[0-9]{1,3})?")
_REF = r"\$\{[A-Za-z_][A-Za-z0-9_]*\}"
ENV_REF = re.compile(_REF)
# A key that the console saved, as the gateway sees it, and the only settings that may read one.
SECRET_FILE = r"[a-z0-9_]{1,40}\.[0-9a-f]{8}"
FILE_REF = re.compile(rf"\$\{{file:/secrets/{SECRET_FILE}\}}")
FILE_KEYS = re.compile(r"oidc\.client_secret|upstreams\[[0-9]+\]\.auth\."
                       r"(api_key|aws_access_key_id|aws_secret_access_key)")
# A certificate is public, so it may come from any file that somebody mounted.
CERTIFICATES = ("oidc.ca_cert_pem", "oidc.client_assertion.certificate_pem")
MOUNTED_REF = re.compile(r"\$\{file:/[^}]+\}")
# The supervisor's own token, which it keeps from the gateway.
SUPERVISOR_REF = "${CONTROL_PLANE_TOKEN}"
OWN_SECRETS = ("session.jwt_secret", "store.postgres_url", "store.password")
# The names that the setup writes there. They stay set on the gateway when a document uses others.
OWN_REFS = frozenset({"${GATEWAY_JWT_SECRET}", "${GATEWAY_POSTGRES_URL}"})
# Matched as text, not with urllib: it reads `http://example.com\@localhost` as localhost, and the
# gateway's URL parser reads it as example.com. No `@`, because a sign-in name can be a secret.
# A malformed punycode name (xn--a) passes here, and the canary catches it.
URL = re.compile(rf"(?P<scheme>https?)://(?P<host>([A-Za-z0-9_.-]|{_REF})+|\[[0-9A-Fa-f:.]+\])"
                 rf"(:(?P<port>[0-9]{{1,5}}|{_REF}))?([/?#][^\s\\]*)?")
URL_RULE = ("must be an https:// URL without a user name (http:// is allowed only for localhost "
            "and 127.0.0.1)")
# A fixed list, because a word before the reference could be a pasted secret. A variable can hold
# any other scheme together with its value.
_SCHEME = r"((?ai:bearer|basic|token|apikey)\s+)?"
AUTH_REF = re.compile(rf"{_SCHEME}{_REF}")
# A hook reads these from the device. Upper case only, so that a `$` password can't pass as one.
AUTH_VARIABLE = re.compile(rf"{_SCHEME}(\$[A-Z_][A-Z0-9_]*|{_REF})")
# Anchored at the END, so `token_ttl`, `secret_ref` and `api_key_header` stay free.
_SECRET_KEY = re.compile(
    r"(api[_-]?key|client[_-]?secret|password|passwd|secret|token|credential"
    r"|jwt_secret|postgres_url|private[_-]?key[_-]?pem|key)$",
    re.I,
)
_PEM_BEGIN = r"-{0,5} ?BEGIN\s[A-Z0-9\s]{0,40}PRIVATE\s{1,9}KEY"
_PEM_END = r"-{0,5} ?END\s[A-Z0-9\s]{0,40}PRIVATE\s{1,9}KEY( BLOCK)?( ?-{1,5})?"
# Finds a secret, and may match only a part of it: use redact() to remove one. No prose keywords:
# "ask IT for a token" in a banner is not a leak.
_SECRET_VALUE = re.compile(
    "|".join(
        [
            r"Bearer\s+\S",
            r"\bsk-[A-Za-z0-9_-]{8,}",
            r"\beyJ[A-Za-z0-9_-]{10,}",
            r"\bgh[pousr]_[A-Za-z0-9]{20,}",
            r"AKIA[0-9A-Z]{12,}",
            r"://[^/\s:]*:[^/\s@]+@",           # the user name may hold an `@`
            _PEM_BEGIN,
        ]
    )
)


def _cut_password(word: re.Match) -> str:
    """A word with a password in a URL, without all from `://` to the last `@`: a password may hold
    `/` and `@`. A function, because one pattern for this takes quadratic time."""
    text = word[0]
    end = text.rfind("@")
    start = re.search(r"://[^/:]*:", text[:end]) if end > 0 else None
    return f"{text[:start.start()]}[redacted]{text[end + 1:]}" if start else text


# In this order: a password may hold a token. Each takes too much rather than too little.
_REDACT = [(re.compile(pattern), new) for pattern, new in (
    # An END without a dash can be words in the key's own comment.
    (rf"{_PEM_BEGIN}(?s:.*?)((?=-){_PEM_END}|\Z)", "[redacted]"),
    (rf"\A(?s:.*){_PEM_END}", "[redacted]"),         # the text starts inside a key
    (r"\S+", _cut_password),
    (r"(?i:bearer\s+)+\S+", "[redacted]"),
    (r"(\b(sk-|eyJ|gh[pousr]_)[A-Za-z0-9_-]|AKIA)[A-Za-z0-9_-]{7}\S*", "[redacted]"),
    (_SECRET_VALUE.pattern, "[redacted]"),           # keeps the promise if the two lists drift
)]


def redact(text: str) -> str:
    """The text without the secrets that _SECRET_VALUE finds, each one removed whole."""
    for pattern, new in _REDACT:
        text = pattern.sub(new, text)
    return text


# A header whose value is a credential. Broad on purpose: a wrong refusal costs a ${REF}, but a
# miss stores a secret. Free are the word `author` and exactly X-Auth-Mode.
SECRET_HEADER = re.compile(
    r"\A(?!x-auth-mode\Z)(?s:.*)"
    r"(auth(?!or([^a-z]|\Z))|token|secret|cookie|password|credential|key)", re.I)
# The keys of these mappings are names that a person chose.
NAMED_MAPS = ("catalog", "managedMcpServers", "extraKnownMarketplaces", "enabledPlugins")
# What the gateway sends to users, browsers or devices. It fills in references there too.
SENT_TO_USERS = (
    "managed", "models", "pricing", "login_notice", "listen.public_url", "admin.blocked_message",
    "telemetry.resource_attributes", "oidc.client_id", "oidc.scopes", "oidc.extra_auth_params",
    "oidc.form_action_origins")
# The key names that a message may show. Any other name in the file could be a pasted secret.
KNOWN_KEYS = frozenset(SECTION_TYPES) | frozenset(PROVIDERS) | frozenset(NAMED_MAPS) | {
    key for keys in PROVIDERS.values() for key in keys} | frozenset("""
    load_test_mode host port public_url trusted_proxies tls cert key
    issuer client_id client_secret allowed_groups allowed_email_domains groups_claim email_claim
    userinfo_fallback scopes extra_auth_params form_action_origins discovery_url ca_cert_pem
    token_endpoint_auth_method client_assertion private_key_pem certificate_pem google_groups
    jwt_secret ttl_hours postgres_url username password fail_closed_on_error
    name provider base_url headers api_key oauth_token aws_access_key_id aws_secret_access_key
    aws_session_token id label upstream_model model multiplier overrides
    forward_to resource_attributes url metrics logs traces
    write_keys read_keys admin_groups group_limit_mode blocked_message
    allow_cidrs deny_cidrs policies match groups email_domain code cli settings desktop
    claudeMd env permissions allow ask deny hooks command args apiKeyHelper companyAnnouncements
    minimumVersion requiredMinimumVersion parentSettingsBehavior allowManagedMcpServersOnly
    disableBypassPermissionsMode allowedMcpServers deniedMcpServers strictKnownMarketplaces
    allowedPluginMarketplaces builtinToolPolicy coworkEgressAllowedHosts banner text linkUrl ref
    deploymentDisplayName deploymentDisplaySubtitle oauth clientId clientSecret description
    ANTHROPIC_MODEL ANTHROPIC_SMALL_FAST_MODEL ANTHROPIC_CUSTOM_MODEL_OPTION
    ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL
    ANTHROPIC_DEFAULT_FABLE_MODEL CLAUDE_CODE_SUBAGENT_MODEL ANTHROPIC_API_KEY
    ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN OTEL_EXPORTER_OTLP_HEADERS
    Authorization authorization X-Api-Key x-api-key api-key grants claude
    """.split())


def shown(key) -> str:
    return key if isinstance(key, str) and key in KNOWN_KEYS else "(hidden)"


def _is_secret_ref(key, value) -> bool:
    if key == "jwt_secret" and isinstance(value, list):      # rotation: the first one signs
        return bool(value) and all(_is_secret_ref(None, x) for x in value)
    return isinstance(value, str) and bool(ENV_REF.fullmatch(value))


def _reads_key_file(path: str, value) -> bool:
    return bool(isinstance(value, str) and FILE_REF.fullmatch(value) and FILE_KEYS.fullmatch(path))


def secret_paths(node, path: str = "", parent=None):
    """Where a literal secret sits: under a secret-named key or header, anything but a whole
    ${REF}, or a FILE_REF at one of FILE_KEYS; under any other key, a string shaped like a
    credential."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{shown(key)}" if path else shown(key)
            secret = _SECRET_KEY.search(str(key))
            if parent == "headers":
                shape = AUTH_VARIABLE if path.startswith("managed.") else AUTH_REF
                if isinstance(value, str) and shape.fullmatch(value):
                    continue
                secret = secret or SECRET_HEADER.search(str(key))
            elif _is_secret_ref(key, value) or _reads_key_file(here, value):
                continue
            elif parent in NAMED_MAPS and isinstance(value, (dict, bool)):
                secret = None
            if secret:
                yield here
            else:
                yield from secret_paths(value, here, key)
    elif isinstance(node, (list, tuple, set)):   # a tuple is !!omap
        for i, value in enumerate(node):
            yield from secret_paths(value, f"{path}[{i}]")
    elif isinstance(node, str) and _SECRET_VALUE.search(node):
        yield path


def secret_advice(path: str) -> str:
    """What to do about a literal secret at `path`. Text that users receive can't hold a ${REF}."""
    if not path.startswith(SENT_TO_USERS):
        return "use a ${ENV_NAME} reference instead"
    advice = "users or devices receive this text, so remove it"
    if ".headers." in path:
        advice += ". A hook header can use a $NAME that the device sets"
    return advice


def _refs(node, path: str):
    """The path and the text of each string or key that holds `${`. The gateway reads `${NAME}`
    and `${file:/path}`."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = f"{path}.{shown(key)}"
            if "${" in str(key):
                yield here, str(key)
            yield from _refs(value, here)
    elif isinstance(node, (list, tuple, set)):
        for i, value in enumerate(node):
            yield from _refs(value, f"{path}[{i}]")
    elif isinstance(node, str) and "${" in node:
        yield path, node


def yaml_problem(e: Exception, text: str) -> str:
    """Where and why yaml.safe_load(text) failed, without the source line that str(e) quotes: the
    message reaches a URL and the logs, and the bad line may hold a secret."""
    if isinstance(e, yaml.reader.ReaderError):
        return f"line {text.count(chr(10), 0, e.position) + 1}: unacceptable character"
    mark = getattr(e, "problem_mark", None)
    if mark is None:     # a bad !!int, !!bool or date (these errors quote it), or deep nesting
        return "a value that cannot be read"
    # Some messages end with a name from the file (alias, tag). Keep only one-character quotes
    # and PyYAML's own token names, such as '<block end>'. A tag can look like one of those.
    problem = e.problem or "syntax error"
    tag = "could not determine a constructor for the tag"
    if problem.startswith(tag):
        problem = tag
    elif "base64" in problem:                    # quotes a character of the value
        problem = "a !!binary value that cannot be decoded"
    else:
        problem = re.sub(r""" (['"])(?!<|.\1).*\1$""", "", problem, flags=re.S)
    return f"line {mark.line + 1}, column {mark.column + 1}: {problem}"


def check_problem(e: Exception) -> str:
    """What to say when a check raised on a file. The exception's own text can quote a value."""
    if isinstance(e, RecursionError):
        return "top level: the file is nested too deeply, or a part of it contains itself"
    return (f"internal: {type(e).__name__} while checking this file. It is refused rather than "
            "passed; please report this validator bug")


def _run(text: str) -> tuple[list[str], list[str]]:
    refusals: list[str] = []
    warnings: list[str] = []
    try:
        d = yaml.safe_load(text)
    except Exception as e:                       # noqa: BLE001 -- not only YAMLError
        return [f"yaml: {yaml_problem(e, text)}"], []
    if not isinstance(d, dict):
        return ["top level: gateway.yaml must be a mapping"], []
    try:
        _check(d, text, refusals.append, warnings.append)
    except Exception as e:                       # noqa: BLE001 -- refuse, never pass
        refusals.append(check_problem(e))
    return refusals, warnings


def validate_text(text: str) -> list[str]:
    """Every refusal; empty means valid. It never raises: a crash would reach the admin as a bare
    500, so an unexpected type comes back as a refusal."""
    return _run(text)[0]


def warn_text(text: str) -> list[str]:
    """Every warning. Empty for text that doesn't parse, and it never raises."""
    return _run(text)[1]


def _check(d: dict, text: str, refuse, warn) -> None:
    literals = list(secret_paths(d))
    for path in literals:
        if path.startswith(SENT_TO_USERS):
            refuse(f"secrets: {path} holds a literal secret; {secret_advice(path)}")
        else:
            refuse(f"secrets: {path} must be a ${{ENV}} reference, not a literal")
    for sent in SENT_TO_USERS:
        section, _, key = sent.partition(".")
        node = d.get(section)
        if key:
            node = node.get(key) if isinstance(node, dict) else None
        for path, _ in _refs(node, sent):
            refuse(f"secrets: {path} must not contain ${{...}}. Users or devices receive this "
                   "text, and the gateway would put the value in it")
    own = OWN_REFS.union(*(ENV_REF.findall(ref) for section in ("session", "store")
                           for path, ref in _refs(d.get(section), section)
                           if path.startswith(OWN_SECRETS)))
    for section, node in d.items():
        for path, ref in _refs(node, shown(section)):
            if not path.startswith(SENT_TO_USERS):
                if SUPERVISOR_REF in ref:
                    refuse(f"secrets: {path} holds {SUPERVISOR_REF}. That token belongs to the "
                           "supervisor, and the gateway doesn't get it. Give this setting a "
                           "variable of its own")
                elif (not path.startswith(OWN_SECRETS)
                      and own.intersection(ENV_REF.findall(ref))):
                    refuse(f"secrets: {path} holds one of the gateway's own secrets, from session "
                           "or store. The gateway could send it to another server. Give this "
                           "setting a variable of its own")
            if ("${file:" not in ref or path in literals or path.startswith(SENT_TO_USERS)
                    or _reads_key_file(path, ref)
                    or path in CERTIFICATES and MOUNTED_REF.fullmatch(ref)):
                continue
            refuse(f"secrets: {path} must not contain ${{file:...}}. Only a sign-in secret, a "
                   "provider's key or a certificate can come from a file, as the whole value")
    if "$${" in text:
        refuse("secrets: $${ is a leftover from a template; use the rendered file")
    d = _top_level(d, refuse)
    for section in (_login_notice, _listen, _oidc, _session, _store, _enforcement, _upstreams,
                    _models, _telemetry, _admin, _managed, _access_control):
        section(d, refuse, warn)


def _top_level(d: dict, refuse) -> dict:
    """The sections that have the right type, so later checks can rely on it."""
    if missing := [k for k in REQUIRED_SECTIONS if k not in d]:
        refuse(f"top level: missing section(s) {', '.join(missing)}")
    if unknown := [shown(k) for k in d if k not in SECTION_TYPES]:
        refuse(f"top level: unknown key(s) {', '.join(unknown)}. Allowed: "
               f"{', '.join(SECTION_TYPES)}")
    good = {}
    for key, kind in SECTION_TYPES.items():
        if key in d and isinstance(d[key], kind):
            good[key] = d[key]
        elif key in d:
            refuse(f"top level: {key} must be {TYPE_NAMES[kind]}")
    return good


def _is_url(value, local: bool = True) -> bool:
    """An https URL, or with `local` also http to this machine, that the gateway can parse."""
    url = URL.fullmatch(value) if isinstance(value, str) else None
    if not url:
        return False
    host, port = url["host"], url["port"] or ""
    if url["scheme"] == "http" and not (local and host in ("localhost", "127.0.0.1")):
        return False
    if port.isdigit() and int(port) > 65535:
        return False
    if not all(host.removesuffix(".").split(".")):           # an empty label
        return False
    try:
        if host.startswith("["):
            ipaddress.IPv6Address(host[1:-1])
        elif re.fullmatch(r"[0-9]+|0[xX][0-9A-Fa-f]*", host.rstrip(".").rpartition(".")[2]):
            ipaddress.IPv4Address(host)          # a last part that is a number means an address
    except ValueError:
        return False
    return True


def plain_url(value, local: bool = True) -> bool:
    """A URL without a ${REF}: only the gateway fills those in, and a device must not get the
    value."""
    return _is_url(value, local) and "${" not in value


def _is_text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_text_list(value) -> bool:
    return isinstance(value, list) and bool(value) and all(_is_text(x) for x in value)


def _is_text_map(value) -> bool:
    return isinstance(value, dict) and all(isinstance(x, str) for x in value.values())


MAPPED = ipaddress.ip_network("::ffff:0:0/96")


def _network(cidr: str):
    """The gateway applies an IPv4 range written as IPv6 (::ffff:10.0.0.0/104) to IPv4 clients."""
    # The pattern refuses what ip_network accepts and the gateway doesn't: ints and netmasks.
    network = ipaddress.ip_network(cidr if CIDR.fullmatch(cidr) else "", strict=False)
    if network.version == 6 and network.subnet_of(MAPPED):
        return ipaddress.ip_network(
            (int(network.network_address) & 0xffffffff, network.prefixlen - 96))
    return network


def _networks(value) -> list | None:
    """The networks in a list of CIDRs or addresses, or None when it isn't one."""
    if not isinstance(value, list):
        return None
    try:
        return [_network(c) for c in value]
    except (TypeError, ValueError):
        return None


def _login_notice(d: dict, refuse, warn) -> None:
    notice = d.get("login_notice", "x")
    # The gateway counts UTF-16 units: an emoji is two.
    if not 1 <= len(notice.strip().encode("utf-16-le", "surrogatepass")) // 2 <= 500:
        refuse("login_notice: must be a text of 1 to 500 characters")


def _listen(d: dict, refuse, warn) -> None:
    if "listen" not in d:
        return
    listen = d["listen"]
    if "trusted_proxies" in listen and _networks(listen["trusted_proxies"]) is None:
        refuse("listen: trusted_proxies must be a list of CIDRs or IP addresses")
    if "public_url" in listen:
        if not _is_url(listen["public_url"]):
            refuse(f"listen: public_url {URL_RULE}")
    elif listen.get("host") not in LOOPBACK_HOSTS:
        refuse("listen: public_url is required unless listen.host is a loopback address")


def _oidc(d: dict, refuse, warn) -> None:
    if "oidc" not in d:
        return
    oidc = d["oidc"]
    if not _is_url(oidc.get("issuer")):
        refuse(f"oidc: issuer {URL_RULE}")
    if not _is_text(oidc.get("client_id")):
        refuse("oidc: client_id must be a non-empty string")
    if "discovery_url" in oidc:
        if not _is_url(oidc["discovery_url"]):
            refuse(f"oidc: discovery_url {URL_RULE}")
        else:
            path = re.split("[?#]", oidc["discovery_url"])[0]
            if "/.well-known/" not in path or re.search(r"/(\.|%2e){2}(/|$)", path, re.I):
                refuse("oidc: discovery_url must have /.well-known/ in its path, and no `..`")
    method = oidc.get("token_endpoint_auth_method", "client_secret_basic")
    if method not in CLIENT_AUTH_METHODS:
        refuse(f"oidc: token_endpoint_auth_method must be one of {', '.join(CLIENT_AUTH_METHODS)}")
    elif method == "private_key_jwt":
        if "client_secret" in oidc:
            refuse("oidc: client_secret must be removed with private_key_jwt")
        assertion = oidc.get("client_assertion")
        if not (_is_text_map(assertion) and all(map(_is_text, assertion.values()))
                and set(assertion) == {"private_key_pem", "certificate_pem"}):
            refuse("oidc: client_assertion needs private_key_pem and certificate_pem, and nothing "
                   "else")
    else:
        if not _is_text(oidc.get("client_secret")):
            refuse("oidc: client_secret is required, as one ${ENV} reference")
        if "client_assertion" in oidc:
            refuse("oidc: client_assertion is only for token_endpoint_auth_method private_key_jwt")
    if not isinstance(oidc.get("groups_claim", ""), str):
        refuse("oidc: groups_claim must be a string")
    if not isinstance(oidc.get("userinfo_fallback", False), bool):
        refuse("oidc: userinfo_fallback must be true or false")
    limits = [k for k in ("allowed_groups", "allowed_email_domains") if k in oidc]
    for key in limits:
        if not _is_text_list(oidc[key]):
            refuse(f"oidc: {key} must be a non-empty list of non-empty strings")
    if not limits:
        warn("oidc: neither allowed_groups nor allowed_email_domains is set, so anyone your "
             "sign-in provider accepts can sign in")


def _session(d: dict, refuse, warn) -> None:
    if "session" not in d:
        return
    if not d["session"].get("jwt_secret"):
        refuse("session: jwt_secret is required, as a ${ENV} reference or a list of them")
    ttl = d["session"].get("ttl_hours")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 1:
        refuse("session: ttl_hours must be a whole number of hours, 1 or more")
    elif ttl > 8:
        warn("session: ttl_hours is above 8, so a removed user keeps access for longer")


def _store(d: dict, refuse, warn) -> None:
    if "store" in d and not _is_text(d["store"].get("postgres_url")):
        refuse("store: postgres_url is required, as one ${ENV} reference")


def _enforcement(d: dict, refuse, warn) -> None:
    fail_closed = d.get("enforcement", {}).get("fail_closed_on_error", False)
    if not isinstance(fail_closed, bool):
        refuse("enforcement: fail_closed_on_error must be true or false")
    elif not fail_closed:
        warn("enforcement: fail_closed_on_error is not true, so requests pass without a spend "
             "check while the check is failing")


def _upstream_name(upstream: dict):
    return upstream.get("name", upstream.get("provider"))


def _upstreams(d: dict, refuse, warn) -> None:
    if "upstreams" not in d:
        return
    if not d["upstreams"]:
        refuse("upstreams: at least one upstream is required")
    names = []
    for i, upstream in enumerate(d["upstreams"]):
        here = f"upstreams[{i}]:"
        if not isinstance(upstream, dict):
            refuse(f"{here} must be a mapping")
            continue
        provider = upstream.get("provider")
        if not isinstance(provider, str) or provider not in PROVIDERS:
            refuse(f"{here} provider must be one of {', '.join(PROVIDERS)}")
        else:
            for key in PROVIDERS[provider]:
                if not upstream.get(key):
                    refuse(f"{here} {provider} needs {key}")
        if "name" in upstream and not _is_text(upstream["name"]):
            refuse(f"{here} name must be a non-empty string")
        elif _upstream_name(upstream) in names:
            refuse(f"{here} another upstream already has this name (the default is the provider); "
                   "set a different name")
        names.append(_upstream_name(upstream))
        if "auth" in upstream and not isinstance(upstream["auth"], dict):
            refuse(f"{here} auth must be a mapping")
        if "base_url" in upstream and not _is_url(upstream["base_url"]):
            refuse(f"{here} base_url {URL_RULE}")
        if not _is_text_map(upstream.get("headers", {})):
            refuse(f"{here} headers must map names to strings")
    allowed = sign_in_names(_get(d, "oidc", "allowed_groups"))
    lists = {i: set(groups) for i, upstream in enumerate(d["upstreams"])
             if _is_text_list(groups := _get(upstream, "groups"))}
    listed = set().union(*lists.values())
    if not allowed or any("${" in name for name in allowed):
        return
    for i, groups in lists.items():
        if any(name not in allowed and "${" not in name for name in groups):
            warn(f"upstreams[{i}]: groups has a group that is not in oidc.allowed_groups. "
                 "Somebody who is in no allowed group can't sign in, but this list lets them "
                 "reach a model until the gateway refreshes a sign-in that they still have")
    if (len(lists) == len(d["upstreams"]) and set(allowed) - listed
            and not any("${" in name for name in listed)):
        warn("upstreams: every upstream has a groups list, and oidc.allowed_groups has a group "
             "that none of them names. Somebody who is only in that group can sign in, but each "
             "request to a model gets an error (400). Add the group to a list. If the console "
             "wrote the lists and you copied them from a version's page or an export, you can "
             "remove them instead, but not from a version whose managed block you imported: "
             "there, they keep out people whose group you took away")


def _models(d: dict, refuse, warn) -> None:
    models = d.get("models", [])
    builtin = d.get("auto_include_builtin_models", True)
    if models and builtin:
        warn("models: auto_include_builtin_models is not false, so the gateway also serves its "
             "built-in models beside your list")
    upstreams = [_upstream_name(u) for u in d.get("upstreams", []) if isinstance(u, dict)]
    rows: dict[str, dict] = {}
    for i, row in enumerate(models):
        here = f"models[{i}]:"
        if not isinstance(row, dict):
            refuse(f"{here} must be a mapping")
            continue
        if not isinstance(row.get("label", ""), str):
            refuse(f"{here} label must be a string")
        upstream_model = row.get("upstream_model")
        if not isinstance(upstream_model, dict) or not upstream_model:
            refuse(f"{here} upstream_model must map an upstream's name to its model id")
        else:
            if any(name not in upstreams for name in upstream_model):
                refuse(f"{here} upstream_model has a key that is not the name of an upstream")
            if any(not _is_text(m) or SUFFIX in m for m in upstream_model.values()):
                refuse(f"{here} each upstream_model value must be a model id without {SUFFIX}")
        if not _is_text(row.get("id")):
            refuse(f"{here} id must be a non-empty string")
        elif row["id"] in rows:
            refuse(f"{here} another row already has this id")
        else:
            rows[row["id"]] = row
    if not builtin and AUTO_MODE_MODEL not in rows:
        warn(f"models: {AUTO_MODE_MODEL} is missing. Until 2027-02-16, Claude Desktop's Auto "
             "mode can fall back to a built-in safety check that uses it by default")
    for i, row in enumerate(models):
        if not isinstance(row, dict) or not _is_text(row.get("id")) or SUFFIX not in row["id"]:
            continue
        here = f"models[{i}]:"
        bare = row["id"].removesuffix(SUFFIX)
        if SUFFIX in bare or bare == row["id"]:
            refuse(f"{here} {SUFFIX} may only end an id")
        elif bare == HAIKU:
            refuse(f"{here} {HAIKU}{SUFFIX} must not exist, because that model has a 200K window")
        elif bare not in rows:
            refuse(f"{here} a {SUFFIX} row needs a row with the same id without {SUFFIX}")
        else:
            for key in ("label", "upstream_model"):
                if row.get(key) != rows[bare].get(key):
                    refuse(f"{here} a {SUFFIX} row must have the same {key} as the row without "
                           f"{SUFFIX}")


def _telemetry(d: dict, refuse, warn) -> None:
    forward_to = d.get("telemetry", {}).get("forward_to", [])
    if not isinstance(forward_to, list) or not all(isinstance(t, dict) for t in forward_to):
        refuse("telemetry: forward_to must be a list of mappings")
        return
    for i, target in enumerate(forward_to):
        here = f"telemetry: forward_to[{i}]"
        if not _is_url(target.get("url"), local=False):
            refuse(f"{here}.url must be an https:// URL without a user name")
        for key in ("metrics", "logs", "traces"):
            if not isinstance(target.get(key, True), bool):
                refuse(f"{here}.{key} must be true or false")
        if not _is_text_map(target.get("headers", {})):
            refuse(f"{here}.headers must map names to strings")
    if not forward_to:
        return
    accepts = "so check that your collector accepts what Claude Code and Desktop send"
    everyone = _get(_base_settings(d)[1], "env", OTLP_PROTOCOL)
    if everyone != "http/json":
        warn(f"telemetry: {OTLP_PROTOCOL} is not http/json in the last policy's env, {accepts}")
    policies = d.get("managed", {}).get("policies")
    for i, policy in enumerate(policies[:-1] if isinstance(policies, list) else ()):
        own = _get(_settings(policy)[1], "env", OTLP_PROTOCOL)
        if own not in (None, "http/json", everyone):
            warn(f"telemetry: {OTLP_PROTOCOL} is not http/json in the env of "
                 f"managed.policies[{i}], {accepts}")


def _admin(d: dict, refuse, warn) -> None:
    admin = d.get("admin", {})
    groups = admin.get("admin_groups")
    if not _is_text_list(groups):
        refuse("admin: admin_groups must be a non-empty list of non-empty strings")
    elif ignored := sum("${" in group for group in groups):
        warn(f"admin: {ignored} of {len(groups)} admin_groups hold a ${{NAME}} reference. The "
             "console ignores such a group, because only the gateway knows its value. If there is "
             "no other group, nobody can use the console")
    if admin.get("group_limit_mode", "min") not in ("min", "max"):
        refuse("admin: group_limit_mode must be min or max")
    if not isinstance(admin.get("blocked_message", ""), str):
        refuse("admin: blocked_message must be a string")
    keys = admin.get("write_keys", [])
    if not (isinstance(keys, list) and all(
            isinstance(k, dict) and _is_text(k.get("id")) and "key" in k for k in keys)):
        refuse("admin: write_keys must be a list of mappings with an id and a key")
    elif len({k["id"] for k in keys}) != len(keys):
        refuse("admin: write_keys must not repeat an id")


NO_DESKTOP = ("managed: the policy for everyone has no desktop block, so the gateway rejects "
              "Claude Desktop at /user/bootstrap, except for groups whose own policy has one")


def _settings(policy) -> tuple[str, dict]:
    """The Claude Code settings of a policy, and the key they are under."""
    for key in SETTINGS_KEYS if isinstance(policy, dict) else ():
        if isinstance(policy.get(key), dict):
            return key, policy[key]
    return "cli", {}


def _base_settings(d: dict) -> tuple[str, dict]:
    policies = d.get("managed", {}).get("policies")
    return _settings(policies[-1] if isinstance(policies, list) and policies else None)


def serves_desktop(d: dict) -> bool:
    """Whether the policy for everyone lets Claude Desktop in."""
    policies = d.get("managed", {}).get("policies")
    return bool(policies) and isinstance(policies[-1].get("desktop"), dict)


def reaches_code_tab(d: dict) -> bool:
    """Whether the gateway offers everyone's Claude Code settings to Claude Desktop's Code tab."""
    name, settings = _base_settings(d)
    return name == "code" and bool(settings) and serves_desktop(d)


def _joined(below: list, above: list) -> list:
    """Both lists, with each entry once. An entry may be a mapping, so a set can't do it."""
    joined = []
    for entry in below + above:
        if entry not in joined:
            joined.append(entry)
    return joined


def _merged(base: dict, own: dict) -> dict:
    merged = {**base, **own}
    for key in base.keys() & own.keys():
        below, above = base[key], own[key]
        if isinstance(below, list) and isinstance(above, list) and key in ADDED_LISTS:
            merged[key] = _joined(below, above)
        elif isinstance(below, dict) and isinstance(above, dict):
            if key in MERGED_MAPS:
                merged[key] = _merged(below, above)
            elif key == "hooks":
                merged[key] = {**below, **above, **{
                    event: _joined(below[event], above[event])
                    for event in below.keys() & above.keys()
                    if isinstance(below[event], list) and isinstance(above[event], list)}}
            elif key == "builtinToolPolicy":
                # A wrong value stays, so that the check can refuse it.
                merged[key] = {**below, **above, **{
                    tool: value for tool, value in below.items()
                    if value != "allow" and above.get(tool, "allow") in TOOL_POLICIES}}
    return merged


def _effective(base: dict, policy: dict) -> dict:
    """The policy that a matching person gets: `policy` on top of `base`, the one for everyone."""
    return {**base, **policy, **{
        block: _merged(base[block], policy[block]) for block in (*SETTINGS_KEYS, "desktop")
        if isinstance(base.get(block), dict) and isinstance(policy.get(block), dict)}}


def sign_in_names(allowed_groups) -> list[str]:
    """The groups of oidc.allowed_groups as their members have them. The gateway trims this list at
    the sign-in, but not match.groups."""
    return [name.strip(WHITE_SPACE) for name in allowed_groups
            if isinstance(name, str)] if isinstance(allowed_groups, list) else []


def _names_everybody(d: dict, matches: list) -> list[int]:
    """The places of the policies that together take everybody who can sign in, or none. Only
    somebody who can't sign in any more gets the last policy alone, until the refresh."""
    oidc = d.get("oidc", {})
    groups, domains = oidc.get("allowed_groups"), oidc.get("allowed_email_domains")
    by_domain = {}
    for i, match in enumerate(matches):
        if not isinstance(match, dict) or len(match) != 1:
            continue
        if (_is_text_list(groups) and _is_text_list(match.get("groups"))
                and set(sign_in_names(groups)) <= set(match["groups"])):
            return [i]
        if _is_text(match.get("email_domain")):
            by_domain.setdefault(_domain(match["email_domain"]), i)
    wanted = {_domain(name) for name in domains} if _is_text_list(domains) else set()
    return sorted(by_domain[name] for name in wanted) if wanted <= set(by_domain) else []


def _domain(name: str) -> str:
    return name.strip(WHITE_SPACE).removeprefix("@").lower()


def _managed(d: dict, refuse, warn) -> None:
    if "managed" not in d:
        warn(NO_DESKTOP)
        return
    policies = d["managed"].get("policies")
    if not (isinstance(policies, list) and policies
            and all(isinstance(p, dict) for p in policies)):
        refuse("managed.policies: must be a non-empty list of mappings")
        return
    if policies[-1].get("match") != {}:
        refuse("managed.policies: the last policy must be the one for everyone, with `match: {}`")
    if d["managed"].get("policy_mode") == "layered":
        warn("managed: policy_mode is layered, so a person gets every policy that matches, not "
             "only the first. The checks here put each policy only on the one for everyone, so "
             "they can miss what several policies do together")
    if sum(any(key in policy for policy in policies) for key in SETTINGS_KEYS) > 1:
        refuse("managed.policies: use only one of code, cli and settings, the same in every "
               "policy")
    sign_in_groups = d.get("oidc", {}).get("allowed_groups")
    for i, policy in enumerate(policies[:-1]):
        here = f"managed.policies[{i}]:"
        if not set(policy) <= {"match", "desktop", *SETTINGS_KEYS}:
            refuse(f"{here} a policy for a group or a domain may only hold match, desktop and one "
                   "of code, cli and settings")
        match = policy.get("match")
        match = match if isinstance(match, dict) else {}
        groups = match.get("groups")
        if unknown := [shown(k) for k in match if k not in ("groups", "email_domain")]:
            tell = warn if "groups" in match else refuse
            tell(f"{here} match has unknown key(s) {', '.join(unknown)}. Allowed: groups, "
                 "email_domain. The policy could reach other people than you expect")
        # Beside groups, a wrong domain only stops the gateway, which the canary shows.
        if "email_domain" in match and "groups" not in match:
            domain = match["email_domain"]
            if not (isinstance(domain, str) and EMAIL_DOMAIN.fullmatch(domain)):
                refuse(f"{here} match.email_domain must be one domain, such as example.com")
        elif groups in (None, []):
            # The gateway uses the first policy that matches, and only warns about this.
            refuse(f"{here} only the last policy may match everyone; this one has no "
                   "match.groups or match.email_domain and would hide the policies after it")
        elif not _is_text_list(groups):
            refuse(f"{here} match.groups must be a list of non-empty strings")
        elif (_is_text_list(sign_in_groups)
              and not set(groups) <= {*sign_in_groups, *sign_in_names(sign_in_groups)}):
            refuse(f"{here} match.groups has a group that is not in oidc.allowed_groups, so its "
                   "members can't sign in")
    for i, policy in enumerate(policies):
        _desktop_mcp(policy.get("desktop"), f"managed.policies[{i}]:", refuse)
    last = len(policies) - 1
    base = policies[last]
    name, settings = _settings(base)
    sandboxed = _get(settings, "sandbox", "enabled") is True
    everybody = _names_everybody(d, [policy.get("match") for policy in policies[:last]])
    said = []
    for i in dict.fromkeys((last, *everybody, *range(last))):
        here = f"managed.policies[{i}]:"
        policy = base if i == last else _effective(base, policies[i])
        found = []
        sends = [lambda message, *about, send=send: found.append((send, message, about))
                 for send in (refuse, warn)]
        _claude_code(d, policy, here, *sends)
        _desktop(policy, here, *sends)
        for send, message, about in found:
            if i == last and everybody and send is warn:
                continue                         # said for the policies that name everybody
            rule = (message.removeprefix(here), about)
            if rule in said:                     # a group inherits the value
                continue
            if i in (last, *everybody) or not about:
                said.append(rule)
            send(message)
        if sandboxed and _get(_settings(policy)[1], "sandbox", "enabled") is not True:
            warn(f"{here} {name}.sandbox doesn't have `enabled: true`, so the sandbox is off for "
                 "the people of this policy, and on for everyone else. This block replaces the "
                 "whole sandbox block of the policy for everyone. To keep the sandbox on, write "
                 "the block whole, with `enabled: true` and every other setting")


def _desktop_mcp(desktop, here: str, refuse) -> None:
    if not isinstance(desktop, dict) or "managedMcpServers" not in desktop:
        return
    here = f"{here} desktop.managedMcpServers"
    servers = desktop["managedMcpServers"]
    if not isinstance(servers, list) or not all(isinstance(s, dict) for s in servers):
        refuse(f"{here} must be a list of mappings")
        return
    for i, server in enumerate(servers):
        if server.get("transport") in MCP_REFUSED_TRANSPORTS:
            refuse(f"{here}[{i}] must not use the stdio transport, which runs a command on every "
                   "device")
        for key in sorted(MCP_REFUSED_KEYS & set(server)):
            refuse(f"{here}[{i}] must not set {key}, which puts a credential or a command on "
                   "every device; use oauth")


def _is_set(value) -> bool:
    """Whether a setting holds anything. Empty lists in a mapping of hooks set nothing."""
    if isinstance(value, dict):
        return any(map(_is_set, value.values()))
    if isinstance(value, (list, tuple, set)):
        return any(map(_is_set, value))
    return _is_text(value) if isinstance(value, str) else bool(value)


def _get(node, *path):
    for key in path:
        node = node.get(key) if isinstance(node, dict) else None
    return node


def _program_settings(settings: dict) -> dict:
    """The settings that run a program on the device. A key is never a name that was typed."""
    found = {name: value for name in PROGRAM_SETTINGS
             if _is_set(value := _get(settings, *name.split(".")))}
    for key in MARKETPLACE_KEYS:
        markets = settings.get(key)
        entries = []
        for market in markets.values() if isinstance(markets, dict) else ():
            source = _get(market, "source")
            plugins = _get(source, "plugins")
            entries += [source, *(plugins if isinstance(plugins, list) else ())]
        if helpers := [e for e in entries if _is_set(_get(e, "headersHelper"))]:
            found[f"headersHelper in {key}"] = helpers
        if commands := [e for e in entries if _get(e, "source", "source") == "command"]:
            found[f"command source in {key}"] = commands
    return found


def _claude_code(d: dict, policy: dict, here: str, refuse, warn) -> None:
    """Here and in _desktop, `refuse` and `warn` also take the value that a message is about, when
    the text doesn't show it. Without one, the message is said once for all policies."""
    for key in SETTINGS_KEYS:
        if key not in policy:
            continue
        if not isinstance(policy[key], dict):
            refuse(f"{here} {key} must be a mapping", policy[key])
            continue
        if "apiKeyHelper" in policy[key]:
            refuse(f"{here} {key} must not set apiKeyHelper. Claude Code can refuse to start with "
                   "it where the gateway sign-in is required, and elsewhere it can use the "
                   "helper's key when nobody is signed in to the gateway",
                   policy[key]["apiKeyHelper"])
        for forbidden in sorted(FORBIDDEN_KEYS & set(policy[key])):
            refuse(f"{here} {key} must not set {forbidden}, which can lock every user out of "
                   "Claude Code", policy[key][forbidden])
    name, settings = _settings(policy)
    here = f"{here} {name}"

    if reaches_code_tab({"managed": {"policies": [policy]}}):
        warn(f"{here} reaches Claude Desktop's Code tab only on a device whose own settings name "
             "this gateway. On any other device, Claude Desktop's Code tab doesn't start, or "
             "starts without these settings. WebSearch turns off in Claude Desktop. Give the "
             "devices their files first (Site page)")

    if programs := _program_settings(settings):
        warn(f"{here} holds settings that can run programs on people's computers: "
             f"{', '.join(programs)}. Claude Code asks each person first in an interactive "
             "session. Sessions that can't ask, such as `claude -p`, the VS Code chat panel and "
             "Claude Desktop's Code tab, usually apply them without asking", programs)

    plugins = settings.get("enabledPlugins")
    plugins = {k: on for k, on in plugins.items() if on} if isinstance(plugins, dict) else {}
    if plugins:
        warn(f"{here}.enabledPlugins turns on plugins for everyone who gets this policy. A "
             "plugin can bring hooks and MCP servers, which run programs on people's computers, "
             "also with allowManagedHooksOnly. Check that the marketplace pins each plugin to a "
             "commit", plugins)

    sandbox = settings.get("sandbox")
    if isinstance(sandbox, dict) and sandbox.get("enabled") is True:
        ask = _get(settings, "permissions", "ask")
        asks = [str(rule).removesuffix("(*)") for rule in ask] if isinstance(ask, list) else []
        windows = "on Windows outside of WSL 2"
        linux = "on Linux and WSL 2 without bubblewrap and socat"
        if sandbox.get("failIfUnavailable") is True:
            effect = f"Claude Code doesn't start {windows}, or {linux}"
        else:
            if sandbox.get("allowUnsandboxedCommands") is False:
                effect = ("Bash commands run without the sandbox, and most PowerShell commands "
                          "don't run")
            elif "PowerShell" not in asks:
                effect = "commands run without the sandbox"
            elif "Bash" not in asks:
                effect = ("Bash from Git for Windows runs without the sandbox. PowerShell always "
                          "asks there")
            else:
                effect = "there is no sandbox, and every command asks first"
            effect = (f"{windows}, {effect}. O{linux[1:]}, commands run without the "
                      "sandbox too")
        warn(f"{here}.sandbox is on, and {effect}", True)
        if sandbox.get("autoAllowBashIfSandboxed") is True:
            warn(f"{here}.sandbox.autoAllowBashIfSandboxed is on, so Claude can change files in "
                 "the session's folder without a question, and read any file that no Read rule "
                 "covers, except in plan mode and auto mode. Claude Code 2.1.353 and later asks "
                 "each person in a terminal to approve the setting, and exits if they refuse. On "
                 "Linux and WSL 2, a rule that starts with //**/ covers nothing for these "
                 "commands", True)

    floors = [settings.get(k) for k in ("minimumVersion", "requiredMinimumVersion")]
    for key, floor in zip(("minimumVersion", "requiredMinimumVersion"), floors):
        if key in settings and not (isinstance(floor, str) and SEMVER.fullmatch(floor)):
            refuse(f"{here}.{key} must be a version such as 2.1.323", floor)
    if floors[0] != floors[1]:
        warn(f"{here}.minimumVersion and {name}.requiredMinimumVersion differ", floors)

    permissions = settings.get("permissions", {})
    if not isinstance(permissions, dict):
        refuse(f"{here}.permissions must be a mapping", permissions)
        permissions = {}
    for section, prefix, key, starter, others in (
            (permissions, "permissions.", "disableBypassPermissionsMode", "disable", ()),
            (settings, "", "allowManagedMcpServersOnly", True, (False,)),
            (settings, "", "parentSettingsBehavior", "merge", ("first-wins",))):
        value, choices = section.get(key), (starter, *others)
        # The type check keeps 1 from passing as true.
        if key in section and not (type(value) is type(starter) and value in choices):
            refuse(f"{here}.{prefix}{key} may only be {' or '.join(map(_yaml, choices))}", value)
        elif value != starter:
            warn(f"{here}.{prefix}{key} is not {_yaml(starter)}, which is the stricter choice",
                 value)
    if permissions.get("defaultMode", "default") not in DEFAULT_MODES:
        refuse(f"{here}.permissions.defaultMode may only be {', '.join(DEFAULT_MODES)}",
               permissions["defaultMode"])
    if not isinstance(settings.get("claudeMd", ""), str):
        refuse(f"{here}.claudeMd must be a string", settings["claudeMd"])

    env = settings.get("env", {})
    if not isinstance(env, dict):
        refuse(f"{here}.env must be a mapping", env)
        return
    for key in ADDRESSES:
        if key in env and not plain_url(env[key]):
            refuse(f"{here}.env.{key} {URL_RULE}", env[key])
    required = floors[1]
    old_clients = not (isinstance(required, str) and SEMVER.fullmatch(required)
                       and tuple(map(int, required.split("."))) >= BARE_DEFAULT_FLOOR)
    served = [str(m.get("id")) for m in d.get("models", []) if isinstance(m, dict)]
    served = [i for i in served if not i.endswith(SUFFIX)]
    for key, value in env.items():
        if not (str(key).endswith("_MODEL") or key == "ANTHROPIC_CUSTOM_MODEL_OPTION"):
            continue                     # *_NAME and *_DESCRIPTION are prose
        value = str(value)
        if key == "ANTHROPIC_DEFAULT_HAIKU_MODEL":
            if value.endswith(SUFFIX):
                refuse(f"{here}.env.{key} must not end with {SUFFIX}", value)
        elif old_clients and not value.endswith(SUFFIX):
            warn(f"{here}.env.{shown(key)} has no {SUFFIX}, and Claude Code before "
                 f"{'.'.join(map(str, BARE_DEFAULT_FLOOR))} can then use a 200K window. Add the "
                 "suffix or raise requiredMinimumVersion", key, value)
        if value.removesuffix(SUFFIX) in served:
            continue
        if d.get("auto_include_builtin_models") is False:
            refuse(f"{here}.env.{shown(key)} names a model that is not in models", key,
                   value)
        elif not _is_built_in(value.removesuffix(SUFFIX)):
            warn(f"{here}.env.{shown(key)} names a model that isn't in models, and gateway "
                 f"{BUILTIN_MODELS_OF} doesn't have it built in, so requests for it fail. Add it "
                 "on Model catalog", key, value)


def _is_built_in(model: str) -> bool:
    """The gateway also takes the spellings of Bedrock in the US and of Google Cloud, measured
    too. Claude Code replaces an alias by itself."""
    name = re.sub(r"^(us\.)?anthropic\.", "", model)
    name = re.sub(r"([-@]\d{8}(-v\d+(:\d+)?)?|-v\d+)$", "", name)
    return name in BUILTIN_MODELS or model in MODEL_ALIASES


def _yaml(value) -> str:
    return str(value).lower() if isinstance(value, bool) else value


def _desktop(policy: dict, here: str, refuse, warn) -> None:
    if "desktop" not in policy:
        warn(NO_DESKTOP)
        return
    desktop = policy["desktop"]
    if not isinstance(desktop, dict):
        refuse(f"{here} desktop must be a mapping", desktop)
        return
    for key in sorted(DESKTOP_REFUSED & set(desktop)):
        refuse(f"{here} desktop.{key} stops the gateway from starting; the gateway sets it itself",
               desktop[key])
    mode = desktop.get("codeDefaultPermissionMode", "manual")
    if mode not in DESKTOP_MODES:
        refuse(f"{here} desktop.codeDefaultPermissionMode may only be {', '.join(DESKTOP_MODES)}",
               mode)
    elif mode in ("acceptEdits", "auto"):
        warn(f"{here} desktop.codeDefaultPermissionMode is {mode}, so new sessions in the Code "
             "tab change files without asking", mode)
    tools = desktop.get("builtinToolPolicy", {})
    wrong = tools
    if isinstance(tools, dict):
        wrong = {tool: p for tool, p in tools.items() if p not in TOOL_POLICIES}
    if wrong or not isinstance(tools, dict):
        refuse(f"{here} desktop.builtinToolPolicy must map tool names to allow or ask", wrong)
    elif tools.get("Task") != "ask":
        warn(f"{here} desktop.builtinToolPolicy.Task is not ask, so Claude can start subagents "
             "without asking", tools.get("Task"))
    marketplaces = desktop.get("allowedPluginMarketplaces", [])
    if not isinstance(marketplaces, list) or not all(isinstance(m, dict) for m in marketplaces):
        refuse(f"{here} desktop.allowedPluginMarketplaces must be a list of mappings",
               marketplaces)
        return
    for i, marketplace in enumerate(marketplaces):
        ref = marketplace.get("ref", "")
        if not isinstance(ref, str):
            refuse(f"{here} desktop.allowedPluginMarketplaces[{i}].ref must be a string",
                   marketplace)
        elif not SHA40.fullmatch(ref):
            warn(f"{here} desktop.allowedPluginMarketplaces[{i}] is not pinned to a commit (a "
                 "40-character ref), so its plugins can change without a review", marketplace)


def _access_control(d: dict, refuse, warn) -> None:
    """The gateway's health checks are exempt from allow_cidrs, not from deny_cidrs. Neither list
    shows a canary which people or consoles it locks out."""
    access = d.get("access_control", {})
    if unknown := [shown(k) for k in access if k not in ("allow_cidrs", "deny_cidrs")]:
        refuse(f"access_control: unknown key(s) {', '.join(unknown)}. Allowed: allow_cidrs, "
               "deny_cidrs")
    allow, deny = (_networks(access.get(k, [])) for k in ("allow_cidrs", "deny_cidrs"))
    if "allow_cidrs" in access and not allow:
        refuse("access_control: allow_cidrs must be a non-empty list of CIDRs or IP addresses (an "
               "empty one lets every address in)")
    if deny is None:
        refuse("access_control: deny_cidrs must be a list of CIDRs or IP addresses")
    proxies = _networks(d.get("listen", {}).get("trusted_proxies", [])) or []
    if allow and not proxies:
        warn("access_control: allow_cidrs is set but listen.trusted_proxies is not, so nothing "
             "here shows that this console can still reach the gateway")
    # Joined, so that two halves cover what is in both.
    joined = [n for version in (4, 6) for n in ipaddress.collapse_addresses(
        a for a in allow or [] if a.version == version)]
    if allow and not all(any(p.version == a.version and p.subnet_of(a) for a in joined)
                         for p in proxies):
        refuse("access_control: allow_cidrs must cover every listen.trusted_proxies entry, or "
               "this console can no longer reach the gateway")
    if deny and any(p.overlaps(n) for n in deny for p in proxies):
        refuse("access_control: deny_cidrs must not overlap listen.trusted_proxies, or this "
               "console can no longer reach the gateway")
    elif deny:
        warn("access_control: deny_cidrs is set. The try can't show who it locks out, so "
             "check the ranges yourself")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: validate-gateway-config.py <gateway.yaml | ->", file=sys.stderr)
        return 1
    try:
        text = (sys.stdin.read() if argv[1] == "-"
                else pathlib.Path(argv[1]).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:   # UnicodeDecodeError is a ValueError, not OSError
        print(f"read: {e}", file=sys.stderr)
        return 1
    refusals, warnings = _run(text)
    for line in (*refusals, *(f"warning: {w}" for w in warnings)):
        print(line, file=sys.stderr)
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
