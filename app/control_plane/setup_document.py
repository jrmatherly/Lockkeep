"""The answers of the setup, and the config document that they become. A first setup makes a whole
document. A setup that was opened again repairs one: `base` is then the document of the active
version, and the answers replace only its sign-in and its admin groups.

Pure functions. The answers are JSON types, because a database column keeps them, and a stored
answer may come from an older form. So everything here reads a stored answer through the same
checks as a new form. A message names the field and the rule, never the value.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime

from app.control_plane.catalog import add_model
from app.control_plane.model import ConfigError, document_site, validate_document
from app.control_plane.secret_files import SecretFile
from app.control_plane.site import ORGANIZATION_KEYS, set_organization, validate_site
from app.control_plane.starter import starter_sections
from app.control_plane.tiers import TIERS, apply_tier
from app.control_plane.validate_gateway_config import (
    SECRET_FILE, URL, URL_RULE, _SECRET_VALUE, _networks, plain_url)

STEPS = ("organization", "sign_in", "people", "providers", "extras", "secrets")
REPAIR_STEPS = ("sign_in", "people")
PROVIDER_ACTIONS = ("add", "remove", "up", "add_model", "remove_model")


class StepError(ValueError):
    """An answer that can't be used."""


_GROUP_SCOPES = ["openid", "profile", "email", "offline_access", "groups"]
# The table in docs/console.md. `oidc` holds the fixed settings. `asks` holds the questions beside
# the issuer and the client ID, and whether each needs an answer. `issuer` is there when there is
# only one.
SIGN_IN_PRESETS: dict[str, dict] = {
    "entra": {"oidc": {}, "asks": {}},
    "okta_org": {"oidc": {"scopes": _GROUP_SCOPES, "userinfo_fallback": True,
                          "scope_on_refresh": True}, "asks": {}},
    "okta_custom": {"oidc": {"scope_on_refresh": True}, "asks": {}},
    "google": {"oidc": {"scopes": ["openid", "profile", "email"],
                        "extra_auth_params": {"access_type": "offline", "prompt": "consent"}},
               "asks": {"admin_email": True}, "issuer": "https://accounts.google.com"},
    "keycloak": {"oidc": {}, "asks": {"groups_claim": True}},
    "pocket_id": {"oidc": {"scopes": _GROUP_SCOPES}, "asks": {}},
    "other": {"oidc": {}, "asks": {"scopes": False, "groups_claim": False,
                                   "userinfo_fallback": False}},
}
# What the address of a service looks like. A document doesn't say which one somebody chose, so a
# repair tells it from this and from the fixed settings. Any other is `other`, with every question.
_ISSUERS = {
    "entra": r"https://login\.microsoftonline\.com/.+",
    "okta_org": r"https://[^/]+/?",
    "okta_custom": r"https://[^/]+/oauth2/.+",
    "google": r"https://accounts\.google\.com",
    "keycloak": r"https?://[^/]+/(.+/)?realms/[^/]+/?",
}
# `auth` holds the choices of a credential. A text is the end of a secret's name, and any other
# value is written as it is.
PROVIDER_FIELDS: dict[str, dict] = {
    "anthropic": {"asks": {"base_url": False}, "auth": {"api_key": {"api_key": "key"}}},
    "bedrock": {"asks": {"region": True}, "auth": {
        "identity": {},
        "access_key": {"aws_access_key_id": "key_id", "aws_secret_access_key": "secret_key"}}},
    "vertex": {"asks": {"region": True, "project_id": True}, "auth": {
        "identity": {}, "service_account": {"service_account_json": "key"}}},
    "foundry": {"asks": {"resource": True}, "auth": {
        "identity": {"use_azure_ad": True}, "api_key": {"api_key": "key"}}},
}
_ORGANIZATION_ASKS = {**{key: key != "support_contact" for key in ORGANIZATION_KEYS},
                      "gateway_url": True, "trusted_proxies": False}


# Each reader takes the trimmed text of one field, and raises a StepError with the rule.

def _line(text: str) -> str:
    if not text.isprintable():
        raise StepError("must be one line of printable characters")
    if "${" in text or _SECRET_VALUE.search(text):
        raise StepError("must not hold a credential or a ${NAME} reference")
    return text


def _matches(pattern: str, rule: str):
    def read(text: str) -> str:
        if not re.fullmatch(pattern, _line(text)):
            raise StepError(rule)
        return text
    return read


def _url(text: str) -> str:
    if not plain_url(_line(text)):
        raise StepError(URL_RULE)
    return text


def _origin(text: str) -> str:
    url = _url(text).rstrip("/")
    if re.search(r"://.*[/?#]", url):
        raise StepError("must be an address without a path")
    return url


def _collector(text: str) -> str:
    if not plain_url(_line(text), local=False):
        raise StepError("must be an https:// URL without a user name")
    return text


def _lines(text: str) -> list[str]:
    lines = [_line(line.strip()) for line in text.splitlines() if line.strip()]
    return list(dict.fromkeys(lines))


def _proxies(text: str) -> list[str]:
    proxies = _lines(text)
    if _networks(proxies) is None:
        raise StepError("must be CIDRs or IP addresses, one per line")
    return proxies


def _scopes(text: str) -> list[str]:
    scopes = list(dict.fromkeys(_line(s) for s in re.split(r"[\s,]+", text) if s))
    if "openid" not in scopes:
        raise StepError("must have openid, and a space between two scopes")
    return scopes


def _checkbox(text: str) -> bool:
    if text not in ("on", "true"):
        raise StepError("must be on or left out")
    return True


def _provider_name(text: str) -> str:
    _matches("[a-z0-9_]{1,20}", "must be 1 to 20 characters of a-z, 0-9 and _")(text)
    # `provider_x_secret_key` would be the key of `x_secret` and also belong to `x`.
    if text.endswith("_secret"):
        raise StepError("must not end in _secret")
    return text


_READERS = {
    **dict.fromkeys((*ORGANIZATION_KEYS, "preset", "client_id", "groups_claim", "provider", "auth",
                     "id", "label"), _line),
    "gateway_url": _origin,
    "trusted_proxies": _proxies,
    "issuer": _url,
    "admin_email": _matches(r"[^@\s]+@[^@\s]+", "must be an email address"),
    "scopes": _scopes,
    "userinfo_fallback": _checkbox,
    "leave_out": _checkbox,
    "admin_groups": _lines,
    "allowed_groups": _lines,
    "name": _provider_name,
    "base_url": _url,
    "region": _matches("[a-z0-9-]{1,40}",
                       "must be lowercase letters, digits and hyphens, at most 40"),
    "project_id": _matches("[a-z0-9.:-]{1,100}",
                           "must be lowercase letters, digits, hyphens, dots and colons, at most "
                           "100"),
    "resource": _matches("[A-Za-z0-9-]{2,64}", "must be 2 to 64 letters, digits or hyphens"),
    "telemetry_url": _collector,
    "desktop": _checkbox,
    "tier": _matches("|".join(TIERS), f"must be one of {', '.join(TIERS)}"),
}


def _fields(form: dict[str, str], asks: dict[str, bool]) -> dict:
    """The answers to the questions in `asks`, without the blank ones. A page sends every field,
    blank ones too. A browser leaves out only a checkbox, and radio buttons without a choice."""
    for field, text in form.items():
        if field not in asks and field not in _READERS:
            raise StepError("the form has a field that this step doesn't take")
        if field not in asks and text.strip():
            raise StepError(f"{field} isn't a setting of this choice, so leave it blank")
    values = {}
    for field, required in asks.items():
        # Any other field is `model_` and a name that somebody typed.
        shown = field if field in _READERS else "a provider's model ID"
        read = _READERS.get(field, _line)
        if field not in form and read is not _checkbox:
            raise StepError(f"the form has no {shown}, so nothing was saved. Reload the page and "
                            "try again")
        if text := form.get(field, "").strip():
            try:
                values[field] = read(text)
            except StepError as e:
                raise StepError(f"{shown} {e}") from None
        elif required:
            raise StepError(f"{shown} is required")
    return values


def _choice(field: str, value, choices) -> str:
    if value not in choices:
        raise StepError(f"{field} must be one of {', '.join(choices)}")
    return value


def _organization(form: dict[str, str]) -> dict:
    values = _fields(form, _ORGANIZATION_ASKS)
    try:
        validate_site(document_site(_with_site({}, values)))
    except ConfigError as e:
        raise StepError(str(e).replace("site.organization.", "")) from None
    return values


def _with_site(document: dict, organization: dict) -> dict:
    return set_organization(document, {k: v for k, v in organization.items()
                                       if k in ORGANIZATION_KEYS})


def _sign_in(form: dict[str, str]) -> dict:
    preset = SIGN_IN_PRESETS[_choice("preset", form.get("preset", "").strip(), SIGN_IN_PRESETS)]
    issuer = preset.get("issuer")
    if issuer and not form.get("issuer", "").strip():
        form = {**form, "issuer": issuer}
    values = _fields(form, {"preset": True, "issuer": True, "client_id": True, **preset["asks"],
                            "leave_out": False})
    if issuer and values["issuer"] != issuer:
        raise StepError(f"issuer must be {issuer} for this provider")
    return values


def _provider(form: dict[str, str]) -> dict:
    provider = _choice("provider", form.get("provider", "").strip(), PROVIDER_FIELDS)
    spec = PROVIDER_FIELDS[provider]
    values = _fields(form, {"provider": True, "name": False, "auth": True, **spec["asks"]})
    _choice("auth", values["auth"], spec["auth"])
    return {**values, "name": values.get("name", provider)}


def _model(form: dict[str, str], names: list[str]) -> dict:
    """A row of `gateway.models`. Without IDs, the first provider serves it under its own ID."""
    if not names:
        raise StepError("add a provider before a model")
    asks = {f"model_{name}": False for name in names}
    values = _fields(form, {"id": True, "label": True, **asks})
    ids = {name: values[f"model_{name}"] for name in names if f"model_{name}" in values}
    upstreams = {"gateway": {"upstreams": [{"name": name} for name in names]}}
    try:
        return add_model(upstreams, values["id"], values["label"], ids)["gateway"]["models"][0]
    except ConfigError as e:
        raise StepError(str(e)) from None


def _extras(form: dict[str, str], tier_required: bool = True) -> dict:
    return _fields({"tier": "", **form},
                   {"tier": tier_required, "telemetry_url": False, "desktop": False})


# The steps that take one whole form.
_FORMS = {
    "organization": _organization,
    "sign_in": _sign_in,
    "people": lambda form: _fields(form, {"admin_groups": True, "allowed_groups": False}),
    "extras": _extras,
}


def _get(answers, key: str):
    return answers.get(key) if isinstance(answers, dict) else None


def _check_groups(people: dict, answers: dict) -> None:
    if _get(_get(answers, "sign_in"), "preset") != "google":
        return
    for field in ("admin_groups", "allowed_groups"):
        if not all("@" in group for group in people.get(field, [])):
            raise StepError(f"{field} must be email addresses, because Google names a group by "
                            "its email address")


def _stored(step: str, answers: dict) -> dict:
    """The checked answer of a step that takes one whole form."""
    stored = _get(answers, step)
    form = _as_form(stored)
    if step == "extras" and "tier" not in stored:    # from before the setup asked for one
        return _extras(form, tier_required=False)
    values = _FORMS[step](form)
    if step == "people":
        if "allowed_groups" in stored and "allowed_groups" not in values:
            raise StepError("allowed_groups is empty in the stored answer, which would let "
                            "everybody sign in, so fill in its step again")
        _check_groups(values, answers)
    return values


def _as_form(stored) -> dict[str, str]:
    """A stored answer as the form that gives it."""
    if not isinstance(stored, dict):
        raise StepError("it has no answer yet")
    form = dict.fromkeys(_READERS, "")
    for field, value in stored.items():
        if isinstance(value, list) and all(isinstance(x, str) for x in value):
            value = "\n".join(value)
        elif value is None or isinstance(value, bool):
            value = "true" if value else ""
        if not isinstance(value, str):
            raise StepError("a stored answer can't be read, so fill in its step again")
        form[field] = value
    return form


def _rows(answers: dict, key: str) -> list[dict]:
    rows = _get(answers, key)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _stored_providers(answers: dict) -> tuple[list[dict], list[dict]]:
    """The checked rows of the providers and of the models."""
    providers = [_provider(_as_form(row)) for row in _rows(answers, "providers")]
    if not providers:
        raise StepError("add at least one provider")
    names = [row["name"] for row in providers]
    if len(set(names)) < len(names):
        raise StepError("each provider needs its own name")
    models = []
    for row in _rows(answers, "models"):
        ids = row.get("upstream_model")
        if not isinstance(ids, dict) or not ids:
            raise StepError("a model needs the name of a provider")
        fields = {k: v for k, v in row.items() if k != "upstream_model"}
        fields |= {f"model_{name}": ids.get(name) for name in {*names, *ids}}
        models.append(_model(_as_form(fields), names))
    if len({row["id"] for row in models}) < len(models):
        raise StepError("each model needs its own id")
    return providers, models


def _forget_provider(answers: dict, name: str) -> None:
    """Drop the keys and the model IDs of a provider. A model that nobody serves goes too."""
    _drop_secrets(answers, _possible_secrets(name))
    models = _rows(answers, "models")
    for row in models:
        if isinstance(ids := row.get("upstream_model"), dict):
            ids.pop(name, None)
    if "models" in answers:
        answers["models"] = [row for row in models if row.get("upstream_model")]


def _possible_secrets(name: str) -> set[str]:
    """Every secret that a provider with this name can have."""
    return {f"provider_{name}_{end}" for spec in PROVIDER_FIELDS.values()
            for auth in spec["auth"].values() for end in auth.values() if isinstance(end, str)}


def _origin_of(url):
    """What decides which server a URL reaches, or the value itself when it isn't a URL."""
    parts = URL.fullmatch(url) if plain_url(url) else None
    if not parts:
        return url
    port = int(parts["port"] or {"https": 443, "http": 80}[parts["scheme"]])
    return parts["scheme"], parts["host"].lower(), port


def _server(row: dict) -> tuple:
    """What decides who gets the keys of a provider."""
    resource = row.get("resource")
    return (row.get("provider"), _origin_of(row.get("base_url")),
            resource.lower() if isinstance(resource, str) else resource)


def _drop_secrets(answers: dict, names: set[str]) -> None:
    if isinstance(secrets := answers.get("secrets"), dict):
        answers["secrets"] = {k: v for k, v in secrets.items() if k not in names}


def _change_providers(form: dict[str, str], answers: dict) -> None:
    form = dict(form)
    action = _choice("action", form.pop("action", ""), PROVIDER_ACTIONS)
    rows, models = _rows(answers, "providers"), _rows(answers, "models")
    if action == "add_model":
        names = [r["name"] for r in rows if isinstance(r.get("name"), str)]
        _put(models, "id", _model(form, names))
        answers["models"] = models
    elif action == "remove_model":
        model_id = _fields(form, {"id": True})["id"]
        answers["models"] = [row for row in models if row.get("id") != model_id]
    elif action == "add":
        row = _provider(form)
        name = row["name"]
        old = _put(rows, "name", row)
        if old and old.get("provider") != row["provider"]:   # an ID is only for its own kind
            _forget_provider(answers, name)
        same = old and _server(old) == _server(row)
        keep = set(_provider_secrets(row).values()) if same else set()
        _drop_secrets(answers, _possible_secrets(name) - keep)
        answers["providers"] = rows
    else:
        name = _fields(form, {"name": True})["name"]
        at = next((i for i, row in enumerate(rows) if row.get("name") == name), None)
        if at is None:
            raise StepError("no provider has this name")
        row = rows.pop(at)
        if action == "up":
            rows.insert(max(at - 1, 0), row)
        else:
            _forget_provider(answers, name)
        answers["providers"] = rows


def _put(rows: list[dict], key: str, row: dict) -> dict | None:
    """Replace the row with the same key in place, or append. Returns the old one."""
    for i, old in enumerate(rows):
        if old.get(key) == row[key]:
            rows[i] = row
            return old
    rows.append(row)
    return None


def check_step(step: str, form: dict[str, str], answers: dict) -> dict:
    """New answers with this step's form, or a StepError. `providers` changes one row at a time, by
    `form["action"]`. A model has a field `model_<name>` for the ID at each provider. A file leaves
    `answers["secrets"]` when nothing needs it, or when another server would now get the key."""
    if step not in STEPS:
        raise StepError("unknown step")
    if not isinstance(answers, dict):
        raise StepError("the stored answers can't be read")
    new = copy.deepcopy(answers)
    if step == "providers":
        _change_providers(form, new)
    elif step == "secrets":
        _fields(form, {})                        # the page saves a key, and this takes none
    else:
        values = new[step] = _FORMS[step](form)
        if step == "people":
            _check_groups(values, new)
        if step == "sign_in":
            if values["preset"] != "google":
                _drop_secrets(new, {"google_service_account"})
            old = _get(answers.get("sign_in"), "issuer")
            if _origin_of(old) != _origin_of(values["issuer"]):
                _drop_secrets(new, {"oidc_client_secret"})
    return new


def _provider_secrets(row: dict) -> dict[str, str]:
    """The secret's name for each setting under `auth` that needs one."""
    auth = PROVIDER_FIELDS[row["provider"]]["auth"][row["auth"]]
    return {setting: f"provider_{row['name']}_{end}" for setting, end in auth.items()
            if isinstance(end, str)}


def _saved(name: str, answers: dict) -> SecretFile | None:
    file = _get(_get(answers, "secrets"), name)
    if (isinstance(file, str) and re.fullmatch(SECRET_FILE, file)
            and file.partition(".")[0] == name):
        return SecretFile(name, file, datetime.min)          # only its path is used here
    return None


def _variable(name: str) -> str:
    return f"${{{name.upper()}}}"


def secret_ref(name: str, answers: dict) -> str:
    saved = _saved(name, answers)
    return saved.ref if saved else _variable(name)


def _secret_path(name: str, answers: dict) -> str:
    """For a setting that takes the path of a file. The variable then holds the path."""
    saved = _saved(name, answers)
    return saved.path if saved else _variable(name)


def needed_secrets(answers: dict) -> dict[str, tuple[str, str | None]]:
    """The secrets that the answers need. Each has the setting that it is for, and the name of its
    provider, or None when it belongs to the sign-in."""
    needed: dict[str, tuple[str, str | None]] = {"oidc_client_secret": ("client_secret", None)}
    if _get(_get(answers, "sign_in"), "preset") == "google":
        needed["google_service_account"] = ("service_account_json", None)
    for row in _rows(answers, "providers"):
        try:
            provider = _provider(_as_form(row))
        except StepError:                        # first_unfinished sends the person back to it
            continue
        for setting, name in _provider_secrets(provider).items():
            needed[name] = (setting, provider["name"])
    return needed


def missing_secrets(answers: dict, base: dict | None = None) -> list[str]:
    """The secrets that the answers need and that have no saved file. A repair keeps the ones of
    the active version."""
    kept = kept_secrets(answers, base)
    return [name for name in needed_secrets(answers)
            if name not in kept and not _saved(name, answers)]


def step_problem(step: str, answers: dict) -> str | None:
    """Why the stored answer of a step can't be used, or None. A missing key is no problem here."""
    try:
        if step == "providers":
            _stored_providers(answers)
        elif step in _FORMS:
            _stored(step, answers)
    except StepError as e:
        return str(e)
    return None


def first_unfinished(answers: dict, can_paste_keys: bool, base: dict | None = None) -> str | None:
    """The first step that still needs an answer. Without a folder for keys, the operator sets the
    variables, and nothing here can see them."""
    for step in STEPS[:-1] if base is None else REPAIR_STEPS:
        if step_problem(step, answers):
            return step
    if can_paste_keys and missing_secrets(answers, base):
        return "secrets" if base is None else "sign_in"
    return None


def _oidc(sign_in: dict, people: dict, answers: dict) -> dict:
    preset = SIGN_IN_PRESETS[sign_in["preset"]]
    oidc = {"issuer": sign_in["issuer"], "client_id": sign_in["client_id"],
            "client_secret": secret_ref("oidc_client_secret", answers),
            **copy.deepcopy(preset["oidc"]),
            **{k: sign_in[k] for k in ("scopes", "groups_claim", "userinfo_fallback")
               if k in sign_in}}
    if sign_in["preset"] == "google":
        oidc["google_groups"] = {
            "service_account_json_path": _secret_path("google_service_account", answers),
            "admin_email": sign_in["admin_email"]}
    if allowed := people.get("allowed_groups"):
        # The gateway refuses the sign-in of anybody else, an admin too.
        oidc["allowed_groups"] = list(dict.fromkeys([*allowed, *people["admin_groups"]]))
    return oidc


def _upstream(row: dict, answers: dict) -> dict:
    spec = PROVIDER_FIELDS[row["provider"]]
    auth = dict(spec["auth"][row["auth"]])
    for setting, name in _provider_secrets(row).items():
        ref = _secret_path if setting == "service_account_json" else secret_ref
        auth[setting] = ref(name, answers)
    return {"name": row["name"], "provider": row["provider"],
            **{k: row[k] for k in spec["asks"] if k in row}, "auth": auth}


def _gateway(base: dict | None) -> dict:
    gateway = _get(base, "gateway")
    return gateway if isinstance(gateway, dict) else {}


def _oidc_of(base: dict | None) -> dict:
    oidc = _gateway(base).get("oidc")
    return oidc if isinstance(oidc, dict) else {}


def _set_by(preset: str) -> set[str]:
    """The keys of `oidc` that this choice sets, or that its form asks for."""
    spec = SIGN_IN_PRESETS[preset]
    asks = {"google_groups" if ask == "admin_email" else ask for ask in spec["asks"]}
    return {"issuer", "client_id", "client_secret", *spec["oidc"], *asks}


def keeps_address(old: str | None, new: str, issuer) -> bool:
    """Whether the address and the client ID stay when somebody chooses another service. `other`
    can be the same service under another name, as Pocket ID in a repair."""
    return "other" in (old, new) and isinstance(issuer, str) and bool(
        re.fullmatch(_ISSUERS.get(new, ".+"), issuer))


def _fits(preset: str, oidc: dict) -> bool:
    """Whether the form of this service shows all of these settings that any form can show."""
    if not (isinstance(oidc.get("issuer"), str)
            and re.fullmatch(_ISSUERS[preset], oidc["issuer"])):
        return False
    fixed, own = SIGN_IN_PRESETS[preset]["oidc"], _set_by(preset)
    others = set().union(*map(_set_by, SIGN_IN_PRESETS)) - own
    if others & set(oidc) or not all(oidc.get(key) == value for key, value in fixed.items()):
        return False
    if preset == "google":
        google = oidc.get("google_groups")
        return isinstance(google, dict) and set(google) == {
            "service_account_json_path", "admin_email"}
    return preset != "keycloak" or bool(oidc.get("groups_claim"))


def answers_of(base: dict) -> dict:
    """The answers that a repair starts with."""
    oidc = _oidc_of(base)
    preset = next((name for name in _ISSUERS if _fits(name, oidc)), "other")
    sign_in = {"preset": preset, **{key: oidc[key] for key in (
        "issuer", "client_id", *SIGN_IN_PRESETS[preset]["asks"]) if key in oidc}}
    if preset == "google":
        sign_in["admin_email"] = oidc["google_groups"]["admin_email"]
    people = {"admin_groups": _get(_gateway(base).get("admin"), "admin_groups")}
    if "allowed_groups" in oidc:
        people["allowed_groups"] = oidc["allowed_groups"]
    answers = {"sign_in": sign_in, "people": people}
    for step in REPAIR_STEPS:                    # as the form gives them, if it can
        if not step_problem(step, answers):
            answers[step] = _stored(step, answers)
    return answers


def _same_server(answers: dict, base: dict | None) -> bool:
    old, new = _oidc_of(base).get("issuer"), _get(_get(answers, "sign_in"), "issuer")
    return old is not None and _origin_of(old) == _origin_of(new)


def _leaves_out(answers: dict) -> bool:
    return bool(_get(_get(answers, "sign_in"), "leave_out"))


def kept_secrets(answers: dict, base: dict | None) -> set[str]:
    """The secrets that a repair leaves as the active version has them. Another server never gets
    them."""
    if not _same_server(answers, base):
        return set()
    oidc = _oidc_of(base)
    has = {"oidc_client_secret": "client_secret" in oidc or (
               "client_assertion" in oidc and not _leaves_out(answers)),
           "google_service_account": bool(
               _get(oidc.get("google_groups"), "service_account_json_path"))}
    return {name for name, is_there in has.items() if is_there and not _saved(name, answers)}


def unasked(answers: dict, base: dict) -> tuple[list[str], list[str]]:
    """The settings under `oidc` of the active version that the form doesn't ask for: the ones that
    a repair keeps, and the ones that it drops, because they belong to another server, because a
    pasted client secret replaces the certificate, or because the person leaves them out. The form
    is that of `other`, or of the old service when a named one replaces what that form set."""
    preset = _get(_get(answers, "sign_in"), "preset")
    if preset != "other":
        preset = _get(answers_of(base)["sign_in"], "preset")
    rest = set(_oidc_of(base)) - _set_by(preset) - {"allowed_groups"}
    kept = rest if _same_server(answers, base) else rest & {"allowed_email_domains"}
    if _leaves_out(answers):
        kept = set()
    elif (_oidc_of(base).get("token_endpoint_auth_method") == "private_key_jwt"
          and _saved("oidc_client_secret", answers)):
        # The gateway takes one or the other.
        kept = kept - {"client_assertion", "token_endpoint_auth_method"}
    return sorted(kept), sorted(rest - kept)


def _repaired(answers: dict, base: dict) -> dict:
    sign_in, people = (_stored(step, answers) for step in REPAIR_STEPS)
    old, new = _oidc_of(base), _oidc(sign_in, people, answers)
    (stay, dropped), kept = map(set, unasked(answers, base)), kept_secrets(answers, base)
    if "oidc_client_secret" in kept:
        del new["client_secret"]
        stay.add("client_secret")
    if "google_service_account" in kept and "google_groups" in new:
        path = "service_account_json_path"
        new["google_groups"][path] = old["google_groups"][path]
    if sign_in == answers_of(base)["sign_in"]:   # so a value that no form can say stays too
        stay = set(old) - {"allowed_groups"} - dropped
        new = {k: new[k] for k in ("client_secret", "google_groups", "allowed_groups") if k in new}
    oidc = {k: v for k, v in old.items() if k in stay or k in new} | new
    gateway = _gateway(base)
    admin = gateway.get("admin")
    admin = {**(admin if isinstance(admin, dict) else {}), "admin_groups": people["admin_groups"]}
    return {**base, "gateway": {**gateway, "oidc": oidc, "admin": admin}}


def build_document(answers: dict, base: dict | None = None) -> dict:
    """The whole document, or a StepError or ConfigError."""
    if base is not None:
        document = _repaired(answers, base)
        validate_document(document)
        return document
    organization, sign_in, people, extras = (
        _stored(step, answers) for step in ("organization", "sign_in", "people", "extras"))
    providers, models = _stored_providers(answers)
    listen = {"host": "0.0.0.0", "port": 8080, "public_url": organization["gateway_url"]}
    if proxies := organization.get("trusted_proxies"):
        listen["trusted_proxies"] = proxies
    gateway = {
        "listen": listen,
        "oidc": _oidc(sign_in, people, answers),
        "session": {"jwt_secret": "${GATEWAY_JWT_SECRET}", "ttl_hours": 8},
        "store": {"postgres_url": "${GATEWAY_POSTGRES_URL}"},
        "enforcement": {"fail_closed_on_error": True},
        "admin": {"admin_groups": people["admin_groups"]},
        "upstreams": [_upstream(row, answers) for row in providers],
        "auto_include_builtin_models": True,
    }
    if models:
        gateway["models"] = models
    if url := extras.get("telemetry_url"):
        gateway["telemetry"] = {"forward_to": [{"url": url}]}
    document = {**_with_site({"gateway": gateway}, organization), **starter_sections(gateway)}
    if not extras.get("desktop"):
        del document["fleet"]
    if name := extras.get("tier"):
        document = apply_tier(document, name)
        if not TIERS[name].claude_md:
            document["policy"]["claude_md"] = ""
        if name in ("Company", "Regulated"):     # or their locks miss Claude Desktop's Code tab
            document["policy"]["lanes"]["gateway"]["settings_under"] = "code"
    validate_document(document)
    return document
