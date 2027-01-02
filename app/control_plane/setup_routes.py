"""The pages of the setup: of a new install, and of a finished one that SETUP_REOPEN opens again to
repair the sign-in and the admin groups, or to go back to an earlier version. No admin can sign
in then, so the setup code opens them, and each route starts with `require_setup`.

The answers are in the database. A pasted key is not: it becomes a file at once, and the answers
keep only the name of that file. No page, log line or message shows a key."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool

from app.auth import (
    SESSION_KEY_PENDING, SESSION_KEY_SIGN_IN_VERSION, SESSION_KEY_UNLOCK, SignedInAdmin,
    admin_groups, decode_jwt_payload_unverified, get_signed_in_admin, may_ask_for_key,
    may_paste_key, same_origin, use_admin_groups_of)
from app.config import settings
from app.control_plane.internal_api import NOT_STORED
from app.control_plane.model import ConfigError, _at, check_rendered, render_checked, sha256_of
from app.control_plane.secret_files import SecretFile, SecretFiles, files_used, name_of
from app.control_plane.setup_checks import address_warning, discovery_problem, redirect_url
from app.control_plane.setup_document import (
    PROVIDER_FIELDS, REPAIR_STEPS, SIGN_IN_PRESETS, STEPS, StepError, _as_form, _origin_of,
    _rows, answers_of, build_document, check_step, first_unfinished, keeps_address, kept_secrets,
    missing_secrets, needed_secrets, step_problem, unasked)
from app.control_plane.store import Store, StoreError
from app.gateway_client import GatewayClient, GatewayError

router = APIRouter(prefix="/setup", include_in_schema=False)
log = logging.getLogger("uvicorn.error")

STEP_NAMES = {"organization": "Organization", "sign_in": "Sign-in", "people": "People",
              "providers": "Model providers", "extras": "Extras", "secrets": "Keys"}
PRESETS = {"entra": "Microsoft Entra ID", "okta_org": "Okta, org authorization server",
           "okta_custom": "Okta, custom authorization server", "google": "Google Workspace",
           "keycloak": "Keycloak", "pocket_id": "Pocket ID", "other": "Another provider"}
PROVIDERS = {"anthropic": "Anthropic", "bedrock": "Amazon Bedrock",
             "vertex": "Google Cloud Agent Platform (Vertex AI)", "foundry": "Microsoft Foundry"}
AUTH_CHOICES = {
    ("anthropic", "api_key"): "An API key",
    ("bedrock", "identity"): "The gateway's own AWS role, without a key",
    ("bedrock", "access_key"): "An AWS access key",
    ("vertex", "identity"): "The gateway's own Google Cloud service account, without a key",
    ("vertex", "service_account"): "The key file of a service account",
    ("foundry", "identity"): "The gateway's own Azure identity, without a key",
    ("foundry", "api_key"): "An API key",
}
# The fields on the page. A message of `check_step` starts with the field's name.
LABELS = {
    "display_name": "Display name", "short_name": "Short name", "dns_prefix": "DNS prefix",
    "support_contact": "Support contact", "gateway_url": "The gateway's address",
    "trusted_proxies": "Proxies in front of the gateway",
    "issuer": "The provider's address (issuer)", "client_id": "Client ID", "scopes": "Scopes",
    "groups_claim": "Groups claim", "admin_email": "A Google Workspace administrator",
    "userinfo_fallback": "Also ask the userinfo endpoint",
    "leave_out": "Leave out what this page doesn't ask for",
    "admin_groups": "Who may change settings", "allowed_groups": "Who may use Claude",
    "name": "Name", "base_url": "Address", "region": "Region", "resource": "Resource name",
    "project_id": "Google Cloud project ID", "id": "Model ID", "label": "Label",
    "telemetry_url": "Usage numbers", "desktop": "Also set up Claude Desktop",
    "tier": "Tier",
}
# The setting of a secret, and its name on the page. A key field is KEY_FIELD and the setting.
KEY_NAMES = {"client_secret": "Client secret", "api_key": "API key",
             "aws_access_key_id": "AWS access key ID",
             "aws_secret_access_key": "AWS secret access key",
             "service_account_json": "Service account key (JSON)"}
KEY_FIELD = "paste_"
KEY_MIN = 8      # a shorter one would black out half of an error text that is searched for keys

WITHOUT_FORM = ("Nothing was saved. This address only takes a form, and your browser opened it "
                "without one. That can happen when a sign-in in front of the console has ended. "
                "Enter your change and send it again.")
WRONG_ORIGIN = ("This form didn't come from the console's own address, so the console did "
                "nothing. Open it at the address in its PUBLIC_URL setting, or at localhost on "
                "the computer that runs it.")
NO_FOLDER = ("This console has no folder for keys, because SECRETS_DIR isn't set. So you can't "
             "paste a key here.")
PLAIN_HTTP = ("You can't paste a key here, because this page came over plain HTTP, and others on "
              "the network could read the key.")

ACTOR = "setup"      # whoever has the setup code. A person is always `oidc:` and an ID
SILENT_AFTER = timedelta(seconds=60)
# shortcut: a repair offers only this many versions, and the last one whose sign-in worked. Add a
# "Show all" when somebody needs an older one.
EARLIER_SHOWN = 10
# The start of the gateway's first line from "claude gateway:", and what it means. While it starts,
# the gateway asks only its database and the sign-in provider.
KNOWN_FAILURES = {
    r"expected 200 OK, got: 404": "The sign-in provider's address is probably wrong. A server "
    "answered there, but not with a sign-in service. Check the address on Sign-in.",
    r"getaddrinfo |connect E|outgoing request timed out": "An address doesn't answer. It is "
    "probably the sign-in provider's. Check it on Sign-in, and check that the gateway's network "
    "can reach it.",
    r"could not connect to Postgres": "The gateway can't connect to its database. Check "
    "GATEWAY_POSTGRES_URL on the gateway.",
    r"ENOENT: no such file or directory, open '/secrets/": "The gateway can't find the file "
    "of a key. In a new install, the folder in the console's SECRETS_DIR is probably not the "
    "gateway's /secrets. If the gateway worked before, the file is probably lost. The first line "
    'below that starts with "claude gateway: ENOENT" names it, and "Bring back a lost key file" '
    "in docs/setup.md says how.",
    r"undefined env var in config: ": "A variable isn't set on the gateway. The first line below "
    'that starts with "claude gateway: undefined env var" names it.',
}


# ---- the state and the lock ----

def _reopen_value() -> str:
    return settings.setup_reopen.strip()


async def open_setup(app: FastAPI, store: Store, active: dict | None) -> None:
    """Take the state from the database. While the setup is open, there is a code for it."""
    # Held from a check to what it allows: by a save of the setup, or one of two at once would be
    # lost, and by whoever writes or deletes a key file or hands a version to the gateway.
    app.state.setup_lock = asyncio.Lock()
    row = await store.get_setup()
    reopened = bool(row["completed_at"] and _reopen_value()
                    and _reopen_value() != row.get("reopened_with"))
    if reopened and not active:
        log.warning("SETUP_REOPEN has a new value, but no version is active, so there is nothing "
                    "to repair. The setup stays closed")
        reopened = False
    if row["completed_at"] and not reopened:
        if row.get("answers"):                   # of a repair that nobody finished
            await store.save_setup_answers({})
        app.state.setup_state = "closed"
        return
    app.state.setup_code = settings.setup_token.strip() or secrets.token_urlsafe(16)
    app.state.setup_state = "reopened" if reopened else "first_run"
    app.state.setup_opened_at = time.time()
    address = f"{settings.public_url.rstrip('/')}/setup"
    if reopened:
        log.warning("the setup is open again, because SETUP_REOPEN has a new value. Open %s to "
                    "repair the sign-in, and enter %s", address,
                    "the code in SETUP_TOKEN" if settings.setup_token
                    else f"this setup code: {app.state.setup_code}")
    elif not settings.setup_token:
        log.warning("this console isn't set up yet. Open %s and enter this setup code: %s",
                    address, app.state.setup_code)


def setup_state(request: Request) -> Literal["first_run", "reopened", "closed"]:
    return getattr(request.app.state, "setup_state", "closed")


def _is_repair(request: Request) -> bool:
    return setup_state(request) == "reopened"


def _steps(request: Request) -> tuple[str, ...]:
    return REPAIR_STEPS if _is_repair(request) else STEPS


def _code_mark(request: Request) -> str:
    """What the session holds after the unlock. It depends on the code, so a new code ends it."""
    return hashlib.sha256(request.app.state.setup_code.encode()).hexdigest()[:16]


def _is_unlocked(request: Request) -> bool:
    return hmac.compare_digest(str(request.session.get(SESSION_KEY_UNLOCK)).encode(),
                               _code_mark(request).encode())


def setup_unlocked(request: Request) -> bool:
    """Whether this person is in the middle of the setup."""
    return setup_state(request) != "closed" and _is_unlocked(request)


def _require_open(request: Request) -> None:
    if setup_state(request) == "closed":
        raise HTTPException(404)


def require_setup(request: Request) -> None:
    """404 when the setup is closed, and back to the code when it is locked. A POST must also come
    from the console's own page."""
    _require_open(request)
    if request.method == "POST" and not same_origin(request):
        raise HTTPException(403, WRONG_ORIGIN)
    if not _is_unlocked(request):
        raise HTTPException(303, headers={"Location": "/setup"})


def _end(request: Request) -> str:
    """Close the setup. Gives the page that follows."""
    was_repair = _is_repair(request)
    request.app.state.setup_state = "closed"
    request.session.pop(SESSION_KEY_UNLOCK, None)
    return "/spend/dashboard" if was_repair else (
        "/models?success=" + quote("The setup is finished. Now test whether a model answers."))


async def _end_if_finished(request: Request) -> None:
    """The database may have stored the end of the setup, and its answer got lost. Going on would
    replace the settings that somebody has proven. The row of a repair is finished from the start,
    so there the stored value counts."""
    row = await request.app.state.store.get_setup()
    if row["reopened_with"] == _reopen_value() if _is_repair(request) else row["completed_at"]:
        raise HTTPException(303, headers={"Location": _end(request)})


@contextlib.asynccontextmanager
async def _open_and_locked(request: Request):
    """Hold the setup lock. The setup may have ended while this one waited for it."""
    async with request.app.state.setup_lock:
        _require_open(request)
        await _end_if_finished(request)
        yield


def _page(request: Request, template: str, status: int = 200, **context) -> HTMLResponse:
    return request.app.state.templates.TemplateResponse(
        request, template, {"repair": _is_repair(request), **context}, status_code=status,
        headers={"Cache-Control": "no-store"})


@router.get("", dependencies=[Depends(_require_open)])
async def setup_page(request: Request):
    if not _is_unlocked(request):
        return _page(request, "setup_unlock.html")
    await _end_if_finished(request)
    answers, base = await _answers(request)
    step = first_unfinished(answers, may_ask_for_key(request), base)
    return RedirectResponse(f"/setup/{step or 'finish'}", status_code=303)


@router.post("/unlock", dependencies=[Depends(_require_open)])
async def unlock(request: Request):
    if not same_origin(request):
        return _page(request, "setup_unlock.html", 403, error=WRONG_ORIGIN)
    code = str((await request.form()).get("code", "")).strip()
    # No limit on tries: a code has at least 16 characters, and a shared limit would let anybody
    # lock the operator out.
    # "replace", because a form can hold half of a character pair, which has no bytes.
    if not hmac.compare_digest(code.encode("utf-8", "replace"),
                               request.app.state.setup_code.encode()):
        return _page(request, "setup_unlock.html", 422, error="This isn't the setup code.")
    request.session.pop(SESSION_KEY_PENDING, None)       # the cookie needs the room for the mark
    request.session[SESSION_KEY_UNLOCK] = _code_mark(request)
    return RedirectResponse("/setup", status_code=303)


# ---- the steps ----

def key_files(must_read: bool = False) -> dict[str, SecretFile]:
    if not settings.secrets_dir:
        return {}
    try:
        return {f.file: f for f in SecretFiles(Path(settings.secrets_dir)).list()}
    except OSError as e:
        log.warning("the folder for keys can't be read: %s: %s", type(e).__name__, e.strerror)
        if must_read:
            raise StepError("The console can't read its folder for keys, so nothing changed. "
                            "Check that the folder in SECRETS_DIR exists and lets the console's "
                            "user read it") from None
        return {}


def missing_keys(document: dict) -> str:
    """The names of the keys whose files the document needs and the folder doesn't have. Raises a
    StepError when the folder can't be read."""
    if not settings.secrets_dir or not (used := files_used(document)):
        return ""                                # without the folder, nobody can tell
    return ", ".join(sorted({name_of(file) for file in used - set(key_files(must_read=True))}))


def older_keys(in_use: set[str], target: dict) -> str:
    """For the question before a roll back: which keys change back with this version. `in_use` has
    the key files of the active one."""
    files = files_used(target["document"]) - in_use
    if not files:
        return ""
    names = ", ".join(sorted({name_of(file) for file in files}))
    return f" These keys go back to the value that version {target['id']} used: {names}."


async def _answers(request: Request, to_save: bool = False) -> tuple[dict, dict | None]:
    """The stored answers, or the ones of the active version when a repair has none yet. With them
    the active document that a repair changes, or None in the first setup.

    The answers come without the names of key files that are gone. The database can outlive the
    folder, and the gateway couldn't start without such a file. A folder that can't be read counts
    as empty on a page. A save would lose the names for good, so there it is an error."""
    store = request.app.state.store
    answers = (await store.get_setup())["answers"]
    if not isinstance(answers, dict):
        answers = {}
    base = None
    if _is_repair(request):
        active = await store.get_active()
        base = active["document"] if active else {}
        answers = answers or answers_of(base)
    if isinstance(names := answers.get("secrets"), dict):
        files = key_files(to_save and bool(names))
        answers["secrets"] = {name: file for name, file in names.items()
                              if isinstance(file, str) and file in files}
    return answers, base


def _form_of(answer) -> dict[str, str]:
    """A stored answer as the texts of its form. Blank when it is missing or damaged."""
    try:
        return _as_form(answer)
    except StepError:
        return {}


def _saved_keys(answers: dict) -> dict[tuple[str, str | None], SecretFile]:
    """The key files that the answers name, by setting and provider."""
    names = answers.get("secrets")
    if not names or not isinstance(names, dict):
        return {}
    files = key_files()
    return {key: files[names[name]] for name, key in needed_secrets(answers).items()
            if names.get(name) in files}


def _without_model(providers: list[dict], models: list[dict]) -> list[str]:
    """The providers that answer nobody, because the gateway's own model IDs don't fit there and no
    model has another one."""
    return [p["name"] for p in providers
            if (p["provider"] == "foundry"
                or p["provider"] == "bedrock" and not re.match("us-(?!gov-)", p["region"]))
            and not any(p["name"] in model["upstream_model"] for model in models)]


def _free_name(kind: str, taken: list[str]) -> str:
    return next(name for name in (kind, *(f"{kind}_{i}" for i in range(2, 1000)))
                if name not in taken)


def _provider_form(request: Request, providers: list[dict], typed: dict | None) -> dict[str, str]:
    """The form for one provider: what was typed, the one to edit, or a new one."""
    if typed and typed.get("action") == "add":
        return typed
    edit, kind = request.query_params.get("edit"), request.query_params.get("provider", "")
    if row := next((row for row in providers if edit and row["name"] == edit), None):
        return row
    return {"provider": kind, "name": _free_name(kind, [row["name"] for row in providers])}


def _step_page(request: Request, step: str, answers: dict, base: dict | None,
               typed: dict[str, str] | None = None, error: str | None = None,
               **more) -> HTMLResponse:
    may_ask, steps = may_ask_for_key(request), _steps(request)
    unfinished = first_unfinished(answers, may_ask, base)
    forms = {name: _form_of(answers.get(name)) for name in STEPS}
    providers = [form for row in _rows(answers, "providers")
                 if (form := _form_of(row)).get("name") and form["provider"] in PROVIDERS]
    needed = needed_secrets(answers)
    missing = [{"variable": name.upper(), "setting": needed[name][0], "provider": needed[name][1]}
               for name in missing_secrets(answers, base)]
    problem = _readable(step_problem(unfinished, answers) or "") if unfinished else ""
    if unfinished == "sign_in" and not problem:  # only a repair asks for a key there
        problem = f"{', '.join(KEY_NAMES[m['setting']] for m in missing)} is missing"
    models = [row for row in _rows(answers, "models")
              if isinstance(row.get("upstream_model"), dict)]
    values, saved = typed or forms.get(step, {}), _saved_keys(answers)
    kept = {needed[name][0] for name in kept_secrets(answers, base) if name in needed}
    old_preset = forms["sign_in"].get("preset")
    preset = (typed or {}).get("preset") or request.query_params.get("preset") or old_preset
    if step == "sign_in":
        old = forms["sign_in"]
        same = preset == old_preset or keeps_address(old_preset, preset, old.get("issuer"))
        if not same:                             # they belong to the other service
            values = typed or {}
        elif preset != old_preset:
            answers = {**answers, "sign_in": {**answers["sign_in"], "preset": preset}}
            if not typed:
                # `other` also asks for what the named service has fixed, such as the scopes.
                fixed = SIGN_IN_PRESETS.get(old_preset, {}).get("oidc", {})
                fixed = {k: v for k, v in fixed.items() if k in SIGN_IN_PRESETS["other"]["asks"]}
                values = {**_form_of(fixed), **{k: v for k, v in old.items() if v}}
        moved = (typed or {}).get("issuer") and (
            _origin_of(typed["issuer"].strip()) != _origin_of(old.get("issuer")))
        if not same or moved:                    # don't promise the secret
            saved, kept = {}, set()
    context = {
        "step": step, "step_names": {s: STEP_NAMES[s] for s in steps}, "unfinished": unfinished,
        "done": steps[:steps.index(unfinished)] if unfinished else steps,
        "problem": problem, "error": error, "warning": request.query_params.get("warning"),
        "forms": forms, "values": values, "presets": PRESETS, "preset": preset,
        "sign_in_asks": SIGN_IN_PRESETS, "providers": providers, "provider_names": PROVIDERS,
        "provider_fields": PROVIDER_FIELDS, "auth_choices": AUTH_CHOICES,
        "models": models, "without_model": _without_model(providers, models),
        "labels": LABELS, "key_names": KEY_NAMES, "key_field": KEY_FIELD, "missing": missing,
        "saved": saved, "kept": kept, "may_ask": may_ask,
        "no_key": PLAIN_HTTP if settings.secrets_dir else NO_FOLDER,
        "no_key_is_http": bool(settings.secrets_dir), **more,
    }
    if step == "providers":
        context["row"] = _provider_form(request, providers, typed)
    gateway_url = forms["organization"].get("gateway_url")
    if base is not None:
        gateway_url = _at(base, "gateway", "listen", "public_url")
        context["unasked"], context["dropped"] = unasked(answers, base)
    if isinstance(gateway_url, str) and gateway_url:
        context["redirect_url"] = redirect_url(gateway_url)
    template = "setup_finish.html" if step == "finish" else "setup.html"
    return _page(request, template, 422 if error else 200, **context)


def _readable(message: str) -> str:
    field, space, rule = message.partition(" ")
    return (f'"{LABELS[field]}"{space}{rule}' if field in LABELS else message).rstrip(".")


def check_key(setting: str, value: str) -> None:
    if len(value.strip()) < KEY_MIN:
        raise StepError(f"{KEY_NAMES[setting]} needs at least {KEY_MIN} characters")
    if setting == "service_account_json":
        try:
            is_object = isinstance(json.loads(value), dict)
        except (ValueError, RecursionError):
            is_object = False
        if not is_object:
            raise StepError("The service account key must be the whole JSON object from the file "
                            "that Google gave you")


def write_key(name: str, value: str) -> SecretFile:
    """Save a pasted key in a new file. A StepError says why it can't."""
    try:
        return SecretFiles(Path(settings.secrets_dir)).write(name, value)
    except ValueError as e:
        raise StepError(str(e)) from None
    except OSError as e:
        log.error("a pasted key could not be saved: %s: %s", type(e).__name__, e.strerror)
        raise StepError("The console couldn't write the key to its folder, so nothing was saved. "
                        "Check that the folder in SECRETS_DIR exists, has space, and lets the "
                        "console's user write to it") from None


def drop_unused_key(file: str) -> None:
    """Delete a file that was just written for nothing. An error goes to the log."""
    try:
        SecretFiles(Path(settings.secrets_dir)).delete(file)
    except OSError as e:
        log.warning("the unused key file %s could not be removed: %s: %s", file,
                    type(e).__name__, e.strerror)


def _save_keys(request: Request, step: str, form: dict, pasted: dict, answers: dict) -> None:
    """Write each pasted key to a new file, and put its name in `answers`."""
    if not settings.secrets_dir:
        raise StepError(NO_FOLDER)
    if not may_paste_key(request):
        raise StepError(PLAIN_HTTP)
    owner, names = None, {}
    if step == "providers":
        owner = form.get("name", "").strip() or form.get("provider", "").strip()
    if step == "sign_in" or form.get("action") == "add":
        names = {setting: name for name, (setting, provider) in needed_secrets(answers).items()
                 if provider == owner}
    if set(pasted) - set(names):
        raise StepError("You pasted a key that this choice doesn't use")
    for setting, value in pasted.items():
        check_key(setting, value)
    written = {}
    try:
        for setting, value in pasted.items():
            written[names[setting]] = write_key(names[setting], value).file
    except StepError:
        for file in written.values():
            drop_unused_key(file)
        raise
    old = answers.get("secrets")
    answers["secrets"] = {**(old if isinstance(old, dict) else {}), **written}


# ---- publish, prove and lock ----

def plain_failure(failure: str) -> str | None:
    """What a failure means, or None when it isn't a known one."""
    # The part about the previous config says nothing about these answers.
    tried = failure.partition("--- restore stderr")[0]
    line = re.search("^claude gateway: (.*)", tried, re.M)
    return next((meaning for start, meaning in KNOWN_FAILURES.items()
                 if line and re.match(start, line[1])), None)


def sign_in_digest(document: dict) -> str:
    """Stands for the sign-in settings that a person has proven. The provider sends people back to
    `public_url`, so it is one of them. They hold no secret, only a reference to one. A stored
    version may have no such section."""
    proven = [_at(document, "gateway", "oidc"), _at(document, "gateway", "listen", "public_url")]
    return hashlib.sha256(json.dumps(proven, sort_keys=True).encode()).hexdigest()


async def last_proven(store: Store) -> int | None:
    """The ID of the last earlier version with the sign-in settings that a person has proven."""
    proven = (await store.get_setup())["proven_sign_in"]
    good = (v["id"] for v in await store.superseded_sign_ins()
            if sign_in_digest({"gateway": v}) == proven)
    return next(good, None)


def _is_ours(request: Request, version: dict) -> bool:
    """A repair may end with an active version that a person made: the mistake may have been at the
    provider."""
    return version["created_by"] == ACTOR or _is_repair(request) and version["state"] == "active"


async def _published(request: Request) -> dict | None:
    """The version of the setup that the gateway tries, refused or runs."""
    return next((v for v in await request.app.state.store.list_versions(1)
                 if _is_ours(request, v) and v["state"] in ("candidate", "failed", "active")),
                None)


async def _progress(store: Store, version: dict) -> str:
    if version["state"] != "candidate":
        return version["state"]
    return "waiting" if await store.gateway_polls() else "no_gateway"


async def _has_no_answers(request: Request) -> bool:
    """Whether nobody has saved a change in this repair, or going back has dropped it."""
    return _is_repair(request) and not (await request.app.state.store.get_setup())["answers"]


async def _is_changed(request: Request, answers: dict, base: dict | None, version: dict) -> bool:
    """Whether the answers now give another document than this version. A repair without saved
    answers changes nothing, also when these pages can't show the sign-in of the version."""
    if await _has_no_answers(request):
        return False
    try:
        document = build_document(answers, base)
    except (StepError, ConfigError):
        return True
    return json.loads(json.dumps(document)) != version["document"]


async def _is_settled(request: Request) -> bool:
    """Whether a sign-in shows that the active version works. In a repair, a replica that still has
    the old settings could take it. The first setup doesn't check this. It normally has one
    replica, and one that is gone would hold it up for 10 minutes."""
    return not _is_repair(request) or bool(await request.app.state.store.settled_version())


def _why_not(version: dict) -> str | None:
    """Why the gateway can't go back to this version."""
    try:
        check_rendered(version["rendered"])      # a rule may be newer than the version
        if names := missing_keys(version["document"]):
            return (f"The key file is gone for {names}, and the gateway can't start without it. "
                    '"Bring back a lost key file" in docs/setup.md says what to do')
    except ConfigError as e:
        return str(e)
    except StepError:                            # its text is for a form that wasn't saved
        return ("The console can't read its folder for keys. Check that the folder in SECRETS_DIR "
                "exists and lets the console's user read it")
    return None


async def _earlier(request: Request) -> list[dict]:
    """The versions that a repair can go back to."""
    if not _is_repair(request):
        return []
    store = request.app.state.store
    proven = await last_proven(store)
    versions = await store.earlier_versions(EARLIER_SHOWN, proven)
    # In a thread, because the event loop also answers the gateway.
    reasons = await run_in_threadpool(lambda: [_why_not(v) for v in versions])
    return [{**v, "is_proven": v["id"] == proven, "why_not": why_not}
            for v, why_not in zip(versions, reasons)]


async def _finish_page(request: Request, error: str | None = None, **more) -> HTMLResponse:
    store = request.app.state.store
    answers, base = await _answers(request)
    in_use = files_used(base or {})
    more["earlier"] = [{**v, "older_keys": older_keys(in_use, v)} for v in await _earlier(request)]
    if version := await _published(request):
        more = {
            "version": version, "progress": await _progress(store, version),
            "is_changed": await _is_changed(request, answers, base, version),
            "is_copy": await _has_no_answers(request),
            "is_settled": await _is_settled(request),
            "is_silent": datetime.now(UTC) - version["state_at"] > SILENT_AFTER,
            "meaning": plain_failure(version["failure"] or ""),
            "is_stored": version["failure"] != NOT_STORED, **more}
    return _step_page(request, "finish", answers, base, error=error, **more)


@router.get("/finish", dependencies=[Depends(require_setup)])
async def finish_page(request: Request):
    return await _finish_page(request)


async def _make_way(store: Store) -> None:
    """Cancel the setup's own version that waits for the gateway. A StepError when it is another
    person's."""
    waiting = next((v for v in await store.list_versions(1) if v["state"] == "candidate"), None)
    if waiting and waiting["created_by"] != ACTOR:
        raise StepError("Another version waits for the gateway, and the setup didn't publish it. "
                        "Try again when the gateway has tried it")
    if waiting:
        with contextlib.suppress(StoreError):    # the gateway has just tried it
            await store.cancel_candidate(waiting["id"])
            await store.audit(ACTOR, "cancel", waiting["id"], {})


async def _refuse_during_a_way_back(request: Request) -> None:
    """While the gateway tries a copy of an earlier version, the pages still have the sign-in of
    the version that the repair leaves. A save or a start would bring it back."""
    version = await _published(request)
    if version and version["state"] == "candidate" and await _has_no_answers(request):
        raise StepError("Nothing changed, because the gateway still tries an earlier version. Do "
                        f"this again when it has tried version {version['id']}. Finish shows what "
                        "the gateway does")


async def _publish(request: Request) -> None:
    """Make a version of the answers and hand it to the gateway. Raises before it stores
    anything when the answers can't be used."""
    store = request.app.state.store
    await _refuse_during_a_way_back(request)
    answers, base = await _answers(request, to_save=True)
    # Without a pasted key, the gateway's variables must have it, and only the gateway sees them.
    step = first_unfinished(answers, may_paste_key(request), base)
    if step and (problem := step_problem(step, answers)):
        raise StepError(f"The step {STEP_NAMES[step]} isn't finished: {_readable(problem)}")
    if step:
        names = ", ".join(name.upper() for name in missing_secrets(answers, base))
        raise StepError(f"These keys are missing: {names}")
    document = build_document(answers, base)
    rendered = render_checked(document)
    await _make_way(store)
    version = await store.create_version(document, rendered, sha256_of(rendered), ACTOR,
                                         "setup reopened" if base is not None else "first setup")
    await store.audit(ACTOR, "publish", version["id"], {})
    await store.submit_candidate(version["id"])


@router.post("/publish", dependencies=[Depends(require_setup)])
async def publish(request: Request):
    async with _open_and_locked(request):
        try:
            await _publish(request)
        except (StepError, ConfigError, StoreError) as e:
            return await _finish_page(request, f"{_readable(str(e))}.")
    return RedirectResponse("/setup/finish#gateway", status_code=303)


async def _go_back(request: Request, number: str) -> None:
    """Hand the gateway a copy of an earlier version. Refuses one that can't run before it stores
    anything."""
    store = request.app.state.store
    source = next((v for v in await _earlier(request) if str(v["id"]) == number), None)
    if source is None:
        raise StepError("The setup can't go back to this version. Choose one from the list")
    if source["why_not"]:
        raise StepError(f"The setup can't go back to version {number}. {source['why_not']}")
    await _make_way(store)
    # The stored text, as in a roll back on Gateway config.
    copy = await store.create_version(source["document"], source["rendered"],
                                      source["rendered_sha"], ACTOR,
                                      f"setup reopened: copy of v{number}")
    await store.audit(ACTOR, "rollback", copy["id"], {"from_version": source["id"]})
    await store.save_setup_answers({})           # they belong to the version that it leaves
    await store.submit_candidate(copy["id"])


@router.post("/back", dependencies=[Depends(require_setup)])
async def go_back(request: Request):
    number = str((await request.form()).get("version", ""))
    async with _open_and_locked(request):
        try:
            await _go_back(request, number)
        except (StepError, StoreError) as e:
            return await _finish_page(request, f"{_readable(str(e))}.")
    return RedirectResponse("/setup/finish#gateway", status_code=303)


@router.get("/status", dependencies=[Depends(require_setup)])
async def status(request: Request):
    store = request.app.state.store
    if not (version := await _published(request)):
        raise HTTPException(404, "nothing is published yet")
    return {"state": await _progress(store, version), "version": version["id"],
            "failure": version["failure"], "is_settled": await _is_settled(request)}


def _is_older(request: Request, admin: SignedInAdmin, version: dict) -> bool:
    """Whether the person signed in before this version ran, or before the repair began. Such a
    sign-in says nothing about the settings: a wrong client secret stops the next one, and the
    token still works. In a repair, every replica must have run it during the sign-in."""
    issued = decode_jwt_payload_unverified(admin.token).get("iat")
    since = [version["published_at"].timestamp()] if version["published_at"] else []
    if _is_repair(request):
        if request.session.get(SESSION_KEY_SIGN_IN_VERSION) != version["id"]:
            return True
        since.append(request.app.state.setup_opened_at)
    return isinstance(issued, (int, float)) and any(issued < int(start) for start in since)


def _refusal(admin: SignedInAdmin) -> dict:
    """The groups of a person whom the gateway doesn't take as an admin, the groups that it wants,
    and what to do."""
    groups = [g for g in admin.groups if isinstance(g, str)] if isinstance(
        admin.groups, list) else []
    wanted = admin_groups()
    if not groups:
        hint = ("The gateway found no groups in your sign-in. Check the provider's own settings "
                "for groups, whether you are in one, and the choice and the groups claim on "
                "Sign-in.")
    elif admin.is_admin:
        hint = ("You are in the right group, so the gateway may still be starting. Try again in a "
                "few seconds. If that doesn't help, sign in again.")
    elif not wanted:
        hint = ("The active version names no admin group that the console can read. Enter your "
                "admin group on People, never one that everybody has.")
    elif {g.casefold() for g in groups} & {g.casefold() for g in wanted}:
        hint = ("They differ only in upper and lower case, and that counts. Enter the group "
                "exactly as your sign-in has it, but never one that everybody has.")
    elif any(map(_is_object_id, groups)) and not any(map(_is_object_id, wanted)):
        hint = ("Your provider sends the ID of a group, not its name. Copy the object ID of your "
                "admin group at the provider. Don't guess from this list.")
    else:
        hint = ("Neither list has a group of the other. Join an admin group at your provider and "
                "sign in again, or correct the entry on People. Enter only a group of admins "
                "there, never one that everybody has.")
    return {"groups": groups, "wanted": wanted, "hint": hint, "fits": admin.is_admin}


def _is_object_id(group: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", group))


@router.get("/proof", dependencies=[Depends(require_setup)])
async def proof(request: Request):
    """Close the setup when the gateway takes the signed-in person as an admin."""
    state = request.app.state
    # Held to the end. While nobody can publish and no version waits, the active one stays.
    async with _open_and_locked(request):
        versions = {v["state"]: v for v in await state.store.list_versions(1)}
        active = versions.get("active")
        if "candidate" in versions or not active or not _is_ours(request, active):
            return await _finish_page(request, "The gateway doesn't run your answers yet. Wait "
                                               "until it does, then sign in again.")
        try:
            answers, base = await _answers(request, to_save=True)
        except StepError as e:                   # nobody can tell whether something changed
            return await _finish_page(request, f"{e}.", is_changed=None)
        # The end of the setup drops the answers, so a change would be lost. The newest version
        # isn't the active one when the gateway refused it. A refused way back leaves no change.
        version = await _published(request)
        if not await _has_no_answers(request) and (
                version["id"] != active["id"]
                or await _is_changed(request, answers, base, active)):
            return await _finish_page(request, "The gateway doesn't have your last change yet. "
                                               "Start the gateway again first, then sign in.")
        if not await _is_settled(request):
            return await _finish_page(request, "The console can't confirm yet that every replica "
                                               "runs this version, so a sign-in proves nothing "
                                               "now. Wait a minute, then sign in again.")
        if not (admin := get_signed_in_admin(request)):
            return await _finish_page(request, "You aren't signed in, or your sign-in has ended. "
                                               "Sign in at the end of this page.")
        if _is_older(request, admin, active):
            when = (" on every replica, or before the setup was opened again"
                    if _is_repair(request) else "")
            return await _finish_page(request, "You signed in before the gateway started with "
                                               f"these answers{when}. Sign in again at the end "
                                               "of this page. If this repeats right after a new "
                                               "sign-in, the gateway's clock differs from the "
                                               "clock of the database or of the console.")
        use_admin_groups_of(active["document"])  # a poll may have put an older list back
        if not admin.is_admin:
            return await _finish_page(request, "You signed in, but you aren't in a group that may "
                                               "change settings.", refusal=_refusal(admin))
        try:
            await GatewayClient(bearer_token=admin.token).list_spend_limits(limit=1)
        except GatewayError as e:
            if e.status_code in (401, 403):
                return await _finish_page(request, f"The gateway refused you as an admin: "
                                                   f"{e.message}", refusal=_refusal(admin))
            return await _finish_page(request, f"The gateway didn't refuse you, but it gave no "
                                               f"answer either. {e.message}", try_proof=True)
        await state.store.complete_setup(f"oidc:{admin.sub}", sign_in_digest(active["document"]),
                                         _reopen_value() or None)
        return RedirectResponse(_end(request), status_code=303)


# These two match any name, so a route with a fixed name goes above them.

@router.get("/{step}", dependencies=[Depends(require_setup)])
async def step_page(request: Request, step: str):
    if step == "unlock":                         # the address of a form, opened without it
        return RedirectResponse("/setup", status_code=303)
    if step in ("back", "publish"):
        return await _finish_page(request, error=WITHOUT_FORM)
    if step not in _steps(request):
        raise HTTPException(404)
    return _step_page(request, step, *await _answers(request))


@router.post("/{step}", dependencies=[Depends(require_setup)])
async def save_step(request: Request, step: str):
    steps = _steps(request)
    if step not in steps:
        raise HTTPException(404)
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    # Out of the form first, so that no message and no page can show a key.
    pasted = {k.removeprefix(KEY_FIELD): form.pop(k) for k in list(form)
              if k.startswith(KEY_FIELD)}
    pasted = {setting: value for setting, value in pasted.items() if value.strip()}
    async with _open_and_locked(request):
        old = None
        try:
            # First, because the copy can become the active version at any time.
            await _refuse_during_a_way_back(request)
            old, base = await _answers(request, to_save=True)
            answers = check_step(step, form, old)
            if pasted:                           # after the check, which drops outdated keys
                _save_keys(request, step, form, pasted, answers)
        except StepError as e:
            message = f"{_readable(str(e))}."
            if pasted and may_paste_key(request):
                message += " Paste the key again, because the page doesn't keep it."
            # As in `unlock`, a typed text may have no bytes, and the page needs them.
            form = {k: v.encode("utf-8", "replace").decode() for k, v in form.items()}
            if old is None:                      # refused before the answers were read
                old, base = await _answers(request)
            return _step_page(request, step, old, base, form, message)
        # When this fails, the new files stay: the database may have the answers that name them.
        await request.app.state.store.save_setup_answers(answers)
    if step == "providers":                      # it saves one row at a time
        return RedirectResponse("/setup/providers", status_code=303)
    warning = None
    if step == "organization":
        warning = await address_warning(answers["organization"]["gateway_url"])
    elif step == "sign_in":
        warning = await discovery_problem(answers["sign_in"]["issuer"])
    after = "finish" if step == steps[-1] else steps[steps.index(step) + 1]
    return RedirectResponse(
        f"/setup/{after}" + (f"?warning={quote(warning)}" if warning else ""), status_code=303)
