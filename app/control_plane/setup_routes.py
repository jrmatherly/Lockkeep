"""The pages of the first setup. Nobody is an admin yet, so the setup code opens them, and each
route starts with `require_setup`.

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
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.auth import SESSION_KEY_UNLOCK, may_ask_for_key, may_paste_key, same_origin
from app.config import settings
from app.control_plane.secret_files import SecretFile, SecretFiles
from app.control_plane.setup_checks import address_warning, discovery_problem, redirect_url
from app.control_plane.setup_document import (
    PROVIDER_FIELDS, SIGN_IN_PRESETS, STEPS, StepError, _as_form, _rows, check_step,
    first_unfinished, missing_secrets, needed_secrets)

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
    "admin_groups": "Who may change settings", "allowed_groups": "Who may use Claude",
    "name": "Name", "base_url": "Address", "region": "Region", "resource": "Resource name",
    "project_id": "Google Cloud project ID", "id": "Model ID", "label": "Label",
    "telemetry_url": "Usage numbers", "desktop": "Also set up Claude Desktop",
}
# The setting of a secret, and its name on the page. A key field is KEY_FIELD and the setting.
KEY_NAMES = {"client_secret": "Client secret", "api_key": "API key",
             "aws_access_key_id": "AWS access key ID",
             "aws_secret_access_key": "AWS secret access key",
             "service_account_json": "Service account key (JSON)"}
KEY_FIELD = "paste_"
KEY_MIN = 8      # a shorter one would black out half of an error text that is searched for keys

WRONG_ORIGIN = ("This form didn't come from the console's own address, so nothing was saved. Open "
                "the console at the address in its PUBLIC_URL setting, or at localhost on the "
                "computer that runs it.")
NO_FOLDER = ("This console has no folder for keys, because SECRETS_DIR isn't set. So you can't "
             "paste a key here.")
PLAIN_HTTP = ("You can't paste a key here, because this page came over plain HTTP, and others on "
              "the network could read the key.")


# ---- the state and the lock ----

def open_setup(app: FastAPI, row: dict) -> None:
    """Take the state from the database. While the setup is open, there is a code for it."""
    if row["completed_at"]:
        app.state.setup_state = "closed"
        return
    app.state.setup_code = settings.setup_token.strip() or secrets.token_urlsafe(16)
    app.state.setup_state = "first_run"
    # Held from the read of the answers to the save, or one of two saves at once would be lost.
    app.state.setup_lock = asyncio.Lock()
    if not settings.setup_token:
        log.warning("this console isn't set up yet. Open %s/setup and enter this setup code: %s",
                    settings.public_url.rstrip("/"), app.state.setup_code)


def setup_state(request: Request) -> Literal["first_run", "reopened", "closed"]:
    return getattr(request.app.state, "setup_state", "closed")


def _code_mark(request: Request) -> str:
    """What the session holds after the unlock. It depends on the code, so a new code ends it."""
    return hashlib.sha256(request.app.state.setup_code.encode()).hexdigest()[:16]


def _is_unlocked(request: Request) -> bool:
    return hmac.compare_digest(str(request.session.get(SESSION_KEY_UNLOCK)).encode(),
                               _code_mark(request).encode())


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


def _page(request: Request, template: str, status: int = 200, **context) -> HTMLResponse:
    return request.app.state.templates.TemplateResponse(
        request, template, context, status_code=status, headers={"Cache-Control": "no-store"})


@router.get("", dependencies=[Depends(_require_open)])
async def setup_page(request: Request):
    if not _is_unlocked(request):
        return _page(request, "setup_unlock.html")
    step = first_unfinished(await _answers(request), may_ask_for_key(request))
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
    request.session[SESSION_KEY_UNLOCK] = _code_mark(request)
    return RedirectResponse("/setup", status_code=303)


# ---- the steps ----

def _key_files(must_read: bool = False) -> dict[str, SecretFile]:
    if not settings.secrets_dir:
        return {}
    try:
        return {f.file: f for f in SecretFiles(Path(settings.secrets_dir)).list()}
    except OSError as e:
        log.warning("the folder for keys can't be read: %s", type(e).__name__)
        if must_read:
            raise StepError("The console can't read its folder for keys, so nothing was saved. "
                            "Check that the folder in SECRETS_DIR exists and lets the console's "
                            "user read it") from None
        return {}


async def _answers(request: Request, to_save: bool = False) -> dict:
    """The stored answers, without the names of key files that are gone. The database can outlive
    the folder, and the gateway couldn't start without such a file. A folder that can't be read
    counts as empty on a page. A save would lose the names for good, so there it is an error."""
    answers = (await request.app.state.store.get_setup())["answers"]
    if not isinstance(answers, dict):
        return {}
    if isinstance(names := answers.get("secrets"), dict):
        files = _key_files(to_save and bool(names))
        answers["secrets"] = {name: file for name, file in names.items()
                              if isinstance(file, str) and file in files}
    return answers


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
    files = _key_files()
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


def _step_page(request: Request, step: str, answers: dict, typed: dict[str, str] | None = None,
               error: str | None = None) -> HTMLResponse:
    may_ask = may_ask_for_key(request)
    unfinished = first_unfinished(answers, may_ask)
    forms = {name: _form_of(answers.get(name)) for name in STEPS}
    providers = [form for row in _rows(answers, "providers")
                 if (form := _form_of(row)).get("name") and form["provider"] in PROVIDERS]
    needed = needed_secrets(answers)
    missing = [{"variable": name.upper(), "setting": needed[name][0], "provider": needed[name][1]}
               for name in missing_secrets(answers)]
    models = [row for row in _rows(answers, "models")
              if isinstance(row.get("upstream_model"), dict)]
    values, saved = typed or forms.get(step, {}), _saved_keys(answers)
    old_preset = forms["sign_in"].get("preset")
    preset = (typed or {}).get("preset") or request.query_params.get("preset") or old_preset
    if step == "sign_in" and preset != old_preset:       # those belong to the other service
        values = typed or {}
        saved = {key: file for key, file in saved.items() if key[1] is not None}
    context = {
        "step": step, "step_names": STEP_NAMES, "unfinished": unfinished,
        "done": STEPS[:STEPS.index(unfinished)] if unfinished else STEPS,
        "error": error, "warning": request.query_params.get("warning"),
        "forms": forms, "values": values, "presets": PRESETS, "preset": preset,
        "sign_in_asks": SIGN_IN_PRESETS, "providers": providers, "provider_names": PROVIDERS,
        "provider_fields": PROVIDER_FIELDS, "auth_choices": AUTH_CHOICES,
        "models": models, "without_model": _without_model(providers, models),
        "labels": LABELS, "key_names": KEY_NAMES, "key_field": KEY_FIELD, "missing": missing,
        "saved": saved, "may_ask": may_ask,
        "no_key": PLAIN_HTTP if settings.secrets_dir else NO_FOLDER,
        "no_key_is_http": bool(settings.secrets_dir),
    }
    if step == "providers":
        context["row"] = _provider_form(request, providers, typed)
    if gateway_url := forms["organization"].get("gateway_url"):
        context["redirect_url"] = redirect_url(gateway_url)
    template = "setup_finish.html" if step == "finish" else "setup.html"
    return _page(request, template, 422 if error else 200, **context)


def _readable(message: str) -> str:
    field, space, rule = message.partition(" ")
    return (f'"{LABELS[field]}"{space}{rule}' if field in LABELS else message).rstrip(".")


def _check_key(setting: str, value: str) -> None:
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
        _check_key(setting, value)
    files, written = SecretFiles(Path(settings.secrets_dir)), {}
    try:
        for setting, value in pasted.items():
            written[names[setting]] = files.write(names[setting], value).file
    except (OSError, ValueError) as e:
        for file in written.values():
            with contextlib.suppress(OSError):
                files.delete(file)
        if isinstance(e, ValueError):
            raise StepError(str(e)) from None
        log.error("a pasted key could not be saved: %s", type(e).__name__)
        raise StepError("The console couldn't write the key to its folder, so nothing was saved. "
                        "Check that the folder in SECRETS_DIR exists, has space, and lets the "
                        "console's user write to it") from None
    old = answers.get("secrets")
    answers["secrets"] = {**(old if isinstance(old, dict) else {}), **written}


@router.get("/finish", dependencies=[Depends(require_setup)])
async def finish_page(request: Request):
    return _step_page(request, "finish", await _answers(request))


# These two match any name, so a route with a fixed name goes above them.

@router.get("/{step}", dependencies=[Depends(require_setup)])
async def step_page(request: Request, step: str):
    if step not in STEPS:
        raise HTTPException(404)
    return _step_page(request, step, await _answers(request))


@router.post("/{step}", dependencies=[Depends(require_setup)])
async def save_step(request: Request, step: str):
    if step not in STEPS:
        raise HTTPException(404)
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    # Out of the form first, so that no message and no page can show a key.
    pasted = {k.removeprefix(KEY_FIELD): form.pop(k) for k in list(form)
              if k.startswith(KEY_FIELD)}
    pasted = {setting: value for setting, value in pasted.items() if value.strip()}
    async with request.app.state.setup_lock:
        _require_open(request)                   # it may have ended while this one waited
        old = None
        try:
            old = await _answers(request, to_save=True)
            answers = check_step(step, form, old)
            if pasted:                           # after the check, which drops outdated keys
                _save_keys(request, step, form, pasted, answers)
        except StepError as e:
            message = f"{_readable(str(e))}."
            if pasted and may_paste_key(request):
                message += " Paste the key again, because the page doesn't keep it."
            # As in `unlock`, a typed text may have no bytes, and the page needs them.
            form = {k: v.encode("utf-8", "replace").decode() for k, v in form.items()}
            if old is None:                      # the folder for keys can't be read
                old = await _answers(request)
            return _step_page(request, step, old, form, message)
        # When this fails, the new files stay: the database may have the answers that name them.
        await request.app.state.store.save_setup_answers(answers)
    if step == "providers":                      # it saves one row at a time
        return RedirectResponse("/setup/providers", status_code=303)
    warning = None
    if step == "organization":
        warning = await address_warning(answers["organization"]["gateway_url"])
    elif step == "sign_in":
        warning = await discovery_problem(answers["sign_in"]["issuer"])
    after = "finish" if step == STEPS[-1] else STEPS[STEPS.index(step) + 1]
    return RedirectResponse(
        f"/setup/{after}" + (f"?warning={quote(warning)}" if warning else ""), status_code=303)
