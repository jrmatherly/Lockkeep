"""The page that replaces a pasted key, or deletes an old one. A new value gets a new file, and a
draft that names it, so it goes through the gateway's canary like any other change.

The value goes from the form into the file and nowhere else. A page, a message and the audit log
show only the name of the key and of its file."""

from __future__ import annotations

from pathlib import Path

import psycopg
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from psycopg_pool import PoolTimeout

from app.auth import may_ask_for_key, may_paste_key, require_admin, same_origin
from app.config import settings
from app.control_plane.model import (
    ConfigError, _at, render_checked, sha256_of, validate_document)
from app.control_plane.policy.fragments import PolicyError
from app.control_plane.policy.sections import check_complete
from app.control_plane.routes import (
    NOT_CONFIGURED, _actor, _base_version, _db_banner, _find_untested_sign_in, _page, _page_base,
    _redirect, _redirect_to, _store)
from app.control_plane.secret_files import SecretFiles, files_used, name_of, with_key_file
from app.control_plane.setup_document import StepError
from app.control_plane.setup_routes import (
    KEY_NAMES, NO_FOLDER, PLAIN_HTTP, WRONG_ORIGIN, check_key, drop_unused_key, key_files,
    last_proven, write_key)
from app.control_plane.store import Store, error_text, log_error
from app.control_plane.validate_gateway_config import _SECRET_KEY, ENV_REF, _refs

router = APIRouter(prefix="/config/secrets", include_in_schema=False,
                   dependencies=[Depends(_find_untested_sign_in)])
PATH = "/config/secrets"
VERSIONS_SHOWN = 5


def _texts(node, setting: str = ""):
    """Each text in a part of the document, with the setting that it is for."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _texts(value, str(key))
    elif isinstance(node, list):
        for value in node:
            yield from _texts(value, setting)
    elif isinstance(node, str):
        yield setting.removesuffix("_path"), node


def _keys_of(document: dict) -> dict[str, dict]:
    """The keys of the sign-in and of the providers that come from a file, by file: the name, the
    setting, and what the key is for."""
    gateway = _at(document, "gateway")
    upstreams = _at(gateway, "upstreams")
    owners = [("the sign-in", _at(gateway, "oidc"))]
    owners += [(u.get("name", u.get("provider")), u.get("auth"))
               for u in (upstreams if isinstance(upstreams, list) else []) if isinstance(u, dict)]
    keys: dict[str, dict] = {}
    for owner, part in owners:
        for setting, text in _texts(part):
            for file in files_used(text) if setting in KEY_NAMES else ():
                key = keys.setdefault(file, {"name": name_of(file), "setting": setting, "for": []})
                key["for"].append(f"{KEY_NAMES[setting]} for {owner}")
    return keys


def _same_name(keys: dict[str, dict]) -> dict[str, str]:
    """For each name that several files of an imported document share, what to do about it."""
    names = [key["name"] for key in keys.values()]
    return {name: f"More than one file has the name {name}, so this page can't tell which one to "
                  "replace. On Gateway config, import the config with a new name in place of the "
                  "file that you want to replace, such as another_name.00000000. Then open that "
                  "draft, select Keys of this version, and paste the new value"
            for name in names if names.count(name) > 1}


def _variables_of(document: dict) -> list[tuple[str, str]]:
    """The variables that hold a key, each with its setting."""
    gateway = _at(document, "gateway")
    parts = {k: v for k, v in gateway.items() if k != "managed"} if isinstance(
        gateway, dict) else {}
    return [(name[2:-1], path) for section, node in parts.items()
            for path, text in _refs(node, section)
            if ".auth." in path or "service_account_json" in path or _SECRET_KEY.search(path)
            for name in ENV_REF.findall(text)]


async def _uses(store: Store) -> tuple[dict[str, str], dict[str, str]]:
    """For each key file that a version names, the versions as a text. And why a file must stay,
    for each one that the gateway or a roll back may need."""
    versions = await store.key_file_uses()
    before = max((v for v in versions if v["state"] == "superseded"), default=None,
                 key=lambda v: (v["published_at"] is not None, v["published_at"], v["id"]))
    proven = await last_proven(store)            # a repair offers this one first
    named: dict[str, list[str]] = {}
    needed = {}
    for v in versions:
        why = {"active": f"the active version {v['id']} uses it",
               "candidate": f"the gateway tries the candidate, version {v['id']}, with it",
               }.get(v["state"])
        if v is before:
            why = f"version {v['id']} uses it, the last one that ran before the active version"
        elif v["id"] == proven:
            why = f"version {v['id']} uses it, the last one whose sign-in worked"
        for file in v["files"]:
            named.setdefault(file, []).append(f"v{v['id']} ({v['state']})")
            if why:
                needed.setdefault(file, why)
    # Empty unless a setup is open.
    answers = (await store.get_setup())["answers"]
    saved = answers.get("secrets") if isinstance(answers, dict) else None
    for file in saved.values() if isinstance(saved, dict) else ():
        if isinstance(file, str):
            needed.setdefault(file, "the open setup uses it")
    texts = {file: ", ".join(ids[:VERSIONS_SHOWN])
             + (f" and {len(ids) - VERSIONS_SHOWN} more" if len(ids) > VERSIONS_SHOWN else "")
             for file, ids in named.items()}
    return texts, needed


@router.get("", response_class=HTMLResponse)
async def secrets_page(request: Request, version: int | None = None, error: str = "",
                       success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    base, active, versions, needed, saved = None, None, {}, {}, None
    try:
        base, active = await _page_base(store, version)
        versions, needed = await _uses(store)
        saved = key_files(must_read=True)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    except StepError as e:
        error = error or f"{e}."
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    document = base["document"] if base else {}
    keys = _keys_of(document)
    page = _page(
        request, "config_secrets.html", admin, nav="secrets", base=base, active=active,
        keys=keys, same_name=_same_name(keys), variables=_variables_of(document), saved=saved,
        versions=versions, needed=needed, has_folder=bool(settings.secrets_dir),
        may_ask=may_ask_for_key(request), plain_http=PLAIN_HTTP,
        error=error or None, success=success or None)
    page.headers["Cache-Control"] = "no-store"
    return page


@router.post("/{name}/replace")
async def replace_key(request: Request, name: str, version: int | None = None):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    try:
        base = await _base_version(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to(PATH, error=_db_banner(e))
    if base is None:
        return _redirect_to(PATH, error="No base version to edit")
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    async with request.app.state.setup_lock:         # nobody deletes the file before its draft
        try:
            if not same_origin(request):
                raise ConfigError(WRONG_ORIGIN)
            if not may_paste_key(request):
                raise ConfigError(PLAIN_HTTP if settings.secrets_dir else NO_FOLDER)
            keys = _keys_of(base["document"])
            if name in (same_name := _same_name(keys)):
                raise ConfigError(same_name[name])
            old = next((file for file, key in keys.items() if key["name"] == name), None)
            if old is None:
                raise ConfigError(f"version {base['id']} doesn't use a key of this name from a "
                                  "file")
            check_complete(form, ("key",))
            check_key(keys[old]["setting"], form["key"])
            new = write_key(name, form["key"])
        except (ConfigError, PolicyError, StepError) as e:
            return _redirect_to(PATH, error=f"Keys: {e}", version=base["id"])
        try:
            document = with_key_file(base["document"], old, new)
            validate_document(document)
            rendered = render_checked(document)
        except (ConfigError, PolicyError) as e:
            drop_unused_key(new.file)
            return _redirect_to(PATH, error=f"Keys: {e}", version=base["id"])
        # When this fails, the file stays: the database may have the draft that names it.
        draft = await store.create_version(document, rendered, sha256_of(rendered), _actor(admin),
                                           f"keys: replace {name}")
        await store.audit(_actor(admin), "key_replace", draft["id"],
                          {"key": name, "file": new.file, "base_version": base["id"]})
    return _redirect_to(PATH, success=f"Version {draft['id']} saved as a draft (new {name})",
                        version=draft["id"])


@router.post("/delete")
async def delete_key(request: Request, version: int | None = None):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    form = await request.form()
    async with request.app.state.setup_lock:         # no version starts to need the file meanwhile
        try:
            if not same_origin(request):
                raise ConfigError(WRONG_ORIGIN)
            file = form.get("file")
            if file not in key_files(must_read=True):
                raise ConfigError("there is no such key file, so nothing was deleted")
            _, needed = await _uses(store)
            if file in needed:
                raise ConfigError(f"{file} was not deleted, because {needed[file]}")
            SecretFiles(Path(settings.secrets_dir)).delete(file)
        except (ConfigError, StepError) as e:
            return _redirect_to(PATH, error=f"Keys: {e}", version=version)
        except (psycopg.Error, PoolTimeout) as e:
            return _redirect_to(PATH, error=_db_banner(e), version=version)
        except OSError as e:
            return _redirect_to(PATH, version=version, error=(
                f"Keys: the console couldn't delete {file} ({type(e).__name__}). Check that the "
                "folder in SECRETS_DIR lets the console's user write to it"))
        try:
            await store.audit(_actor(admin), "key_delete", None,
                              {"key": name_of(file), "file": file})
        except (psycopg.Error, PoolTimeout) as e:
            log_error(e, f" after {file} was deleted")
            return _redirect_to(PATH, version=version, error=(
                f"Keys: {file} is deleted, but Recent changes doesn't show it, because of a "
                f"database error: {error_text(e)}"))
    return _redirect_to(PATH, success=f"{file} is deleted", version=version)
