"""Admin pages for config versions: import, list + audit tail, view + diff,
publish, cancel, rollback. POST-redirect-GET with ?error= / ?success= like
spend_limits_create. Every mutation audits as oidc:<sub>; page views do not
(they are mutations only). Templates come from app.state.templates -- the one Jinja env.

Authorization: unlike the spend-limit routes, these writes never round-trip to
the gateway, so require_admin (the token's groups claim, unverified signature)
is the ONLY gate. The token is gateway-issued via the device flow and the
cookie is signed, so somebody who is removed from an admin group stays an admin
until the token ends."""

from __future__ import annotations

import difflib
import json
import logging
import re
from collections.abc import Callable
from urllib.parse import quote

import psycopg
import yaml
from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from psycopg_pool import PoolTimeout

from app.auth import lockout_problem, require_admin
from app.config import settings
from app.control_plane import strict_json
from app.control_plane.device_files import (allows_desktop, allows_gateway_only,
                                            device_files, zip_bytes)
from app.control_plane.fleet import (
    PERMITTED_POLICY_KEYS,
    POLICY_KEY_ALIASES,
    USER_CONSENT_KEYS,
    check_fleet_shape,
    import_fleet,
    inert_policy_keys,
    lane_reach,
    remove_catalog_entry,
    remove_policy_key,
    resolve,
    set_grants,
    set_inference,
    set_models,
    set_policy_key,
    upsert_catalog_entry,
)
from app.control_plane.fleet_sections import sections
from app.control_plane.model import (
    ConfigError,
    _at,
    attach_policy,
    document_fleet,
    document_gateway,
    document_has_policy,
    document_mcp,
    document_site,
    drop_rendered_groups,
    count_warnings,
    document_warnings,
    check_rendered,
    import_gateway_yaml,
    render_checked,
    served_key_default,
    served_key_sources,
    sha256_of,
    validate_document,
)
from app.control_plane.catalog import (
    add_model,
    catalog_problem,
    catalog_view,
    map_model,
    promote_model,
    relabel_model,
    remove_model,
    upstream_names,
)
from app.control_plane.mcp import explain, ungranted
from app.control_plane.policy.export import export_tree, tar_bytes
from app.control_plane.policy.fragments import PolicyError, render_fragments, stored_part
from app.control_plane.policy.merge import settings_under
from app.control_plane.policy.sections import (
    PROTECTION, SECTIONS, TEMPLATE_SWITCHES, TEMPLATES, apply_section, check_complete,
    section_form, template_of)
from app.control_plane.secret_files import files_used
from app.control_plane.setup_document import StepError
from app.control_plane.setup_routes import (
    last_proven, missing_keys, older_keys, sign_in_digest)
from app.control_plane.site import ORGANIZATION_KEYS, set_organization, site_yaml, validate_site
from app.control_plane.starter import DEPLOYMENT_ID, starter_sections, written_id
from app.control_plane.store import (
    PRUNE_POD, STALE_POD, Store, StoreError, error_text, log_error)
from app.control_plane.tiers import (
    HELD_OUT_CLAUDE, HELD_OUT_DESKTOP, SAME, TIERS, apply_tier, differences, looser_above,
    row_settings, row_tier)
from app.gateway_client import GatewayClient, GatewayError


async def _untested_sign_in(store: Store) -> tuple[dict | None, int | None]:
    """The active version, if nobody has signed in with its settings yet. With it the ID of the
    last version whose sign-in worked, which the banner offers as the way back."""
    proven = (await store.get_setup())["proven_sign_in"]
    active = await store.get_active() if proven else None
    if active is None or sign_in_digest(active["document"]) == proven:
        return None, None
    return active, await last_proven(store)


async def _find_untested_sign_in(request: Request) -> None:
    """Whether nobody has signed in with the active version's settings yet. base.html then warns on
    each page, because the next person may be locked out."""
    store = getattr(request.app.state, "store", None)
    if request.method != "GET" or store is None or not require_admin(request):
        return
    try:
        active, back_to = await _untested_sign_in(store)
        if active is None:
            return
        target = await store.get_version(back_to) if back_to else None
        request.state.untested_sign_in = {
            "version": active["id"], "back_to": back_to,
            "older_keys": (older_keys(files_used(active["document"]), target)
                           if target else ""),
            "is_settled": bool(await store.settled_version())}
    except psycopg.Error as e:                   # the page has its own queries, and its own banner
        log_error(e, " while looking for an untested sign-in")


router = APIRouter(include_in_schema=False, dependencies=[Depends(_find_untested_sign_in)])
NOT_CONFIGURED = "Control plane is not configured on this deployment"
# /config lists this many newest versions (+ active/candidate) and audit events;
# ?versions=all / ?changes=all list every one.
ROWS_SHOWN = 10


def _redirect(error: str | None = None, success: str | None = None) -> RedirectResponse:
    if error:
        return RedirectResponse(f"/config?error={quote(error)}", status_code=303)
    return RedirectResponse(f"/config?success={quote(success or '')}", status_code=303)


def _store(request: Request) -> Store | None:
    return getattr(request.app.state, "store", None)


def _actor(admin) -> str:
    return f"oidc:{admin.sub}"


def _db_banner(e: Exception) -> str:
    """A banner with the tables left empty, never a bare 500, and the stack in the server log."""
    log_error(e)
    return f"Control plane database error: {error_text(e)}"


def _page(request: Request, template: str, admin, nav: str = "config", **context):
    return request.app.state.templates.TemplateResponse(
        request, template, {"admin": admin, "active_nav": nav, **context}
    )


@router.get("/config", response_class=HTMLResponse)
async def config_page(request: Request, error: str = "", success: str = "",
                      versions_q: str = Query("", alias="versions"),
                      changes_q: str = Query("", alias="changes")):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    all_versions, all_changes = versions_q == "all", changes_q == "all"
    versions, audit, pods, versions_total, changes_total = [], [], [], 0, 0
    if store is not None:
        try:
            versions = await store.list_versions(None if all_versions else ROWS_SHOWN)
            await count_warnings(store.warning_counts, versions)
            versions_total = await store.count_versions()
            audit = await store.list_audit(None if all_changes else ROWS_SHOWN)
            changes_total = await store.count_audit()
            active = next((v for v in versions if v["state"] == "active"), None)
            in_use = files_used(active["document"]) if active else set()
            for v in versions:
                v["older_keys"] = older_keys(in_use, v)
            for p in await store.list_pods():
                # No poll in STALE_POD (rolled, crashed, or cannot reach us): do not judge
                # its sha against active -- see STALE_POD in store.py.
                if p["stale"]:
                    served = "stale"
                # No sha = the pod applied nothing versioned yet: still booting, or serving
                # its last-good / the mounted fallback (both report sha None) -- the page
                # cannot tell which, so it says neither.
                elif not p["current_sha"]:
                    served = "unversioned"
                elif active and not p["may_differ"] and p["current_sha"] == active["rendered_sha"]:
                    served = "active"
                else:
                    served = "behind"
                pods.append({**p, "served": served})
        except (psycopg.Error, PoolTimeout) as e:
            error = _db_banner(e)
    return _page(
        request, "config.html", admin,
        configured=store is not None,
        versions=versions, versions_total=versions_total, all_versions=all_versions,
        audit=audit, changes_total=changes_total, all_changes=all_changes, rows_shown=ROWS_SHOWN,
        pods=pods, stale_pod=STALE_POD, prune_pod=PRUNE_POD,
        error=error or None, success=success or None,
    )


@router.post("/config/import")
async def config_import(request: Request, text: str = Form(..., alias="yaml"),
                        note: str = Form("")):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    try:
        doc = import_gateway_yaml(text)
        # The pasted YAML holds only the gateway section. The others come from the version that
        # the editor pages show, or an import would drop them without a word.
        base, active = await _page_base(store, None)
        kept = {k: v for k, v in base["document"].items() if k != "gateway"} if base else {}
        replaced = []
        if "policy" in kept and "managed" in doc["gateway"]:
            if active:
                raise ConfigError(
                    f"managed: is derived from /config/policy since v{active['id']}; "
                    "remove that block from the YAML"
                )
            # Not refused: a recovery imports the gateway.yaml of an export, which has the block.
            replaced = [k for k in ("policy", "mcp") if kept.pop(k, None) is not None]
        doc.update(kept)
        # A pasted managed block needs the lists beside it.
        dropped = drop_rendered_groups(doc["gateway"], base) if document_has_policy(doc) else []
        validate_document(doc)
        rendered = render_checked(doc)
    except ConfigError as e:
        return _redirect(error=f"Import rejected: {e}")
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect(error=_db_banner(e))
    v = await store.create_version(doc, rendered, sha256_of(rendered), _actor(admin), note.strip())
    await store.audit(_actor(admin), "import", v["id"], {"note": note.strip()})
    done = f"Version {v['id']} saved as a draft"
    if kept:
        done += f". It keeps these sections of version {base['id']}: {', '.join(kept)}"
    if replaced:
        done += (f". The pasted managed block replaces these sections of version {base['id']}: "
                 f"{', '.join(replaced)}")
    if dropped:
        done += (". It leaves out the groups lists that the console wrote for "
                 f"{', '.join(dropped)}")
    return _redirect(success=done)


def _redirect_to(path: str, error: str | None = None, success: str | None = None,
                 version: int | None = None) -> RedirectResponse:
    """Back to an editor page, staying on the version being edited so the next save builds on
    the draft just created rather than on the active version."""
    q = []
    if error:
        q.append(f"error={quote(error)}")
    if success:
        q.append(f"success={quote(success)}")
    if version is not None:
        q.append(f"version={version}")
    # No bare trailing "?" on a query-less redirect.
    return RedirectResponse(f"{path}{'?' + '&'.join(q) if q else ''}", status_code=303)


async def _base_version(store: Store, version_id: int | None) -> dict | None:
    if version_id is not None:
        return await store.get_version(version_id)
    return await store.get_active()


async def _page_base(store: Store, version_id: int | None) -> tuple[dict | None, dict | None]:
    """The version an editor page shows, and the active one. With none active it shows the
    newest. Only pages fall back: a form carries the version its page showed, and one
    that carries none is refused, because the newest may have changed since."""
    active = await store.get_active()
    if version_id is not None:
        return await store.get_version(version_id), active
    return active or next(iter(await store.list_versions(1)), None), active


@router.get("/config/policy", response_class=HTMLResponse)
async def policy_page(request: Request, version: int | None = None,
                      error: str = "", success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    base, active = None, None
    try:
        base, active = await _page_base(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    has_policy = base is not None and document_has_policy(base["document"])
    policy = base["document"]["policy"] if has_policy else None
    forms = {}
    try:
        with stored_part("policy"):
            forms = {name: section_form(policy, name) for name in SECTIONS
                     } if policy is not None else {}
    except PolicyError as e:
        policy, error = None, error or f"Managed policy: {e}"
    tier_changes = {}
    try:
        with stored_part("policy or fleet"):
            tier_changes = {name: differences(base["document"], name) for name in TIERS
                            } if policy is not None else {}
    except PolicyError as e:
        error = error or f"Tier: {e}"
    return _page(
        request, "config_policy.html", admin, nav="policy", base=base, tier_changes=tier_changes,
        active=active, policy=policy, sections=SECTIONS, forms=forms,
        protection=PROTECTION, protection_templates=TEMPLATES,
        template_switches=TEMPLATE_SWITCHES,
        template_of=template_of,
        error=error or None, success=success or None,
    )


# Above /config/policy/{section}, which would answer for it.
@router.post("/config/policy/start")
async def policy_start(request: Request, version: int | None = None):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    try:
        base = await _base_version(store, version)
        active = await store.get_active()
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to("/config/policy", error=_db_banner(e))
    if base is None:
        return _redirect_to("/config/policy", error="No base version to add a policy section to")
    if document_has_policy(base["document"]):
        return _redirect_to("/config/policy", version=base["id"],
                            error=f"Version {base['id']} already has a policy section")
    if active and document_has_policy(active["document"]):
        return _redirect_to("/config/policy", version=active["id"],
                            error=f"The active version {active['id']} already has a policy "
                                  "section. Publishing a draft made from another version would "
                                  "replace it")
    try:
        gateway = document_gateway(base["document"])
        new_sections = starter_sections(gateway)
        if (fleet := document_fleet(base["document"])) is not None:  # can exist without a policy
            check_fleet_shape(fleet)
            new_sections["fleet"] = {**fleet, "policy": {"disableBypassPermissionsMode": True,
                                                         **(written_id(gateway) or {}),
                                                         **fleet["policy"]}}
        doc = attach_policy(base["document"], **new_sections)
        rendered = render_checked(doc)
    except ConfigError as e:
        return _redirect_to("/config/policy", error=f"Recommended settings: {e}",
                            version=base["id"])
    new = await store.create_version(doc, rendered, sha256_of(rendered), _actor(admin),
                                     "policy: recommended settings")
    await store.audit(_actor(admin), "policy_start", new["id"], {"base_version": base["id"]})
    return _redirect_to(
        "/config/policy", version=new["id"],
        success=f"Version {new['id']} saved as a draft with the recommended settings",
    )


# Above /config/policy/{section} too.
@router.post("/config/policy/tier")
async def policy_tier(request: Request, version: int | None = None):
    def change(document: dict, form: dict) -> tuple[dict, str]:
        check_complete(form, ("tier",))
        if (name := form["tier"]) not in TIERS:
            *others, last = TIERS
            raise PolicyError(f"choose {', '.join(others)} or {last}")
        with stored_part("policy or fleet"):
            return apply_tier(document, name), f"policy: tier {name}"
    return await _policy_save(request, version, "tier", "Tier", change)


@router.post("/config/policy/{section}")
async def policy_save(request: Request, section: str, version: int | None = None):
    def change(document: dict, form: dict) -> tuple[dict, str]:
        with stored_part("policy"):
            policy = apply_section(document["policy"], section, form)
        return {**document, "policy": policy}, f"policy: {section}"
    title = SECTIONS[section].title if section in SECTIONS else "Policy"
    return await _policy_save(request, version, section, title, change)


async def _policy_save(request: Request, version: int | None, section: str, title: str,
                       change: Callable[[dict, dict], tuple[dict, str]]) -> RedirectResponse:
    """Save a draft with what `change` makes of the base version's document and the form. It also
    gives the draft's note."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    try:
        base = await _base_version(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to("/config/policy", error=_db_banner(e))
    if base is None or not document_has_policy(base["document"]):
        return _redirect_to("/config/policy",
                            error="No base version with a policy section to edit",
                            version=base["id"] if base else None)
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    try:
        doc, note = change(base["document"], form)
        validate_document(doc)
        rendered = render_checked(doc)
    except (PolicyError, ConfigError) as e:
        return _redirect_to("/config/policy", error=f"{title}: {e}", version=base["id"])
    new = await store.create_version(
        doc, rendered, sha256_of(rendered), _actor(admin), note,
    )
    await store.audit(_actor(admin), "policy_edit", new["id"],
                      {"section": section, "base_version": base["id"]})
    return _redirect_to(
        "/config/policy",
        success=f"Version {new['id']} saved as a draft ({note})", version=new["id"],
    )


# NOTE: this covers the GATEWAY lane only -- the fragment tree and the derived `managed:` block.
# It does NOT diff the document's `fleet` section. An edit to a gateway-accepted
# `fleet.policy` key shows up in the served-block diff (the desktop block is derived from it), but
# a `fleet.mcp` / `fleet.inference` edit or a refused key isn't in these diffs -- including a
# rollback that drops an optional policy key. The page then only says that Fleet lane differs.
def _policy_diffs(active: dict | None, v: dict) -> tuple[str | None, str | None]:
    """Fragment-tree diff and served-block diff between the active version and v."""
    def tree(doc):
        return render_fragments(doc["policy"]) if document_has_policy(doc) else {}

    def block(row):
        # The pods serve the STORED text. Re-rendering here would show a version as carrying
        # keys it never served whenever the render rules have changed since it was saved.
        # `row` is None when there is no active version -- the diff is then one-sided.
        # sort_keys: a SEMANTIC diff of the served block. The derived block's key order is
        # merge order, the hand-authored one's is the author's; that is not a change.
        # row["rendered"], not row.get(): `rendered` is NOT NULL and both callers SELECT *, so
        # a missing key means someone passed a projected row (store.list_versions/list_published
        # omit it deliberately). Failing loud beats rendering {} -- an empty diff reads as
        # "the managed block is unchanged" when the truth is "not fetched".
        managed = yaml.safe_load(row["rendered"]).get("managed", {}) if row else {}
        return yaml.safe_dump(managed, sort_keys=True, width=1000)

    a_doc = active["document"] if active else {"gateway": {}}
    if not (document_has_policy(a_doc) or document_has_policy(v["document"])):
        return None, None
    a_tree, v_tree = tree(a_doc), tree(v["document"])
    chunks = []
    for path in sorted(set(a_tree) | set(v_tree)):
        chunks.append("".join(difflib.unified_diff(
            a_tree.get(path, "").splitlines(keepends=True),
            v_tree.get(path, "").splitlines(keepends=True),
            fromfile=f"active/{path}", tofile=f"v{v['id']}/{path}")))
    managed = "".join(difflib.unified_diff(
        block(active).splitlines(keepends=True), block(v).splitlines(keepends=True),
        fromfile="active managed:", tofile=f"v{v['id']} managed:"))
    return "".join(chunks) or None, managed or None


@router.get("/config/versions/{version_id}", response_class=HTMLResponse)
async def config_version(request: Request, version_id: int):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    v = await store.get_version(version_id)
    if v is None:
        return _redirect(error=f"Version {version_id} does not exist")
    active = await store.get_active()
    diff = None
    if active and active["id"] != v["id"]:
        diff = "".join(
            difflib.unified_diff(
                active["rendered"].splitlines(keepends=True),
                v["rendered"].splitlines(keepends=True),
                fromfile=f"active (v{active['id']})",
                tofile=f"v{v['id']}",
            )
        )
    try:
        fragment_diff, managed_diff = _policy_diffs(active, v)
    except Exception as e:                       # noqa: BLE001
        # A stored policy that no longer renders degrades the diff panels, never the page.
        logging.getLogger("uvicorn.error").exception("policy diff of v%s failed", version_id)
        fragment_diff, managed_diff = f"(policy diff unavailable: {type(e).__name__})", None
    return _page(request, "config_version.html", admin, v=v, active=active, diff=diff,
                 warnings=document_warnings(v["document"], v["rendered"]),
                 fragment_diff=fragment_diff, managed_diff=managed_diff,
                 site_differs=active is not None
                 and active["document"].get("site") != v["document"].get("site"))


def _check_candidate(version: dict, admin) -> None:
    """Refuse a version that must not reach the gateway from this person."""
    check_rendered(version["rendered"])          # save AND publish
    if problem := lockout_problem(version["document"], admin.groups, admin.email):
        raise ConfigError(problem)
    try:
        names = missing_keys(version["document"])
    except StepError as e:
        raise ConfigError(str(e)) from None
    if names:
        raise ConfigError(f"the key file is gone for {names}, and the gateway can't start without "
                          "it. Open the version, select Keys of this version, and paste the key "
                          "again. That makes a new draft. Publish the draft, not this version")


@router.post("/config/versions/{version_id}/publish")
async def config_publish(request: Request, version_id: int):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    version = await store.get_version(version_id)
    if version is None:
        return _redirect(error=f"Version {version_id} does not exist")
    try:
        async with request.app.state.setup_lock:     # so no key file goes between the two
            _check_candidate(version, admin)
            await store.submit_candidate(version_id)
    except (ConfigError, StoreError) as e:
        return _redirect(error=str(e))
    await store.audit(_actor(admin), "publish", version_id, {})
    return _redirect(
        success=f"Version {version_id} is the candidate. One gateway replica tries it first"
    )


@router.post("/config/versions/{version_id}/cancel")
async def config_cancel(request: Request, version_id: int):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    try:
        await store.cancel_candidate(version_id)
    except StoreError as e:
        return _redirect(error=str(e))
    await store.audit(_actor(admin), "cancel", version_id, {})
    return _redirect(success=f"Version {version_id} is a draft again")


@router.post("/config/versions/{version_id}/rollback")
async def config_rollback(request: Request, version_id: int):
    """Copy an older version's document into a new draft and submit it, so the
    history stays append-only and the rollback itself is a version."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    source = await store.get_version(version_id)
    if source is None:
        return _redirect(error=f"Version {version_id} does not exist")
    async with request.app.state.setup_lock:     # so no key file goes between check and submit
        try:
            _check_candidate(source, admin)      # refuse BEFORE a draft exists; nothing to audit
        except ConfigError as e:
            return _redirect(error=f"Rollback to v{source['id']} refused: {e}")
        # Copy the stored text, don't re-render: the render rules or the key order may have changed
        # since, and a rollback must diff as "identical to vN".
        new = await store.create_version(
            source["document"], source["rendered"], source["rendered_sha"], _actor(admin),
            f"rollback to v{source['id']}",
        )
        # Audit the draft before trying to publish it: the draft exists either way.
        await store.audit(_actor(admin), "rollback", new["id"], {"from_version": source["id"]})
        try:
            await store.submit_candidate(new["id"])
        except StoreError as e:
            return _redirect(error=f"Draft v{new['id']} created but not published: {e}")
    return _redirect(success=f"Version {new['id']} (copy of v{source['id']}) is the candidate")


@router.get("/config/versions/{version_id}/export.tar")
async def config_export(request: Request, version_id: int):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    v = await store.get_version(version_id)
    if v is None:
        return _redirect(error=f"Version {version_id} does not exist")
    try:
        tree = export_tree(v["document"])
    except PolicyError as e:
        return _redirect(error=str(e))
    return Response(
        tar_bytes(tree), media_type="application/x-tar",
        headers={"Content-Disposition": f'attachment; filename="client-policies-v{v["id"]}.tar"'},
    )


@router.get("/config/versions/{version_id}/site.yaml")
async def config_site_yaml(request: Request, version_id: int):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    v = await store.get_version(version_id)
    if v is None:
        return _redirect(error=f"Version {version_id} does not exist")
    if "site" not in v["document"]:
        return _redirect(error=f"Version {version_id} has no site section")
    try:
        validate_site(v["document"]["site"])
    except ConfigError as e:
        return _redirect(error=f"Version {version_id}: {e}")
    return Response(site_yaml(v["document"]), media_type="application/yaml",
                    headers={"Content-Disposition": 'attachment; filename="site.yaml"'})


def _granted_to(mcp) -> dict[str, list[str]]:
    """catalog name -> who gets it, for the inventory table. Computed
    here rather than in Jinja: a template that mutates a list inside a loop to build this
    is the kind of thing that reads fine and breaks quietly."""
    everyone = (mcp or {}).get("everyone", [])
    out = {n: ["everybody"] if n in everyone else [] for n in (mcp or {}).get("catalog", {})}
    for g in (mcp or {}).get("grants", []):
        for n in g.get("servers", []):
            if n in out and n not in everyone:
                out[n].append(g.get("note") or g["group"])
    return out


@router.get("/config/mcp", response_class=HTMLResponse)
async def mcp_page(request: Request, version: int | None = None,
                   error: str = "", success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    base, active = None, None
    try:
        base, active = await _page_base(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    mcp = document_mcp(base["document"]) if base else None
    unused, granted_to = [], {}
    try:
        with stored_part("mcp"):
            if mcp is not None:
                # validate_mcp allows either to be absent.
                mcp = {"catalog": {}, "grants": [], **mcp}
                if not (isinstance(mcp["catalog"], dict) and isinstance(mcp["grants"], list)):
                    raise PolicyError("the mcp section is damaged. Start from an earlier version")
            unused = ungranted(mcp) if mcp else []
            granted_to = _granted_to(mcp)
    except PolicyError as e:
        mcp, error = None, error or f"MCP catalog: {e}"
    return _page(
        request, "config_mcp.html", admin, nav="mcp", base=base, active=active, mcp=mcp,
        ungranted=unused, granted_to=granted_to, error=error or None, success=success or None,
    )


@router.post("/config/mcp/catalog")
async def mcp_catalog_save(request: Request, version: int | None = None):
    """`version` makes saves CHAIN: saving the catalog produces a draft, and the forms of Who gets
    what then post ?version=<that draft>, so that a row can name the new servers."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect_to("/config/mcp", error=NOT_CONFIGURED)
    try:
        base = await _base_version(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to("/config/mcp", error=_db_banner(e))
    if base is None or not document_has_policy(base["document"]):
        return _redirect_to("/config/mcp", error="No base version with a policy section to edit",
                            version=base["id"] if base else None)
    raw = (await request.form()).get("catalog")
    if not isinstance(raw, str):
        return _redirect_to("/config/mcp", error="MCP catalog: nothing submitted",
                            version=base["id"])
    doc = dict(base["document"])
    try:
        doc["mcp"] = {**(document_mcp(doc) or {"grants": []}), "catalog": strict_json.loads(raw)}
        validate_document(doc)
        rendered = render_checked(doc)
    except json.JSONDecodeError as e:
        return _redirect_to(
            "/config/mcp", error=f"MCP catalog: not valid JSON ({e.msg} at line {e.lineno})",
            version=base["id"])
    except (PolicyError, ConfigError) as e:
        return _redirect_to("/config/mcp", error=f"MCP catalog: {e}", version=base["id"])
    new = await store.create_version(doc, rendered, sha256_of(rendered),
                                     _actor(admin), "mcp: catalog")
    await store.audit(_actor(admin), "mcp_edit", new["id"],
                      {"section": "catalog", "base_version": base["id"]})
    return _redirect_to("/config/mcp",
                        success=f"Version {new['id']} saved as a draft (mcp: catalog)",
                        version=new["id"])


# ---- /config/audiences: the rows of mcp.grants, and the servers for everybody ---------------

@router.get("/config/audiences", response_class=HTMLResponse)
async def audiences_page(request: Request, version: int | None = None, row: int | None = None,
                         error: str = "", success: str = "", groups: str | None = None):
    """`row` is the number of the row that the form shows. `groups` are those of one person, and
    None if nobody asked."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    base, active = None, None
    try:
        base, active = await _page_base(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    picked = (None if groups is None else
              [g.strip() for g in groups.splitlines() if g.strip()])
    view = None
    if base and document_has_policy(base["document"]):
        try:
            with stored_part("policy, mcp or fleet"):
                view = _audiences(base["document"], picked)
        except PolicyError as e:
            error = error or f"Who gets what: {e}"
    rows = view["rows"] if view else []
    return _page(
        request, "config_audiences.html", admin, nav="audiences", base=base, active=active,
        view=view, picked=picked or [], tiers=[SAME, *TIERS],
        held_out=[*HELD_OUT_CLAUDE, *HELD_OUT_DESKTOP],
        edited=rows[row - 1] if row and 0 < row <= len(rows) else None,
        error=error or None, success=success or None,
    )


def _audiences(document: dict, picked: list[str] | None) -> dict:
    """What the page shows of a version. It raises on a damaged one."""
    mcp = {"catalog": {}, "grants": [], "everyone": [], **(document_mcp(document) or {})}
    if not (isinstance(mcp["catalog"], dict) and isinstance(mcp["grants"], list)
            and isinstance(mcp["everyone"], list)):
        raise PolicyError("the mcp section is damaged. Start from an earlier version")
    document = {**document, "mcp": mcp}
    names = settings.group_names
    rows = [{"number": i, "group": g["group"], "note": g.get("note") or "",
             "name": g.get("note") or names.get(g["group"], g["group"]),
             "servers": list(g["servers"]), "tier": row_tier(g)}
            for i, g in enumerate(mcp["grants"], 1)]
    found = None if picked is None else explain(document, picked)
    if found:
        for part in (found, *found["hidden"]):
            part["row"] = rows[part["number"] - 1] if part["number"] else None
    allowed = _at(document, "gateway", "oidc", "allowed_groups")
    allowed = [g for g in allowed if isinstance(g, str)] if isinstance(allowed, list) else []
    return {
        "rows": rows, "catalog": list(mcp["catalog"]), "everyone": mcp["everyone"],
        "grants": mcp["grants"], "found": found,
        "default": [n for n in TIERS if not differences(document, n)] or ["Custom"],
        "looser": [(rows[i], [rows[j] for j in below]) for i, below in looser_above(document)],
        "has_desktop": "fleet" in document,
        "reaches_code_tab": settings_under(document["policy"]["lanes"]["gateway"]) == "code",
        "allowed_groups": allowed,
        "known_groups": allowed or list(names),
    }


def _row_from_form(row: dict, form) -> dict:
    """`row` with what the form of a row says. Settings that no tier has stay under Custom."""
    picked = [name for name in form.getlist("servers") if name]
    stored = [name for name in row.get("servers", []) if name in picked]     # keeps their order
    new = {**row, "group": form["group"].strip(), "note": form["note"].strip(),
           "servers": list(dict.fromkeys(stored + picked))}
    if not new["note"]:
        del new["note"]
    if (tier := form["tier"]) != row_tier(row):
        new.pop("settings", None)
        if tier in TIERS:
            new["settings"] = row_settings(tier)
        elif tier != SAME:
            raise PolicyError(f"choose {', '.join((SAME, *TIERS))}")
    if not new["servers"] and "settings" not in new:
        raise PolicyError("choose a server or a tier. A row without both changes nothing")
    return new


AUDIENCE_FORMS = {"add": ("group", "note", "servers", "tier"),
                  "save": ("row", "group", "note", "servers", "tier"),
                  "move": ("row", "direction"), "remove": ("row",),
                  "everyone": ("servers",), "raw": ("grants",)}


def _edit_audiences(document: dict, action: str, form) -> dict:
    """The document after one form of the page. `row` is the group of a stored row."""
    if action not in AUDIENCE_FORMS:
        raise PolicyError("the page has no such form, so nothing was saved")
    check_complete(form, AUDIENCE_FORMS[action])
    if not all(isinstance(value, str) for _, value in form.multi_items()):
        raise PolicyError("a field holds a file, so nothing was saved")
    if not document_has_policy(document):
        raise PolicyError("this version has no policy section. Add one on Managed policy")
    mcp = {"catalog": {}, **(document_mcp(document) or {})}
    rows = list(mcp.get("grants", []))
    if action == "raw":
        try:
            rows = strict_json.loads(form["grants"])
        except json.JSONDecodeError as e:
            raise PolicyError(f"not valid JSON ({e.msg} at line {e.lineno})") from None
        for row in rows if isinstance(rows, list) else ():   # a group matches exactly
            if isinstance(row, dict) and isinstance(row.get("group"), str):
                row["group"] = row["group"].strip()
    elif action == "everyone":
        mcp["everyone"] = [name for name in form.getlist("servers") if name]
    elif action == "add":
        rows.append(_row_from_form({}, form))
    else:
        at = next((i for i, row in enumerate(rows) if row["group"] == form["row"]), None)
        if at is None:
            raise PolicyError("this version has no such row. Reload the page and try again")
        if action == "save":
            rows[at] = _row_from_form(rows[at], form)
        elif action == "remove":
            del rows[at]
        else:
            if form["direction"] not in ("up", "down"):
                raise PolicyError("a row moves up or down")
            to = at + (1 if form["direction"] == "down" else -1)
            if not 0 <= to < len(rows):
                raise PolicyError("this row can't move further")
            rows[at], rows[to] = rows[to], rows[at]
    return {**document, "mcp": {**mcp, "grants": rows}}


@router.post("/config/audiences/{action}")
async def audience_save(request: Request, action: str, version: int | None = None):
    form = await request.form()

    def op(document: dict) -> dict:
        with stored_part("mcp"):
            new = _edit_audiences(document, action, form)
        if action == "raw":
            return new
        try:
            validate_document(new)
        except ConfigError as e:                 # the page counts the rows from 1
            raise ConfigError(re.sub(r"mcp\.grants\[(\d+)\]",
                                     lambda m: f"row {int(m[1]) + 1}", str(e))) from None
        return new
    group = form.get("row") or form.get("group")
    return await _section_save(
        request, version, "/config/audiences", "Who gets what", "audience_edit", op,
        f"who gets what: {action}",
        {"action": action, **({"group": group.strip()} if isinstance(group, str) else {})})


@router.post("/config/mcp/grants")
async def mcp_grants_save(request: Request, version: int | None = None):
    return await audience_save(request, "raw", version)


@router.get("/config/models", response_class=HTMLResponse)
async def models_catalog_page(request: Request, version: int | None = None,
                              error: str = "", success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    base, active = None, None
    try:
        base, active = await _page_base(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    if base and not error and (problem := catalog_problem(base["document"])):
        error = f"Model catalog: {problem}"
    return _page(
        request, "config_models.html", admin, nav="models_catalog", base=base, active=active,
        rows=catalog_view(base["document"]) if base else [],
        upstreams=upstream_names(base["document"]) if base else [],
        error=error or None, success=success or None,
    )


def _provider_ids(form) -> dict[str, str]:
    """Two parallel lists, because a provider's name can hold any character."""
    check_complete(form, ("upstream", "upstream_id"))
    names, ids = form.getlist("upstream"), form.getlist("upstream_id")
    if len(names) != len(ids) or not all(isinstance(x, str) for x in names + ids):
        raise ConfigError("the form must have one upstream_id for each upstream")
    return dict(zip(names, ids))


async def _catalog_save(request: Request, action: str, version: int | None):
    """One draft per edit, chained with ?version= exactly as the MCP catalog->grants pair is:
    a second edit should build on the draft just created, not on the active version."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect_to("/config/models", error=NOT_CONFIGURED)
    try:
        base = await _base_version(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to("/config/models", error=_db_banner(e))
    if base is None:
        return _redirect_to("/config/models", error="No base version to edit")
    form = await request.form()
    model_id = form.get("model_id", "")
    label = form.get("label", "")
    if not isinstance(model_id, str) or not isinstance(label, str):
        return _redirect_to("/config/models", error="Model catalog: nothing submitted",
                            version=base["id"])
    # catalog.py strips before writing the document; the note and the audit row record the id
    # that actually landed, not the raw form value.
    model_id = model_id.strip()
    try:
        # Without a usable provider the page has no provider fields, so say that and not "reload".
        if action in ("add", "map") and (problem := catalog_problem(base["document"])):
            raise ConfigError(problem)
        if action == "add":
            doc = add_model(base["document"], model_id, label, _provider_ids(form))
        elif action == "map":
            doc = map_model(base["document"], model_id, _provider_ids(form))
        elif action == "relabel":
            doc = relabel_model(base["document"], model_id, label)
        elif action == "promote":
            doc = promote_model(base["document"], model_id)
        else:
            doc = remove_model(base["document"], model_id)
        validate_document(doc)
        rendered = render_checked(doc)
    except (ConfigError, PolicyError) as e:
        return _redirect_to("/config/models", error=f"Model catalog: {e}",
                            version=base["id"])
    new = await store.create_version(doc, rendered, sha256_of(rendered), _actor(admin),
                                     f"models: {action} {model_id}")
    await store.audit(_actor(admin), "catalog_edit", new["id"],
                      {"action": action, "model_id": model_id, "base_version": base["id"]})
    return _redirect_to(
        "/config/models",
        success=f"Version {new['id']} saved as a draft (models: {action} {model_id})",
        version=new["id"])


@router.post("/config/models/add")
async def models_add(request: Request, version: int | None = None):
    return await _catalog_save(request, "add", version)


@router.post("/config/models/relabel")
async def models_relabel(request: Request, version: int | None = None):
    return await _catalog_save(request, "relabel", version)


@router.post("/config/models/map")
async def models_map(request: Request, version: int | None = None):
    return await _catalog_save(request, "map", version)


@router.post("/config/models/promote")
async def models_promote(request: Request, version: int | None = None):
    return await _catalog_save(request, "promote", version)


@router.post("/config/models/remove")
async def models_remove(request: Request, version: int | None = None):
    return await _catalog_save(request, "remove", version)


@router.get("/config/served", response_class=HTMLResponse)
async def served_page(request: Request):
    """The served-vs-active check. Three surfaces side by
    side: the ACTIVE version's rendered `managed:` block, what the gateway serves the CLI at
    /managed/settings, and what it serves Claude Desktop at /user/bootstrap for the
    signed-in admin.

    Read-only, so nothing here audits. Both calls carry the admin's own
    bearer -- the console holds no gateway credential. A GatewayError renders
    its own .message with that surface left empty; a 404 on /user/bootstrap is an ANSWER
    (the admin's matched policy carries no `desktop` key), never an outage."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    active, expected, errors = None, None, []
    if store is None:
        errors.append(NOT_CONFIGURED)
    else:
        # Same handling as every other page here: a store outage is a banner, not a 500.
        try:
            active = await store.get_active()
        except (psycopg.Error, PoolTimeout) as e:
            errors.append(_db_banner(e))
    # The STORED render, never a re-render: this page compares active-vs-served, so re-deriving
    # it after a render-rule change would report a mismatch on every changed key before anything
    # is published -- training admins to ignore the banner.
    # `if managed`, not just "is there stored text": a document whose render carries no managed
    # block would otherwise set expected="{}" -- truthy -- replacing the template's explanatory
    # fallback with a bare `{}` and diffing it against what the gateway really serves. That is a
    # spurious mismatch on the one page whose entire job is showing real ones.
    if active and active.get("rendered"):
        managed = yaml.safe_load(active["rendered"]).get("managed", {})
        if managed:
            expected = yaml.safe_dump(managed, sort_keys=True, width=1000)
    client = GatewayClient(bearer_token=admin.token)
    settings_body, bootstrap_body, notes = None, None, []
    try:
        settings_body = await client.get_managed_settings()
    except GatewayError as e:
        errors.append(f"/managed/settings: {e.message}")
    try:
        bootstrap_body = await client.get_user_bootstrap()
    except GatewayError as e:
        if e.status_code == 404:
            # An ANSWER, not an outage: the caller's matched policy carries no `desktop`
            # key. Rendering it in a red banner beside real 403s/5xx trains an admin to
            # ignore the banner, which is how a genuine outage gets missed.
            notes.append("/user/bootstrap: 404 -- your matched policy carries no "
                         "`desktop` key, so Claude Desktop is not opted in for you. "
                         "That is an answer, not an outage.")
        else:
            errors.append(f"/user/bootstrap: {e.message}")
    # The legend: which page authored each served key. /managed/settings wraps the policy in
    # a {checksum, settings, uuid} envelope; the legend reads the inner object.
    sources = {"cli": {}, "desktop": {}}
    try:
        with stored_part("policy or fleet"):
            sources = (served_key_sources(active["document"], admin.groups) if active
                       else sources)
    except PolicyError as e:
        errors.append(f"Version {active['id']}: {e}")
        sources = None          # no legend: it would call every key drift
    inner = settings_body.get("settings") if isinstance(settings_body, dict) else None
    cli_legend = sources and [(k, sources["cli"].get(k) or served_key_default("cli", k))
                              for k in (inner if isinstance(inner, dict) else settings_body or {})]
    desktop_legend = sources and [
        (k, sources["desktop"].get(k) or served_key_default("desktop", k))
        for k in (bootstrap_body if isinstance(bootstrap_body, dict) else {})]
    return _page(request, "config_served.html", admin, nav="served", active=active,
                 expected=expected, settings_body=settings_body,
                 bootstrap_body=bootstrap_body, errors=errors or None,
                 notes=notes or None, cli_legend=cli_legend, desktop_legend=desktop_legend)


async def _section_save(request: Request, version: int | None, path: str, title: str,
                        action: str, op, note: str, detail: dict):
    """One draft per edit, chained with ?version= exactly as the other typed editors are."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    try:
        base = await _base_version(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to(path, error=_db_banner(e))
    if base is None:
        return _redirect_to(path, error="No base version to edit")
    try:
        doc = op(base["document"])
        validate_document(doc)
        rendered = render_checked(doc)
    except (ConfigError, PolicyError) as e:
        return _redirect_to(path, error=f"{title}: {e}", version=base["id"])
    new = await store.create_version(doc, rendered, sha256_of(rendered), _actor(admin), note)
    await store.audit(_actor(admin), action, new["id"], {"base_version": base["id"], **detail})
    return _redirect_to(path, success=f"Version {new['id']} saved as a draft ({note})",
                        version=new["id"])


# ---- /config/fleet: what the Office service serves, and the Desktop policy -------------

@router.get("/config/fleet", response_class=HTMLResponse)
async def fleet_page(request: Request, version: int | None = None, error: str = "",
                     success: str = "", groups: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    base, active = None, None
    try:
        base, active = await _page_base(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    fleet = document_fleet(base["document"]) if base else None
    if fleet is not None:
        try:
            check_fleet_shape(fleet)
        except ConfigError as e:
            fleet, error = None, error or f"Fleet lane: {e}"
    picked = [g.strip() for g in groups.splitlines() if g.strip()]
    resolved = resolve(fleet, picked) if (fleet and picked) else None
    grants = fleet["mcp"]["grants"] if fleet else {}
    return _page(
        request, "config_fleet.html", admin, nav="fleet", base=base,
        active=active, fleet=fleet, picked=picked, resolved=resolved,
        resolved_json=json.dumps(resolved, indent=2) if resolved else "",
        known_groups=sorted(set(settings.group_names) | set(grants)),
        permitted_keys=sorted(PERMITTED_POLICY_KEYS),
        consent_keys=USER_CONSENT_KEYS,
        policy_sections=sections(k for k in PERMITTED_POLICY_KEYS if lane_reach(k) == "both"),
        inert_keys=inert_policy_keys((fleet or {}).get("policy", {})),
        # Keyed by the CANONICAL permitted keys, which is what the template iterates.
        # The badge answers "does the gateway serve this key to Desktop, or only the Office
        # service".
        lane_reach={k: lane_reach(k) for k in PERMITTED_POLICY_KEYS},
        # Keyed by the CANONICAL name so a card whose document still carries an old spelling
        # renders its real value instead of an empty (and so unsubmittable) box --
        # without this the attribution card could not be saved at all, which is the one save
        # that renames the key. set_policy_key canonicalizes on the way back in.
        # An EMPTY box is also the normal rendering of a key the document does not carry: the
        # template marks those `not set`, and typing a value is how they are added.
        policy_json={POLICY_KEY_ALIASES.get(k, k): json.dumps(v)
                     for k, v in (fleet or {}).get("policy", {}).items()},
        models_json=json.dumps((fleet or {}).get("inference", {}).get("models", []), indent=2),
        error=error or None, success=success or None,
    )


async def _fleet_save(request: Request, version: int | None, section: str, op, note: str,
                      detail: dict):
    return await _section_save(request, version, "/config/fleet", "Fleet lane", "fleet_edit",
                               op, f"fleet: {note}", {"section": section, **detail})


@router.post("/config/fleet/start")
async def fleet_start(request: Request, version: int | None = None):
    def op(doc):
        if document_fleet(doc) is not None:
            raise ConfigError("this version already has a Fleet lane section")
        if not document_has_policy(doc):
            raise ConfigError("the gateway gets these settings only from a version with a policy "
                              "section. Add both on Managed policy")
        fleet = starter_sections(document_gateway(doc))["fleet"]
        grants = _at(doc, "mcp", "grants")
        if isinstance(grants, list) and any(    # those groups already use it, without an ID
                _at(g, "servers") and "settings" not in g for g in grants):
            fleet["policy"].pop(DEPLOYMENT_ID, None)
        return {**doc, "fleet": fleet}
    return await _fleet_save(request, version, "start", op, "recommended settings", {})


@router.post("/config/fleet/import")
async def fleet_import(request: Request, version: int | None = None,
                       mcp_json: str = Form(""), policy_json: str = Form("")):
    def op(doc):
        new = dict(doc)
        new["fleet"] = import_fleet(mcp_json, policy_json)
        return new
    return await _fleet_save(request, version, "import", op, "import mcp.json + policy.json",
                             {})


@router.post("/config/fleet/policy")
async def fleet_policy(request: Request, version: int | None = None, key: str = Form(...),
                       value: str = Form(...)):
    return await _fleet_save(request, version, "policy",
                             lambda d: set_policy_key(d, key, value), f"policy {key}",
                             {"key": key})


@router.post("/config/fleet/policy/remove")
async def fleet_policy_remove(request: Request, version: int | None = None,
                              key: str = Form(...)):
    return await _fleet_save(request, version, "policy",
                             lambda d: remove_policy_key(d, key), f"policy remove {key}",
                             {"key": key, "removed": True})


@router.post("/config/fleet/catalog")
async def fleet_catalog(request: Request, version: int | None = None):
    form = await request.form()
    name = str(form.get("name", "")).strip()
    entry: dict = {"label": str(form.get("label", "")).strip()}
    if form.get("kind") == "server":
        entry["server"] = str(form.get("server", ""))
        for k, fk in (("clientId", "client_id"), ("tenantId", "tenant_id"),
                      ("scope", "scope"), ("azureCloud", "azure_cloud")):
            entry[k] = str(form.get(fk, "")).strip()
    else:
        entry["url"] = str(form.get("url", "")).strip()
        oauth = str(form.get("oauth", ""))
        if oauth == "true":
            entry["oauth"] = True
        elif oauth == "dcr":
            entry["oauth"] = "dcr"
        if form.get("headers_template") == "on":
            entry["headers"] = {"Authorization": "Bearer {{gateway_token}}"}
    if tp := str(form.get("tool_policy", "")).strip():
        try:
            entry["toolPolicy"] = strict_json.loads(tp)
        except json.JSONDecodeError as e:
            return _redirect_to("/config/fleet",
                                error=f"Fleet lane: toolPolicy is not JSON ({e.msg})",
                                version=version)

    def op(doc):
        check_complete(form, ("name", "label", "kind", "url", "oauth", "server", "client_id",
                              "tenant_id", "scope", "azure_cloud", "tool_policy"))
        return upsert_catalog_entry(doc, name, entry)
    return await _fleet_save(request, version, "catalog", op,
                             f"catalog upsert {name}", {"name": name})


@router.post("/config/fleet/catalog/remove")
async def fleet_catalog_remove(request: Request, version: int | None = None,
                               name: str = Form(...)):
    return await _fleet_save(request, version, "catalog",
                             lambda d: remove_catalog_entry(d, name),
                             f"catalog remove {name}", {"name": name, "removed": True})


@router.post("/config/fleet/grants")
async def fleet_grants(request: Request, version: int | None = None):
    form = await request.form()
    group = str(form.get("group", "")).strip()
    names = [str(n) for n in form.getlist("names")]
    return await _fleet_save(request, version, "grants",
                             lambda d: set_grants(d, group, names), f"grants {group}",
                             {"group": group, "count": len(names)})


@router.post("/config/fleet/inference")
async def fleet_inference(request: Request, version: int | None = None):
    form = await request.form()
    names = ("gateway_url", "oidc_issuer", "oidc_client_id", "oidc_scopes", "gateway_audience",
             "addin_gateway_url")

    def op(doc):
        check_complete(form, names)
        return set_inference(doc, {**{k: str(form[k]).strip() for k in names},
                                   "model_discovery": form.get("model_discovery") == "on"})
    return await _fleet_save(request, version, "inference", op, "inference", {})


@router.post("/config/fleet/models")
async def fleet_models(request: Request, version: int | None = None,
                       models_json: str = Form(...)):
    try:
        rows = strict_json.loads(models_json)
    except json.JSONDecodeError as e:
        return _redirect_to("/config/fleet", error=f"Fleet lane: models is not JSON ({e.msg})",
                            version=version)
    # A non-list never reaches the audit: set_models -> validate_fleet refuses it first.
    return await _fleet_save(request, version, "models", lambda d: set_models(d, rows),
                             "models", {"count": len(rows) if isinstance(rows, list) else 0})


# ---- /config/site: the organization's own details ------------------------------------------

@router.get("/config/site", response_class=HTMLResponse)
async def site_page(request: Request, version: int | None = None,
                    error: str = "", success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)      # /config explains; self-redirect loops
    base, active = None, None
    try:
        base, active = await _page_base(store, version)
    except (psycopg.Error, PoolTimeout) as e:
        error = _db_banner(e)
    if version is not None and base is None and not error:
        error = f"Version {version} does not exist"
    site = document_site(base["document"]) if base else None
    if base and "site" in base["document"] and not error:
        try:
            validate_site(base["document"]["site"])
        except ConfigError as e:
            error = f"Site: {e}"
    desktop = gateway_only = None
    if active:
        try:
            desktop = allows_desktop(active["document"])
            gateway_only = allows_gateway_only(active["document"])
        except ConfigError as e:
            error = error or f"Version {active['id']}: {e}"
    organization = (site or {}).get("organization")
    return _page(
        request, "config_site.html", admin, nav="site", base=base, active=active, site=site,
        organization=organization if isinstance(organization, dict) else {},
        desktop=desktop, gateway_only=gateway_only,
        error=error or None, success=success or None,
    )


@router.post("/config/site/organization")
async def site_organization(request: Request, version: int | None = None):
    form = await request.form()

    def op(doc):
        check_complete(form, ORGANIZATION_KEYS)
        return set_organization(doc, {k: str(form[k]) for k in ORGANIZATION_KEYS})
    return await _section_save(request, version, "/config/site", "Site", "site_edit", op,
                               "site: organization", {"section": "organization"})


@router.get("/config/device-files.zip")
async def config_device_files(request: Request, gateway_only: bool = False):
    """From the active version only: a draft can name an address that no gateway serves yet."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    store = _store(request)
    if store is None:
        return _redirect(error=NOT_CONFIGURED)
    try:
        active = await store.get_active()
    except (psycopg.Error, PoolTimeout) as e:
        return _redirect_to("/config/site", error=_db_banner(e))
    if active is None:
        return _redirect_to("/config/site", error="The device files need an active version. "
                                                  "Publish a version first")
    try:
        content = zip_bytes(device_files(active["document"], gateway_only))
    except ConfigError as e:
        return _redirect_to("/config/site",
                            error=f"Device files from version {active['id']}: {e}")
    name = f"claude-device-files-v{active['id']}{'-gateway-only' if gateway_only else ''}.zip"
    return Response(content, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
