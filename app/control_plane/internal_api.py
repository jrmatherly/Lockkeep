"""Endpoints the gateway pods' supervisors call (pull, never push),
plus the three read-only routes for the export consumers (contract:
docs/export-api-contract.md). Two bearers, both
compared in constant time, neither accepting the other: CONTROL_PLANE_TOKEN for
the supervisor routes, CONTROL_PLANE_EXPORT_TOKEN for /config/versions* and
/config/active/fleet.
Not a gateway credential and never an admin surface: nothing here mutates config content;
its only writes are the canary claim (GET /config/candidate stamps
canary_pod/state_at, reclaiming stale claims; a FRESH claim or steal also writes a
supervisor:<pod> canary_claim audit row), the canary report, and the
`pod_status` upsert (telemetry keyed by pod, not audited): the active poll
stores what the pod says it runs and whether the answer holds another config, the
claim stores the candidate that it gets, and a good report that it runs it; none
touch config content. The routes share the
console's port, so whoever reaches the console reaches them -- the
token is the boundary. With no token configured every call is 401
(the bearer check runs before the store lookup); the 404 below is defence in
depth."""

from __future__ import annotations

import hmac
import json
import logging
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from psycopg import OperationalError
from pydantic import BaseModel, Field

from app.auth import use_admin_groups_of
from app.config import settings
from app.control_plane.model import document_fleet, redact
from app.control_plane.policy.export import tar_bytes, version_bundle
from app.control_plane.policy.fragments import PolicyError
from app.control_plane.secret_files import SecretFiles
from app.control_plane.store import (STATES_PUBLISHED, Store, StoreError, error_text,
                                     log_error)

router = APIRouter(prefix="/internal", include_in_schema=False)
# A bound on the k8s pod-name shape (DNS-subdomain charset, 253 max; not a full RFC 1123
# label check): the value lands in a text PK, canary_pod, and the audit actor. Anchored
# so it holds under both match and search semantics.
_POD_PATTERN = r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$"


def _store(request: Request) -> Store:
    store = getattr(request.app.state, "store", None)
    if store is None:
        if settings.control_plane_database_url:
            # Configured but down: a supervisor must treat this as "console unreachable"
            # (retry / keep serving), never as "no active version" (fall back).
            raise HTTPException(status_code=503, detail="control plane database unavailable")
        raise HTTPException(status_code=404, detail="control plane not configured")
    return store


def setup_error_page(request: Request, reason: str, status: int):
    """The setup's own page for a database that doesn't work, because all its pages need one."""
    # The page links there, and a link sends a GET, which not every address of a form has.
    path = request.scope["path"]
    if request.method != "GET":
        path = "/setup/finish" if path in ("/setup/publish", "/setup/back") else "/setup"
    return request.app.state.templates.TemplateResponse(
        request, "setup_error.html", {"reason": reason, "path": path}, status_code=status,
        headers={"Cache-Control": "no-store"})


async def _db_error(request: Request, exc: Exception):
    """A psycopg.Error that no route caught: the banner for the admin pages, and a page of its own
    for the setup. For the supervisors, an OperationalError (connection lost, pool timeout) gets
    the same answer as store None, and any other one is a bug and a 500. Always logged with the
    stack -- a transient answer must never hide a real failure."""
    log_error(exc, f" on {request.method} {request.url.path}")
    if request.url.path.startswith("/config"):
        msg = f"Control plane database error: {error_text(exc)}"
        return RedirectResponse(f"/config?error={quote(msg)}", status_code=303)
    if request.scope["path"].startswith("/setup"):
        return setup_error_page(request, error_text(exc),
                                503 if isinstance(exc, OperationalError) else 500)
    if isinstance(exc, OperationalError):
        return JSONResponse(status_code=503,
                            content={"detail": "control plane database unavailable"})
    return JSONResponse(status_code=500, content={"detail": "control plane database error"})


def _bearer(attr: str, detail: str):
    """A constant-time bearer check against one Settings field, read per request (tests
    monkeypatch settings). Starlette decodes headers as latin-1; compare bytes so a
    non-ASCII header is a plain 401 (str compare_digest raises TypeError -> 500)."""
    def check(request: Request) -> None:
        token = getattr(settings, attr)
        expected = f"Bearer {token}".encode("utf-8")
        supplied = request.headers.get("authorization", "").encode("latin-1", "replace")
        if not token or not hmac.compare_digest(supplied, expected):
            raise HTTPException(status_code=401, detail=detail)
    return check


_authorize = _bearer("control_plane_token", "bad supervisor token")
# Read-only bearer: may list and read published versions, nothing else; the
# supervisor token is never accepted here and vice versa.
_authorize_export = _bearer("control_plane_export_token", "bad export token")


def _payload(v: dict) -> dict:
    return {"id": v["id"], "sha256": v["rendered_sha"], "yaml": v["rendered"]}


class Report(BaseModel):
    pod: str = Field(max_length=253, pattern=_POD_PATTERN)
    ok: bool
    failure: str | None = None


@router.get("/config/active", dependencies=[Depends(_authorize)])
async def active_config(
    request: Request,
    pod: str | None = Query(default=None, max_length=253, pattern=_POD_PATTERN),
    current_sha: str | None = None, current_id: str | None = None,
):
    store = _store(request)
    if pod:
        # What each pod serves right now, by the control plane's own sha (never the
        # binary's normalised config.load hash). Recorded even when
        # there is no active version yet, so a booting pod is visible. current_id arrives
        # as "" on a cold boot: str, converted -- `int | None` 422s on the empty string.
        # ASCII digits only ("²".isdigit() is True and int() then raises) and int4 range, so a
        # bad value is a 422 naming it, never a 500 or a "database unavailable" 503.
        if current_id and not (
            current_id.isascii() and current_id.isdigit() and int(current_id) < 2**31
        ):
            raise HTTPException(
                status_code=422, detail=f"current_id must be a version id, got {current_id!r}"
            )
    v = await store.get_active()
    if pod:
        await store.record_pod(pod, current_sha or None, int(current_id) if current_id else None,
                               may_differ=v is not None and v["rendered_sha"] != current_sha)
    # Also here: a report whose answer the database lost has changed the active version, and
    # nothing else would say so. A poll that read the row just before a promotion can put the
    # older list back, until the next poll.
    use_admin_groups_of(v and v["document"])
    if v is None:
        raise HTTPException(status_code=404, detail="no active version")
    return _payload(v)


@router.get("/config/candidate", dependencies=[Depends(_authorize)])
async def candidate_config(
    request: Request, pod: str = Query(max_length=253, pattern=_POD_PATTERN)
):
    # A fresh claim or steal is audited INSIDE claim_candidate's transaction (the
    # mutation and its trail land together or not at all); pod_status is telemetry and
    # stays unaudited. A stolen claim stalls every publish -- the row makes it visible.
    v = await _store(request).claim_candidate(pod)
    if v is None:
        return Response(status_code=204)
    return _payload(v)


FAILURE_MAX = 64_000
NOT_STORED = ("The failure text is not stored, because the console could not check it for keys. "
              "The gateway's log has it, and the console's log names the file or folder that the "
              "console could not read.")


def without_saved_keys(text: str) -> str | None:
    """The text without the pasted keys, or None when the console can't read them. They go before
    `redact` and before a cut, because they can have any shape."""
    if not settings.secrets_dir:
        return text
    try:
        return SecretFiles(Path(settings.secrets_dir)).redact(text)
    except OSError as e:
        logging.getLogger("uvicorn.error").warning(
            "a text was left out, because it could not be checked for keys: %s", e)
        return None


def stored_failure(text: str) -> str:
    """The failure text without secrets. A long text is cut at a space: half a secret may no longer
    look like one."""
    text = without_saved_keys(text)
    if text is None:                             # the result of the canary matters more
        return NOT_STORED
    if len(text) <= FAILURE_MAX:
        return redact(text)
    head = text[:FAILURE_MAX]
    head = head[:max(head.rfind(" "), head.rfind("\n")) + 1]
    return f"{redact(head)} [cut]"


@router.post("/config/{version_id}/report", dependencies=[Depends(_authorize)])
async def report_candidate(request: Request, version_id: int, report: Report):
    store = _store(request)
    # The failure text is the binary's stderr tail: it may echo an env-resolved
    # value (a bad postgres_url, say). Documents hold no secrets; keep
    # credential shapes out of this side channel too.
    failure = stored_failure(report.failure) if report.failure else None
    try:
        v = await store.report_candidate(version_id, report.pod, report.ok, failure)
    except StoreError as e:
        raise HTTPException(status_code=409, detail=str(e)) from None
    if report.ok:       # before the audit row, whose error must not leave the old groups
        use_admin_groups_of(v["document"])
    await store.audit(
        f"supervisor:{report.pod}",
        "canary_ok" if report.ok else "canary_failed",
        version_id,
        {"failure": failure},
    )
    return {"id": v["id"], "state": v["state"]}


@router.get("/config/versions", dependencies=[Depends(_authorize_export)])
async def list_published_versions(request: Request):
    # NDJSON, `id` first on every line: scripts/export-job.sh is a POSIX-sh script
    # that needs no jq or python -- a `sed -n` over `^{"id": N` reads it.
    rows = await _store(request).list_published()
    for r in rows:
        if r["published_at"] is None:
            # Only an out-of-band edit produces this (promotion always sets it, and
            # migration 003 fills in older rows); the wire shows null, and this names the row in
            # the log.
            logging.getLogger("uvicorn.error").warning(
                "config_versions v%s (%s) has NULL published_at -- modified out of band; "
                "listed last", r["id"], r["state"],
            )
    lines = [
        json.dumps({"id": r["id"], "state": r["state"], "rendered_sha": r["rendered_sha"],
                    "published_at": r["published_at"].isoformat()
                    if r["published_at"] is not None else None})
        for r in rows
    ]
    return Response("".join(line + "\n" for line in lines), media_type="application/x-ndjson")


@router.get("/config/versions/{version_id}/export", dependencies=[Depends(_authorize_export)])
async def export_version(request: Request, version_id: int):
    v = await _store(request).get_version(version_id)
    if v is None:
        raise HTTPException(status_code=404, detail="no such version")
    if v["state"] not in STATES_PUBLISHED:
        raise HTTPException(status_code=409, detail=f"version {version_id} is not published")
    try:
        bundle = version_bundle(v)
    except PolicyError as e:
        raise HTTPException(status_code=409, detail=f"version {version_id}: {e}") from e
    return Response(tar_bytes(bundle), media_type="application/x-tar")


@router.get("/config/active/fleet", dependencies=[Depends(_authorize_export)])
async def active_fleet(request: Request):
    """The fleet lane's content for claude-office-bootstrap: the active version's `fleet`
    section. This route takes the read-only token. Reads write nothing."""
    v = await _store(request).get_active()
    if v is None:
        raise HTTPException(status_code=404, detail="no active version")
    fleet = document_fleet(v["document"])
    if fleet is None:
        raise HTTPException(status_code=404, detail="no fleet section")
    return {"id": v["id"], "sha256": v["rendered_sha"], "fleet": fleet}
