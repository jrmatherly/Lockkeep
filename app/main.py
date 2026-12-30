"""
Claude apps gateway admin console.

A thin, server-rendered admin UI over the gateway's own
/v1/organizations/spend_limits admin API. This app holds no gateway
credentials of its own -- every admin action is performed with the signed-in
admin's own gateway-issued bearer token, obtained via the gateway's device
authorization flow, so every write audits as oidc:<sub> in the gateway's own
audit log (see app/auth.py and app/gateway_client.py for the full rationale).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import psycopg

from app.auth import (
    SESSION_KEY_PENDING,
    SignedInAdmin,
    TokenTooLarge,
    admin_groups,
    clear_session,
    from_another_site,
    get_signed_in_admin,
    install_session_middleware,
    remember_sign_in,
    require_admin,
    set_admin_groups,
    store_gateway_token,
    use_admin_groups_of,
)
from app.config import settings
from app.control_plane.internal_api import _db_error, setup_error_page, without_saved_keys
from app.control_plane.internal_api import router as internal_router
from app.control_plane.model import redact
from app.control_plane.routes import router as config_router
from app.control_plane.secret_files import SecretFiles
from app.control_plane.secrets_routes import router as secrets_router
from app.control_plane.setup_routes import (
    WITHOUT_FORM, WRONG_ORIGIN, open_setup, setup_state, setup_unlocked, sign_in_digest)
from app.control_plane.setup_routes import router as setup_router
from app.control_plane.store import Store, log_error
from app.gateway_client import DeviceAuthorization, GatewayClient, GatewayError


log = logging.getLogger("uvicorn.error")
STORE_RETRY_SECONDS = 15   # background re-open cadence while the store is down


async def _open_store(app: FastAPI) -> bool:
    try:
        store = await Store.open(settings.control_plane_database_url)
        try:
            active = await store.get_active()
            await open_setup(app, store, active)
        except BaseException:
            await store.close()
            raise
        use_admin_groups_of(active and active["document"], at_start=True)
        app.state.store = store
        app.state.store_error = None
        return True
    except Exception as e:  # noqa: BLE001 -- any DB/pool failure degrades the same way
        app.state.store_error = f"{type(e).__name__}: {e}"
        log.error(
            "control plane database unavailable; nobody can use the console: %s",
            app.state.store_error,
        )
        return False


async def _retry_store(app: FastAPI) -> None:
    # A console that starts before its database must not stay "healthy" with every page
    # closed until a manual restart. Keep trying; /readyz says not-ready meanwhile.
    while app.state.store is None:
        await asyncio.sleep(STORE_RETRY_SECONDS)
        if await _open_store(app):
            log.info("control plane database reachable")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # The control plane is optional (config.py). A DB that
    # is configured but unreachable does not stop the PROCESS: the log says why,
    # /readyz says not-ready, and the store is re-opened in the background. Until then the
    # admin groups are unknown, so nobody is an admin. Whether "not-ready" also takes the
    # pod out of the Service depends on your readiness probe. A database that goes away
    # later changes nothing here, because the groups are in memory.
    app.state.store = None
    app.state.store_error = None
    app.state.store_retry = None
    app.state.setup_state = "closed"
    if settings.secrets_dir:
        SecretFiles(Path(settings.secrets_dir)).remove_partials()
    set_admin_groups([] if settings.control_plane_database_url else None)
    if settings.control_plane_database_url and not await _open_store(app):
        app.state.store_retry = asyncio.create_task(_retry_store(app))
    yield
    if app.state.store_retry is not None:
        app.state.store_retry.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await app.state.store_retry
    if app.state.store is not None:
        await app.state.store.close()


app = FastAPI(title="Lockkeep", lifespan=lifespan)
install_session_middleware(app)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")
# GUID -> display name for group chips; unknown GUIDs render as themselves
# (settings.group_names is display-only -- see app/config.py).
templates.env.globals["group_name"] = lambda gid: settings.group_names.get(gid, gid)
# Cache-buster for the one stylesheet and the one script (one hash over both).
# StaticFiles sends no Cache-Control, so a bare href is
# heuristically cached and every CSS deploy looks broken to returning users until their cache
# expires. Content-hashed at import, so the URL moves exactly when the
# bytes do. Read-only -- nothing is written (RO-root posture).
templates.env.globals["static_v"] = hashlib.sha256(
    Path("app/static/css/cloudscape.css").read_bytes()
    + Path("app/static/js/console.js").read_bytes()).hexdigest()[:12]
# The one Jinja env (with its globals) for router modules that can't import main.
app.state.templates = templates
app.include_router(internal_router)
# Every database error, not only the transient ones: uvicorn logs the full text of an exception
# that nothing handles, and Postgres quotes the failing row, which holds the document.
app.add_exception_handler(psycopg.Error, _db_error)
app.include_router(config_router)
app.include_router(secrets_router)
app.include_router(setup_router)

# The pages whose forms are sent to an address below them, the longest first.
FORM_PAGES = ("/config/policy", "/config/mcp", "/config/models", "/config/fleet", "/config/site",
              "/config/secrets", "/config", "/spend/limits")


@app.exception_handler(405)
async def form_address_opened(request: Request, exc: HTTPException):
    """A sign-in in front of the console repeats the address of a form as a GET."""
    path = request.scope["path"]
    if request.method == "GET" and path == "/signin/start":
        return RedirectResponse("/signin", status_code=303)
    page = next((p for p in FORM_PAGES if path.startswith(f"{p}/")), None)
    if request.method != "GET" or page is None:
        return await http_exception_handler(request, exc)
    version = request.query_params.get("version", "")
    kept = f"&version={version}" if re.fullmatch("[0-9]+", version) else ""
    return RedirectResponse(f"{page}?error={quote(WITHOUT_FORM)}{kept}", status_code=303)


# What works during a first run. The supervisor needs /internal, and the setup ends with a sign-in.
FREE_PATHS = ("/signin/start", "/signin/poll", "/signout", "/healthz", "/readyz")
FREE_FOLDERS = ("/setup/", "/static/", "/internal/")
# Without the reason from the log: anybody can read this, and the reason can name the server.
NO_DATABASE = ("The console's database doesn't answer yet. The console keeps trying, and its log "
               "says why.")


@app.middleware("http")
async def setup_comes_first(request: Request, call_next):
    path = request.scope["path"]                 # request.url also depends on the Host header
    if (setup_state(request) == "first_run" and path not in FREE_PATHS
            and not f"{path}/".startswith(FREE_FOLDERS)):
        return RedirectResponse("/setup", status_code=303)
    if (f"{path}/".startswith("/setup/") and settings.control_plane_database_url
            and app.state.store is None):
        return setup_error_page(request, NO_DATABASE, 503)       # nobody knows whether it is open
    return await call_next(request)


@app.middleware("http")
async def own_forms_only(request: Request, call_next):
    path = request.scope["path"]                 # the text that the router matches
    if path.startswith("/internal/") or not from_another_site(request):   # those need a token
        return await call_next(request)
    if path == "/signin/poll":                   # a script asks, and shows the message
        return JSONResponse({"status": "error", "message": WRONG_ORIGIN}, status_code=403)
    return templates.TemplateResponse(request, "form_refused.html", {"reason": WRONG_ORIGIN},
                                      status_code=403)


# In-memory holding area for in-flight device authorizations, keyed by device_code.
# A single-instance admin console with a handful of concurrent admins doesn't need
# a shared store for this; if this console is ever scaled beyond one task, move this
# to the gateway's own Postgres (a small dedicated table, not the gateway's tables)
# or to a shared cache.
_pending_devices: dict[str, dict] = {}
SIGN_IN_ENDED = ("This sign-in has ended, perhaps in another tab. Open the console to see whether "
                 "you are signed in.")


def render(request: Request, template: str, **context):
    admin = get_signed_in_admin(request)
    return templates.TemplateResponse(request, template, {"admin": admin, **context})


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.get("/readyz")
async def readyz():
    # Readiness = the store opened. A post-boot DB outage is reported by /internal/* as 503
    # (what the supervisors need), not here -- see the lifespan comment.
    if settings.control_plane_database_url and app.state.store is None:
        # Unauthenticated: the exception CLASS only. The message can echo the DSN (psycopg's
        # conninfo parser quotes the offending text) -- that stays in the log.
        kind = (app.state.store_error or "unknown").split(":", 1)[0]
        return JSONResponse(status_code=503, content={"ready": False, "reason": kind})
    return {"ready": True}


# ---- Sign-in (device authorization flow against the gateway) ----


@app.get("/signin", response_class=HTMLResponse)
async def signin_page(request: Request):
    if get_signed_in_admin(request):
        return RedirectResponse("/", status_code=303)
    if begun := await _begun_sign_in(request):
        return _waiting_page(request, begun["device"], resumed=True)
    return templates.TemplateResponse(request, "signin.html", {})


def _admin_session(request: Request) -> dict | None:
    """The session of an admin who can use the configuration pages, or None."""
    if not app.state.store or not require_admin(request):
        return None
    return {k: v for k, v in request.session.items() if k != SESSION_KEY_PENDING}


async def _begun_sign_in(request: Request) -> dict | None:
    """The sign-in that this browser began and that can still end well. Some browsers open the
    gateway's page in place of the page that waits, and then nothing asks for the token."""
    begun = _pending_devices.get(request.session.get(SESSION_KEY_PENDING))
    if not begun or time.time() >= begun["expires_at"]:
        return None
    # The setup and a test need a sign-in through one version. Any other one may still go on.
    if ((setup_unlocked(request) or _admin_session(request) is not None)
            and begun["run"] != _run(await _settled_version())):
        return None
    return begun


def _waiting_page(request: Request, device: DeviceAuthorization, resumed: bool = False):
    in_setup = setup_unlocked(request)
    return templates.TemplateResponse(request, "device_code.html", {
        "device": device, "admin": None, "in_setup": in_setup, "resumed": resumed,
        "is_remembered": request.session.get(SESSION_KEY_PENDING) == device.device_code,
        "is_test": not in_setup and _admin_session(request) is not None})


async def _settled_version() -> dict | None:
    """The version that a sign-in goes through now, or None when the console can't confirm that
    every replica runs it."""
    try:
        return await app.state.store.settled_version() if app.state.store else None
    except psycopg.Error as e:
        log_error(e, " during a sign-in")
        return None


def _run(version: dict | None) -> tuple | None:
    """What must be the same at both ends of a sign-in: the version, and the last try of any."""
    return version and (version["id"], version["last_claim"])


async def _sign_in_problem(
    admin: SignedInAdmin, version: dict | None
) -> tuple[str | None, bool]:
    """Remember that the sign-in of this version lets an admin in, unless that is known. Gives the
    reason when it doesn't count, and whether the person was refused as an admin."""
    if not admin.is_admin:
        return "The sign-in finished, but none of the admin groups is in it.", True
    not_yet = "The sign-in finished, but it doesn't count yet, because "
    if version is None:
        return (f"{not_yet}the console couldn't confirm that every replica ran the active version "
                "from the start of the sign-in to its end. Wait until Gateway pods shows at "
                "least one replica as active, every other one as active or stale, and no version "
                "is being tried. Then test again."), False
    store = app.state.store
    try:
        digest = sign_in_digest(version["document"])
        if digest != (await store.get_setup())["proven_sign_in"]:
            await GatewayClient(bearer_token=admin.token).list_spend_limits(limit=1)
            await store.set_proven_sign_in(digest)
    except psycopg.Error as e:
        log_error(e, " after a sign-in")
        return f"{not_yet}the console's database gave no answer. Test again later.", False
    except GatewayError as e:
        log.warning("a new sign-in isn't proven, because the gateway didn't take it as an admin: "
                    "%s", e.message)
        if e.status_code in (401, 403):
            return ("The sign-in finished, but the gateway refused it as an admin: "
                    f"{e.message}"), True
        return f"{not_yet}the gateway gave no answer after it: {e.message}", False
    return None, False


@app.post("/signin/start")
async def signin_start(request: Request, new_code: str = Form("")):
    client = GatewayClient()
    in_setup = setup_unlocked(request)
    # An admin who is signed in tests the sign-in, and needs a way back when the test fails.
    is_test = not in_setup and _admin_session(request) is not None
    if not new_code and (begun := await _begun_sign_in(request)):
        return _waiting_page(request, begun["device"], resumed=True)
    version = await _settled_version()
    try:
        device = await client.start_device_authorization()
    except GatewayError as e:
        why = e.message
        if e.status_code == 429:                 # the gateway counts by address, so for everybody
            why = ("the gateway has had too many sign-ins from this console. Wait up to 10 "
                   "minutes, then try again.")
        return templates.TemplateResponse(request, "signin.html", {
            "error": f"Could not start sign-in: {why}", "in_setup": in_setup, "is_test": is_test})
    _pending_devices[device.device_code] = {
        "device": device, "run": _run(version), "expires_at": time.time() + device.expires_in}
    remember_sign_in(request, device.device_code)
    return _waiting_page(request, device)


@app.post("/signin/poll")
async def signin_poll(request: Request):
    body = await request.json()
    device_code = body.get("device_code")
    if not device_code or device_code not in _pending_devices:
        return JSONResponse({"status": "error", "message": SIGN_IN_ENDED}, status_code=400)

    client = GatewayClient()
    try:
        result = await client.poll_token(device_code)
    except GatewayError as e:
        if e.error_type == "slow_down":
            return JSONResponse({"status": "pending", "slow_down": True})
        if e.status_code == 429 or e.status_code >= 500:                     # the page retries
            return JSONResponse({"status": "pending", "message": e.message})
        _pending_devices.pop(device_code, None)
        return JSONResponse({"status": "error", "message": e.message})

    if result is None:
        return JSONResponse({"status": "pending"})

    if (begun := _pending_devices.pop(device_code, None)) is None:       # another tab was faster
        return JSONResponse({"status": "error", "message": SIGN_IN_ENDED}, status_code=400)
    started = begun.get("run")
    # Another version may have reached a replica meanwhile, and that one may have issued the token.
    version = await _settled_version() if started else None
    if _run(version) != started:
        version = None
    before = _admin_session(request)
    try:
        admin = store_gateway_token(request, result["access_token"], version and version["id"])
    except ValueError:
        return JSONResponse({"status": "error",
                             "message": "The gateway's answer holds no valid token"})
    except TokenTooLarge:
        return JSONResponse({"status": "error", "message": (
            "Your sign-in token is too large for a browser cookie, because you are in too many "
            "groups. Your identity provider can limit the groups that it sends.")})
    if setup_unlocked(request):                  # it also explains a wrong group
        return JSONResponse({"status": "complete", "redirect": "/setup/proof"})
    problem, is_refused = await _sign_in_problem(admin, version)
    if before is None:
        there = "/spend/dashboard" if admin.is_admin else "/not-authorized"
        return JSONResponse({"status": "complete", "redirect": there})
    if is_refused:                               # the old session can still roll back
        request.session.clear()
        request.session.update(before)
        problem += (" You are still signed in as before, so don't sign out. Roll back to a "
                    "version whose sign-in worked, or correct the groups, then test again.")
    done = f"error={quote(problem)}" if problem else "success=The sign-in works"
    return JSONResponse({"status": "complete", "redirect": f"/config?{done}"})


@app.get("/signout")
async def signout(request: Request):
    clear_session(request)
    return RedirectResponse("/signin", status_code=303)


@app.get("/not-authorized", response_class=HTMLResponse)
async def not_authorized(request: Request):
    admin = get_signed_in_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    if admin.is_admin:
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(request, "not_authorized.html", {
        "admin": admin, "groups_known": bool(admin_groups())})


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    admin = get_signed_in_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)
    if not admin.is_admin:
        return RedirectResponse("/not-authorized", status_code=303)
    return RedirectResponse("/spend/dashboard", status_code=303)


# ---- Effective spend dashboard ----


def _group_caps(limits: list[dict]) -> dict:
    """gid -> cap amount (cent string) for every group-scoped cap."""
    caps: dict = {}
    for limit in limits:
        scope = limit.get("scope") or {}
        if scope.get("type") != "rbac_group":
            continue
        gid = scope.get("rbac_group_id")
        if gid:
            caps[gid] = limit.get("amount")
    return caps


def _governing_gid(
    member_gids: list, amount, caps: dict, source: dict | None = None
) -> str | None:
    """The group whose cap governs a row, or None (user/org-scoped
    winner, unlimited, unreadable, or ambiguous). The ONE attribution
    rule -- shared by the dashboard's governing badge and the Groups
    rollup so the two pages can never disagree. Unlimited (amount None)
    is None on BOTH paths -- checked before `source` so an unlimited
    row never badges.

    Exact path: /effective rows carry the resolving scope as `source`
    (the public SpendSummary schema). type == "rbac_group" attributes directly; any
    other resolved type is treated as not-group-governed. That is exact
    for the known values (user, organization) and conservative for
    unknown ones -- the type set is open per the vendor doc, and an
    unrecognized type fails toward unattributed, never toward a guess.
    A malformed rbac_group source (no gid) stays unattributed too.

    Fallback path (rows without a usable source): match the resolved
    amount against member groups' caps -- exactly one match attributes;
    no match or an equal-amount tie stays unattributed rather than
    guessed. A coincidental amount match can still false-attribute
    here; only fallback rows carry that risk."""
    if amount is None:
        return None
    if isinstance(source, dict) and source.get("type"):
        if source["type"] == "rbac_group":
            return source.get("rbac_group_id") or None
        return None
    try:
        amt = float(amount)
    except (TypeError, ValueError):
        return None
    matches = []
    for gid in member_gids:
        cap = caps.get(gid)
        if cap is None:
            continue
        try:
            if float(cap) == amt:
                matches.append(gid)
        except (TypeError, ValueError):
            continue
    return matches[0] if len(matches) == 1 else None


def _dashboard_kpis(rows: list[dict]) -> dict:
    """KPI card numbers for the effective-spend dashboard. Pure; amounts
    arrive as cent strings (or None for unlimited caps, which are skipped
    by the over/near counts). The 0.8 near-cap threshold matches the row
    status chips in dashboard.html."""
    total = 0.0
    over = near = 0
    for row in rows:
        try:
            spend = float(row.get("period_to_date_spend") or 0)
        except (TypeError, ValueError):
            spend = 0.0
        total += spend
        amount = row.get("amount")
        if amount is None:
            continue
        try:
            cap = float(amount)
        except (TypeError, ValueError):
            continue
        if spend >= cap:
            over += 1
        elif spend >= cap * 0.8:
            near += 1
    return {
        "total_dollars": total / 100,
        "developers": len(rows),
        "over": over,
        "near": near,
    }


@app.get("/spend/dashboard", response_class=HTMLResponse)
async def spend_dashboard(
    request: Request, q: str = "", period: str = "monthly", sort: str = ""
):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    error = None
    rows = []
    # Caps feed only the fallback path of the governing-badge annotation
    # -- decoration on top of the page's real content. A spend_limits
    # failure must not blank the dashboard: source-attributed rows keep
    # their badge (the exact path never consults caps), amount-matched
    # fallback rows lose theirs (deliberate, NOT a swallowed error: the
    # data shown stays complete and correct).
    caps: dict = {}
    try:
        limits = await client.list_spend_limits(limit=200)
        caps = _group_caps(limits.get("data", []))
    except GatewayError:
        pass
    try:
        data = await client.get_effective(
            period=[period], sort=sort or None, q=q or None, limit=100
        )
        rows = data.get("data", [])
        # Mark which group's cap governs each row per _governing_gid
        # (None when the winner isn't group-scoped or attribution
        # fails) -- the template highlights that group's chip when the
        # gid appears among the row's claims.
        for row in rows:
            row["governing_gid"] = _governing_gid(
                row.get("groups") or [], row.get("amount"), caps, row.get("source")
            )
    except GatewayError as e:
        error = f"Could not load effective spend: {e.message}"

    return render(
        request,
        "dashboard.html",
        active_nav="dashboard",
        rows=rows,
        q=q,
        period=period,
        sort=sort,
        error=error,
        kpis=_dashboard_kpis(rows),
    )


# ---- Spend limits CRUD ----


@app.get("/spend/limits", response_class=HTMLResponse)
async def spend_limits_page(request: Request, error: str = "", success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    limits = []
    load_error = error or None
    try:
        data = await client.list_spend_limits(limit=200)
        limits = data.get("data", [])
    except GatewayError as e:
        # Beside the error of a write that led here, not in its place.
        load_error = " ".join(filter(None, [error, f"Could not load spend limits: {e.message}"]))

    return render(
        request,
        "limits.html",
        active_nav="limits",
        limits=limits,
        error=load_error,
        success=success or None,
    )


@app.post("/spend/limits/create")
async def spend_limits_create(
    request: Request,
    scope_type: str = Form(...),
    rbac_group_id: str = Form(""),
    user_id: str = Form(""),
    amount_dollars: str = Form(...),
    period: str = Form(...),
):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    if scope_type == "organization":
        scope = {"type": "organization"}
    elif scope_type == "rbac_group":
        scope = {"type": "rbac_group", "rbac_group_id": rbac_group_id.strip()}
    else:
        scope = {"type": "user", "user_id": user_id.strip()}

    try:
        amount_cents = str(round(float(amount_dollars) * 100))
    except (ValueError, OverflowError):                  # OverflowError: inf, 1e999
        return RedirectResponse("/spend/limits?error=Invalid amount", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    try:
        await client.create_spend_limit(scope=scope, amount=amount_cents, period=period)
    except GatewayError as e:
        return RedirectResponse(f"/spend/limits?error={quote(e.message)}", status_code=303)

    return RedirectResponse("/spend/limits?success=Cap saved", status_code=303)


@app.post("/spend/limits/{spend_limit_id}/delete")
async def spend_limits_delete(request: Request, spend_limit_id: str):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    try:
        await client.delete_spend_limit(spend_limit_id)
    except GatewayError as e:
        return RedirectResponse(f"/spend/limits?error={quote(e.message)}", status_code=303)

    return RedirectResponse("/spend/limits?success=Cap deleted", status_code=303)


# ---- Served models (this page changes nothing) ----
# The upstream sample's model page performed an AWS-side
# write (ECS env update + redeploy). Here the catalog is a section of the
# console's own versioned document and is EDITED at /config/models; this
# page shows what the gateway is actually serving, from its own /v1/models, and
# can send one short message to such a model.


NOT_SHOWN = ("[The console can't read its folder for keys, so it can't check this text for them "
             "and doesn't show it. The console's log names the file or folder.]")


def _start_of(text: str, length: int) -> str:
    """The start of a text from a model or its provider, on one line and without keys. Anthropic's
    API, or a proxy in its place, can repeat one."""
    # shortcut: a key without a known shape stays when only the gateway's environment holds it. The
    # gateway sends the same text to all its clients. Upgrade when it hides such a key from them.
    if not text.strip():
        return ""
    text = without_saved_keys(text)
    if text is None:
        return NOT_SHOWN
    line = " ".join(redact(text).split())[:length]
    return line.encode(errors="replace").decode()    # half of a character pair has no bytes


def _why(e: GatewayError) -> str:
    return _start_of(e.message, 300) or f"the gateway gave no reason (HTTP {e.status_code})"


@app.get("/models", response_class=HTMLResponse)
async def models_page(request: Request, success: str = ""):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    error = None
    catalog = []
    try:
        client = GatewayClient(bearer_token=admin.token)
        catalog = await client.list_models()
    except GatewayError as e:
        error = f"Could not load the model catalog: {e.message}"

    return render(
        request,
        "models.html",
        active_nav="models",
        catalog=catalog,
        error=error,
        success=success or None,
    )


@app.get("/models/test-all")
@app.get("/models/test")
async def models_test_address():
    """The address bar shows this address after a test."""
    return RedirectResponse("/models", status_code=303)


@app.post("/models/test", response_class=HTMLResponse)
async def models_test(request: Request, model: str = Form("")):
    """The page itself and no redirect: an address ends up in logs, and the result can hold text
    of a model provider."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    catalog, error, success = [], None, None
    try:
        catalog = await client.list_models()
        if model not in [m["id"] for m in catalog]:
            error = "The gateway's list doesn't have this model. Choose another one."
        elif text := _start_of(await client.send_test_message(model), 80):
            success = f"{model} answered: {text}"
        else:
            success = (f"{model} answered, but without text, for example because the test allows "
                       "only a few tokens and it used them all to think.")
    except GatewayError as e:
        what = f"The test of {model}" if catalog else "The test"    # else `model` is typed text
        error = f"{what} failed: {_why(e)}"

    return render(
        request,
        "models.html",
        active_nav="models",
        catalog=catalog,
        chosen=model,
        error=error,
        success=success,
    )


TEST_ALL_SECONDS = 45        # many proxies cut a request after 60, and the list takes up to 10
TEST_ONE_SECONDS = 20        # so that a few models that hang don't use up the time of the others
TESTS_AT_A_TIME = 4


async def _test_all(client: GatewayClient, models: list[str]) -> dict[str, tuple[str, str]]:
    """What came of the test of each model, and why."""
    results = dict.fromkeys(
        models, ("Not tested", "The time ran out before this model answered. Test it alone."))
    turns = asyncio.Semaphore(TESTS_AT_A_TIME)

    async def test(model: str) -> None:
        async with turns:
            try:
                async with asyncio.timeout(TEST_ONE_SECONDS):
                    await client.send_test_message(model)
                results[model] = ("Answered", "")
            except GatewayError as e:
                results[model] = ("Failed", _why(e))
            except TimeoutError:
                results[model] = ("Failed", "There was no answer within "
                                  f"{TEST_ONE_SECONDS} seconds. Test this model alone.")

    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(TEST_ALL_SECONDS), asyncio.TaskGroup() as group:
            for model in results:
                group.create_task(test(model))
    return results


@app.post("/models/test-all", response_class=HTMLResponse)
async def models_test_all(request: Request):
    """The page itself and no redirect, as for the test of one model."""
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    catalog, results, error, success = [], {}, None, None
    try:
        catalog = await client.list_models()
    except GatewayError as e:
        error = f"The test failed: {_why(e)}"
    else:
        results = await _test_all(client, [m["id"] for m in catalog])
        states = [state for state, _ in results.values()]
        failed, untested = states.count("Failed"), states.count("Not tested")
        if not results:
            error = "The gateway serves no models, so there is nothing to test."
        elif failed or untested:
            skipped = f", and {untested} got no result" if untested else ""
            error = f"{failed} of {len(results)} models failed{skipped}. Their rows say why."
        else:
            success = "All models answered."

    return render(
        request,
        "models.html",
        active_nav="models",
        catalog=catalog,
        results=results,
        error=error,
        success=success,
    )


# ---- Groups (READ-ONLY rollup) ----
# Derived visibility, not a management surface: membership lives in the
# identity provider and the gateway has no groups API -- this page just pivots the data
# the spend endpoints already return (caps by group scope, effective rows'
# group claims and resolving `source`). No buttons, no forms.


def _group_rollup(
    limits: list[dict], effective: list[dict]
) -> tuple[dict, int]:
    """Pure rollup for the Groups page. Two DISTINCT semantics per group:

    - members: developers whose group claim includes the group (membership
      fact -- a multi-group developer appears under every group).
    - gov_devs / gov_spend_cents: developers ATTRIBUTED to this group's
      cap, via the shared _governing_gid rule: exact when the row
      carries the gateway's resolving `source` (user/org-scoped winners
      are then KNOWN non-group, not ambiguous), amount-matching only as
      the fallback for rows without one. Unattributable rows (fallback
      tie/no-match, unreadable spend, or a sourced group with no cap
      row in our limits snapshot) stay unattributed rather than
      guessed or hidden.

    Returns (groups, unattributed): unattributed counts capped rows
    (amount present) that were NOT booked into a group's Governed
    columns, so the page can qualify those columns instead of letting
    them read as the whole picture.
    """
    groups: dict[str, dict] = {}

    def _bucket(gid: str) -> dict:
        return groups.setdefault(
            gid,
            {
                "cap": None,
                "period": None,
                "members": 0,
                "gov_devs": 0,
                "gov_spend_cents": 0.0,
            },
        )

    for limit in limits:
        scope = limit.get("scope") or {}
        if scope.get("type") != "rbac_group":
            continue
        gid = scope.get("rbac_group_id")
        if not gid:
            continue  # malformed scope; no blank row on the page
        bucket = _bucket(gid)
        bucket["cap"] = limit.get("amount")
        bucket["period"] = limit.get("period")

    caps = _group_caps(limits)
    unattributed = 0
    for row in effective:
        member_gids = row.get("groups") or []
        for gid in member_gids:
            _bucket(gid)["members"] += 1
        amount = row.get("amount")
        if amount is None:
            continue  # unlimited -- nothing to attribute
        gov_gid = _governing_gid(member_gids, amount, caps, row.get("source"))
        try:
            spend = float(row.get("period_to_date_spend") or 0)
        except (TypeError, ValueError):
            # Unreadable row: never book a governed dev with a
            # truthy-looking $0.00 -- count it as unattributed instead.
            gov_gid = None
        # A source-attributed gid can lack a cap row in our limits
        # snapshot (cap created AFTER the limits fetch -- limits load
        # first -- or past the limit=200 page). Its bucket would be
        # cap-less, and the template blanks the Governed columns for
        # cap-less rows, so book those rows unattributed to keep the
        # footer count honest instead of silently swallowing governed
        # spend (and never KeyError over it, as groups[gov_gid] did).
        bucket = groups.get(gov_gid) if gov_gid else None
        if bucket and bucket["cap"] is not None:
            bucket["gov_devs"] += 1
            bucket["gov_spend_cents"] += spend
        else:
            unattributed += 1
    return groups, unattributed


@app.get("/groups", response_class=HTMLResponse)
async def groups_page(request: Request):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    error = None
    groups: dict = {}
    unattributed = 0
    try:
        limits = await client.list_spend_limits(limit=200)
        effective = await client.get_effective(period=["monthly"], limit=100)
        groups, unattributed = _group_rollup(
            limits.get("data", []), effective.get("data", [])
        )
    except GatewayError as e:
        error = f"Could not load groups: {e.message}"

    return render(
        request,
        "groups.html",
        active_nav="groups",
        groups=groups,
        unattributed=unattributed,
        error=error,
        # The admin groups of the active version. Each appears in claims like any group, but
        # their ROLE is console access, not a spend tier -- the template badges each, and
        # warns if a cap is scoped to one.
        admin_gate=admin_groups(),
    )


# ---- Audit log ----


def _summarize_audit(entry: dict) -> dict:
    """Presentation summary for one gateway audit row. Pure and defensive:
    entries may lack `after` (deletes fall back to `before`), amounts may
    be None (unlimited) or non-numeric. The raw entry still renders in the
    template's disclosure -- this only feeds the summary line."""
    snap = entry.get("after") or entry.get("before") or {}
    scope = snap.get("scope") or {}
    stype = scope.get("type")
    if stype == "organization":
        scope_label = "Organization"
    elif stype == "rbac_group":
        gid = scope.get("rbac_group_id", "")
        scope_label = settings.group_names.get(gid, gid) or "Group"
    elif stype == "user":
        scope_label = scope.get("user_id") or "User"
    else:
        scope_label = "Unknown scope"
    amount = snap.get("amount")
    if amount is None:
        amount_str = "Unlimited"
    else:
        try:
            # int(float(...)): the gateway has sent both "10000" and
            # decimal-string cents; either way it's whole cents.
            amount_str = f"${int(float(amount)) / 100:,.2f}"
        except (TypeError, ValueError):
            amount_str = str(amount)
    return {
        "action": entry.get("action") or "updated",
        "scope_type": stype,
        "scope_label": scope_label,
        "amount": amount_str,
        "period": snap.get("period") or "",
    }


@app.get("/spend/audit", response_class=HTMLResponse)
async def spend_audit(request: Request):
    admin = require_admin(request)
    if not admin:
        return RedirectResponse("/signin", status_code=303)

    client = GatewayClient(bearer_token=admin.token)
    entries = []
    error = None
    try:
        data = await client.get_audit(limit=100)
        entries = [{**e, "summary": _summarize_audit(e)} for e in data.get("data", [])]
    except GatewayError as e:
        error = f"Could not load audit log: {e.message}"

    return render(
        request, "audit.html", active_nav="audit", entries=entries, error=error
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=settings.host, port=settings.port)
