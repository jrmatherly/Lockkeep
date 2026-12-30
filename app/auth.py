"""
Session and authorization helpers for the admin console.

The console never verifies the gateway JWT's signature itself -- it doesn't
have (and shouldn't have) the gateway's session.jwt_secret. Trust boundary:
the gateway is the only party that verifies the signature, on every admin
API call the console makes with the token attached. Here we only decode the
unverified payload to read `groups`/`email`/`sub` for *display* and for
gating which pages the console shows. For every gateway-backed page that is a
cosmetic, UX-only check: authorization is enforced by the gateway itself via
admin.admin_groups, so a forged/expired token still fails at the gateway. The
exception is the control plane's /config/* writes (app/control_plane/routes.py),
which mutate the console's own database and never round-trip to the gateway --
there require_admin is the only gate (the token is still gateway-issued and the
cookie signed; somebody who leaves an admin group stays an admin until the token ends).

The admin groups are `admin.admin_groups` of the active config version, so the console
and the gateway use one list. They are kept in memory and set again when the store opens,
when a version becomes active, and when a supervisor asks for the active version. Without
a database the console has no list, no /config page can change anything, and the gateway
decides.

`groups` is the gateway's own claim. The gateway reads the groups from the
identity provider as its `oidc` section says (groups_claim, groups_jsonpath,
google_groups, userinfo_fallback) and writes them as a list under `groups` in
its token. So the console reads that one key and has no setting to match. When
the provider sends no groups the token has no `groups` key, and nobody is an
admin.
"""

from __future__ import annotations

import base64
import json
import logging
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from fastapi import Request
from starlette.middleware.sessions import SessionMiddleware

from app.config import settings

# None: no database, so the gateway decides. Empty until the app starts, so nobody is an admin.
_admin_groups: list[str] | None = []

# For a gateway token without a number in `exp`.
DEFAULT_SESSION_SECONDS = 8 * 60 * 60

# Session dict key name, not a credential -- Bandit's B105 heuristic flags
# any string literal assigned to a "*token*"-named variable regardless of
# whether it holds a value or just a lookup key.
SESSION_KEY_TOKEN = "gateway_token"  # nosec B105
SESSION_KEY_EXPIRES_AT = "gateway_token_expires_at"
SESSION_KEY_UNLOCK = "setup_unlocked"
SESSION_KEY_SIGN_IN_VERSION = "setup_sign_in_version"
SESSION_KEY_PENDING = "pending_sign_in"

_PORTS = {"http": 80, "https": 443}
_LOOPBACK = ("localhost", "127.0.0.1", "::1")


# A browser drops a longer cookie (name, value and attributes) without an error.
COOKIE_MAX_BYTES = 4096


class TokenTooLarge(Exception):
    """The session cookie for this token would be longer than a browser takes."""


def _stored_groups(document: dict, section: str = "admin",
                   key: str = "admin_groups") -> list[str]:
    """What this list in a section of `gateway` holds, or [] when it is malformed."""
    node: Any = document
    for name in ("gateway", section, key):
        node = node.get(name) if isinstance(node, dict) else None
    return [g for g in node if isinstance(g, str) and g] if isinstance(node, list) else []


def admin_groups_of(document: dict) -> list[str]:
    """The groups that `gateway.admin.admin_groups` names. A `${NAME}` reference is left out,
    because only the gateway knows its value."""
    return [g for g in _stored_groups(document) if "${" not in g]


MOVE_ON = ("To move to another group, domain or provider, list the old and the new one together, "
           "publish that and sign in through the new settings. Then remove the old one")


def lockout_problem(document: dict, groups: list[str], email: str | None = None) -> str | None:
    """Why a person with these groups and this email address couldn't use the console any more
    after this version, or None. The text ends up in a URL, so it names the setting and no
    value."""
    mine = {g for g in groups if isinstance(g, str)} if isinstance(groups, list) else set()
    admins = _stored_groups(document)
    if any("${" in g for g in admins):
        return ("admin.admin_groups has a ${NAME} reference, and only the gateway knows its "
                "value, so write the group names out")
    if not mine & set(admins):
        return ("admin.admin_groups has none of your groups, so this version would lock you out "
                f"of the console. {MOVE_ON}")
    allowed = _stored_groups(document, "oidc", "allowed_groups")
    if allowed and not mine & set(allowed):
        if any("${" in g for g in allowed):
            return ("oidc.allowed_groups has a ${NAME} reference and none of your groups, so the "
                    "console can't tell whether you could sign in again. Add one of your groups, "
                    "or write the group names out")
        return ("oidc.allowed_groups has none of your groups, so the gateway would refuse your "
                f"next sign-in. {MOVE_ON}")
    domains = _stored_groups(document, "oidc", "allowed_email_domains")
    if (isinstance(email, str) and "@" in email and domains
            and not any("${" in d for d in domains)):
        # As the gateway compares them: the whole domain, without case, spaces or one leading @.
        allowed = {d.strip().removeprefix("@").lower() for d in domains}
        if email.rpartition("@")[2].lower() not in allowed:
            return ("oidc.allowed_email_domains doesn't have the domain of your email address, so "
                    f"the gateway would refuse your next sign-in. {MOVE_ON}")
    return None


def admin_groups() -> list[str]:
    """The list for display. Empty when the console doesn't know the groups."""
    return _admin_groups or []


def set_admin_groups(groups: list[str] | None) -> None:
    global _admin_groups
    _admin_groups = groups


def use_admin_groups_of(document: dict | None, at_start: bool = False) -> None:
    """Take the groups of the active version. None: no version is active, so nobody is an admin.
    The log gets a line at the start and when the list changes, not for every poll."""
    groups = admin_groups_of(document or {})
    if groups == _admin_groups and not at_start:
        return
    set_admin_groups(groups)
    log = logging.getLogger("uvicorn.error")
    if groups:
        log.info("console admin gate: %d group(s)", len(groups))
    else:
        # /readyz stays green, so only the log says why every sign-in lands on /not-authorized.
        log.warning("no active version that names an admin group (%d ignored, because only the "
                    "gateway knows the value of a ${NAME} reference); nobody can use the console",
                    sum("${" in g for g in _stored_groups(document or {})))


def _session_options() -> dict[str, Any]:
    # No max_age: gateway_token_expires_at ends the session with the gateway's token.
    return {"secret_key": settings.session_secret_key,
            "max_age": None,
            "same_site": "lax",
            "https_only": settings.public_url.startswith("https://")}


def install_session_middleware(app):
    app.add_middleware(SessionMiddleware, **_session_options())


def _cookie_bytes(session: dict[str, Any]) -> int:
    """The length of the cookie that SessionMiddleware sends for this session."""
    m = SessionMiddleware(None, **_session_options())
    value = m.signer.sign(base64.b64encode(json.dumps(session).encode())).decode()
    return len(f"{m.session_cookie}={value}; path={m.path}; {m.security_flags}")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt_payload_unverified(token: str) -> dict[str, Any]:
    """Decode a JWT's payload without verifying the signature. The spend writes go through
    the gateway, which verifies it and checks admin.admin_groups itself. For /config, see the
    module's docstring."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a JWT")
    claims = json.loads(_b64url_decode(parts[1]))
    if not isinstance(claims, dict):
        raise ValueError("not a JWT")
    return claims


@dataclass
class SignedInAdmin:
    sub: str
    email: str | None
    groups: list[str]
    token: str

    @property
    def is_admin(self) -> bool:
        if _admin_groups is None:
            return True
        # Strings only: a non-list claim never matches, and a non-string entry is skipped
        # rather than raising on every page.
        groups = self.groups if isinstance(self.groups, list) else []
        return bool(set(_admin_groups) & {g for g in groups if isinstance(g, str)})


def _admin(claims: dict[str, Any], token: str) -> SignedInAdmin:
    return SignedInAdmin(
        sub=claims.get("sub", ""),
        email=claims.get("email"),
        groups=claims.get("groups", []),
        token=token,
    )


def get_signed_in_admin(request: Request) -> SignedInAdmin | None:
    token = request.session.get(SESSION_KEY_TOKEN)
    expires_at = request.session.get(SESSION_KEY_EXPIRES_AT)
    if not token or not expires_at or time.time() >= expires_at:
        return None
    try:
        return _admin(decode_jwt_payload_unverified(token), token)
    except ValueError:
        return None


def store_gateway_token(request: Request, token: str, version: int | None = None) -> SignedInAdmin:
    """Sign the person in. `version` is what every replica ran during the sign-in, if known."""
    claims = decode_jwt_payload_unverified(token)
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        exp = time.time() + DEFAULT_SESSION_SECONDS
    # Only the token, not its claims beside it: a second copy fills the cookie twice as fast.
    session = {SESSION_KEY_TOKEN: token, SESSION_KEY_EXPIRES_AT: exp}
    # The last step of the setup is a sign-in, and the setup goes on after it.
    if unlock := request.session.get(SESSION_KEY_UNLOCK):
        session[SESSION_KEY_UNLOCK] = unlock
        session[SESSION_KEY_SIGN_IN_VERSION] = version
    if _cookie_bytes(session) > COOKIE_MAX_BYTES:
        raise TokenTooLarge
    request.session.clear()
    request.session.update(session)
    return _admin(claims, token)


def remember_sign_in(request: Request, device_code: str) -> None:
    """So that this browser finds the sign-in again after its page was left. A browser ignores a
    cookie that is too long, so without room the session doesn't change, and the page knows it."""
    if _cookie_bytes({**request.session, SESSION_KEY_PENDING: device_code}) <= COOKIE_MAX_BYTES:
        request.session[SESSION_KEY_PENDING] = device_code


def clear_session(request: Request) -> None:
    request.session.clear()


def _origin(url: str) -> tuple[str, str, int] | None:
    """The scheme, the host and the port, or None when it isn't a web address."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme not in _PORTS or not host:
        return None
    return parts.scheme, host, _PORTS[parts.scheme] if port is None else port


def same_origin(request: Request) -> bool:
    """Whether the form came from a page of this console. The browser sends `Origin` and a proxy
    leaves it alone. A proxy often rewrites `Host`, so only its port counts, and only for this
    computer, where each port is another program."""
    origin = _origin(request.headers.get("origin", ""))
    if origin is None:
        return False
    host = _origin(f"{origin[0]}://{request.headers.get('host', '')}")
    if origin[1] in _LOOPBACK and host and host[2] == origin[2]:
        return True
    return origin == _origin(settings.public_url)


def from_another_site(request: Request) -> bool:
    """Whether a browser says that this form isn't from a page of the console. `Sec-Fetch-Site`
    comes first, because it doesn't depend on PUBLIC_URL: a wrong one must not keep an admin from
    publishing. Old browsers don't send it, and none does over plain HTTP, except to this
    computer. A request with neither header is from a program, not from somebody's browser."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return False
    if site := request.headers.get("sec-fetch-site"):
        return site not in ("same-origin", "none")
    if "origin" not in request.headers:
        return False
    origin = _origin(request.headers["origin"])
    # The scheme of `Origin` for both, because a proxy that ends HTTPS hides the real one.
    return origin is None or origin not in (
        _origin(f"{origin[0]}://{request.headers.get('host', '')}"), _origin(settings.public_url))


def may_paste_key(request: Request) -> bool:
    """Whether the console takes a key from this form. Never one that crossed a network in plain
    HTTP."""
    if not settings.secrets_dir or not same_origin(request):
        return False
    scheme, host, _ = _origin(request.headers["origin"])
    return scheme == "https" or host in _LOOPBACK


def may_ask_for_key(request: Request) -> bool:
    """Whether a page shows the fields for keys. A GET has no `Origin`, so this can be wrong
    behind a proxy that rewrites `Host`. console.js then hides them, and `may_paste_key`
    refuses the form."""
    host = _origin(f"http://{request.headers.get('host', '')}")
    return bool(settings.secrets_dir) and (
        settings.public_url.startswith("https://") or bool(host and host[1] in _LOOPBACK))


def require_admin(request: Request) -> SignedInAdmin | None:
    """The signed-in admin, or None when the caller must be redirected. None
    covers BOTH signed-out and signed-in-non-admin; each route redirects to
    /signin itself (plain data flow, not an exception-based dependency, so
    main.py stays readable end to end). For gateway-backed routes this is UX
    gating (the gateway re-checks admin.admin_groups); for /config/* it is the
    only gate -- see the module docstring."""
    admin = get_signed_in_admin(request)
    if not admin or not admin.is_admin:
        return None
    return admin
