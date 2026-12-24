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
cookie signed; the exposure is <= 8 h membership staleness).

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
import time
from dataclasses import dataclass
from typing import Any

from fastapi import Request
from starlette.middleware.sessions import SessionMiddleware

from app.config import settings

# The admin groups come from settings (every value of the gateway's admin.admin_groups),
# read per call so a test can point settings at a different list. On the /config pages this
# is the real check; on the others the gateway enforces its own.

# Session dict key name, not a credential -- Bandit's B105 heuristic flags
# any string literal assigned to a "*token*"-named variable regardless of
# whether it holds a value or just a lookup key.
SESSION_KEY_TOKEN = "gateway_token"  # nosec B105
SESSION_KEY_EXPIRES_AT = "gateway_token_expires_at"


# A browser drops a longer cookie (name, value and attributes) without an error.
COOKIE_MAX_BYTES = 4096


class TokenTooLarge(Exception):
    """The session cookie for this token would be longer than a browser takes."""


def _session_options() -> dict[str, Any]:
    return {"secret_key": settings.session_secret_key,
            "max_age": settings.session_ttl_seconds,
            "same_site": "lax",
            "https_only": settings.public_url.startswith("https://")}


def install_session_middleware(app):
    app.add_middleware(SessionMiddleware, **_session_options())


def _cookie_bytes(session: dict[str, Any]) -> int:
    """The length of the cookie that SessionMiddleware sends for this session."""
    m = SessionMiddleware(None, **_session_options())
    value = m.signer.sign(base64.b64encode(json.dumps(session).encode())).decode()
    return len(f"{m.session_cookie}={value}; path={m.path}; Max-Age={m.max_age}; "
               f"{m.security_flags}")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode_jwt_payload_unverified(token: str) -> dict[str, Any]:
    """Decode a JWT's payload without verifying the signature. See module docstring
    for why this is safe: it's used only to render the UI, never to authorize an
    action -- every write still round-trips through the gateway, which verifies
    the signature and re-checks admin.admin_groups itself."""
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
        # Strings only: a non-list claim never matches, and a non-string entry is skipped
        # rather than raising on every page.
        groups = self.groups if isinstance(self.groups, list) else []
        return bool(set(settings.admin_groups) & {g for g in groups if isinstance(g, str)})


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


def store_gateway_token(request: Request, token: str) -> SignedInAdmin:
    claims = decode_jwt_payload_unverified(token)
    exp = claims.get("exp", time.time() + settings.session_ttl_seconds)
    # Only the token, not its claims beside it: a second copy fills the cookie twice as fast.
    session = {SESSION_KEY_TOKEN: token, SESSION_KEY_EXPIRES_AT: exp}
    if _cookie_bytes(session) > COOKIE_MAX_BYTES:
        raise TokenTooLarge
    request.session.clear()
    request.session.update(session)
    return _admin(claims, token)


def clear_session(request: Request) -> None:
    request.session.clear()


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
