"""
Thin async client for the Claude apps gateway's own HTTP surface:
  - the device-authorization flow (used for admin sign-in)
  - the /v1/organizations/spend_limits admin API
  - /v1/models, and one short /v1/messages request that tests a model

This client holds no long-lived credentials of its own. Every call after
sign-in is made with the caller-supplied bearer token, which is the
gateway-issued JWT obtained via the device flow and stored in the admin's
browser session (see app/auth.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx

from app.config import settings


class GatewayError(RuntimeError):
    """The gateway answered with an error. `message` is safe to show."""

    def __init__(
        self,
        status_code: int,
        error_type: str | None,
        message: str,
        request_id: str | None,
    ):
        self.status_code = status_code
        self.error_type = error_type
        self.message = message
        self.request_id = request_id
        super().__init__(f"gateway error {status_code} ({error_type}): {message}")


class GatewayUnreachable(GatewayError):
    """No usable answer from the gateway: a refused connection, a timeout, a DNS or TLS failure,
    or an answer that a gateway doesn't give."""

    def __init__(self, why: str, write: bool):
        self.why = why
        message = (f"The console couldn't reach the gateway ({why}). Check the console's "
                   "GATEWAY_BASE_URL setting and the network between them.")
        if write:
            message += (" The gateway may have received the change, so check the current limits "
                        "before you try again.")
        super().__init__(503, "unreachable", message, None)


@dataclass
class DeviceAuthorization:
    device_code: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_in: int
    interval: int


def _raise_for_gateway_error(resp: httpx.Response) -> None:
    if resp.status_code < 400:
        return
    try:
        body = resp.json()
    except ValueError:
        body = None
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, str):                   # the sign-in endpoints' form (RFC 6749)
        err = {"type": err, "message": body.get("error_description", err)}
    elif not isinstance(err, dict):
        err = {}
    message = err.get("message")
    if not isinstance(message, str):           # such as a proxy's own page, so never shown
        message = (f"The gateway answered HTTP {resp.status_code} without a message to show. "
                   "Check the console's GATEWAY_BASE_URL setting and any proxy in front of "
                   "the gateway.")
    raise GatewayError(resp.status_code, err.get("type"), message,
                       resp.headers.get("request-id"))


# What the pages read from an answer. A dict names the keys, where "?" marks one that may be
# absent. A list holds rows of one shape. A tuple lists the types and shapes to choose from.
TEXT = (str, type(None))
AMOUNT = (str, int, float, type(None))
SCOPE = {"type?": TEXT, "rbac_group_id?": TEXT, "user_id?": TEXT}
CHANGE = (type(None), {"scope?": (type(None), SCOPE)})
LIMITS = {"data": [{"scope": SCOPE, "amount": AMOUNT}]}
EFFECTIVE = {"data": [{"scope": SCOPE, "amount": AMOUNT, "period_to_date_spend": AMOUNT,
                       "actor?": (type(None), {}), "groups?": (type(None), [str])}]}
AUDIT = {"data": [{"before?": CHANGE, "after?": CHANGE}]}
MODELS = {"data": [{}]}
MESSAGE = {"content": [{"type": str, "text?": str}]}
DEVICE = {"device_code": str, "user_code": str, "verification_uri": str,
          "verification_uri_complete": str, "expires_in": (int, float), "interval?": (int, float)}


def _fits(value, shape) -> bool:
    if isinstance(shape, tuple):
        return any(_fits(value, s) for s in shape)
    if isinstance(shape, list):
        return isinstance(value, list) and all(_fits(v, shape[0]) for v in value)
    if isinstance(shape, dict):
        return isinstance(value, dict) and all(
            _fits(value[k.rstrip("?")], s) if k.rstrip("?") in value else k.endswith("?")
            for k, s in shape.items())
    return isinstance(value, shape)


class GatewayClient:
    """One instance per request/session; cheap to construct."""

    def __init__(self, base_url: str | None = None, bearer_token: str | None = None):
        self.base_url = (base_url or settings.gateway_base_url).rstrip("/")
        self.bearer_token = bearer_token
        # None IS httpx's default transport, so this changes nothing at runtime; it is
        # what lets the served-vs-active tests drive these methods without a live
        # gateway.
        self._transport = None

    async def _send(self, method: str, path: str, write: bool = False, **kw) -> httpx.Response:
        why = None
        try:
            async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
                return await client.request(method, f"{self.base_url}{path}", **kw)
        except (httpx.RequestError, httpx.InvalidURL) as e:
            why = type(e).__name__
            # Only a failed connection shows its own text: another error can quote the bearer.
            if isinstance(e, httpx.ConnectError) and str(e):
                why += f": {e}"
        # Raised out here so that __context__ doesn't hold the error, whose request has the bearer.
        raise GatewayUnreachable(why, write)

    @staticmethod
    def _body(resp: httpx.Response, shape, write: bool = False) -> Any:
        _raise_for_gateway_error(resp)
        try:
            body = resp.json()
        except ValueError:
            body = None
        if not _fits(body, shape):
            raise GatewayUnreachable("the answer isn't what a gateway sends", write)
        return body

    async def _call(self, method: str, path: str, shape, write: bool = False,
                    headers: dict[str, str] | None = None, **kw) -> Any:
        resp = await self._send(method, path, write,
                                headers={**self._headers(), **(headers or {})}, **kw)
        return self._body(resp, shape, write)

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.bearer_token:
            # Checked here because an HTTP library's own error would quote the token.
            if not re.fullmatch(r"[!-~]+", self.bearer_token):
                raise GatewayError(401, "invalid_token", "This session's sign-in token can't be "
                                   "used. Sign out, then sign in again.", None)
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        return headers

    # ---- Device authorization flow (admin sign-in) ----

    async def start_device_authorization(self) -> DeviceAuthorization:
        data = self._body(await self._send("POST", "/oauth/device_authorization"), DEVICE)
        return DeviceAuthorization(
            device_code=data["device_code"],
            user_code=data["user_code"],
            verification_uri=data["verification_uri"],
            verification_uri_complete=data["verification_uri_complete"],
            expires_in=data["expires_in"],
            interval=data.get("interval", settings.device_poll_interval_seconds),
        )

    async def poll_token(self, device_code: str) -> dict[str, Any] | None:
        """
        Poll the gateway's token endpoint once. Returns the token response dict
        on success, or None if the authorization is still pending. Raises
        GatewayError for anything else: expired, denied, or slow_down, after which
        the caller waits 5 seconds longer between polls.
        """
        resp = await self._send("POST", "/oauth/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
        })
        try:
            return self._body(resp, {"access_token": str})
        except GatewayError as e:
            if e.error_type == "authorization_pending":
                return None
            raise

    # ---- Spend limits admin API ----

    async def list_spend_limits(self, limit: int = 100) -> dict[str, Any]:
        return await self._call("GET", "/v1/organizations/spend_limits", LIMITS,
                                params={"limit": limit})

    async def create_spend_limit(
        self, scope: dict[str, Any], amount: str | None, period: str
    ) -> dict[str, Any]:
        return await self._call("POST", "/v1/organizations/spend_limits", {}, write=True,
                                json={"scope": scope, "amount": amount, "period": period})

    async def delete_spend_limit(self, spend_limit_id: str) -> dict[str, Any]:
        return await self._call("DELETE", f"/v1/organizations/spend_limits/{spend_limit_id}", {},
                                write=True)

    async def get_effective(
        self,
        period: list[str] | None = None,
        sort: str | None = None,
        q: str | None = None,
        limit: int = 20,
        page: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if period:
            params["period[]"] = period
        if sort:
            params["sort"] = sort
        if q:
            params["q"] = q
        if page:
            params["page"] = page
        return await self._call("GET", "/v1/organizations/spend_limits/effective", EFFECTIVE,
                                params=params)

    async def get_audit(self, limit: int = 50) -> dict[str, Any]:
        return await self._call("GET", "/v1/organizations/spend_limits/audit", AUDIT,
                                params={"limit": limit})

    async def list_models(self) -> list[dict[str, str]]:
        """Fetch the gateway's live model catalog via its Anthropic-compatible
        /v1/models endpoint, which reflects auto_include_builtin_models plus any
        custom models: block in gateway.yaml. Returns a list of {id, label} dicts,
        where label is the human-readable model name (e.g. "Claude Sonnet 4.6")
        and id is the short canonical form the CLI sends (e.g. "claude-sonnet-4-6")
        that the gateway's availableModels enforcement checks against.

        This is the authoritative live source for the model catalog -- the
        gateway's own resolved and filtered view of its models: config.
        """
        data = await self._call("GET", "/v1/models", MODELS)
        models = []
        for m in data["data"]:
            model_id = m.get("id", "")
            # The gateway's /v1/models returns the short canonical model IDs
            # (e.g. "claude-sonnet-4-6") that the CLI uses and that availableModels
            # enforcement checks against. The "name" field is the human-readable label.
            models.append(
                {
                    "id": model_id,
                    "label": m.get("label")
                    or m.get("name")
                    or m.get("display_name")
                    or model_id,
                }
            )
        return models

    async def send_test_message(self, model: str) -> str:
        """The text of the model's answer to one short message, on this person's own spend. It is
        empty when the model gave no text, for example because it only thought."""
        try:
            answer = await self._call(
                "POST", "/v1/messages", MESSAGE, timeout=60.0,       # a model can be slow
                headers={"anthropic-version": "2023-06-01"},
                json={"model": model, "max_tokens": 16,
                      "messages": [{"role": "user", "content": "Say hello."}]})
        except GatewayUnreachable as e:
            if e.why != "ReadTimeout":
                raise
            raise GatewayError(504, "timeout", "There was no answer within 60 seconds. The model "
                               "may be slow, or the gateway may not reach the model provider. The "
                               "gateway's log says more.", None) from None
        return "".join(b.get("text", "") for b in answer["content"] if b["type"] == "text")

    async def get_managed_settings(self) -> dict[str, Any]:
        """The served managed-settings block, as the CLI receives it. Read-only, so
        nothing here audits; the call carries the admin's own bearer."""
        return await self._call("GET", "/managed/settings", {})

    async def get_user_bootstrap(self) -> dict[str, Any]:
        """The served Claude Desktop bootstrap body for the CALLER's own policy match.
        A 404 means the matched policy carries no `desktop` key -- an answer, not an
        outage; the caller renders the gateway's own message."""
        return await self._call("GET", "/user/bootstrap", {})
