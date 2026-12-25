"""The checks of the first setup and of a repair that need the network. Each gives a text to
show, or None when all is well. A result never stops anybody, because the gateway may see another
network than the console.

Somebody who isn't signed in as an admin typed these addresses. So a request goes only to the
fixed path of an allowed address, and no text shows the address or anything of the answer
except its status code.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import ssl

import httpx

from app.control_plane.validate_gateway_config import URL, URL_RULE, plain_url

SECONDS = 5
MAX_BYTES = 256 * 1024
# What Claude Code's sign-in accepts, from "Prerequisites" in the vendor's gateway guide. Python's
# is_private has other ranges.
PRIVATE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]
NO_ADDRESS = ("The console found no address for the gateway's name. Check the name. If only your "
              "own network knows it, the console may not see it.")


def redirect_url(gateway_url: str) -> str:
    """The address to register at the sign-in provider."""
    return f"{gateway_url.rstrip('/')}/oauth/callback"


async def discovery_problem(issuer: str, transport=None) -> str | None:
    """What is wrong with the provider's discovery document, which the gateway reads first."""
    if not plain_url(issuer):
        return f"The provider's address {URL_RULE}."
    if "?" in issuer or "#" in issuer:           # the fixed path would end up behind it
        return "The provider's address must not have a ? or a #."
    try:
        # As in app/gateway_client.py, a proxy or a CA file from the environment applies, and httpx
        # follows no redirect.
        client = httpx.AsyncClient(timeout=SECONDS, transport=transport)
    except (ImportError, ValueError, OSError, httpx.InvalidURL):
        return ("The console can't use its proxy or certificate setting. Check HTTPS_PROXY, "
                "HTTP_PROXY, ALL_PROXY, NO_PROXY and SSL_CERT_FILE in the console's environment.")
    try:
        async with asyncio.timeout(SECONDS):     # httpx limits only each single read
            status, body = await _fetch(
                client, f"{issuer.rstrip('/')}/.well-known/openid-configuration")
    except (TimeoutError, httpx.TimeoutException):
        return f"The provider didn't answer the console within {SECONDS} seconds."
    except (httpx.ConnectError, httpx.ProxyError, httpx.InvalidURL, UnicodeError) as e:
        if _is_tls_error(e):
            return ("The console doesn't trust the provider's certificate, or couldn't agree on a "
                    "secure connection with it.")
        return ("The console couldn't connect to the provider. Check the address and the network "
                "between them.")
    except httpx.RequestError:
        return "The console couldn't read the provider's answer."
    if status == 404:
        return ("The provider has no discovery document at this address (HTTP 404). Check the "
                "path, such as the name of the tenant or realm.")
    if status != 200:
        return f"The provider answered HTTP {status} instead of its discovery document."
    if body is None:
        return ("The provider sent a compressed answer, which the console doesn't read. So it "
                "couldn't check the discovery document.")
    return _document_problem(issuer, body)


async def _fetch(client: httpx.AsyncClient, url: str) -> tuple[int, bytes | None]:
    """The status and the first bytes, or None for a compressed answer."""
    async with client:
        async with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as resp:
            # A small compressed answer could unpack to a huge one.
            if resp.headers.get("content-encoding", "identity").lower() != "identity":
                return resp.status_code, None
            body = b""
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) >= MAX_BYTES:
                    break
            return resp.status_code, body[:MAX_BYTES]


def _is_tls_error(e: BaseException | None) -> bool:
    while e and not isinstance(e, ssl.SSLError):
        e = e.__cause__ or e.__context__
    return e is not None


def _comparable(url: str) -> tuple | None:
    """The parts of a URL without the differences that don't matter: the letter case of the scheme
    and the host, a default port, and a slash at the end."""
    parts = re.fullmatch(r"(?is)(https?)://([^/?#]*)(.*)", url)
    if not parts:
        return None
    scheme, host = parts[1].lower(), parts[2].lower()
    return scheme, host.removesuffix(":443" if scheme == "https" else ":80"), parts[3].rstrip("/")


def _document_problem(issuer: str, body: bytes) -> str | None:
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        document = None
    if not isinstance(document, dict):
        return ("The provider's answer isn't a discovery document. The address may lead to a web "
                "page instead of the sign-in service.")
    found = document.get("issuer")
    if not isinstance(found, str) or _comparable(found) != _comparable(issuer):
        return ("The provider's discovery document gives another address as its own. Check that "
                "this is the issuer that the provider shows, with the right tenant or realm.")
    if not isinstance(document.get("token_endpoint"), str):
        return "The provider's discovery document has no token_endpoint, so nobody can sign in."
    return None


async def _addresses(host: str) -> list[str]:
    found = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [address[0] for *_, address in found]


async def address_warning(gateway_url: str, resolve=None) -> str | None:
    """Whether Claude Code would refuse the gateway because its address isn't private."""
    if not plain_url(gateway_url):
        return f"The gateway's address {URL_RULE}."
    host = URL.fullmatch(gateway_url)["host"].strip("[]")
    try:
        ips = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            async with asyncio.timeout(SECONDS):
                ips = [ipaddress.ip_address(a) for a in await (resolve or _addresses)(host)]
        except (OSError, UnicodeError):          # TimeoutError is an OSError
            ips = []
    if not ips:
        return NO_ADDRESS
    if all(_is_private(ip) for ip in ips):
        return None
    return ("The gateway's name or address leads to an address that isn't private. Claude Code "
            "refuses to sign in to such a gateway. Give the name only private addresses. If your "
            "own network uses public IPv4 addresses, the managed setting gatewayInternalNetworks "
            "can list it. The gateway and each person's computer must then be in the same listed "
            "network.")


def _is_private(ip) -> bool:
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in network for network in PRIVATE_NETWORKS)
