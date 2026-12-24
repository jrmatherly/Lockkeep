import asyncio
import gzip
import socket
import ssl

import httpx
import pytest

from app.control_plane import setup_checks
from app.control_plane.setup_checks import address_warning, discovery_problem, redirect_url

ISSUER = "https://id.example.com/realms/example"
GATEWAY = "https://gateway.example.com"
PUBLIC = "203.0.113.7"


def document(**changes) -> dict:
    return {"issuer": ISSUER, "token_endpoint": f"{ISSUER}/token", **changes}


def problem(answer, issuer=ISSUER) -> str | None:
    def handle(request):
        if isinstance(answer, Exception):
            raise answer
        return answer
    return asyncio.run(discovery_problem(issuer, httpx.MockTransport(handle)))


def warning(*addresses, url=GATEWAY) -> str | None:
    async def resolve(host):
        return addresses
    return asyncio.run(address_warning(url, resolve))


def tls_error() -> httpx.ConnectError:
    error = httpx.ConnectError("certificate verify failed")
    error.__cause__ = ssl.SSLCertVerificationError("certificate verify failed")
    return error


PROBLEMS = {
    "another issuer": (httpx.Response(200, json=document(issuer="https://other.example.com")),
                       "gives another address as its own"),
    "issuer isn't text": (httpx.Response(200, json=document(issuer=[ISSUER])),
                          "gives another address as its own"),
    "compressed": (httpx.Response(200, headers={"content-encoding": "gzip"},
                                  stream=httpx.ByteStream(gzip.compress(b"{}"))),
                   "compressed"),
    "404": (httpx.Response(404), "HTTP 404"),
    "500": (httpx.Response(500), "HTTP 500"),
    "HTML": (httpx.Response(200, html="<html></html>"), "isn't a discovery document"),
    "a list": (httpx.Response(200, json=[document()]), "isn't a discovery document"),
    "deep": (httpx.Response(200, text="[" * 200_000), "isn't a discovery document"),
    "no token_endpoint": (httpx.Response(200, json={"issuer": ISSUER}), "no token_endpoint"),
    "a timeout": (httpx.ReadTimeout("slow"), "within 5 seconds"),
    "TLS": (tls_error(), "certificate"),
    "no connection": (httpx.ConnectError("refused"), "couldn't connect"),
    "a proxy that refuses": (httpx.ProxyError("403 Forbidden"), "network between them"),
    "a broken answer": (httpx.RemoteProtocolError("broken"), "couldn't read"),
}


def test_a_provider_that_names_the_same_issuer_has_no_problem():
    asked = []

    def handle(request):
        asked.append(request)
        return httpx.Response(200, json=document())
    assert asyncio.run(discovery_problem(ISSUER, httpx.MockTransport(handle))) is None
    assert [str(r.url) for r in asked] == [f"{ISSUER}/.well-known/openid-configuration"]


@pytest.mark.parametrize("case", PROBLEMS)
def test_each_problem_has_its_sentence(case):
    answer, words = PROBLEMS[case]
    assert words in problem(answer)


def test_the_problems_differ():
    alike = ({"another issuer", "issuer isn't text"}, {"HTML", "a list", "deep"},
             {"no connection", "a proxy that refuses"})
    sentences = {problem(answer) for answer, _ in PROBLEMS.values()}
    assert len(sentences) == len(PROBLEMS) - sum(len(cases) - 1 for cases in alike)


@pytest.mark.parametrize("typed, found", [
    (f"{ISSUER}/", ISSUER), (ISSUER, f"{ISSUER}/"),
    ("https://ID.example.com/a", "https://id.example.com/a"),
    ("https://id.example.com/a", "HTTPS://Id.Example.com:443/a"),
    ("https://id.example.com:443", "https://id.example.com/"),
    ("http://localhost:80/a", "http://localhost/a")])
def test_another_way_to_write_the_same_issuer_is_no_problem(typed, found):
    assert problem(httpx.Response(200, json=document(issuer=found)), typed) is None
    # The check goes on.
    assert "no token_endpoint" in problem(httpx.Response(200, json={"issuer": found}), typed)


@pytest.mark.parametrize("found", [
    "https://id.example.com/A", "https://id.example.com:80/a", "https://id.example.com:8443/a",
    "http://id.example.com/a", "https://id.example.com/a?b", "https://id.example.com", "a"])
def test_another_path_port_or_scheme_is_another_issuer(found):
    answer = httpx.Response(200, json=document(issuer=found))
    assert "gives another address" in problem(answer, "https://id.example.com/a")


def test_a_typed_slash_does_not_double_in_the_request():
    asked = []

    def handle(request):
        asked.append(request.url.path)
        return httpx.Response(200, json=document())
    assert asyncio.run(discovery_problem(f"{ISSUER}/", httpx.MockTransport(handle))) is None
    assert asked == ["/realms/example/.well-known/openid-configuration"]


@pytest.mark.parametrize("name, value", [
    ("HTTPS_PROXY", "ftp://proxy.example.com"), ("HTTPS_PROXY", "http://proxy.example.com:x"),
    ("SSL_CERT_FILE", "/nowhere/ca.pem")])
def test_a_setting_that_the_console_cannot_use_has_its_sentence(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    found = asyncio.run(discovery_problem(ISSUER))        # fails before any request
    assert "proxy or certificate setting" in found and value not in found


def test_a_socks_proxy_without_its_package_has_that_sentence(monkeypatch):
    def fails(**kw):
        raise ImportError("no socksio")
    monkeypatch.setattr(httpx, "AsyncClient", fails)
    assert "proxy or certificate setting" in asyncio.run(discovery_problem(ISSUER))


def test_a_redirect_is_not_followed():
    asked = []

    def handle(request):
        asked.append(request.url)
        return httpx.Response(302, headers={"location": "https://other.example.com/"})
    found = asyncio.run(discovery_problem(ISSUER, httpx.MockTransport(handle)))
    assert "HTTP 302" in found and len(asked) == 1


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunk: bytes, count: int, pause: float = 0):
        self.chunk, self.count, self.pause, self.sent = chunk, count, pause, 0

    async def __aiter__(self):
        for _ in range(self.count):
            await asyncio.sleep(self.pause)
            self.sent += 1
            yield self.chunk


def test_only_the_first_256_kb_are_read():
    body = Chunks(b" " * 64 * 1024, 1000)
    assert "isn't a discovery document" in problem(httpx.Response(200, stream=body))
    assert body.sent <= 5


def test_an_answer_that_says_it_is_not_compressed_is_read():
    answer = httpx.Response(200, json=document(), headers={"content-encoding": "identity"})
    assert problem(answer) is None


def test_the_status_of_a_compressed_answer_comes_first():
    assert "HTTP 404" in problem(httpx.Response(404, headers={"content-encoding": "gzip"},
                                                stream=httpx.ByteStream(b"x")))


def test_the_time_limit_is_for_the_whole_answer(monkeypatch):
    monkeypatch.setattr(setup_checks, "SECONDS", 0.1)
    body = Chunks(b" ", 1000, pause=0.02)
    assert "within 0.1 seconds" in problem(httpx.Response(200, stream=body))
    assert body.sent < 10


@pytest.mark.parametrize("issuer", [
    "http://id.example.com", "https://a:b@id.example.com", "ftp://id.example.com", "", None,
    "https://id.example.com/?a=b", "https://id.example.com/#a", "https://${HOST}"])
def test_an_unsafe_issuer_is_never_fetched(issuer):
    def handle(request):
        raise AssertionError("fetched")
    assert asyncio.run(discovery_problem(issuer, httpx.MockTransport(handle)))


def test_a_name_that_no_lookup_takes_is_a_problem():
    # Fails while the name is encoded, so it needs no network.
    assert "couldn't connect" in asyncio.run(discovery_problem(f"https://{'a' * 64}.example.com"))


@pytest.mark.parametrize("address", [
    "10.0.0.1", "172.16.0.1", "172.20.0.1", "192.168.255.255", "169.254.0.1", "127.0.0.1",
    "100.64.0.1", "100.127.255.255", "::1", "fd00::1", "fe80::1", "fe80::1%en0",
    "::ffff:10.0.0.1"])
def test_a_private_address_gives_no_warning(address):
    assert warning(address) is None


@pytest.mark.parametrize("address", [
    PUBLIC, "172.32.0.1", "100.128.0.1", "198.18.0.1", "0.0.0.0", "2001:db8::1",
    f"::ffff:{PUBLIC}"])
def test_any_public_address_gives_a_warning(address):
    assert "isn't private" in warning(address)
    assert "isn't private" in warning("10.0.0.1", address)


def test_the_warning_says_who_can_use_the_managed_setting():
    found = warning(PUBLIC)
    assert "gatewayInternalNetworks" in found and "IPv4" in found and "computer" in found


def test_a_typed_address_needs_no_lookup():
    async def resolve(host):
        raise AssertionError("looked up")
    for url, public in (("https://10.0.0.1:8443/", False), ("https://[fd00::1]", False),
                        (f"https://{PUBLIC}", True), ("https://[2001:db8::1]:8443", True)):
        assert bool(asyncio.run(address_warning(url, resolve))) is public


def test_the_lookup_gets_only_the_name():
    asked = []

    async def resolve(host):
        asked.append(host)
        return ["10.0.0.1"]
    assert asyncio.run(address_warning("https://gateway.example.com:8443/", resolve)) is None
    assert asked == ["gateway.example.com"]


def test_a_name_without_an_address_gets_its_own_sentence(monkeypatch):
    async def fails(host):
        raise socket.gaierror(8, "not known")

    async def hangs(host):
        await asyncio.sleep(60)
    monkeypatch.setattr(setup_checks, "SECONDS", 0.05)
    for resolve in (fails, hangs):
        assert "found no address" in asyncio.run(address_warning(GATEWAY, resolve))
    assert "found no address" in warning()


def test_the_default_lookup():
    assert asyncio.run(address_warning("http://localhost:8080")) is None
    # Fails while the name is encoded, so it needs no network.
    assert "found no address" in asyncio.run(address_warning(f"https://{'a' * 64}.example.com"))


def test_an_address_that_is_not_allowed_is_not_looked_up():
    async def resolve(host):
        raise AssertionError("looked up")
    assert "https://" in asyncio.run(address_warning("http://gateway.example.com", resolve))


@pytest.mark.parametrize("url", [GATEWAY, f"{GATEWAY}/"])
def test_the_redirect_address_has_one_slash(url):
    assert redirect_url(url) == "https://gateway.example.com/oauth/callback"
