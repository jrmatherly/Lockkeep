"""A message may land in a redirect URL, and a key or a value may be a pasted secret. So no
message or warning of the policy, mcp, fleet and site checks shows text from the document."""

import asyncio
import copy
import json
import socket

import httpx
import pytest

from app.control_plane.fleet import (fleet_warnings, import_fleet, remove_catalog_entry,
                                     remove_policy_key, set_grants, set_inference,
                                     set_policy_key, upsert_catalog_entry, validate_fleet)
from app.control_plane.mcp import validate_mcp
from app.control_plane.model import ConfigError
from app.control_plane.policy.fragments import PolicyError, import_fragments
from app.control_plane.policy.merge import render_managed_block
from app.control_plane.policy.sections import apply_section
from app.control_plane.policy.validate import policy_warnings, validate_policy
from app.control_plane.secret_files import SecretFiles
from app.control_plane.setup_checks import address_warning, discovery_problem
from app.control_plane.setup_document import (PROVIDER_FIELDS, SIGN_IN_PRESETS, STEPS, StepError,
                                              build_document, check_step)
from app.control_plane.site import validate_site
from tests.test_fleet import doc_with_fleet, fleet_fixture, price_row
from tests.test_mcp import ALLOWED, GOOD_CONNECTOR, MCP
from tests.test_policy_fragments import read_tree
from tests.test_policy_merge import fleet_policy_fixture, policy_with_desktop_rows
from tests.test_setup_document import (EXTRAS, ORGANIZATION, PEOPLE, PROVIDERS, SIGN_INS, answered)

LETTERS = "CorrectHunterBatteryStaple"
DIGITS = "00000000-0000-4000-8000-000000000099"     # GUID-shaped, so it passes as a group ID
MARKERS = (LETTERS, DIGITS)


def _fleet() -> dict:
    f = fleet_fixture()
    f["mcp"]["catalog"]["m365"] = dict(GOOD_CONNECTOR)
    f["mcp"]["catalog"]["learn"]["toolPolicy"] = {"*": "ask"}
    f["policy"].update(inferenceModelPricing=[price_row()], inferenceCustomHeaders={"X-T": "a"},
                       allowedWorkspaceFolders=[{"path": "~/x", "mode": "ro"}])
    return f


def _entra_fleet() -> dict:
    """Broker sign-in, so that the issuer rule and its message apply."""
    f = _fleet()
    f["policy"]["inferenceGatewayOidcAuthFlow"] = "broker"
    return f


def _loose_policy() -> dict:
    """A policy that has every warning of its own."""
    p = policy_with_desktop_rows()
    p["base"]["wslInheritsWindowsSettings"] = False
    p["claude_md"] = "- a line\n" * 50
    p["lanes"]["gateway"]["desktop"]["set"]["isDesktopExtensionEnabled"] = True
    return p


def _loose_fleet() -> dict:
    f = _fleet()
    f["policy"].update(isDesktopExtensionSignatureRequired=False, sessionRetentionHold=True,
                       chatTabEnabled=False)
    return f


SECTIONS = {
    "policy": (policy_with_desktop_rows, lambda d: validate_policy(d, fleet_policy_fixture())),
    "policy without fleet": (policy_with_desktop_rows, validate_policy),
    "mcp": (lambda: copy.deepcopy(MCP), lambda d: validate_mcp(d, ALLOWED)),
    "mcp, any group": (lambda: copy.deepcopy(MCP), lambda d: validate_mcp(d, None)),
    "fleet": (_fleet, validate_fleet),
    "fleet with broker sign-in": (_entra_fleet, validate_fleet),
    "site": (lambda: {"organization": {
        "display_name": "Example", "short_name": "Example", "dns_prefix": "com.example",
        "support_contact": "help@example.com"}}, validate_site),
    "policy warnings": (_loose_policy, lambda d: policy_warnings(d, {})),
    "policy warnings by fleet": (lambda: fleet_policy_fixture(),
                                 lambda d: policy_warnings(_loose_policy(), d)),
    "fleet warnings": (_loose_fleet, fleet_warnings),
}


def _paths(node, path=()):
    yield path
    children = node.items() if isinstance(node, dict) else \
        list(enumerate(node))[:2] if isinstance(node, list) else ()
    for key, child in children:
        yield from _paths(child, (*path, key))


def _walk(node, path):
    for key in path:
        node = node[key]
    return node


def _changes(doc, path, m):
    """Copies of `doc` with the marker as a value, as a key and in place of a key at `path`."""
    secret = f"sk-ant-{m}"                       # shaped like a credential
    if path:
        for value in (m, secret, f"claude-opus-{m}", f"{m}*", [m], {m: m}, [{m: m}], {m: secret}):
            d = copy.deepcopy(doc)
            _walk(d, path[:-1])[path[-1]] = value
            yield d
    node = _walk(doc, path)
    if isinstance(node, dict):
        for key in (m, f"{m}_MODEL", f"{m}_token", secret):
            for value in (m, secret, "${NAME}", True, {}):
                d = copy.deepcopy(doc)
                _walk(d, path)[key] = value
                yield d
        for old in list(node)[:6]:
            d = copy.deepcopy(doc)
            at = _walk(d, path)
            at[m] = at.pop(old)
            yield d
    elif isinstance(node, list):
        d = copy.deepcopy(doc)
        _walk(d, path).append(m)
        yield d


def _message(call, *args) -> str:
    """The refusal, or the warnings. Any other exception is a crash, so it fails the test."""
    try:
        result = call(*args)
    except (PolicyError, ConfigError) as e:
        return str(e)
    return " ".join(result) if isinstance(result, list) else ""


def _assert_clean(message: str, where) -> None:
    for m in MARKERS:                            # eight characters: a cut name is a leak too
        assert m[:8].lower() not in message.lower(), (where, message)


@pytest.mark.parametrize("section", SECTIONS)
def test_no_message_shows_a_key_or_a_value(section):
    make, check = SECTIONS[section]
    doc, seen = make(), 0
    for path in _paths(doc):
        for m in MARKERS:
            for changed in _changes(doc, path, m):
                message = _message(check, changed)
                seen += bool(message)
                _assert_clean(message, path)
    assert seen > 100


@pytest.mark.parametrize("m", MARKERS)
def test_no_message_of_an_edit_shows_what_was_typed(m):
    policy, tree, fleet = policy_with_desktop_rows(), read_tree(), doc_with_fleet()
    broken_lane = copy.deepcopy(policy)
    broken_lane["lanes"]["gateway"]["cli"]["set"][m] = m
    gateway = "claude-code/managed-settings.d/10-gateway.%s.json"
    extra = {gateway % name: json.dumps({**json.loads(tree[gateway % name]), m: m})
             for name in ("linux", "macos", "windows")}
    calls = [
        (apply_section, policy, m, {}),
        (apply_section, policy, "mcp_allowlist", {"entries": f"name ok\n{m}"}),
        (apply_section, policy, "security", {"json": f'{{"a": {m}'}),
        (apply_section, policy, "security", {"json": f'["{m}"]'}),
        (render_managed_block, broken_lane, None),
        (import_fragments, {**tree, **extra}),
        (import_fragments, {**tree, "claude-code/managed-settings.base.json": m}),
        (import_fleet, json.dumps({m: m}), "{}"),
        (import_fleet, f'{{"{m}": {m}', "{}"),
        (set_policy_key, fleet, m, "true"),
        (set_policy_key, fleet, "banner", m),
        (remove_policy_key, fleet, m),
        (upsert_catalog_entry, fleet, m, {"url": m}),
        (remove_catalog_entry, fleet, m),
        (set_grants, fleet, m, [m]),
        (set_inference, fleet, {m: m}),
    ]
    granted = doc_with_fleet()
    granted["fleet"]["mcp"]["catalog"][m] = {"url": "https://a.example/mcp"}
    granted["fleet"]["mcp"]["grants"] = {DIGITS: [m]}
    calls.append((remove_catalog_entry, granted, m))
    for i, call in enumerate(calls):
        message = _message(*call)
        assert message, i
        _assert_clean(message, i)


@pytest.mark.parametrize("m", MARKERS)
def test_no_message_about_a_key_file_shows_what_was_typed(tmp_path, m):
    files = SecretFiles(tmp_path)
    for i, call in enumerate((lambda: files.write(f"{m}!", "x"), lambda: files.write("A", m),
                              lambda: files.write("a", f"{m}\ud800"), lambda: files.delete(m))):
        with pytest.raises(ValueError) as e:
            call()
        _assert_clean(str(e.value), i)


@pytest.mark.parametrize("m", MARKERS)
def test_no_message_about_a_setup_answer_shows_what_was_typed(m):
    forms = [("organization", ORGANIZATION), ("people", PEOPLE), ("extras", EXTRAS),
             ("secrets", {}),
             *(("sign_in", form) for form, _ in SIGN_INS.values()),
             *(("providers", {"action": "add", "name": "", **form})
               for form, _ in PROVIDERS.values()),
             *(("providers", {"action": a, "name": "main"}) for a in ("remove", "up")),
             ("providers", {"action": "add_model", "id": "a", "label": "A", "model_main": ""}),
             ("providers", {"action": "remove_model", "id": "a"})]
    assert {step for step, _ in forms} == set(STEPS)
    assert {f["preset"] for f, _ in SIGN_INS.values()} == set(SIGN_IN_PRESETS)
    assert {f["provider"] for f, _ in PROVIDERS.values()} == set(PROVIDER_FIELDS)
    # The name of a provider is typed too, and a model has one field for each provider.
    name = m.lower().replace("-", "_")[:20]
    named = json.loads(json.dumps(answered()).replace('"main"', f'"{name}"'))
    values = (m, m.lower(), f"sk-ant-{m}", f"{m}\n{m}", f"${{{m}}}", f"https://a:{m}@example.com",
              f"http://{m}", f"{m}\t")
    seen = 0
    for step, form in forms:
        changed = [{**form, m: m}, {**form, f"model_{name}": f"{m}\t"}, {**form, m: ""}]
        changed += [{**form, field: value} for field in form for value in values]
        for new in changed:
            for answers in (answered(), answered("google"), named):
                try:
                    built = check_step(step, new, answers)
                    build_document(built)
                except (StepError, ConfigError) as e:
                    seen += 1
                    _assert_clean(str(e), (step, list(new)))
    with pytest.raises(StepError) as e:
        check_step(m, {}, {})
    _assert_clean(str(e.value), "step")
    assert seen > 200


@pytest.mark.parametrize("m", MARKERS)
def test_no_setup_check_shows_an_address_or_an_answer(m):
    url = f"https://{m}.example.com/{m}"
    good = {"issuer": url, "token_endpoint": m}
    answers = [httpx.ConnectError(m), httpx.ReadTimeout(m), httpx.ReadError(m),
               httpx.Response(200, text=m), httpx.Response(200, json={**good, "issuer": m}),
               httpx.Response(200, headers={"content-encoding": m}, text=m),
               httpx.ProxyError(m),
               httpx.Response(200, json={"issuer": url, m: m}),
               *(httpx.Response(status, text=m, headers={"location": url},
                                extensions={"reason_phrase": m.encode()})
                 for status in (302, 404, 500))]

    def answering(answer):
        def handle(request):
            if isinstance(answer, Exception):
                raise answer
            return answer
        return httpx.MockTransport(handle)

    async def fails(host):
        raise socket.gaierror(8, m)

    async def public(host):
        return ["203.0.113.7"]
    calls = [discovery_problem(url, answering(answer)) for answer in answers]
    for bad in (m, f"http://{m}", f"https://a:{m}@example.com", f"{url}?{m}", f"{url}#{m}"):
        calls.append(discovery_problem(bad, answering(httpx.Response(200, json=good))))
    calls += [address_warning(url, fails), address_warning(url, public), address_warning(m)]
    for i, call in enumerate(calls):
        message = asyncio.run(call)
        assert message, i
        _assert_clean(message, i)
        assert "203.0.113.7" not in message


def test_the_loose_documents_have_every_warning():
    assert len(policy_warnings(_loose_policy(), {})) == 3
    assert len(fleet_warnings(_loose_fleet())) == 3


def test_a_message_gives_the_position_or_the_allowed_names():
    policy = policy_with_desktop_rows()
    policy[LETTERS] = {}
    with pytest.raises(PolicyError, match="unknown section; allowed: api_key_helper, base, "):
        validate_policy(policy)
    policy = policy_with_desktop_rows()
    policy["lanes"]["gateway"]["desktop"][LETTERS] = 1
    with pytest.raises(PolicyError, match="lanes.gateway.desktop takes only `set`"):
        validate_policy(policy)
    with pytest.raises(PolicyError, match="line 3"):
        apply_section(policy_with_desktop_rows(), "mcp_allowlist", {"entries": "name a\n\nbad"})
    with pytest.raises(PolicyError, match=r"mcp.catalog \(entry 2\) must be a mapping"):
        validate_mcp({"catalog": {"learn": MCP["catalog"]["learn"], LETTERS: 1}}, None)
    fleet = _fleet()
    fleet["policy"][LETTERS] = 1
    with pytest.raises(ConfigError, match=rf"unpermitted key\(s\) \(entry {len(fleet['policy'])}"):
        validate_fleet(fleet)
