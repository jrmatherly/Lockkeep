"""The document's `fleet` section: what the Office service serves. The oracle is a pair of rendered
files in tests/fixtures/fleet/: what the service consumes must stay byte-equal to them."""
import copy
import json
from pathlib import Path

import pytest

from app.control_plane.fleet import (GATEWAY_DESKTOP_ACCEPTED, GATEWAY_DESKTOP_REFUSED,
                                     PERMITTED_POLICY_KEYS, POLICY_KEY_ALIASES,
                                     _POLICY_VALUE_CHECKS, fleet_warnings, import_fleet,
                                     inert_policy_keys, lane_reach, project_desktop,
                                     render_mcp_json, render_policy_json, validate_fleet)
from app.control_plane.model import ConfigError

FIX = Path(__file__).parent / "fixtures" / "fleet"
MCP_TEXT = (FIX / "mcp.json").read_text()
POLICY_TEXT = (FIX / "policy.json").read_text()


def fleet_fixture() -> dict:
    return import_fleet(MCP_TEXT, POLICY_TEXT)


def test_import_round_trips_the_two_files_json_equal():
    f = fleet_fixture()
    assert json.loads(render_mcp_json(f)) == json.loads(MCP_TEXT)
    assert json.loads(render_policy_json(f)) == json.loads(POLICY_TEXT)


FIXTURE_KEYS = {
    "allowedPluginMarketplaces", "autoUpdaterEnforcementHours", "banner", "builtinToolPolicy",
    "coworkEgressAllowedHosts", "deploymentOrganizationUuid", "disableAutoUpdates",
    "disableNonessentialTelemetry", "endUserAttribution", "isDesktopExtensionEnabled",
    "isDesktopExtensionSignatureRequired", "otlpEndpoint", "otlpProtocol",
    "otlpResourceAttributes", "otlpTracesEnabled", "toolSearchEnabled"}


def test_the_fixture_keys_stay_permitted_and_none_is_required():
    assert len(FIXTURE_KEYS) == 16 and FIXTURE_KEYS < PERMITTED_POLICY_KEYS
    canonical = {POLICY_KEY_ALIASES.get(k, k) for k in json.loads(POLICY_TEXT)}
    assert canonical == FIXTURE_KEYS | {"chatTabEnabled", "chatAdvancedFileAnalysisEnabled"}
    f = fleet_fixture()
    for key in list(f["policy"]):                # one removal at a time, down to none
        del f["policy"][key]
        validate_fleet(f)
    assert f["policy"] == {}


def test_an_optional_key_may_be_absent_added_one_at_a_time_or_all_present():
    f = fleet_fixture()
    validate_fleet(f)                                   # the fixture: 18 keys
    f["policy"]["userPluginUploadsEnabled"] = False     # ONE optional key -- the card's save
    validate_fleet(f)
    f["policy"]["userPluginMarketplacesEnabled"] = False
    f["policy"]["disableDeploymentModeChooser"] = True
    validate_fleet(f)


def test_a_key_that_is_not_permitted_is_refused():
    f = fleet_fixture()
    # A REAL vendor key that stays out of scope (it decides what leaves a user's device), so
    # this test does not churn every time the console takes new keys.
    f["policy"]["otlpContentCapture"] = True
    with pytest.raises(ConfigError,
                       match=r"unpermitted key\(s\) \(entry 19\)"):
        validate_fleet(f)


GROUP2_KEYS = {"otlpAuthMode", "otlpHeaders", "otlpHeadersHelper", "otlpDesktopLogLevel",
               "disableFeatureDiscovery", "disableConfigDeprecationWarnings",
               "inferenceSessionLifetimeSec", "inferenceMaxTokensPerWindow",
               "inferenceTokenWindowHours", "inferenceCustomHeaders", "modelPrefer1mContext"}


def test_the_eleven_telemetry_keys_are_permitted_and_optional():
    # No ABSOLUTE permitted-count assertion: it would break on every added key rather than on a
    # defect. The next line is a typo-guard on THIS FILE's literal, not a check on production
    # code (GROUP2_KEYS is defined a few lines up).
    assert len(GROUP2_KEYS) == 11
    assert GROUP2_KEYS <= PERMITTED_POLICY_KEYS


def test_the_two_telemetry_enums_accept_every_member_and_reject_a_near_miss():
    # EVERY member, not just one: a typo in an enum literal shows up only as a legitimate value
    # becoming unpublishable, so the console must accept every value that Desktop accepts.
    # `none` and `error` are the vendor defaults. The literals are in
    # _POLICY_VALUE_CHECKS.
    for key, members, bad in (
            ("otlpAuthMode", ("none", "inference-credential"), "inference_credential"),
            ("otlpDesktopLogLevel", ("off", "error", "warn", "info", "debug"), "warning")):
        f = fleet_fixture()
        for good in members:
            f["policy"][key] = good
            validate_fleet(f)
        f["policy"][key] = bad
        # match the VALUE-check message, not the bare key name: "unpermitted key(s) ['x']" also
        # contains the key, so a bare match would pass if the key were ever un-permitted.
        with pytest.raises(ConfigError, match=f"{key}: must be"):
            validate_fleet(f)


def test_the_three_group2_booleans_reject_a_non_boolean():
    for key in ("disableFeatureDiscovery", "disableConfigDeprecationWarnings",
                "modelPrefer1mContext"):
        f = fleet_fixture()
        f["policy"][key] = "false"                     # the string, not the boolean
        with pytest.raises(ConfigError, match=f"{key}: must be true or false"):
            validate_fleet(f)
        f["policy"][key] = False
        validate_fleet(f)


def test_the_positive_int_checks_reject_bools_zero_and_negatives():
    # bool is a SUBCLASS of int in Python -- isinstance(True, int) is True. Without the
    # explicit bool exclusion `inferenceTokenWindowHours: true` would validate as 1 hour.
    for key in ("inferenceSessionLifetimeSec", "inferenceMaxTokensPerWindow",
                "inferenceTokenWindowHours"):
        for bad in (True, False, 0, -1, "8", 8.5):
            f = fleet_fixture()
            f["policy"][key] = bad
            with pytest.raises(ConfigError, match=f"{key}: must be"):
                validate_fleet(f)


def test_the_token_window_hours_ceiling_is_720():
    f = fleet_fixture()
    f["policy"]["inferenceTokenWindowHours"] = 720
    f["policy"]["inferenceMaxTokensPerWindow"] = 5000000
    validate_fleet(f)
    f["policy"]["inferenceTokenWindowHours"] = 721
    with pytest.raises(ConfigError, match="inferenceTokenWindowHours: must be"):
        validate_fleet(f)


def test_the_headers_helper_must_be_a_non_empty_path():
    f = fleet_fixture()
    f["policy"]["otlpHeadersHelper"] = "/opt/claude/otlp-headers.sh"
    validate_fleet(f)
    f["policy"]["otlpHeadersHelper"] = "   "
    with pytest.raises(ConfigError, match="otlpHeadersHelper: must be"):
        validate_fleet(f)


def test_the_four_security_keys_are_permitted_and_optional():
    group1 = {"inferenceGatewayOidcAuthFlow", "updateViaUpdatesHost",
              "disableNonessentialServices", "sshHostAllowlist"}
    assert group1 <= PERMITTED_POLICY_KEYS


def test_broker_sign_in_validates_and_a_typo_does_not():
    f = fleet_fixture()
    f["policy"]["inferenceGatewayOidcAuthFlow"] = "broker"
    validate_fleet(f)
    f["policy"]["inferenceGatewayOidcAuthFlow"] = "brokerr"
    with pytest.raises(ConfigError, match=r'inferenceGatewayOidcAuthFlow.*"browser" or "broker"'):
        validate_fleet(f)


def test_broker_sign_in_requires_the_entra_issuer_and_client_id():
    # Broker mode needs an Entra issuer and a client ID. _validate_inference alone can't see that.
    for missing in ("oidc_issuer", "oidc_client_id"):
        f = fleet_fixture()
        f["policy"]["inferenceGatewayOidcAuthFlow"] = "broker"
        f["inference"].pop(missing)
        with pytest.raises(ConfigError, match=f"broker.*{missing}"):
            validate_fleet(f)


def test_the_two_boolean_security_keys_reject_a_non_boolean():
    for key in ("updateViaUpdatesHost", "disableNonessentialServices"):
        f = fleet_fixture()
        f["policy"][key] = "true"                      # the string, not the boolean
        with pytest.raises(ConfigError, match=f"{key}: must be true or false"):
            validate_fleet(f)
        f["policy"][key] = True
        validate_fleet(f)


def test_ssh_host_allowlist_must_be_a_list_of_non_empty_strings():
    f = fleet_fixture()
    f["policy"]["sshHostAllowlist"] = ["*.corp.example.com"]
    validate_fleet(f)
    f["policy"]["sshHostAllowlist"] = []               # the registry's own "off" value
    validate_fleet(f)
    f["policy"]["sshHostAllowlist"] = ["  "]
    with pytest.raises(ConfigError, match="sshHostAllowlist: must be a list of non-empty"):
        validate_fleet(f)
    f["policy"]["sshHostAllowlist"] = "*.corp.example.com"
    with pytest.raises(ConfigError, match="sshHostAllowlist: must be a list of non-empty"):
        validate_fleet(f)


def test_the_legacy_attribution_spelling_still_validates_and_the_new_one_too():
    """Rollback safety: a pre-rename document (the fixture) and a post-rename
    one are both valid; carrying both spellings at once is refused."""
    legacy = doc_with_fleet()
    validate_fleet(legacy["fleet"])                       # must stay importable
    renamed = copy.deepcopy(legacy)
    renamed["fleet"]["policy"]["endUserAttribution"] = \
        renamed["fleet"]["policy"].pop("enduserAttribution")
    validate_fleet(renamed["fleet"])                      # the current spelling
    both = copy.deepcopy(renamed)
    both["fleet"]["policy"]["enduserAttribution"] = True
    with pytest.raises(ConfigError, match="both spellings"):
        validate_fleet(both["fleet"])


def test_set_policy_key_canonicalizes_the_attribution_rename():
    """Saving the attribution card under EITHER name yields only the new spelling —
    one typed save IS the migration publish."""
    for name in ("enduserAttribution", "endUserAttribution"):
        new = set_policy_key(doc_with_fleet(), name, "true")
        policy = new["fleet"]["policy"]
        assert policy["endUserAttribution"] is True
        assert "enduserAttribution" not in policy
        validate_fleet(new["fleet"])


def test_import_fleet_accepts_a_renamed_policy_json():
    """The recovery entry point (gateway/README.md "Recovery"): an export spells the key the
    new way."""
    renamed = json.loads(POLICY_TEXT)
    renamed["endUserAttribution"] = renamed.pop("enduserAttribution")
    fleet = import_fleet(MCP_TEXT, json.dumps(renamed))
    assert fleet["policy"]["endUserAttribution"] is True
    assert "enduserAttribution" not in fleet["policy"]


def test_import_fleet_refuses_a_policy_json_carrying_both_spellings():
    both = json.loads(POLICY_TEXT)
    both["endUserAttribution"] = True
    with pytest.raises(ConfigError, match="both spellings"):
        import_fleet(MCP_TEXT, json.dumps(both))


@pytest.mark.parametrize("spelling", ["enduserAttribution", "endUserAttribution"])
def test_attribution_is_any_true_or_false_value_under_either_spelling(spelling):
    policy = fleet_fixture()["policy"]
    del policy["enduserAttribution"]
    f = {**fleet_fixture(), "policy": policy}
    validate_fleet(f)                                    # or left out
    for value in (True, False):
        policy[spelling] = value
        validate_fleet(f)
        assert project_desktop(policy)["endUserAttribution"] is value
    for bad in ("false", 1, None, [True]):
        policy[spelling] = bad
        with pytest.raises(ConfigError, match=f"{spelling}: must be true or false"):
            validate_fleet(f)


@pytest.mark.parametrize("mutate, needle", [
    (lambda f: f["policy"].__setitem__("inferenceGatewayBaseUrl", "x"), "fleet.policy"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("url", "http://learn"), "https"),
    (lambda f: f["mcp"]["catalog"]["github"]["headers"].__setitem__(
        "Authorization", "Bearer sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789"),
     "fleet.mcp.catalog (entry 2).headers"),
    (lambda f: f["mcp"]["grants"].__setitem__(" ", ["learn"]), "must be a non-empty string"),
    (lambda f: f["mcp"]["grants"].__setitem__(7, ["learn"]), "must be a non-empty string"),
    (lambda f: f["mcp"]["grants"]["00000000-0000-4000-8000-000000000004"].append("nope"),
     "unknown catalog entry"),
    (lambda f: f["mcp"]["catalog"].__setitem__("m365", {"server": "microsoft365"}),
     "clientId"),
    (lambda f: f["inference"].__setitem__("models", []), "model_discovery"),
    (lambda f: f["inference"]["models"].__setitem__(0, {"name": "claude-opus-5[1m]"}),
     "[1m]"),
    (lambda f: f["inference"].__setitem__("oidc_issuer", "https://evil.example/v2.0"),
     "oidc_issuer"),
])
def test_each_rule_refuses(mutate, needle):
    f = fleet_fixture()
    mutate(f)
    with pytest.raises(ConfigError) as e:
        validate_fleet(f)
    assert needle in str(e.value), str(e.value)


def test_messages_name_paths_not_values():
    f = fleet_fixture()
    f["mcp"]["catalog"]["github"]["headers"]["Authorization"] = "Bearer real-token-value-here"
    with pytest.raises(ConfigError) as e:
        validate_fleet(f)
    assert "real-token-value-here" not in str(e.value)


def test_empty_gateway_url_is_a_valid_no_inference_lane():
    f = fleet_fixture()
    f["inference"] = {"gateway_url": "", "models": [], "model_discovery": True}
    validate_fleet(f)


def test_validate_does_not_mutate():
    f = fleet_fixture()
    before = copy.deepcopy(f)
    validate_fleet(f)
    assert f == before


def test_only_the_exact_template_is_exempt_from_the_credential_scan():
    # _SECRET_VALUE matches `Bearer\s+\S`, so the template itself is bearer-shaped; the
    # exemption is exact-match and load-bearing -- a near-miss must still be refused.
    f = fleet_fixture()
    f["mcp"]["catalog"]["github"]["headers"]["Authorization"] = "Bearer {{gateway_token}} "
    with pytest.raises(ConfigError):
        validate_fleet(f)


# ---- typed ops, the resolver, and the document-level branch ----------------------------

from app.control_plane.fleet import (remove_catalog_entry, remove_policy_key,  # noqa: E402
                                     resolve, set_grants,
                                     set_inference, set_models, set_policy_key,
                                     upsert_catalog_entry)
from app.control_plane.model import (attach_policy, document_fleet,  # noqa: E402
                                     import_gateway_yaml, validate_document)
from tests.test_policy_merge import policy_with_lane  # noqa: E402
from tests.test_policy_model import FIXTURE as GATEWAY_FIXTURE  # noqa: E402


def doc_with_fleet() -> dict:
    d = import_gateway_yaml(GATEWAY_FIXTURE.read_text())
    d["fleet"] = fleet_fixture()
    return d


def test_ops_return_new_documents_and_leave_the_input_alone():
    d = doc_with_fleet()
    before = copy.deepcopy(d)
    n = set_policy_key(d, "chatTabEnabled", "false")
    assert d == before and n["fleet"]["policy"]["chatTabEnabled"] is False
    n = upsert_catalog_entry(d, "docs", {"url": "https://mcp.example.com/docs", "label": "Docs",
                                         "oauth": "dcr"})
    assert d == before and "docs" in n["fleet"]["mcp"]["catalog"]
    n = set_grants(d, "00000000-0000-4000-8000-000000000004", ["learn"])
    assert n["fleet"]["mcp"]["grants"]["00000000-0000-4000-8000-000000000004"] == ["learn"]
    n = set_inference(d, {"model_discovery": True})
    assert n["fleet"]["inference"]["model_discovery"] is True
    n = set_models(d, ["claude-haiku-4-5"])
    assert n["fleet"]["inference"]["models"] == ["claude-haiku-4-5"]


def test_remove_a_granted_entry_is_refused_by_name():
    with pytest.raises(ConfigError) as e:
        remove_catalog_entry(doc_with_fleet(), "github")
    assert "granted" in str(e.value)
    d = set_grants(doc_with_fleet(), "00000000-0000-4000-8000-000000000004", [])
    for gid in list(d["fleet"]["mcp"]["grants"]):
        if "github" in d["fleet"]["mcp"]["grants"][gid]:
            d = set_grants(d, gid, [n for n in d["fleet"]["mcp"]["grants"][gid] if n != "github"])
    assert "github" not in remove_catalog_entry(d, "github")["fleet"]["mcp"]["catalog"]


def test_set_policy_key_refuses_unpermitted_and_bad_json():
    with pytest.raises(ConfigError, match="not a permitted Desktop policy key"):
        set_policy_key(doc_with_fleet(), "inferenceGatewayBaseUrl", '"x"')
    with pytest.raises(ConfigError):
        set_policy_key(doc_with_fleet(), "banner", "{not json")


def test_remove_policy_key_drops_an_optional_key_and_leaves_the_input_alone():
    d = doc_with_fleet()
    before = copy.deepcopy(d)
    new = remove_policy_key(d, "chatTabEnabled")
    assert "chatTabEnabled" not in new["fleet"]["policy"]
    assert d == before


def test_every_policy_key_can_be_removed():
    d = doc_with_fleet()
    for key in list(d["fleet"]["policy"]):
        d = remove_policy_key(d, POLICY_KEY_ALIASES.get(key, key))
        validate_document(d)
    assert d["fleet"]["policy"] == {}


def test_remove_policy_key_refuses_a_key_that_is_not_set():
    with pytest.raises(ConfigError, match="not set"):
        remove_policy_key(doc_with_fleet(), "desktopHome")


def test_removing_half_the_token_cap_is_allowed_and_badges_the_other_half_inert():
    d = set_policy_key(doc_with_fleet(), "inferenceMaxTokensPerWindow", "7500000")
    d = set_policy_key(d, "inferenceTokenWindowHours", "24")
    new = remove_policy_key(d, "inferenceTokenWindowHours")
    assert inert_policy_keys(new["fleet"]["policy"]) == {"inferenceMaxTokensPerWindow"}


def test_resolve_combines_the_grants_of_every_group():
    f = fleet_fixture()
    r = resolve(f, ["00000000-0000-4000-8000-000000000004",
                    "00000000-0000-4000-8000-000000000015"])
    assert r["granted"] == ["github", "learn", "wiki"]
    twice = resolve(f, ["00000000-0000-4000-8000-000000000019",
                        "00000000-0000-4000-8000-000000000004"])
    assert twice["granted"] == ["github"] and len(twice["cowork"]) == 1
    cowork = {s["name"]: s for s in r["cowork"]}
    assert cowork["github"]["oauth"] == {
        "mode": "byo", "clientId": "00000000-0000-4000-8000-000000000016",
        "tenantId": "00000000-0000-4000-8000-000000000006",
        "scope": "offline_access api://00000000-0000-4000-8000-000000000013/access_as_user"}
    assert cowork["wiki"]["oauth"] == {"mode": "dcr"} and "headers" not in cowork["github"]
    addin = {s["label"]: s for s in r["addin"]}
    assert addin["GitHub"]["headers"] == {"Authorization": "Bearer {{gateway_token}}"}
    assert "Wiki" not in addin     # dcr + no headers: add-in skips
    assert resolve(f, ["00000000-0000-0000-0000-000000000000"]) == {
        "granted": [], "cowork": [], "addin": []}


def test_resolve_keeps_every_field_that_a_connector_requires():
    f = fleet_fixture()
    entry = {"server": "microsoft365", "clientId": "c", "tenantId": "t"}
    f["mcp"]["catalog"]["built-in"] = {"label": "Built in", **entry}
    f["mcp"]["grants"]["authors"] = ["built-in"]
    assert resolve(f, ["authors"])["cowork"] == [{"name": "built-in", **entry}]


def test_resolve_matches_what_the_office_service_serves():
    """resolve() is a SECOND copy of the service's algorithm, so the console can show what a device
    gets. resolved.json holds the service's own answers, so never regenerate it from resolve().
    The service isn't published yet, so edit that file by hand."""
    golden = json.loads((FIX / "resolved.json").read_text())
    for groups_key, expected in golden.items():
        got = resolve(fleet_fixture(), json.loads(groups_key))
        assert got["cowork"] == expected["managedMcpServers"], groups_key
        assert got["addin"] == expected["mcp_servers"], groups_key


def test_validate_document_runs_the_fleet_rules_and_tolerates_absence():
    d = doc_with_fleet()
    validate_document(d)                      # gateway fixture + fleet: valid
    assert document_fleet(d) == d["fleet"]
    d["fleet"]["policy"]["banner"] = "text"
    with pytest.raises(ConfigError) as e:
        validate_document(d)
    assert "fleet.policy" in str(e.value)
    d = import_gateway_yaml(GATEWAY_FIXTURE.read_text())
    validate_document(d)                      # a version without a fleet section stays valid
    assert document_fleet(d) is None
    d["fleet"] = "nope"
    with pytest.raises(ConfigError):
        validate_document(d)


def test_attach_policy_carries_fleet_only_when_told_to():
    d = doc_with_fleet()
    plain = import_gateway_yaml(GATEWAY_FIXTURE.read_text())
    kept = attach_policy(plain, policy_with_lane(), None, fleet=d["fleet"])
    assert kept["fleet"] == d["fleet"]
    assert "fleet" not in attach_policy(plain, policy_with_lane())
    assert attach_policy(d, policy_with_lane())["fleet"] == d["fleet"]   # already in the document


# ---- the scan and the type guards must each be the rule that FIRES ----------------------

@pytest.mark.parametrize("mutate, path", [
    (lambda f: f["policy"]["banner"].__setitem__(
        "text", "Bearer sk-ant-api03-abcdefghijklmnopqrstuvwxyz"), "fleet.policy.banner.text"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("label", "ghp_" + "a" * 36),
     "fleet.mcp.catalog (entry 3).label"),
    (lambda f: f["inference"]["models"].__setitem__(
        0, {"name": "claude-opus-5",
            "labelOverride": "AKIAABCDEFGHIJKLMNOP"}),  # gitleaks:allow (made-up key)
     "fleet.inference.models[0].labelOverride"),
    (lambda f: f["inference"].__setitem__("oidc_scopes", "openid eyJabcdefghijklmnop"),
     "fleet.inference.oidc_scopes"),
])
def test_credential_scan_fires_on_its_own_and_names_the_path(mutate, path):
    """Deletion test: every earlier credential mutation sat under `headers`, which the headers
    rule refuses FIRST, so `_credential_paths` could be deleted and the suite stayed green."""
    f = fleet_fixture()
    mutate(f)
    with pytest.raises(ConfigError) as e:
        validate_fleet(f)
    assert str(e.value) == f"{path} looks like a credential; documents never contain secrets"


@pytest.mark.parametrize("mutate, message", [
    (lambda f: f["inference"].__setitem__("oidc_scopes", 7),
     "fleet.inference.oidc_scopes must be a string"),
    (lambda f: f["inference"].__setitem__("oidc_scopes", ["openid"]),
     "fleet.inference.oidc_scopes must be a string"),
    (lambda f: f["inference"].__setitem__("oidc_issuer", 5),
     "fleet.inference.oidc_issuer must be a string"),
    (lambda f: f["inference"].__setitem__("gateway_audience", {}),
     "fleet.inference.gateway_audience must be a string"),
    (lambda f: f["inference"].__setitem__("model_discovery", "false"),
     "fleet.inference.model_discovery must be true or false"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("label", None),
     "fleet.mcp.catalog (entry 3).label must be a string"),
    (lambda f: f["inference"]["models"].__setitem__(0, None),
     "fleet.inference.models[0] must be a bare id or {name, ...}"),
    (lambda f: f["inference"]["models"].__setitem__(0, {}),
     "fleet.inference.models[0] must be a bare id or {name, ...}"),
    (lambda f: f["mcp"]["catalog"].update(ws={"server": "websearch", "provider": "brave"}),
     "fleet.mcp.catalog (entry 4): Fleet lane takes no websearch connector, because it can't "
     "work there. Import the fleet section again without it"),
    (lambda f: f["mcp"]["catalog"].__setitem__("GitHub", {"url": "https://x", "label": "x"}),
     "fleet.mcp.catalog (entry 4): entry names are lowercase [a-z0-9_-]"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("url", "https://localhost/mcp"),
     "fleet.mcp.catalog (entry 3).url must not be loopback"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("oauth", "true"),
     "fleet.mcp.catalog (entry 3).oauth must be true or \"dcr\""),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("server", "microsoft365"),
     "fleet.mcp.catalog (entry 3): exactly one of url (remote) or server (built-in connector)"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("extra", 1),
     "fleet.mcp.catalog (entry 3): unknown key; allowed: azureCloud, clientId, headers, label, "
     "oauth, scope, server, tenantId, toolPolicy, url"),
    (lambda f: f["inference"].__setitem__("bogus", 1),
     "fleet.inference: unknown key; allowed: addin_gateway_url, gateway_audience, gateway_url, "
     "model_discovery, models, oidc_client_id, oidc_issuer, oidc_scopes"),
    (lambda f: f["inference"].__setitem__("gateway_url", "http://plain"),
     "fleet.inference.gateway_url must be \"\" or an https:// URL"),
    (lambda f: f["inference"].__setitem__("oidc_client_id", 7),
     "fleet.inference.oidc_client_id must be a string"),
    (lambda f: f["mcp"]["catalog"]["learn"].__setitem__("headers", {"X-Any": "opaque"}),
     "fleet.mcp.catalog (entry 3).headers may only be {Authorization: Bearer {{gateway_token}}} "
     "-- a literal credential would be served to every device"),
    (lambda f: f["inference"].__setitem__("models", {}),
     "fleet.inference.models must be a list"),
    (lambda f: f["inference"]["models"].__setitem__(0, {"name": "claude-opus-5", "x": 1}),
     "fleet.inference.models[0]: unknown key; allowed: anthropicFamilyTier, isFamilyDefault, "
     "labelOverride, name, prefer1m, supports1m"),
    (lambda f: f.__setitem__("extra", {}),
     "fleet must be a mapping with exactly policy, mcp and inference"),
    (lambda f: f["mcp"]["grants"].__setitem__("00000000-0000-4000-8000-000000000004", "github"),
     "fleet.mcp.grants (entry 3) must be a list of catalog entry names"),
])
def test_each_rule_refuses_with_its_own_message(mutate, message):
    """Each malformed section is refused with the message for its own rule.
    Whole-message pins: a `section:` prefix alone stays green with a check deleted."""
    f = fleet_fixture()
    mutate(f)
    with pytest.raises(ConfigError) as e:
        validate_fleet(f)
    assert str(e.value) == message


def test_import_names_the_file_that_failed_and_refuses_extra_mcp_keys():
    with pytest.raises(ConfigError, match=r"^fleet import: mcp.json is not JSON"):
        import_fleet("{nope", POLICY_TEXT)
    with pytest.raises(ConfigError, match=r"^fleet import: policy.json is not JSON"):
        import_fleet(MCP_TEXT, "[")
    with pytest.raises(ConfigError, match="mcp.json must be an object"):
        import_fleet("[]", POLICY_TEXT)
    with pytest.raises(ConfigError) as e:
        import_fleet(json.dumps({**json.loads(MCP_TEXT), "policy": {"chatTabEnabled": False}}),
                     POLICY_TEXT)
    assert "may carry only catalog, grants and inference" in str(e.value)


def test_set_inference_cannot_touch_models_or_unknown_fields():
    with pytest.raises(ConfigError, match="fleet.inference: not a settable field"):
        set_inference(doc_with_fleet(), {"models": []})
    with pytest.raises(ConfigError, match="fleet.inference: not a settable field"):
        set_inference(doc_with_fleet(), {"bogus": "x"})


def test_addin_gateway_url_is_settable_optional_and_https_only():
    d = set_inference(doc_with_fleet(), {"addin_gateway_url": "https://models.example.com"})
    assert d["fleet"]["inference"]["addin_gateway_url"] == "https://models.example.com"
    validate_fleet(d["fleet"])
    d = set_inference(d, {"addin_gateway_url": ""})    # empty = unset: add-in shares gateway_url
    assert "addin_gateway_url" not in d["fleet"]["inference"]
    f = doc_with_fleet()["fleet"]
    f["inference"]["addin_gateway_url"] = "http://plain"
    with pytest.raises(ConfigError, match="addin_gateway_url must be"):
        validate_fleet(f)
    f = doc_with_fleet()["fleet"]
    f["inference"].update(gateway_url="", models=[], model_discovery=True,
                          addin_gateway_url="https://models.example.com")
    with pytest.raises(ConfigError, match="needs BOTH gateway_url and gateway_audience"):
        validate_fleet(f)                                  # no effect without gateway_url
    f = doc_with_fleet()["fleet"]
    f["inference"].update(gateway_audience="", addin_gateway_url="https://models.example.com")
    with pytest.raises(ConfigError, match="needs BOTH gateway_url and gateway_audience"):
        validate_fleet(f)                                  # no audience = no add-in match


def test_set_grants_with_an_empty_list_removes_the_group():
    d = set_grants(doc_with_fleet(), "00000000-0000-4000-8000-000000000004", [])
    assert "00000000-0000-4000-8000-000000000004" not in d["fleet"]["mcp"]["grants"]


def test_broker_sign_in_reaches_the_byo_managed_mcp_oauth_block():
    # Two groups: one grants the one byo entry (github), the other the dcr ones --
    # the fixture never grants both to a single group, and the dcr half of this test needs one.
    # Taken from the golden's own key so the group ORDER cannot drift from it.
    golden = json.loads((FIX / "resolved.json").read_text())
    key = next(k for k in golden if len(json.loads(k)) == 2)
    GROUPS = json.loads(key)
    f = fleet_fixture()
    got = resolve(f, GROUPS)
    assert "authFlow" not in next(s for s in got["cowork"] if s["name"] == "github")["oauth"]
    f["policy"]["inferenceGatewayOidcAuthFlow"] = "broker"
    validate_fleet(f)
    got = resolve(f, GROUPS)
    # The expected object is DERIVED from the shared golden plus the one new field, not
    # hand-copied. Only `authFlow` is stated here, because this test is about nothing else.
    base = next(s for s in golden[key]["managedMcpServers"] if s["name"] == "github")["oauth"]
    assert "authFlow" not in base                            # the golden is the browser default
    assert next(s for s in got["cowork"] if s["name"] == "github")["oauth"] == {
        **base, "authFlow": "broker",
    }
    # dcr entries never get an authFlow: the broker flow needs tenantId/clientId/scope, which
    # DCR discovery does not provide. And nothing reaches the add-in body -- authFlow is not a
    # catalog key at all, so /bootstrap cannot see it.
    assert next(s for s in got["cowork"] if s["name"] == "wiki")["oauth"] == {"mode": "dcr"}
    assert all("authFlow" not in e for e in got["addin"])
    # An EXPLICIT "browser" is emitted, not treated as a no-op.
    f["policy"]["inferenceGatewayOidcAuthFlow"] = "browser"
    validate_fleet(f)
    got = resolve(f, GROUPS)
    assert next(s for s in got["cowork"] if s["name"] == "github")["oauth"] == {
        **base, "authFlow": "browser",
    }


def test_routing_headers_are_permitted_and_credential_header_names_are_not():
    for key in ("inferenceCustomHeaders", "otlpHeaders"):
        f = fleet_fixture()
        f["policy"][key] = {"X-Tenant-Id": "example", "X-Route": "primary"}
        validate_fleet(f)                                     # routing headers: fine
        # The last three are DISCRIMINATING cases, each refused by exactly ONE alternative that
        # nothing else in this list exercises -- without them that alternative could be deleted
        # with the suite still green:
        #   X-Route-Key  -> only \bkey\b  (api[-_]?key needs the api prefix)
        #   X-Auth       -> only `auth`    (`authorization` would miss it)
        #   X-Csrf-Token -> only `token`   (x-auth-token above ALSO matches `auth`, so it does
        #                                   not pin `token`)
        for bad_name in ("Authorization", "X-Api-Key", "x-auth-token", "Cookie",
                         "X-Secret", "api_key", "X-Password", "X-Credential",
                         "X-Route-Key", "X-Auth", "X-Csrf-Token"):
            f["policy"][key] = {bad_name: "anything"}
            with pytest.raises(ConfigError, match=f"{key}: must be a mapping of routing"):
                validate_fleet(f)


def test_a_header_name_that_merely_contains_key_is_still_permitted():
    # Only the `key` alternative is word-boundaried, so `X-Keystone` and `X-Monkey` pass while
    # `X-Tokenizer` and `X-Cookies` are refused. `key` is the one short English word that turns
    # up inside innocent header names; the other seven alternatives are substring matches on
    # purpose.
    f = fleet_fixture()
    f["policy"]["inferenceCustomHeaders"] = {"X-Monkey": "1", "X-Keystone": "2"}
    validate_fleet(f)


def test_a_header_map_must_be_a_flat_string_to_string_mapping():
    f = fleet_fixture()
    for bad in ({"X-Tenant": 7}, {"X-Tenant": ["a"]}, {"X-Tenant": None}, ["X-Tenant"], "x"):
        f["policy"]["inferenceCustomHeaders"] = bad
        with pytest.raises(ConfigError, match="inferenceCustomHeaders: must be a mapping"):
            validate_fleet(f)


def test_the_value_scan_still_catches_a_credential_under_an_innocent_header_name():
    # Belt and braces: the key check above misses `X-Route: "Bearer sk-..."` because the NAME is
    # fine. _credential_paths catches it by VALUE. Both guards are load-bearing; neither alone
    # covers the other's case.
    f = fleet_fixture()
    f["policy"]["inferenceCustomHeaders"] = {"X-Route": "Bearer sk-ant-api03-abcdefghij0123456789"}
    with pytest.raises(ConfigError, match="looks like a credential"):
        validate_fleet(f)


def test_a_half_configured_token_cap_is_reported_inert():
    assert inert_policy_keys({}) == set()
    assert inert_policy_keys({"inferenceMaxTokensPerWindow": 5000000}) == {
        "inferenceMaxTokensPerWindow"}
    assert inert_policy_keys({"inferenceTokenWindowHours": 24}) == {"inferenceTokenWindowHours"}
    # Both halves present: the cap works, nothing is inert.
    assert inert_policy_keys({"inferenceMaxTokensPerWindow": 5000000,
                              "inferenceTokenWindowHours": 24}) == set()


def test_a_half_configured_token_cap_still_VALIDATES():
    # Deliberate, and the opposite of a guard: validate_fleet sees every intermediate draft, and
    # set_policy_key adds ONE key per save. Refusing here would make BOTH halves permanently
    # unreachable through the typed card. The card badges it instead (see /config/fleet).
    f = fleet_fixture()
    f["policy"]["inferenceMaxTokensPerWindow"] = 5000000
    validate_fleet(f)
    f["policy"]["inferenceTokenWindowHours"] = 24
    validate_fleet(f)


GROUP3_KEYS = {"organizationInstructions", "skillCreationEnabled", "disableBundledSkills",
               "mcpToolTimeoutSec", "mcpPersistentAlwaysAllowEnabled", "claudeInChromeEnabled",
               "disabledBuiltinTools", "allowedWorkspaceFolders", "autoModeEnabled"}


def test_the_nine_governance_keys_are_permitted_and_optional():
    # CONTAINMENT plus this group's own size -- never an absolute total, which would break on
    # every added key rather than on a defect.
    assert len(GROUP3_KEYS) == 9
    assert GROUP3_KEYS <= PERMITTED_POLICY_KEYS


def test_organization_instructions_length_bounds_are_reject_not_truncate():
    f = fleet_fixture()
    f["policy"]["organizationInstructions"] = "x"              # the FLOOR itself is legal: the
    validate_fleet(f)                                          # bound is 1, not "some minimum"
    f["policy"]["organizationInstructions"] = "x" * 3000
    validate_fleet(f)                                          # the ceiling itself is legal
    f["policy"]["organizationInstructions"] = "x" * 3001
    with pytest.raises(ConfigError, match="organizationInstructions"):
        validate_fleet(f)
    for bad in ("", "   ", 7, None, ["text"]):
        f["policy"]["organizationInstructions"] = bad
        with pytest.raises(ConfigError, match="organizationInstructions"):
            validate_fleet(f)


def test_mcp_tool_timeout_range_is_60_to_3600_inclusive():
    f = fleet_fixture()
    for good in (60, 120, 3600):
        f["policy"]["mcpToolTimeoutSec"] = good
        validate_fleet(f)
    for bad in (59, 3601, 0, -1, True, False, "120", 120.5):
        f["policy"]["mcpToolTimeoutSec"] = bad
        with pytest.raises(ConfigError, match="mcpToolTimeoutSec"):
            validate_fleet(f)


def test_the_two_bounded_arrays_enforce_their_maxitems_and_element_shape():
    f = fleet_fixture()
    f["policy"]["disabledBuiltinTools"] = ["Read(**/.env)", "WebFetch"]
    f["policy"]["allowedWorkspaceFolders"] = ["~/Claude"]
    validate_fleet(f)
    f["policy"]["disabledBuiltinTools"] = []                   # empty list = nothing disabled
    f["policy"]["allowedWorkspaceFolders"] = []
    validate_fleet(f)
    # BOTH SIDES of each cap. Only testing cap+1 leaves `<=` -> `<` alive: a stricter mutant
    # still refuses 101/201, so the suite stays green while the boundary is off by one.
    f["policy"]["disabledBuiltinTools"] = ["ok"] * 100         # exactly the cap: legal
    f["policy"]["allowedWorkspaceFolders"] = ["ok"] * 200
    validate_fleet(f)
    f["policy"]["disabledBuiltinTools"] = ["ok"] * 101         # maxItems 100
    with pytest.raises(ConfigError, match="disabledBuiltinTools"):
        validate_fleet(f)
    f["policy"]["disabledBuiltinTools"] = ["ok"]
    f["policy"]["allowedWorkspaceFolders"] = ["ok"] * 201      # maxItems 200
    with pytest.raises(ConfigError, match="allowedWorkspaceFolders"):
        validate_fleet(f)
    # Element shape per KEY, not just once through the shared helper: both rows call
    # _bounded_str_list today, so a mutation narrowing ONE row to a bare length check would
    # otherwise go uncaught.
    f["policy"]["allowedWorkspaceFolders"] = ["ok"]
    for bad in (["  "], [7], "Read", {"a": 1}):
        f["policy"]["disabledBuiltinTools"] = bad
        with pytest.raises(ConfigError, match="disabledBuiltinTools"):
            validate_fleet(f)
    f["policy"]["disabledBuiltinTools"] = ["ok"]
    for bad in (["  "], [7], "Read", {"a": 1}):
        f["policy"]["allowedWorkspaceFolders"] = bad
        with pytest.raises(ConfigError, match="allowedWorkspaceFolders"):
            validate_fleet(f)


def test_allowed_workspace_folders_accepts_the_vendors_union_form():
    # The registry is Fn([string, path-object]) with a .transform rewriting strings to objects,
    # so BOTH forms are legal and a device-reported list (which carries the TRANSFORMED objects)
    # must paste straight back in. The vendor's local-access page documents two optional object
    # fields, `mode` (rw|ro) and `isDefaultSelected`; its own example is
    # {"path": "/Volumes/Shared/Reference", "mode": "ro"}.
    f = fleet_fixture()
    for good in (["~/Claude"], [{"path": "~/Claude"}], ["~/Claude", {"path": "/srv/work"}], [],
                 [{"path": "/Volumes/Shared/Reference", "mode": "ro"}],
                 [{"path": "~/Documents/Claude", "mode": "rw", "isDefaultSelected": True}],
                 [{"path": "%OneDrive%/Claude", "isDefaultSelected": False}]):
        f["policy"]["allowedWorkspaceFolders"] = good
        validate_fleet(f)
    for bad in ([{"path": ""}], [{"path": 7}], [{"path": "/a", "extra": 1}], [{}], [None],
                [{"path": "/a", "mode": "readonly"}], [{"path": "/a", "mode": True}],
                [{"path": "/a", "isDefaultSelected": "true"}], [{"mode": "ro"}]):
        f["policy"]["allowedWorkspaceFolders"] = bad
        with pytest.raises(ConfigError, match="allowedWorkspaceFolders"):
            validate_fleet(f)


def test_organization_instructions_prose_is_still_credential_scanned():
    # The first free-PROSE key in the fleet section, and validate_fleet still walks the whole
    # section through _credential_paths. Guidance that NAMES a credential shape is refused;
    # guidance that describes the rule in words is fine. Pinned so the trap is discoverable
    # before someone hits it while drafting the published text.
    f = fleet_fixture()
    f["policy"]["organizationInstructions"] = "Never paste a Bearer token into chat."
    with pytest.raises(ConfigError, match="looks like a credential"):
        validate_fleet(f)
    f["policy"]["organizationInstructions"] = (
        "Do not paste secrets, credentials, or customer PII into prompts.")
    validate_fleet(f)


def test_every_governance_boolean_refuses_a_quoted_string():
    # The card's value box is free text through json.loads, so
    # `"false"` is valid JSON. Without the check it would be stored and served as it is, handing
    # the device a truthy string where it expects a boolean.
    for key in ("autoModeEnabled", "skillCreationEnabled", "disableBundledSkills",
                "mcpPersistentAlwaysAllowEnabled", "claudeInChromeEnabled"):
        assert key in PERMITTED_POLICY_KEYS
        assert key in _POLICY_VALUE_CHECKS
        f = fleet_fixture()
        for good in (True, False):
            f["policy"][key] = good
            validate_fleet(f)
        for bad in ("true", "false", 1, 0, None):
            f["policy"][key] = bad
            with pytest.raises(ConfigError, match=f"{key}: must be true or false"):
                validate_fleet(f)


def test_the_fixture_s_tool_posture():
    """22 entries, exactly 10 of them `ask`, the read-only Glob and Grep among them. What Auto mode
    does with them happens on the device, so nothing here tests it."""
    policy = fleet_fixture()["policy"]
    ask = sorted(k for k, v in policy["builtinToolPolicy"].items() if v == "ask")
    assert len(policy["builtinToolPolicy"]) == 22
    assert ask == ["Bash", "Edit", "Glob", "Grep", "JavaScript", "NotebookEdit", "REPL",
                   "Skill", "Task", "Write"]


GROUP4_KEYS = {"inferenceModelPricingEnabled", "inferenceModelPricingMultiplier",
               "inferenceModelPricing"}


# A row is `name` PLUS the four rates, and the key is a LIST of rows -- the vendor's own flat
# example is `"inferenceModelPricing": [{"name": "claude-sonnet-4-6", "inputPerMtok": 2.4, ...}]`.
def price_row(name="claude-opus-5", **over):
    return dict({"name": name, "inputPerMtok": 15.0, "outputPerMtok": 75.0,
                 "cacheReadPerMtok": 1.5, "cacheWritePerMtok": 18.75}, **over)


RATE_FIELDS = ("inputPerMtok", "outputPerMtok", "cacheReadPerMtok", "cacheWritePerMtok")


def test_the_three_pricing_keys_are_permitted_and_optional():
    # Not a count of all permitted keys: that would break on every key that is added.
    assert len(GROUP4_KEYS) == 3
    assert GROUP4_KEYS <= PERMITTED_POLICY_KEYS


def test_the_pricing_enabled_flag_is_a_boolean():
    f = fleet_fixture()
    f["policy"]["inferenceModelPricingEnabled"] = True
    validate_fleet(f)
    f["policy"]["inferenceModelPricingEnabled"] = "true"
    with pytest.raises(ConfigError, match="inferenceModelPricingEnabled: must be true or false"):
        validate_fleet(f)


def test_the_multiplier_is_a_discount_only():
    f = fleet_fixture()
    for good in (1, 1.0, 0.85, 0.0001):
        f["policy"]["inferenceModelPricingMultiplier"] = good
        validate_fleet(f)
    # >1 would mark UP, which the vendor's cap forbids and which would overstate cost.
    # 0 and negatives are nonsense. True must be rejected despite bool being a subclass of int.
    for bad in (1.01, 2, 0, -0.5, True, False, "0.9", None):
        f["policy"]["inferenceModelPricingMultiplier"] = bad
        with pytest.raises(ConfigError, match="inferenceModelPricingMultiplier"):
            validate_fleet(f)


def test_a_pricing_row_must_carry_its_name_and_all_four_rate_fields():
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = [price_row()]
    validate_fleet(f)
    # The registry requires all four rates AND the name. What a device does with a partial row
    # is unknown -- refusing here is because the shape is wrong.
    for missing in sorted(price_row()):
        partial = {k: v for k, v in price_row().items() if k != missing}
        f["policy"]["inferenceModelPricing"] = [partial]
        with pytest.raises(ConfigError, match="must be a LIST of rows"):
            validate_fleet(f)


def test_a_pricing_map_is_refused_because_the_vendor_takes_a_list():
    # No device can read a map.
    # NOTE what actually refuses it: iterating a dict yields its KEYS, which are strings and so
    # fail `isinstance(row, dict)`. So `isinstance(v, list)` is defensive rather than uniquely
    # load-bearing here (relaxing it to (list, dict) leaves this green).
    # The BEHAVIOUR is what this test pins; do not read it as a mutation test of that conjunct.
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = {"claude-opus-5": {
        k: v for k, v in price_row().items() if k != "name"}}
    with pytest.raises(ConfigError, match="must be a LIST of rows"):
        validate_fleet(f)


def test_pricing_rates_are_bounded_and_the_list_well_shaped():
    f = fleet_fixture()
    # An UNKNOWN field must be refused too -- that is the `==` half of the field check, and
    # without this a refactor to `PRICING_ROW_FIELDS <= set(row)` would survive every test.
    f["policy"]["inferenceModelPricing"] = [price_row(bogusPerMtok=1)]
    with pytest.raises(ConfigError, match="must be a LIST of rows"):
        validate_fleet(f)
    # 10000 is the vendor's ceiling (registry: O().min(0).max(1e4)), and float('inf') passes
    # json.loads -- unbounded, it would reach the document's json column as `Infinity` and 500.
    for bad_rate in (-1, 10_001, float("inf"), "15", None, True, [15]):
        f["policy"]["inferenceModelPricing"] = [price_row(inputPerMtok=bad_rate)]
        with pytest.raises(ConfigError, match="must be a LIST of rows"):
            validate_fleet(f)
    for bad in ("rows", {"claude-opus-5": "cheap"}, ["claude-opus-5"], [None]):
        f["policy"]["inferenceModelPricing"] = bad
        with pytest.raises(ConfigError, match="must be a LIST of rows"):
            validate_fleet(f)
    # A BAD `name` must be refused by the SHAPE check, matched on shape-specific text.
    # A bare `match="inferenceModelPricing"` here is a FALSE GREEN: an unusable name is never a
    # served id, so the cross-section guard refuses it too -- with a message that also contains
    # the key name, so dropping the name's strip() would leave that assertion passing.
    for bad_name in ("", "   ", 1, None):
        f["policy"]["inferenceModelPricing"] = [price_row(name=bad_name)]
        with pytest.raises(ConfigError, match="must be a LIST of rows"):
            validate_fleet(f)
    # Both bounds are legal at the edge: 0 is a genuinely free model, 10000 is the ceiling.
    f["policy"]["inferenceModelPricing"] = [price_row(cacheReadPerMtok=0, outputPerMtok=10_000)]
    validate_fleet(f)


def test_a_rate_row_for_an_unserved_model_is_refused():
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = [price_row()]
    validate_fleet(f)                                          # a served model: fine
    f["policy"]["inferenceModelPricing"] = [price_row(name="claude-opus-3")]
    with pytest.raises(ConfigError, match="does not serve"):
        validate_fleet(f)


def test_the_cross_check_is_skipped_when_model_discovery_is_on():
    # With discovery on, `models` is not the served set -- the gateway advertises them and the
    # document may legitimately carry none. Refusing here would reject every rate row on a
    # discovery lane. The fixture has discovery OFF, so nothing else in this suite covers it.
    f = fleet_fixture()
    f["inference"]["model_discovery"] = True
    f["inference"]["models"] = []
    f["policy"]["inferenceModelPricing"] = [price_row(name="anything-at-all")]
    validate_fleet(f)


def test_a_served_model_without_a_rate_row_is_not_an_error():
    # A site may price only some models, and the client simply omits unpriced models from the
    # estimate. Refusing it would force an all-or-nothing map.
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = [price_row()]
    validate_fleet(f)                                          # four other models unpriced


def test_the_rate_row_check_reads_both_model_entry_forms():
    # fleet.inference.models mixes forms: objects with a `name`, and bare strings. A check that
    # only understood one form would refuse a legitimate row for the other.
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = [price_row(name="claude-haiku-4-5")]
    validate_fleet(f)


def test_the_cross_check_still_fires_when_model_discovery_is_absent():
    # `model_discovery` is OPTIONAL on the document (_validate_inference defaults it False), and
    # every other test sets it explicitly -- so `.get("model_discovery")` defaulting the wrong
    # way would skip the guard silently if this test didn't pin it.
    f = fleet_fixture()
    del f["inference"]["model_discovery"]
    f["policy"]["inferenceModelPricing"] = [price_row(name="claude-opus-3")]
    with pytest.raises(ConfigError, match="does not serve"):
        validate_fleet(f)


def test_the_cross_check_survives_an_absent_models_key():
    # `models` may be absent entirely when the picker is not in use. Without the `or []`
    # fallback this raises KeyError -- a crash, not a refusal -- and no fixture exercises it
    # because they all carry a populated list.
    f = fleet_fixture()
    f["inference"]["gateway_url"] = ""
    del f["inference"]["models"]
    f["policy"]["inferenceModelPricing"] = [price_row()]
    with pytest.raises(ConfigError, match="does not serve"):
        validate_fleet(f)


def test_a_rate_row_name_matches_a_served_id_case_insensitively():
    # registry: "any other value ... matches that exact ID only (case-insensitive)". A guard
    # that case-folds only one side would refuse a legitimate row.
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = [price_row(name="Claude-Opus-5")]
    validate_fleet(f)


def test_pricing_rates_are_bounded_on_EVERY_field_not_just_the_first():
    # _pricing_rows loops _rate over all four fields, so each one is exercised here. nan is
    # included because it is refused only as a side effect of
    # `nan <= 10000` being False; a refactor to a clamp would silently admit it.
    f = fleet_fixture()
    for field in ("inputPerMtok", "outputPerMtok", "cacheReadPerMtok", "cacheWritePerMtok"):
        for bad in (-1, 10_001, float("inf"), float("nan"), "15", None, True, [15]):
            f["policy"]["inferenceModelPricing"] = [price_row(**{field: bad})]
            with pytest.raises(ConfigError, match="must be a LIST of rows"):
                validate_fleet(f)


def test_the_cross_check_strips_and_folds_the_SERVED_side_too():
    # test_a_rate_row_name_matches_a_served_id_case_insensitively only proves folding on the
    # PRICED side, because every fixture id is already lowercase and unpadded. This pins the
    # .strip() and .lower() on the served side.
    f = fleet_fixture()
    f["inference"]["models"][0] = {"name": " Claude-Opus-5 ", "supports1m": True}
    f["policy"]["inferenceModelPricing"] = [price_row(name="claude-opus-5")]
    validate_fleet(f)


def test_two_rows_for_one_model_are_refused():
    # An ambiguous document: the device picks one row and which is unknown. Refused under
    # the same case-insensitive rule the served match uses -- by that rule these ARE one model.
    f = fleet_fixture()
    f["policy"]["inferenceModelPricing"] = [price_row(inputPerMtok=15.0),
                                            price_row(inputPerMtok=99.0)]
    with pytest.raises(ConfigError, match="more than one row"):
        validate_fleet(f)
    # and the case-differing form, which our own matching rule says is the same model
    f["policy"]["inferenceModelPricing"] = [price_row(), price_row(name="Claude-Opus-5")]
    with pytest.raises(ConfigError, match="more than one row"):
        validate_fleet(f)
    # the duplicate check runs even on a discovery lane, where the served match is skipped
    f["inference"]["model_discovery"] = True
    f["inference"]["models"] = []
    with pytest.raises(ConfigError, match="more than one row"):
        validate_fleet(f)
    # two rows for DIFFERENT served models remain fine
    f["inference"]["model_discovery"] = False
    f["inference"]["models"] = ["claude-opus-5", "claude-sonnet-5"]
    f["policy"]["inferenceModelPricing"] = [price_row(), price_row(name="claude-sonnet-5")]
    validate_fleet(f)


# ---- where a policy key reaches ---------------------------------------------------------

def test_setting_an_unmeasured_key_is_refused_with_the_harness_named(monkeypatch):
    """A TRIPWIRE FOR FUTURE KEYS: every permitted key is classified, so this can only fire when
    someone widens PERMITTED_POLICY_KEYS without booting the gateway with the key. Simulated by
    widening PERMITTED, because no real key can trigger it."""
    import app.control_plane.fleet as f
    monkeypatch.setattr(f, "PERMITTED_POLICY_KEYS", f.PERMITTED_POLICY_KEYS | {"someNewKey"})
    fl = fleet_fixture()
    fl["policy"]["someNewKey"] = True
    with pytest.raises(ConfigError, match="lane-bootgate"):
        validate_fleet(fl)


def test_every_permitted_key_is_classified_so_the_guard_never_blocks_a_save():
    """Every permitted key is classified. If this fails, someone added a key to PERMITTED without
    classifying it and every typed save of that key is now refused. Run scripts/lane-bootgate.sh
    and classify it.

    Asserts the PROPERTY, never absolute len()s: an absolute breaks on every legitimate
    classification while catching nothing the emptiness check below does not."""
    unmeasured = PERMITTED_POLICY_KEYS - GATEWAY_DESKTOP_ACCEPTED - set(GATEWAY_DESKTOP_REFUSED)
    assert unmeasured == set(), sorted(unmeasured)


def test_project_desktop_canonicalizes_the_legacy_attribution_spelling():
    """A document storing the old `enduserAttribution` -- the fixture does, and /config/import
    can bring one in -- must still SERVE attribution at the gateway. Filtering the raw key would
    drop it, which is attribution OFF on every managed Desktop device."""
    out = project_desktop({"enduserAttribution": True})
    assert out == {"endUserAttribution": True}
    # The raw old key is REFUSED by the gateway, so the /config/fleet badge tells the truth
    # about the key in the document.
    assert lane_reach("enduserAttribution").startswith("deprecated name for")
    assert lane_reach("endUserAttribution") == "both"


def test_project_desktop_keeps_accepted_and_drops_refused():
    out = project_desktop({"chatTabEnabled": True, "otlpEndpoint": "https://otel.example.com",
                           "claudeInChromeEnabled": True, "organizationInstructions": "x"})
    assert out == {"chatTabEnabled": True, "organizationInstructions": "x"}
    # Group 5's split, pinned by SIDE (the classification property test only proves each key
    # has one): an edit moving an accepted key to REFUSED would silently un-serve it
    # at the gateway, and the reverse would ship a key the 2.1.303 binary refuses at the canary.
    g5 = {"coworkTabEnabled": True, "skipWebFetchPreflight": True,
          "disableBypassPermissionsMode": True, "codeSessionRetentionDays": 90,
          "inferenceStreamIdleTimeoutSec": 600}
    assert project_desktop(g5) == {"coworkTabEnabled": True, "skipWebFetchPreflight": True,
                                   "disableBypassPermissionsMode": True,
                                   "codeSessionRetentionDays": 90}


def test_the_product_gap_closed_on_2_1_272_and_stays_closed():
    # The gateway takes these from 2.1.272. Moving one to REFUSED would silently drop it from
    # every device.
    assert {"organizationInstructions", "mcpToolTimeoutSec",
            "inferenceModelPricingEnabled"} <= GATEWAY_DESKTOP_ACCEPTED
    assert "claudeInChromeEnabled" in GATEWAY_DESKTOP_REFUSED


def test_2_1_303_serves_the_last_unknown_desktop_keys():
    # The gateway takes these from 2.1.303, and names the one left over as gateway-set.
    assert {"disableBypassPermissionsMode", "blockReadsOutsideWorkingDirectories",
            "sshClientPath", "sshTransport", "configRecheckIntervalMinutes",
            "chatSessionRetentionDays", "coworkSessionRetentionDays",
            "codeSessionRetentionDays", "sessionRetentionHold"} <= GATEWAY_DESKTOP_ACCEPTED
    assert lane_reach("inferenceStreamIdleTimeoutSec").startswith("set by the gateway")
    assert not [k for k, why in GATEWAY_DESKTOP_REFUSED.items() if "unknown" in why]


GROUP5_KEYS = {
    "isClaudeCodeForDesktopEnabled", "coworkTabEnabled", "disableDeepLinkRegistration",
    "disableBypassPermissionsMode", "blockReadsOutsideWorkingDirectories",
    "skipWebFetchPreflight", "sshClientPath", "sshTransport", "microsoftAuthBroker",
    "claudeAiImport", "relaunchEnforcementHours", "configRecheckIntervalMinutes",
    "chatSessionRetentionDays", "coworkSessionRetentionDays", "codeSessionRetentionDays",
    "sessionRetentionHold", "inferenceStreamIdleTimeoutSec",
}
GROUP5_GOOD = {
    "isClaudeCodeForDesktopEnabled": True, "coworkTabEnabled": False,
    "disableDeepLinkRegistration": True, "disableBypassPermissionsMode": True,
    "blockReadsOutsideWorkingDirectories": True, "skipWebFetchPreflight": True,
    "sshClientPath": "/usr/bin/ssh", "sshTransport": "system-openssh",
    "microsoftAuthBroker": "disabled",
    "claudeAiImport": {"enabled": True, "exportEnabled": False, "bannerBehavior": "detect"},
    "relaunchEnforcementHours": 0, "configRecheckIntervalMinutes": 2,
    "chatSessionRetentionDays": 1, "coworkSessionRetentionDays": 3650,
    "codeSessionRetentionDays": 90, "sessionRetentionHold": True,
    "inferenceStreamIdleTimeoutSec": 1800,
}
GROUP5_BAD = {  # one out-of-range value per key, straight from the docs' stated ranges
    "isClaudeCodeForDesktopEnabled": "true", "coworkTabEnabled": 1,
    "disableDeepLinkRegistration": None, "disableBypassPermissionsMode": "disable",
    "blockReadsOutsideWorkingDirectories": 0, "skipWebFetchPreflight": "yes",
    "sshClientPath": "", "sshTransport": "openssh", "microsoftAuthBroker": "always",
    "claudeAiImport": {"enabled": True, "bannerBehavior": "always"},
    "relaunchEnforcementHours": 337, "configRecheckIntervalMinutes": 1,
    "chatSessionRetentionDays": 0, "coworkSessionRetentionDays": 3651,
    "codeSessionRetentionDays": True, "sessionRetentionHold": "hold",
    "inferenceStreamIdleTimeoutSec": 299,
}


def test_the_seventeen_group5_keys_are_permitted_and_optional():
    assert GROUP5_KEYS <= PERMITTED_POLICY_KEYS
    assert set(GROUP5_GOOD) == GROUP5_KEYS == set(GROUP5_BAD)
    f = fleet_fixture()
    validate_fleet(f)                       # none set: the fixture stays valid
    for key, value in GROUP5_GOOD.items():  # one per save, cumulative -- the typed card's path
        f["policy"][key] = value
        validate_fleet(f)


def test_microsoft_auth_broker_required_is_publishable_on_the_2_1_303_pin():
    # 2.1.272 refuses `required` at boot (invalid_enum_value); 2.1.303 boots and serves it.
    f = fleet_fixture()
    f["policy"]["microsoftAuthBroker"] = "required"
    validate_fleet(f)
    required = {"microsoftAuthBroker": "required"}
    assert project_desktop(required) == required


def test_every_group5_value_check_refuses_the_docs_out_of_range_value():
    for key, bad in GROUP5_BAD.items():
        assert key in _POLICY_VALUE_CHECKS, key
        f = fleet_fixture()
        f["policy"][key] = bad
        with pytest.raises(ConfigError, match=f"fleet.policy.{key}"):
            validate_fleet(f)


def test_relaunch_window_zero_is_legal_and_bool_is_not():
    # 0 = "restart required at once" (vendor); _positive_int would refuse it, so the row uses
    # _int_between(0, 336). True is an int in Python and must still be refused.
    f = fleet_fixture()
    f["policy"]["relaunchEnforcementHours"] = 0
    validate_fleet(f)
    for bad in (True, -1, 336.5):
        f["policy"]["relaunchEnforcementHours"] = bad
        with pytest.raises(ConfigError, match="relaunchEnforcementHours"):
            validate_fleet(f)


def test_claude_ai_import_is_a_bounded_object():
    f = fleet_fixture()
    for good in ({"enabled": False}, {"automatic3pImport": True},
                 {"enabled": True, "exportEnabled": True, "bannerBehavior": "show"},
                 {"enabled": True, "allowedOrganizationUuids": []},
                 {"enabled": True, "allowedOrganizationUuids": [
                     "00000000-0000-4000-8000-0000000000aa",
                     "00000000-0000-4000-8000-0000000000AB"]}):
        f["policy"]["claudeAiImport"] = good
        validate_fleet(f)
    for bad in ({}, {"enabled": "false"}, {"extra": True},
                {"bannerBehavior": "off", "enabled": 1}, [], True,
                *({"enabled": True, "allowedOrganizationUuids": ids} for ids in (
                    "00000000-0000-4000-8000-0000000000aa", ["example"], [1], [""], None, "", {},
                    ["00000000-0000-4000-8000-0000000000aa", "example"],
                    ["000000000000400080000000000000aa"],
                    ["00000000-0000-4000-8000-0000000000aa\n"]))):
        f["policy"]["claudeAiImport"] = bad
        with pytest.raises(ConfigError, match="claudeAiImport"):
            validate_fleet(f)


def test_the_fixture_values_pass_the_bounds():
    # The fixture must always be valid: bounds must never refuse it.
    validate_fleet(fleet_fixture())


def test_key_bounds_from_the_docs():
    cases = {  # key: (one good, [bad...]) -- ranges from the vendor's configuration.md
        "autoUpdaterEnforcementHours": (72, [0, 73, True, "72"]),
        "otlpProtocol": ("grpc", ["http", "json", 1]),
        # The registry types every banner field a plain optional string (Desktop 1.52386.0);
        # 200 chars / #RRGGBB / https are its descriptions, so registry-valid values must pass.
        "banner": ({"enabled": True, "text": "x" * 250, "backgroundColor": "#fff",
                    "textColor": "#000000", "linkUrl": ""},
                   [{"enabled": "true"}, {"enabled": True, "text": 5},
                    {"enabled": True, "backgroundColor": None},
                    {"enabled": True, "linkUrl": ["https://x"]}, {"enabled": True, "extra": 1},
                    "banner"]),
        "builtinToolPolicy": ({"Bash": "ask", "Read": "allow", "Bash(curl *)": "ask"},
                              [{"Bash": "ask-session"}, {"Bash": "blocked"}, {"Bash": True},
                               {"": "ask"}, ["Bash"]]),
    }
    for key, (good, bads) in cases.items():
        f = fleet_fixture()
        f["policy"][key] = good
        validate_fleet(f)
        for bad in bads:
            f["policy"][key] = bad
            with pytest.raises(ConfigError, match=f"fleet.policy.{key}"):
                validate_fleet(f)


def test_fleet_catalog_tool_policy_values_share_the_mcp_catalog_rule():
    f = fleet_fixture()
    f["mcp"]["catalog"]["learn"] = {"url": "https://learn.microsoft.com/api/mcp",
                                    "toolPolicy": {"*": "ask"}}
    validate_fleet(f)
    f["mcp"]["catalog"]["learn"]["toolPolicy"] = {"*": "ask-session"}
    with pytest.raises(ConfigError, match="toolPolicy"):
        validate_fleet(f)


def test_accepted_and_refused_do_not_overlap_and_every_refusal_gives_a_reason():
    assert GATEWAY_DESKTOP_ACCEPTED & set(GATEWAY_DESKTOP_REFUSED) == set()
    assert all(r.strip() for r in GATEWAY_DESKTOP_REFUSED.values())


def test_the_partition_covers_every_key_the_fixture_carries():
    """The seed fixture must be fully classified, or fleet_fixture() itself would raise --
    which would fail this suite in a way that reads like a fixture problem, not a partition one."""
    canonical = {POLICY_KEY_ALIASES.get(k, k) for k in json.loads(POLICY_TEXT)}
    assert canonical <= (GATEWAY_DESKTOP_ACCEPTED | set(GATEWAY_DESKTOP_REFUSED))


def test_lane_reach_labels_all_three_states():
    assert lane_reach("chatTabEnabled") == "both"
    assert "relays OTLP" in lane_reach("otlpEndpoint")
    # The third branch is DEFENSIVE and no real key can reach it -- every permitted key is
    # classified (test_every_permitted_key_is_classified...) --
    # so it takes a fabricated name. It exists for a hand-edited row or a DR import that
    # predates the partition: a badge is a better outcome there than a KeyError.
    assert "not yet tested" in lane_reach("someKeyNobodyHasMeasured")


def test_the_vendored_validator_refuses_a_subset_of_what_fleet_refuses():
    """validate_gateway_config.py also runs alone, so it imports nothing of ours and its
    DESKTOP_REFUSED is a THIRD copy by design. It must never
    refuse a key we consider servable, or a save would pass fleet validation and then be
    rejected by render_checked with no path forward."""
    from app.control_plane.validate_gateway_config import DESKTOP_REFUSED as VENDORED
    assert (VENDORED & PERMITTED_POLICY_KEYS) <= set(GATEWAY_DESKTOP_REFUSED)
    assert VENDORED.isdisjoint(GATEWAY_DESKTOP_ACCEPTED)


def test_desktop_home_replaces_the_two_chat_keys_in_a_valid_document():
    # Drop the two keys Desktop ignores after 4.4212 and
    # state desktopHome instead. The result must validate and reach the gateway's desktop block.
    f = fleet_fixture()
    for gone in ("chatTabEnabled", "chatAdvancedFileAnalysisEnabled"):
        f["policy"].pop(gone)
    f["policy"]["desktopHome"] = "standard"
    validate_fleet(f)
    served = project_desktop(f["policy"])
    assert served["desktopHome"] == "standard"
    assert "chatTabEnabled" not in served


def test_desktop_home_accepts_only_the_vendor_enum():
    # Vendor: an unrecognised non-empty value such as "Standard" is read as off, so a typo
    # would silently turn chats and tasks off on every device. Refuse it at save instead.
    f = fleet_fixture()
    f["policy"]["desktopHome"] = "off"
    validate_fleet(f)
    for bad in ("Standard", "", True, "on"):
        f["policy"]["desktopHome"] = bad
        with pytest.raises(ConfigError, match="fleet.policy.desktopHome"):
            validate_fleet(f)


# ---- group 6: the rest of the Desktop registry ----------------------------------------------

def test_the_group6a_keys_are_permitted_optional_and_accepted():
    from app.control_plane.fleet import _GROUP6_BOOL, _GROUP6_ENUM, _GROUP6_INT
    g6 = _GROUP6_BOOL | set(_GROUP6_ENUM) | set(_GROUP6_INT)
    assert g6 <= PERMITTED_POLICY_KEYS and g6 <= GATEWAY_DESKTOP_ACCEPTED
    assert all(k in _POLICY_VALUE_CHECKS for k in g6)


def test_every_group6a_boolean_refuses_a_quoted_string():
    from app.control_plane.fleet import _GROUP6_BOOL
    for k in _GROUP6_BOOL:
        ok, _ = _POLICY_VALUE_CHECKS[k]
        assert ok(True) and ok(False) and not ok("true"), k


def test_group6a_enums_and_ints_take_the_registry_bounds():
    ok = lambda k, v: _POLICY_VALUE_CHECKS[k][0](v)  # noqa: E731
    assert ok("codeDefaultPermissionMode", "auto")
    assert not ok("codeDefaultPermissionMode", "bypassPermissions")
    assert ok("releaseChannel", "staggered") and not ok("releaseChannel", "beta")
    assert ok("coworkVmDiskSizeGB", 10) and not ok("coworkVmDiskSizeGB", 9)
    assert not ok("coworkVmDiskSizeGB", 101)
    assert ok("installedUpdateEnforcementHours", 72)
    assert not ok("installedUpdateEnforcementHours", 0)


def test_group6a_keys_validate_one_save_at_a_time():
    # the typed card's path: set_policy_key adds ONE key per save, cumulative (as group 5 does)
    from app.control_plane.fleet import _GROUP6_BOOL, _GROUP6_ENUM, _GROUP6_INT
    sample = ({k: True for k in _GROUP6_BOOL} | {k: v[0] for k, v in _GROUP6_ENUM.items()}
              | {k: lo for k, (lo, _) in _GROUP6_INT.items()})
    f = fleet_fixture()
    for key, value in sample.items():
        f["policy"][key] = value
        validate_fleet(f)


GROUP6B_GOOD = {
    "allowedPluginMcpServers": [{"serverUrl": "https://*.example.com/*"}],
    "deniedPluginMcpServers": [{"serverUrl": "https://blocked.example.com/*"}],
    "builtinBrowserAllowedDomains": ["*.example.com"],
    "builtinBrowserBlockedDomains": ["blocked.example.com"],
    "defaultModelEffort": "high",
    "mcpScheduledTaskApprovalLifetimeDays": 0,
    "modelCatalogUrl": "https://gateway.example.com/models.json",
    "userContentRendererUrl": "https://claudeusercontent.example.com",
    "artifactsDesignSystemPlugins": ["design-system@example-marketplace"],
    "autoModeClassifierModel": "claude-sonnet-5",
    "autoModeRules": {"allow": ["$defaults", "Reading files in the workspace"],
                      "classifyAllShell": True},
    "deploymentLogo": "data:image/png;base64,iVBORw0KGgo=",
    "organizationAnnouncement": {"title": "Heads up", "body": "Maintenance Friday."},
    "quickEntryDefaultShortcut": "Alt+Space",
    "remoteFileDownloads": "limited",
    "sshConfigs": [{"id": "dev-01", "name": "Dev 01", "sshHost": "dev01.example.com",
                    "sshPort": 22}],
    "usageTags": [{"name": "client", "values": ["Acme"], "chatsAndSessions": "optional"}],
}
GROUP6B_BAD = {
    "allowedPluginMcpServers": [{"serverName": "x"}],
    "deniedPluginMcpServers": [{"serverUrl": ""}],
    "builtinBrowserAllowedDomains": "*.example.com",
    "builtinBrowserBlockedDomains": [1],
    "defaultModelEffort": "extreme",
    "mcpScheduledTaskApprovalLifetimeDays": -1,
    "modelCatalogUrl": "http://gateway.example.com/models.json",
    "userContentRendererUrl": "https://localhost",
    "artifactsDesignSystemPlugins": ["no-marketplace"],
    "autoModeClassifierModel": "  ",
    "autoModeRules": ["not", "a", "mapping"],
    "deploymentLogo": "https://example.com/logo.png",
    "organizationAnnouncement": {"title": "x" * 81, "body": "b"},
    "quickEntryDefaultShortcut": "",
    "remoteFileDownloads": "some",
    "sshConfigs": [{"id": "a", "name": "b", "sshHost": "c", "sshPort": 70000}],
    "usageTags": [{"name": "has space"}],
}


def test_group6b_accepts_every_good_value_and_refuses_every_bad_one():
    from app.control_plane.fleet import _GROUP6_STRUCTURED
    from app.control_plane.fleet import _GROUP6B_KEYS
    assert set(_GROUP6_STRUCTURED) == _GROUP6B_KEYS == set(GROUP6B_GOOD) == set(GROUP6B_BAD)
    for k, v in GROUP6B_GOOD.items():
        assert _POLICY_VALUE_CHECKS[k][0](v), k
    for k, v in GROUP6B_BAD.items():
        assert not _POLICY_VALUE_CHECKS[k][0](v), k
    f = fleet_fixture()
    for k, v in GROUP6B_GOOD.items():    # one key per save, cumulative: the typed card's path
        f["policy"][k] = v
        validate_fleet(f)


@pytest.mark.parametrize("key,value", [
    ("userContentRendererUrl", "https://render.example.com/path"),
    ("userContentRendererUrl", "https://127.0.0.1"),
    ("userContentRendererUrl", "https://127.0.0.2"),         # Desktop refuses all of 127/8
    ("userContentRendererUrl", "https://app.localhost"),
    ("userContentRendererUrl", "https://[::1]"),
    ("userContentRendererUrl", "https://a b"),
    ("userContentRendererUrl", "https://127.1"),             # WHATWG reads these four as IPv4:
    ("userContentRendererUrl", "https://0x7f.0.0.1"),        # 127.0.0.1 or 0.0.0.0
    ("userContentRendererUrl", "https://2130706433"),
    ("userContentRendererUrl", "https://0"),
    ("userContentRendererUrl", "https://[::7f00:1]"),
    ("userContentRendererUrl", "https://[fe80::1%25en0]"),   # no browser parses a zone id
    ("autoModeRules", {"hard_deny": "never push to main"}),
    ("autoModeRules", {"allow": [1]}),
    ("autoModeRules", {"softDeny": ["x"]}),
    ("autoModeRules", {"classifyAllShell": "true"}),
    ("autoModeRules", {"allow": ["x" * 16384]}),
    ("deniedPluginMcpServers", [{"serverUrl": "blocked.example.com"}]),   # matches nothing
    ("allowedPluginMcpServers", [{"serverUrl": "mcp.example.com/*"}]),
    ("builtinBrowserBlockedDomains", ["https://blocked.example.com/"]),   # matches nothing
    ("builtinBrowserBlockedDomains", ["blocked.example.com/path"]),
    ("builtinBrowserBlockedDomains", ["intranet"]),
    ("builtinBrowserBlockedDomains", ["localhost"]),         # Desktop never blocks it
    ("builtinBrowserBlockedDomains", ["a.com:70000"]),
    ("builtinBrowserBlockedDomains", ["a.com"] * 501),
    ("builtinBrowserAllowedDomains", ["*"]),                 # Desktop drops it
    ("autoModeClassifierModel", "claude-opus-5"),            # Desktop ignores these three
    ("autoModeClassifierModel", "claude-sonnet-5-5"),
    ("autoModeClassifierModel", "claude-opus-5-5[1m]"),
    ("quickEntryDefaultShortcut", "ctrl+alt+k"),             # names are case-sensitive
    ("quickEntryDefaultShortcut", "Ctrl+K"),
    ("quickEntryDefaultShortcut", "Ctrl+Alt+F5"),
    ("quickEntryDefaultShortcut", "Ctrl+Alt+Banana"),
    ("organizationAnnouncement", {"title": "t"}),
    ("organizationAnnouncement", {"title": "\U0001f600" * 41, "body": "b"}),   # 82 to Desktop
    ("organizationAnnouncement", {"title": "a\u0007b", "body": "b"}),
    ("organizationAnnouncement", {"title": "t", "body": "x" * 1001}),
    ("organizationAnnouncement", {"title": "t", "body": "b", "placement": "popup"}),
    ("organizationAnnouncement", {"title": "t", "body": "b", "id": "x" * 257}),
    ("sshConfigs", [{"id": "a", "name": "b"}]),
    ("sshConfigs", [{"id": "a", "name": "b", "sshHost": "c", "host": "c"}]),
    ("sshConfigs", [{"id": "a", "name": "b", "sshHost": "c"}] * 101),
    ("sshConfigs", [{"id": "a", "name": "b", "sshHost": "c", "sshIdentityFile": r"\\srv\k"}]),
    ("usageTags", [{"name": "x", "chatsAndSessions": "on"}]),
    ("usageTags", [{"name": "x", "required": "true"}]),
    ("usageTags", [{"name": "x", "header": "a b"}]),
    ("usageTags", [{"name": "x", "header": "\u00c9quipe"}]),
    ("usageTags", [{"name": "x", "values": ["v" * 81]}]),
    ("usageTags", [{"name": "x", "value": []}]),
    ("usageTags", [{"name": "x"}, {"name": "x"}]),           # Desktop keeps only the last
    ("deploymentLogo", "data:image/svg+xml;base64,AA=="),
    ("deploymentLogo", "data:image/png;base64,"),
    ("deploymentLogo", "data:image/png;base64,not base64!!"),
    ("deploymentLogo", "data:image/png;base64," + "A" * 32768),
    ("modelCatalogUrl", "https://user:pw@h.example.com/c"),
    ("modelCatalogUrl", "https://h.example.com:99999/c"),
    ("modelCatalogUrl", "https://"),
    ("modelCatalogUrl", "https://localhost/catalog.json"),
    ("remoteFileDownloads", ["all"]),  # unhashable: refuse, never raise
    ("usageTags", [{"values": ["Acme"]}]),                   # name is required
    ("usageTags", [{"name": 7}]),
    ("organizationAnnouncement", {"title": "t", "body": "b", "color": "red"}),
    ("sshConfigs", [{"id": "a", "name": "b", "sshHost": "c", "sshPort": True}]),
    ("mcpScheduledTaskApprovalLifetimeDays", False),
])
def test_group6b_refuses_the_shapes_a_hand_edit_gets_wrong(key, value):
    assert not _POLICY_VALUE_CHECKS[key][0](value)


def test_the_two_privacy_keys_stay_out_of_scope():
    """The vendor serves both, so every parity census offers them again. They decide what leaves
    a user's device, so taking one is a choice to make on purpose, not a gap to close."""
    assert not {"otlpContentCapture", "disableEssentialTelemetry"} & PERMITTED_POLICY_KEYS


def test_every_gateway_served_key_has_a_registry_section():
    from app.control_plane.fleet_sections import KEY_SECTION
    both = {k for k in PERMITTED_POLICY_KEYS if lane_reach(k) == "both"}
    assert both <= set(KEY_SECTION), sorted(both - set(KEY_SECTION))


def test_sections_orders_categories_puts_general_first_and_never_drops_a_key():
    from app.control_plane.fleet_sections import CATEGORY_TITLES, sections
    keys = ["inferenceMaxTokensPerWindow", "codeSessionRetentionDays", "aKeyNobodyMapped"]
    got = sections(keys)
    titles = [t for t, _ in got]
    assert titles == [CATEGORY_TITLES["limits"], CATEGORY_TITLES["other"]]
    assert got[0][1][0][0] == "General"
    assert sorted(k for _, groups in got for _, ks in groups for k in ks) == sorted(keys)


def test_keys_desktop_refuses_from_a_remote_source_are_not_offered():
    """The Desktop registry marks these remotePolicy "remote-disabled": the app drops them from a
    bootstrap, even though the gateway serves them. Offered here, they would badge "Both lanes"
    and do nothing. Desktop takes them from MDM only."""
    assert not {"builtinBrowserClientCertificateHosts", "coworkFileCheckExportEnabled",
                "deploymentMode", "disableWslSessions", "enforceConsoleSignInOrgList",
                "sshHostProgramsPreinstalled"} & PERMITTED_POLICY_KEYS


def test_the_scheduled_task_approval_lifetime_has_the_registry_ceiling():
    ok, _ = _POLICY_VALUE_CHECKS["mcpScheduledTaskApprovalLifetimeDays"]
    assert ok(0) and ok(3650) and not ok(3651)


def test_the_url_keys_take_what_desktop_takes():
    ok = {k: _POLICY_VALUE_CHECKS[k][0] for k in ("userContentRendererUrl", "modelCatalogUrl")}
    assert ok["userContentRendererUrl"]("https://render.example.com:8443")
    assert ok["userContentRendererUrl"]("https://10.1.2.3")
    assert ok["modelCatalogUrl"]("https://mirror.example.com/model-catalog/v1/catalog.json")


def test_the_undocumented_version_cap_is_not_offered():
    """dangerousMaxVersion can stop Claude opening on every newer device and holds back security
    fixes, and the vendor documents it nowhere (registry: public-undocumented)."""
    assert "dangerousMaxVersion" not in PERMITTED_POLICY_KEYS


def test_auto_mode_rules_count_length_as_desktop_does():
    ok, requirement = _POLICY_VALUE_CHECKS["autoModeRules"]
    assert not ok({"allow": ["\U0001f600" * 8186]})        # two UTF-16 units each
    # {"allow":["..."]} is 14 characters around the text; JSON.stringify leaves an accent alone
    assert ok({"allow": ["\u00e9" * (16384 - 14)]})
    assert not ok({"allow": ["\u00e9" * (16384 - 13)]})
    assert "$defaults" in requirement and "Auto mode off" in requirement


def test_the_keys_that_ask_each_user_are_permitted_keys():
    from app.control_plane.fleet import USER_CONSENT_KEYS
    assert USER_CONSENT_KEYS == {"autoModeRules", "otlpHeadersHelper", "sshClientPath",
                                 "sshConfigs"}
    assert USER_CONSENT_KEYS <= PERMITTED_POLICY_KEYS


def test_the_group6_tables_hold_the_registry_s_values():
    """Literals on purpose: a sample built from the table agrees with a typo in it."""
    from app.control_plane.fleet import _GROUP6_ENUM, _GROUP6_INT
    assert _GROUP6_ENUM == {
        "builtinBrowserDefaultDomainPolicy": ("allow", "block"),
        "codeDefaultPermissionMode": ("manual", "acceptEdits", "plan", "auto", "dontAsk"),
        "computerAccess": ("off", "scheduled-tasks"),
        "earlySessionStart": ("typing", "focus"),
        "microsoftAuthDefaultAccount": ("enabled", "disabled"),
        "releaseChannel": ("stable", "staggered"),
        "sshHostSandboxUnavailable": ("warn", "refuse"),
    }
    assert _GROUP6_INT == {"autoUpdaterIdleRestartHours": (1, 72), "coworkVmDiskSizeGB": (10, 100),
                           "installedUpdateEnforcementHours": (1, 72)}


@pytest.mark.parametrize("key,values", [
    ("defaultModelEffort", ("low", "medium", "high", "xhigh", "max")),
    ("remoteFileDownloads", ("all", "limited", "none")),
    ("autoModeRules", tuple({k: ["$defaults"]} for k in ("allow", "soft_deny", "hard_deny",
                                                         "environment"))),
    ("quickEntryDefaultShortcut", ("off", "double-tap-option", "Ctrl+Alt+K", "Cmd+Shift+Space",
                                   "Alt+Space", "Super+Alt+F6")),
    ("deniedPluginMcpServers", ([{"serverUrl": "*"}], [{"serverUrl": "*://x.example.com/*"}],
                                [{"serverUrl": "wss://x.example.com/*"}])),
    ("builtinBrowserBlockedDomains", (["*"], ["Example.com:8443", "*.example.com"], [])),
    ("builtinBrowserAllowedDomains", (["localhost", "10.1.2.3"],)),
    ("sshConfigs", ([{"id": "a", "name": "b", "sshHost": "c",
                      "sshIdentityFile": "~/.ssh/id_ed25519"}],)),
    ("organizationAnnouncement", ({"title": "t", "body": "one\ntwo", "placement": "modal",
                                   "id": "x"},)),
])
def test_group6b_takes_every_form_desktop_takes(key, values):
    for value in values:
        assert _POLICY_VALUE_CHECKS[key][0](value), value


def test_the_gateway_lane_s_own_keys_are_not_offered_here():
    """Managed policy already sets these, and policy/validate.py refuses a key set in both."""
    assert not {"modelDiscoveryEnabled", "isLocalDevMcpEnabled", "deploymentDisplayName",
                "deploymentDisplaySubtitle"} & PERMITTED_POLICY_KEYS


def test_the_classifier_model_must_be_in_the_catalog():
    """Desktop counts an unlisted id as unset, so the admin's choice would silently not apply."""
    d = set_policy_key(doc_with_fleet(), "autoModeClassifierModel", '"claude-sonnet-5"')
    validate_document(d)
    d["gateway"]["models"] = [m for m in d["gateway"]["models"]
                              if not m["id"].startswith("claude-sonnet-5")]
    with pytest.raises(ConfigError, match="autoModeClassifierModel.*not in the model catalog"):
        validate_document(d)


# ---- choices that are yours ------------------------------------------------------------------

@pytest.mark.parametrize("key", ["disableAutoUpdates", "isDesktopExtensionEnabled",
                                 "isDesktopExtensionSignatureRequired",
                                 "disableNonessentialTelemetry", "otlpTracesEnabled",
                                 "toolSearchEnabled"])
def test_a_switch_that_was_fixed_takes_true_or_false_and_nothing_else(key):
    f = fleet_fixture()
    for good in (True, False):
        f["policy"][key] = good
        validate_fleet(f)
    for bad in ("false", 0, None, []):
        f["policy"][key] = bad
        with pytest.raises(ConfigError, match=f"{key}: must be true or false"):
            validate_fleet(f)


def test_egress_hosts_take_the_forms_the_gateway_takes():
    f = fleet_fixture()
    for good in (["*"], [], ["a.example", "*.b.example:8443", "localhost", "10.0.0.1:443"]):
        f["policy"]["coworkEgressAllowedHosts"] = good
        validate_fleet(f)
    for bad in ("*", [1], [""], ["https://a.example"], ["a.example/x"], ["intranet"], ["*:443"],
                ["*.com"], ["a.example:70000"], ["LOCALHOST"], ["bloc\u212a.example"],
                ["\u017fso.example"], None):
        f["policy"]["coworkEgressAllowedHosts"] = bad
        with pytest.raises(ConfigError, match="coworkEgressAllowedHosts: must be a list"):
            validate_fleet(f)


def test_the_telemetry_address_and_the_organization_id_are_checked_when_set():
    for key, good, bads in (
            ("otlpEndpoint", "https://collector.other.example:4318/v1",
             ("http://a.example", "a.example", "", 3, "https://localhost:4318")),
            ("deploymentOrganizationUuid", "00000000-0000-4000-8000-000000000008",
             ("", " ", 3, "${ORG_ID}"))):
        f = fleet_fixture()
        f["policy"][key] = good
        validate_fleet(f)
        for bad in bads:
            f["policy"][key] = bad
            with pytest.raises(ConfigError, match=f"fleet.policy.{key}: must be"):
                validate_fleet(f)


def test_fleet_grants_accept_plain_group_names():
    d = set_grants(doc_with_fleet(), "authors", ["learn"])
    validate_document(d)
    assert resolve(d["fleet"], ["authors"])["granted"] == ["learn"]
    with pytest.raises(ConfigError, match="the group must be a non-empty string"):
        set_grants(doc_with_fleet(), "", ["learn"])
    for names in (["learn"], []):
        with pytest.raises(ConfigError, match="the group looks like a credential"):
            set_grants(doc_with_fleet(), "sk-ant-abcdefgh12345", names)
    with pytest.raises(ConfigError, match="that group has no grant"):
        set_grants(doc_with_fleet(), "authors", [])


def plain_sign_in(f: dict) -> dict:
    """The fixture without what needs Entra: its one entry with `oauth: true`."""
    f["mcp"]["catalog"]["github"].pop("oauth")
    f["inference"].update(oidc_issuer="https://sso.example.com/realms/main",
                          oidc_client_id="claude-desktop", gateway_audience="api://claude")
    return f


def test_any_sign_in_provider_and_any_client_name_are_accepted():
    f = plain_sign_in(fleet_fixture())
    validate_fleet(f)
    for bad in ("http://sso.example.com", "http://localhost:8080", "sso.example.com",
                "https://user@sso.example.com", "https://${HOST}/x", "https://sso.example.com/ x"):
        f["inference"]["oidc_issuer"] = bad
        with pytest.raises(ConfigError, match="oidc_issuer must be an https:// URL"):
            validate_fleet(f)


def test_broker_and_byo_oauth_still_need_an_entra_issuer():
    entra = "https://login.microsoftonline.com/00000000-0000-4000-8000-000000000006/v2.0"

    def broker(f):
        f["policy"]["inferenceGatewayOidcAuthFlow"] = "broker"

    def byo(f):
        f["mcp"]["catalog"]["github"]["oauth"] = True
    for needs_entra in (broker, byo):
        f = plain_sign_in(fleet_fixture())
        needs_entra(f)
        for bad in ("https://sso.example.com/realms/main", entra + "/", entra + "\n",
                    "https://login.microsoftonline.com/common/v2.0"):
            f["inference"]["oidc_issuer"] = bad
            with pytest.raises(ConfigError, match="oidc_issuer must be"):
                validate_fleet(f)
        del f["inference"]["oidc_issuer"]                  # an empty tenant ID on every device
        with pytest.raises(ConfigError, match="oidc_issuer"):
            validate_fleet(f)
        f["inference"]["oidc_issuer"] = entra
        validate_fleet(f)
    f = plain_sign_in(fleet_fixture())           # an add-in entry without a Desktop sign-in
    byo(f)
    for key in ("oidc_issuer", "oidc_client_id", "gateway_audience"):
        del f["inference"][key]
    validate_fleet(f)


def test_a_connector_that_is_not_a_name_is_refused():
    for bad in ([], ["websearch"], {}, {"a": 1}, None, 3):
        f = fleet_fixture()
        f["mcp"]["catalog"]["learn"] = {"server": bad}
        with pytest.raises(ConfigError, match=r"\(entry 3\).server must be one of"):
            validate_fleet(f)


SIGNATURE = "isDesktopExtensionSignatureRequired"


ENDED = ["coworkTabEnabled", "chatTabEnabled", "chatAdvancedFileAnalysisEnabled"]


def test_unsigned_extensions_are_shown_as_a_warning():
    f = fleet_fixture()
    assert fleet_warnings(f) == []
    f["policy"][SIGNATURE] = False
    validate_fleet(f)
    assert len(fleet_warnings(f)) == 1 and f"fleet.policy.{SIGNATURE}" in fleet_warnings(f)[0]
    del f["policy"][SIGNATURE]                             # Desktop's own default is false
    assert len(fleet_warnings(f)) == 1
    del f["policy"]["isDesktopExtensionEnabled"]           # and extensions are off by default
    assert fleet_warnings(f) == []


@pytest.mark.parametrize("key", ENDED)
def test_a_tab_key_that_desktop_ignores_is_shown_as_a_warning(key):
    f = fleet_fixture()
    f["policy"][key] = False
    validate_fleet(f)                       # older Desktop versions still read it
    assert len(found := fleet_warnings(f)) == 1
    assert f"fleet.policy.{key}" in found[0] and "desktopHome" in found[0]
    f["policy"]["desktopHome"] = "off"      # with it, every version that knows it ignores the key
    assert fleet_warnings(f) == []
    del f["policy"]["desktopHome"]
    f["policy"][key] = True                 # the tab shows, as the admin wants
    assert fleet_warnings(f) == []


def test_several_ended_tab_keys_give_one_warning():
    f = fleet_fixture()
    f["policy"].update(dict.fromkeys(ENDED, False))
    assert len(found := fleet_warnings(f)) == 1 and all(key in found[0] for key in ENDED)


def test_a_retention_hold_that_no_longer_holds_is_shown_as_a_warning():
    f = fleet_fixture()
    f["policy"]["sessionRetentionHold"] = True
    validate_fleet(f)
    assert len(found := fleet_warnings(f)) == 1
    assert "sessionRetentionHold" in found[0] and "3650" in found[0]
    f["policy"]["sessionRetentionHold"] = False     # nobody relies on it
    assert fleet_warnings(f) == []


def test_a_chat_retention_period_alone_is_shown_as_a_warning():
    f = fleet_fixture()
    f["policy"]["chatSessionRetentionDays"] = 90
    assert len(found := fleet_warnings(f)) == 1 and "coworkSessionRetentionDays" in found[0]
    f["policy"]["desktopHome"] = "standard"
    assert len(fleet_warnings(f)) == 1
    for fix in ({"coworkSessionRetentionDays": 90}, {"taskSessionRetentionDays": 90},
                {"desktopHome": "off"}):
        assert fleet_warnings({"policy": {**f["policy"], **fix}}) == []


def test_fleet_warnings_never_raise():
    for junk in (None, 3, "x", [], [None], {}, {"policy": None}, {"policy": []}, {"policy": 3},
                 {"policy": {"sessionRetentionHold": []}}, {"policy": {"chatTabEnabled": {}}},
                 {"policy": {SIGNATURE: []}}, {"policy": {SIGNATURE: {}, None: 1}}, (1,), {1}):
        assert isinstance(fleet_warnings(junk), list)


def test_host_and_name_patterns_take_only_ascii():
    """Ignoring case, Python lets the Kelvin sign pass as k and the long s as s."""
    ok = {k: _POLICY_VALUE_CHECKS[k][0] for k in (
        "builtinBrowserBlockedDomains", "deniedPluginMcpServers", "modelCatalogUrl")}
    for bad in ("bloc\u212a.example", "\u017fso.example"):
        assert not ok["builtinBrowserBlockedDomains"]([bad])
        assert not ok["modelCatalogUrl"](f"https://{bad}/x")
    assert not ok["deniedPluginMcpServers"]([{"serverUrl": "http\u017f://a.example/*"}])
    f = fleet_fixture()
    f["mcp"]["catalog"]["docs\n"] = {"url": "https://a.example"}
    with pytest.raises(ConfigError, match="entry names are lowercase"):
        validate_fleet(f)
