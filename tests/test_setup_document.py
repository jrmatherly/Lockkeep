import copy
import json

import pytest
import yaml

from app.control_plane.model import ConfigError, render_checked
from app.control_plane.setup_document import (
    PROVIDER_FIELDS, SIGN_IN_PRESETS, STEPS, StepError, answers_of, build_document, check_step,
    first_unfinished, missing_secrets, secret_ref, step_problem, unasked)
from app.control_plane.starter import starter_sections
from app.control_plane.tiers import TIERS, tier_of

GROUP_SCOPES = ["openid", "profile", "email", "offline_access", "groups"]
GOOGLE_ISSUER = "https://accounts.google.com"
ORGANIZATION = {"display_name": "Example Org", "short_name": "Example",
                "dns_prefix": "com.example", "support_contact": "",
                "gateway_url": "https://gateway.example.com", "trusted_proxies": ""}
PEOPLE = {"admin_groups": "admins", "allowed_groups": ""}
GOOGLE_PEOPLE = {"admin_groups": "admins@example.com", "allowed_groups": ""}
EXTRAS = {"telemetry_url": "", "desktop": "on", "tier": "Personal"}


def sign_in(preset: str, **more) -> dict:
    return {"preset": preset, "issuer": "https://id.example.com", "client_id": "example-client",
            **more}


OTHER = {"scopes": "", "groups_claim": ""}
# One row per provider in the table of docs/console.md, and what `oidc` then holds beside the
# issuer, the client ID and the client secret.
SIGN_INS = {
    "entra": (sign_in("entra"), {}),
    "okta_org": (sign_in("okta_org"), {
        "scopes": GROUP_SCOPES, "userinfo_fallback": True, "scope_on_refresh": True}),
    "okta_custom": (sign_in("okta_custom"), {"scope_on_refresh": True}),
    "google": (sign_in("google", issuer=GOOGLE_ISSUER, admin_email="admin@example.com"), {
        "scopes": ["openid", "profile", "email"],
        "extra_auth_params": {"access_type": "offline", "prompt": "consent"},
        "google_groups": {"service_account_json_path": "${GOOGLE_SERVICE_ACCOUNT}",
                          "admin_email": "admin@example.com"}}),
    "keycloak": (sign_in("keycloak", groups_claim="/realm_access/roles"), {
        "groups_claim": "/realm_access/roles"}),
    "dex": (sign_in("other", **{**OTHER, "scopes": " ".join(GROUP_SCOPES)}), {
        "scopes": GROUP_SCOPES}),
    "pocket_id": (sign_in("pocket_id"), {"scopes": GROUP_SCOPES}),
    "other": (sign_in("other", scopes="openid, email", groups_claim="roles",
                      userinfo_fallback="on"), {
        "scopes": ["openid", "email"], "groups_claim": "roles", "userinfo_fallback": True}),
}
# What the form holds beside the name, and the upstream without its name.
PROVIDERS = {
    "anthropic": ({"provider": "anthropic", "base_url": "", "auth": "api_key"}, {
        "provider": "anthropic", "auth": {"api_key": "${PROVIDER_MAIN_KEY}"}}),
    "anthropic proxy": (
        {"provider": "anthropic", "base_url": "https://models.example.com", "auth": "api_key"}, {
            "provider": "anthropic", "base_url": "https://models.example.com",
            "auth": {"api_key": "${PROVIDER_MAIN_KEY}"}}),
    "bedrock": ({"provider": "bedrock", "region": "us-east-1", "auth": "identity"}, {
        "provider": "bedrock", "region": "us-east-1", "auth": {}}),
    "bedrock keys": ({"provider": "bedrock", "region": "us-east-1", "auth": "access_key"}, {
        "provider": "bedrock", "region": "us-east-1",
        "auth": {"aws_access_key_id": "${PROVIDER_MAIN_KEY_ID}",
                 "aws_secret_access_key": "${PROVIDER_MAIN_SECRET_KEY}"}}),
    "vertex": (
        {"provider": "vertex", "region": "global", "project_id": "example-prod",
         "auth": "identity"},
        {"provider": "vertex", "region": "global", "project_id": "example-prod", "auth": {}}),
    "vertex file": (
        {"provider": "vertex", "region": "us-east5", "project_id": "example-prod",
         "auth": "service_account"},
        {"provider": "vertex", "region": "us-east5", "project_id": "example-prod",
         "auth": {"service_account_json": "${PROVIDER_MAIN_KEY}"}}),
    "foundry": ({"provider": "foundry", "resource": "example-foundry", "auth": "identity"}, {
        "provider": "foundry", "resource": "example-foundry", "auth": {"use_azure_ad": True}}),
    "foundry key": ({"provider": "foundry", "resource": "example-foundry", "auth": "api_key"}, {
        "provider": "foundry", "resource": "example-foundry",
        "auth": {"api_key": "${PROVIDER_MAIN_KEY}"}}),
}


def add(answers: dict, provider: str = "anthropic", name: str = "main", **more) -> dict:
    form = {"action": "add", "name": name, **PROVIDERS[provider][0], **more}
    return check_step("providers", form, answers)


def answered(preset: str = "entra", provider: str | None = "anthropic", **forms) -> dict:
    """Answers as they come back from the database. A form given by its step replaces the usual."""
    answers = {}
    for step, form in (("organization", ORGANIZATION), ("sign_in", SIGN_INS[preset][0]),
                       ("people", GOOGLE_PEOPLE if preset == "google" else PEOPLE),
                       ("extras", EXTRAS)):
        answers = check_step(step, forms.get(step, form), answers)
    if provider:
        answers = add(answers, provider)
    return json.loads(json.dumps(answers))


@pytest.mark.parametrize("row", SIGN_INS)
def test_a_sign_in_provider_gets_the_settings_of_the_docs(row):
    form, settings = SIGN_INS[row]
    assert build_document(answered(row))["gateway"]["oidc"] == {
        "issuer": form["issuer"], "client_id": "example-client",
        "client_secret": "${OIDC_CLIENT_SECRET}", **settings}


def test_every_preset_has_a_case():
    assert {form["preset"] for form, _ in SIGN_INS.values()} == set(SIGN_IN_PRESETS)
    assert {(f["provider"], f["auth"]) for f, _ in PROVIDERS.values()} == {
        (p, auth) for p, spec in PROVIDER_FIELDS.items() for auth in spec["auth"]}


@pytest.mark.parametrize("row", PROVIDERS)
def test_a_model_provider_gets_its_upstream(row):
    upstream = PROVIDERS[row][1]
    assert build_document(answered(provider=row))["gateway"]["upstreams"] == [
        {"name": "main", **upstream}]


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("preset", SIGN_INS)
def test_every_combination_passes_the_check_of_the_rendered_text(preset, provider):
    answers = answered(preset, provider)
    names = missing_secrets(answers)
    render_checked(build_document(answers))
    answers["secrets"] = {name: f"{name}.0123abcd" for name in names}
    assert missing_secrets(answers) == []
    text = render_checked(build_document(answers))
    assert all(f"/secrets/{name}.0123abcd" in text for name in names)


def test_the_setup_builds_the_same_document_twice():
    """The setup compares a new build with the stored version to see whether an answer changed."""
    document = build_document(answered())
    assert document["fleet"]["policy"]["deploymentOrganizationUuid"]
    assert document == build_document(answered())


def _without_tier(**extras) -> dict:
    """Answers that were stored before the setup asked for a tier."""
    answers = answered(extras={**EXTRAS, **extras})
    del answers["extras"]["tier"]
    return answers


def test_an_old_answer_gives_the_fixed_settings_and_the_recommended_sections():
    answers = _without_tier()
    assert step_problem("extras", answers) is None
    assert first_unfinished(answers, can_paste_keys=False) is None
    document = build_document(answers)
    gateway = document["gateway"]
    assert gateway["listen"] == {"host": "0.0.0.0", "port": 8080,
                                 "public_url": "https://gateway.example.com"}
    assert gateway["session"] == {"jwt_secret": "${GATEWAY_JWT_SECRET}", "ttl_hours": 8}
    assert gateway["store"] == {"postgres_url": "${GATEWAY_POSTGRES_URL}"}
    assert gateway["enforcement"] == {"fail_closed_on_error": True}
    assert gateway["auto_include_builtin_models"] is True
    assert not {"models", "telemetry"} & set(gateway)
    assert document["site"] == {"organization": {
        "display_name": "Example Org", "short_name": "Example", "dns_prefix": "com.example"}}
    sections = starter_sections(document["gateway"])
    assert json.dumps({k: document[k] for k in sections}) == json.dumps(sections)
    del sections["fleet"]
    document = build_document(_without_tier(desktop=""))
    assert json.dumps({k: v for k, v in document.items() if k not in ("gateway", "site")}) == (
        json.dumps(sections))


@pytest.mark.parametrize("desktop", ["on", ""])
@pytest.mark.parametrize("name", TIERS)
def test_the_first_version_has_the_chosen_tier(name, desktop):
    answers = answered(extras={**EXTRAS, "tier": name, "desktop": desktop})
    document = build_document(answers)
    # Without Claude Desktop, only the text tells Personal and Team apart.
    assert tier_of(document) == ("Personal" if name == "Team" and not desktop else name)
    assert ("fleet" in document) == bool(desktop)
    starter = starter_sections(document["gateway"])["policy"]
    assert document["policy"]["claude_md"] == ("" if name == "Personal" else starter["claude_md"])
    assert document["policy"]["gateway_env"] == starter["gateway_env"]
    assert document == build_document(answers)
    served = yaml.safe_load(render_checked(document))["managed"]["policies"][-1]
    assert ("code" if name in ("Company", "Regulated") else "cli") in served
    assert len({"cli", "code"} & set(served)) == 1


@pytest.mark.parametrize("tier", ["", None, "Custom", "personal", 1])
def test_a_stored_tier_that_is_no_tier_is_a_problem_of_the_step(tier):
    answers = answered()
    answers["extras"]["tier"] = tier
    assert step_problem("extras", answers)
    assert first_unfinished(answers, can_paste_keys=False) == "extras"
    with pytest.raises(StepError):
        build_document(answers)


def test_a_form_without_a_chosen_tier_is_refused():
    """A browser leaves out radio buttons when none is selected."""
    with pytest.raises(StepError, match="^tier is required$"):
        check_step("extras", {"telemetry_url": "", "desktop": "on"}, {})


def test_the_haiku_model_is_pinned():
    document = build_document(answered())
    assert document["policy"]["gateway_env"]["ANTHROPIC_DEFAULT_HAIKU_MODEL"] == (
        "claude-haiku-5-5")


def test_a_haiku_model_that_the_admin_adds_is_the_one_that_is_pinned():
    answers = check_step("providers", {
        "action": "add_model", "id": "claude-haiku-4-5", "label": "Haiku 4.5",
        "model_main": "my-haiku"}, answered(provider="foundry key"))
    assert build_document(answers)["policy"]["gateway_env"] == {
        "ANTHROPIC_DEFAULT_HAIKU_MODEL": "claude-haiku-4-5"}


def test_without_desktop_the_document_has_no_fleet():
    document = build_document(answered(extras={"telemetry_url": "", "tier": "Personal"}))
    assert set(document) == {"gateway", "site", "policy", "mcp"}
    assert "desktop" not in yaml.safe_load(render_checked(document))["managed"]["policies"][-1]


def test_telemetry_and_trusted_proxies():
    gateway = build_document(answered(
        extras={**EXTRAS, "telemetry_url": "https://otel.example.com"},
        organization={**ORGANIZATION, "trusted_proxies": "192.0.2.0/24\r\n\r\n 198.51.100.7 "},
    ))["gateway"]
    assert gateway["telemetry"] == {"forward_to": [{"url": "https://otel.example.com"}]}
    assert gateway["listen"]["trusted_proxies"] == ["192.0.2.0/24", "198.51.100.7"]


def test_a_slash_at_the_end_of_the_gateway_address_is_dropped():
    url = "https://gateway.example.com"
    answers = answered(organization={**ORGANIZATION, "gateway_url": f"{url}/"})
    assert build_document(answers)["gateway"]["listen"]["public_url"] == url


def test_an_admin_group_may_always_sign_in():
    gateway = build_document(answered(people={
        "admin_groups": "admins\nOps, Europe", "allowed_groups": "staff\r\nadmins\r\nstaff"}
    ))["gateway"]
    assert gateway["admin"] == {"admin_groups": ["admins", "Ops, Europe"]}
    assert gateway["oidc"]["allowed_groups"] == ["staff", "admins", "Ops, Europe"]
    assert "allowed_groups" not in build_document(answered())["gateway"]["oidc"]


def test_a_saved_key_becomes_a_file_reference_and_a_path_where_the_gateway_wants_one():
    answers = add(answered("google", "bedrock keys"), "vertex file", "gcp")
    assert missing_secrets(answers) == [
        "oidc_client_secret", "google_service_account", "provider_main_key_id",
        "provider_main_secret_key", "provider_gcp_key"]
    assert secret_ref("oidc_client_secret", answers) == "${OIDC_CLIENT_SECRET}"
    answers["secrets"] = {n: f"{n}.0123abcd" for n in missing_secrets(answers)}
    assert secret_ref("oidc_client_secret", answers) == \
        "${file:/secrets/oidc_client_secret.0123abcd}"
    gateway = build_document(answers)["gateway"]
    assert gateway["oidc"]["google_groups"]["service_account_json_path"] == \
        "/secrets/google_service_account.0123abcd"
    assert gateway["upstreams"][0]["auth"] == {
        "aws_access_key_id": "${file:/secrets/provider_main_key_id.0123abcd}",
        "aws_secret_access_key": "${file:/secrets/provider_main_secret_key.0123abcd}"}
    assert gateway["upstreams"][1]["auth"] == {
        "service_account_json": "/secrets/provider_gcp_key.0123abcd"}


@pytest.mark.parametrize("secrets", [
    None, [], {"oidc_client_secret": 1}, {"oidc_client_secret": "../../etc/passwd"},
    {"oidc_client_secret": "provider_main_key.0123abcd"}])
def test_a_file_name_that_the_console_did_not_write_counts_as_missing(secrets):
    answers = {**answered(), "secrets": secrets}
    assert "oidc_client_secret" in missing_secrets(answers)
    assert secret_ref("oidc_client_secret", answers) == "${OIDC_CLIENT_SECRET}"


def _names(answers: dict) -> list[str]:
    return [p["name"] for p in answers["providers"]]


def test_providers_keep_their_order_and_change_in_place():
    answers = answered(provider=None)
    for name in ("one", "two", "three"):
        answers = add(answers, "bedrock", name)
    assert _names(answers) == ["one", "two", "three"]
    answers = check_step("providers", {"action": "up", "name": "three"}, answers)
    assert _names(answers) == ["one", "three", "two"]
    assert _names(check_step("providers", {"action": "up", "name": "one"}, answers)) == \
        ["one", "three", "two"]
    answers = add(answers, "bedrock", "three", region="eu-west-1")
    assert [u["name"] for u in build_document(answers)["gateway"]["upstreams"]] == \
        ["one", "three", "two"]
    assert answers["providers"][1]["region"] == "eu-west-1"
    answers = check_step("providers", {"action": "remove", "name": "one"}, answers)
    assert _names(answers) == ["three", "two"]


def test_the_name_defaults_to_the_provider_so_two_of_a_kind_need_two_names():
    answers = add(add(answered(provider=None), "bedrock", ""), "bedrock", "", region="eu-west-1")
    assert [(p["name"], p["region"]) for p in answers["providers"]] == [("bedrock", "eu-west-1")]
    assert _names(add(answers, "bedrock", "second")) == ["bedrock", "second"]
    answers["providers"] *= 2
    with pytest.raises(StepError, match="own name"):
        build_document(answers)


def _with_keys(answers: dict) -> dict:
    return {**answers, "secrets": {n: f"{n}.0123abcd" for n in missing_secrets(answers)}}


def test_removing_a_provider_drops_its_keys_and_model_ids_and_no_others():
    answers = add(add(answered(provider=None), "anthropic", "a"), "anthropic", "a_b")
    for form in ({"id": "claude-one", "label": "One", "model_a": "x", "model_a_b": "y"},
                 {"id": "claude-two", "label": "Two", "model_a": "x", "model_a_b": ""}):
        answers = check_step("providers", {"action": "add_model", **form}, answers)
    left = check_step("providers", {"action": "remove", "name": "a"}, _with_keys(answers))
    assert set(left["secrets"]) == {"oidc_client_secret", "provider_a_b_key"}
    # Nobody serves the second model any more, and the gateway refuses a row without a provider.
    assert left["models"] == [
        {"id": "claude-one", "label": "One", "upstream_model": {"a_b": "y"}}]
    render_checked(build_document(left))


def test_a_changed_credential_choice_drops_the_keys_that_it_no_longer_needs():
    answers = _with_keys(answered(provider="bedrock keys"))
    assert set(add(answers, "bedrock keys", region="eu-west-1")["secrets"]) == {
        "oidc_client_secret", "provider_main_key_id", "provider_main_secret_key"}
    assert set(add(answers, "bedrock")["secrets"]) == {"oidc_client_secret"}


def test_a_key_never_goes_to_another_kind_of_provider():
    answers = _with_keys(answered(provider="anthropic"))
    assert "provider_main_key" in answers["secrets"]
    assert missing_secrets(add(answers, "foundry key")) == ["provider_main_key"]


def test_another_kind_of_provider_drops_the_model_ids_of_the_old_one():
    answers = check_step("providers", {"action": "add_model", "id": "claude-x", "label": "X",
                                       "model_main": "x"}, answered())
    assert add(answers, base_url="https://models.example.com")["models"]
    assert add(answers, "foundry key")["models"] == []


def test_the_support_contact_reaches_the_document():
    contact = {**ORGANIZATION, "support_contact": "help@example.com"}
    document = build_document(answered(organization=contact))
    assert document["site"]["organization"]["support_contact"] == "help@example.com"


def test_another_sign_in_provider_drops_the_google_key():
    answers = _with_keys(answered("google"))
    left = check_step("sign_in", SIGN_INS["entra"][0], answers)
    assert "google_service_account" not in left["secrets"]


ISSUER = "https://id.example.com/a"


@pytest.mark.parametrize("issuer", [
    "https://other.example.com/a", "https://id.example.com:8443/a", "http://localhost/a"])
def test_the_client_secret_never_goes_to_another_issuer(issuer):
    answers = _with_keys(answered(sign_in=sign_in("entra", issuer=ISSUER)))
    assert first_unfinished(answers, can_paste_keys=True) is None
    left = check_step("sign_in", sign_in("entra", issuer=issuer), answers)
    assert missing_secrets(left) == ["oidc_client_secret"]
    assert first_unfinished(left, can_paste_keys=True) == "secrets"


@pytest.mark.parametrize("change", [
    {"issuer": "https://id.example.com/b"}, {"issuer": "https://ID.example.com:443/a"},
    {"client_id": "another"}, {"preset": "okta_org"}])
def test_the_client_secret_stays_for_the_same_server(change):
    answers = _with_keys(answered(sign_in=sign_in("entra", issuer=ISSUER)))
    left = check_step("sign_in", {**sign_in("entra", issuer=ISSUER), **change}, answers)
    assert left["secrets"] == answers["secrets"]


def _moved(provider: str, old: dict, new: dict) -> tuple[dict, dict]:
    """The answers with a key and a model, before and after the change of the provider."""
    answers = add(answered(provider=None), provider, **old)
    answers = _with_keys(check_step("providers", {
        "action": "add_model", "id": "claude-x", "label": "X", "model_main": "x"}, answers))
    return answers, add(answers, provider, **new)


@pytest.mark.parametrize(("provider", "old", "new"), [
    ("anthropic", {"base_url": "https://a.example.com"}, {"base_url": "https://b.example.com"}),
    ("anthropic", {"base_url": "https://a.example.com"}, {"base_url": ""}),
    ("anthropic", {"base_url": ""}, {"base_url": "https://a.example.com"}),
    ("foundry key", {"resource": "example-one"}, {"resource": "example-two"})])
def test_a_provider_key_never_goes_to_another_server(provider, old, new):
    before, after = _moved(provider, old, new)
    assert missing_secrets(after) == ["provider_main_key"]
    assert after["models"] == before["models"]
    assert first_unfinished(after, can_paste_keys=True) == "secrets"


@pytest.mark.parametrize(("provider", "old", "new"), [
    ("anthropic", {"base_url": "https://a.example.com/x"},
     {"base_url": "https://A.example.com:443/y"}),
    ("foundry key", {"resource": "example-one"}, {"resource": "Example-One"}),
    ("bedrock keys", {"region": "us-east-1"}, {"region": "eu-west-1"})])
def test_a_provider_key_stays_for_the_same_server(provider, old, new):
    before, after = _moved(provider, old, new)
    assert after["secrets"] == before["secrets"]


def test_a_stored_address_that_is_not_plain_counts_as_another_server():
    answers = _with_keys(answered(sign_in=sign_in("entra", issuer=ISSUER)))
    answers["sign_in"]["issuer"] = answers["providers"][0]["base_url"] = \
        "https://id.example.com:${PORT}"
    answers = check_step("sign_in", sign_in("entra", issuer=ISSUER), answers)
    assert add(answers)["secrets"] == {}


@pytest.mark.parametrize("field", ["admin_groups", "allowed_groups"])
def test_a_google_group_is_an_email_address(field):
    message = f"^{field} must be email addresses, because Google"
    with pytest.raises(StepError, match=message):
        check_step("people", {**GOOGLE_PEOPLE, field: "a@example.com\nadmins"}, answered("google"))
    # A switch to Google after the groups were saved.
    answers = answered(people={**GOOGLE_PEOPLE, field: "admins"})
    answers = check_step("sign_in", SIGN_INS["google"][0], answers)
    assert first_unfinished(answers, can_paste_keys=True) == "people"
    with pytest.raises(StepError, match=message):
        build_document(answers)


def test_two_stored_models_can_not_share_an_id():
    row = {"id": "claude-x", "label": "X", "upstream_model": {"main": "x"}}
    answers = {**answered(), "models": [row, row]}
    assert first_unfinished(answers, can_paste_keys=False) == "providers"
    with pytest.raises(StepError, match="each model needs its own id"):
        build_document(answers)


@pytest.mark.parametrize("empty", [[], "", None, False, [" "]])
def test_an_empty_stored_limit_does_not_let_everybody_sign_in(empty):
    answers = answered()
    assert "allowed_groups" not in answers["people"]
    answers["people"]["allowed_groups"] = empty
    assert first_unfinished(answers, can_paste_keys=False) == "people"
    with pytest.raises(StepError, match="^allowed_groups is empty"):
        build_document(answers)


@pytest.mark.parametrize("answers", [None, [], "text", 1, True])
def test_answers_that_are_not_a_mapping(answers):
    for call in (lambda: build_document(answers), lambda: check_step("people", PEOPLE, answers),
                 lambda: check_step("secrets", {}, answers)):
        with pytest.raises(StepError):
            call()
    assert first_unfinished(answers, can_paste_keys=True) == "organization"
    assert missing_secrets(answers) == ["oidc_client_secret"]


def test_two_names_can_not_share_a_key():
    """`provider_a_secret_key` would be the key of `a_secret` and the secret key of `a`."""
    with pytest.raises(StepError, match="^name must not end in _secret"):
        add(answered(provider=None), "anthropic", "a_secret")


def test_model_rows():
    answers = add(answered(), "foundry", "azure")
    with pytest.raises(StepError, match="without"):
        check_step("providers", {"action": "add_model", "id": "claude-x[1m]", "label": "X",
                                 "model_main": "", "model_azure": ""}, answers)
    form = {"action": "add_model", "id": "claude-opus-5-6", "label": "Opus 5.6",
            "model_main": "", "model_azure": ""}
    # Without an ID, the first provider serves the model under its own ID, as on the catalog page.
    answers = check_step("providers", form, answers)
    assert answers["models"] == [{"id": "claude-opus-5-6", "label": "Opus 5.6",
                                  "upstream_model": {"main": "claude-opus-5-6"}}]
    answers = check_step("providers", {**form, "model_azure": "my-opus"}, answers)
    document = build_document(answers)
    assert document["gateway"]["models"] == [{
        "id": "claude-opus-5-6", "label": "Opus 5.6", "upstream_model": {"azure": "my-opus"}}]
    render_checked(document)
    answers = check_step("providers", {"action": "remove_model", "id": "claude-opus-5-6"}, answers)
    assert "models" not in build_document(answers)["gateway"]
    with pytest.raises(StepError, match="^add a provider"):
        check_step("providers", {"action": "add_model", "id": "a", "label": "A"}, {})


def test_first_unfinished_goes_through_the_steps_in_order():
    answers = {}
    forms = {"organization": ORGANIZATION, "sign_in": SIGN_INS["entra"][0], "people": PEOPLE,
             "providers": {"action": "add", "name": "", **PROVIDERS["bedrock"][0]},
             "extras": {"telemetry_url": "", "tier": "Team"}}
    for step in STEPS[:-1]:
        assert first_unfinished(answers, can_paste_keys=True) == step
        with pytest.raises(StepError):
            build_document(answers)
        answers = json.loads(json.dumps(check_step(step, forms[step], answers)))
    assert first_unfinished(answers, can_paste_keys=True) == "secrets"
    assert first_unfinished(answers, can_paste_keys=False) is None
    assert first_unfinished(_with_keys(answers), can_paste_keys=True) is None


def test_check_step_leaves_the_answers_alone():
    answers = _with_keys(answered("google", "bedrock keys"))
    answers = check_step("providers", {"action": "add_model", "id": "claude-x", "label": "X",
                                       "model_main": "x"}, answers)
    before = copy.deepcopy(answers)
    for step, form in (("organization", ORGANIZATION), ("sign_in", SIGN_INS["entra"][0]),
                       ("people", GOOGLE_PEOPLE), ("extras", EXTRAS), ("secrets", {}),
                       ("providers", {"action": "remove", "name": "main"})):
        check_step(step, form, answers)
    add(answers, "foundry")
    assert answers == before


@pytest.mark.parametrize(("step", "change", "message"), [
    ("organization", {"dns_prefix": "example"}, "^dns_prefix must be two or more names"),
    ("organization", {"display_name": ""}, "^display_name is required"),
    ("organization", {"gateway_url": ""}, "^gateway_url is required"),
    ("organization", {"gateway_url": "http://gateway.example.com"}, "^gateway_url must be"),
    ("organization", {"gateway_url": "https://gateway.example.com/path"}, "^gateway_url must be"),
    ("organization", {"gateway_url": "https://${HOST}"}, "^gateway_url must not hold"),
    ("organization", {"trusted_proxies": "proxy"}, "^trusted_proxies must be"),
    ("sign_in", {"preset": "nobody"}, "^preset must be one of entra, "),
    ("sign_in", {"issuer": "id.example.com"}, "^issuer must be an https"),
    ("sign_in", {"client_id": " "}, "^client_id is required"),
    ("sign_in", {"admin_email": "a@example.com"}, "^admin_email isn't a setting of this choice"),
    ("sign_in", {"preset": "keycloak", "groups_claim": ""}, "^groups_claim is required"),
    ("sign_in", {"preset": "google", "admin_email": "a@example.com"}, "^issuer must be https://a"),
    ("sign_in", {"preset": "google", "issuer": "", "admin_email": "a"}, "^admin_email must be"),
    ("sign_in", {"preset": "other", "groups_claim": "", "scopes": "email"}, "^scopes must"),
    ("sign_in", {"preset": "other", **OTHER, "userinfo_fallback": "x"}, "^userinfo_fallback must"),
    ("people", {"admin_groups": "\n"}, "^admin_groups is required"),
    ("people", {"admin_groups": "a\n${GROUP}"}, "^admin_groups must not hold"),
    ("people", {"allowed_groups": "a\tb"}, "^allowed_groups must"),
    ("extras", {"telemetry_url": "http://localhost:4318"}, "^telemetry_url must be"),
    ("extras", {"tier": " "}, "^tier is required$"),
    ("extras", {"tier": "Strict"},
     "^tier must be one of Personal, Team, Company, Regulated$"),
    ("providers", {"action": "drop"}, "^action must be one of add, "),
    ("providers", {"provider": "mantle"}, "^provider must be one of anthropic, "),
    ("providers", {"name": "Main"}, "^name must be 1 to 20"),
    ("providers", {"name": "a" * 21}, "^name must be 1 to 20"),
    ("providers", {"auth": "identity"}, "^auth must be one of api_key"),
    ("providers", {"region": "us-east-1"}, "^region isn't a setting of this choice"),
    ("providers", {"base_url": "ftp://example.com"}, "^base_url must be"),
    ("providers", {**PROVIDERS["bedrock"][0], "region": "evil.example.com/"}, "^region must"),
    ("providers", {**PROVIDERS["vertex"][0], "project_id": "a/b"}, "^project_id must"),
    ("providers", {**PROVIDERS["foundry"][0], "resource": "a.b"}, "^resource must be 2 to 64"),
])
def test_a_wrong_answer_is_refused_with_the_field_and_the_rule(step, change, message):
    forms = {"organization": ORGANIZATION, "sign_in": SIGN_INS["entra"][0], "people": PEOPLE,
             "extras": EXTRAS,
             "providers": {"action": "add", "name": "main", **PROVIDERS["anthropic"][0]}}
    with pytest.raises(StepError, match=message):
        check_step(step, {**forms[step], **change}, {})


def test_a_field_that_is_missing_is_not_a_blank_one():
    """Without this, a form that lost its limit would let everybody sign in."""
    with pytest.raises(StepError, match="the form has no allowed_groups"):
        check_step("people", {"admin_groups": "admins"}, {})


@pytest.mark.parametrize("name", ["remove", "up"])
def test_a_provider_that_does_not_exist(name):
    with pytest.raises(StepError, match="no provider has this name"):
        check_step("providers", {"action": name, "name": "other"}, answered())


def test_an_unknown_step_is_refused():
    with pytest.raises(StepError, match="^unknown step"):
        check_step("publish", {}, {})


ODD = (None, True, 1, "text", [], [1], ["a", ["b"]], {}, {"a": 1}, [{}], [None],
       [{"name": ["x"]}], {"preset": {}}, {"preset": ["entra"]})


def test_a_stored_answer_of_any_shape_never_crashes():
    good = check_step("providers", {"action": "add_model", "id": "claude-x", "label": "X",
                                    "model_main": "x"}, _with_keys(answered("google")))
    changed = []
    for key in good:
        changed += [{**good, key: odd} for odd in ODD]
        inner = good[key][0] if isinstance(good[key], list) else good[key]
        for field in inner:
            for odd in ODD:
                new = {**inner, field: odd}
                changed.append({**good, key: [new] if isinstance(good[key], list) else new})
    for answers in changed:
        missing_secrets(answers)
        step = first_unfinished(answers, can_paste_keys=False)
        try:
            build_document(answers)
        except (StepError, ConfigError):
            assert step, answers
        else:
            assert step is None, answers
        for form in ({"action": "add", "name": "main", **PROVIDERS["bedrock"][0]},
                     {"action": "remove", "name": "main"}, {"action": "up", "name": "main"},
                     {"action": "remove_model", "id": "claude-x"}):
            try:
                check_step("providers", form, answers)
            except StepError:
                pass


def test_a_wrong_stored_organization_is_refused():
    answers = answered()
    answers["organization"]["dns_prefix"] = "example"
    with pytest.raises(StepError, match="^dns_prefix"):
        build_document(answers)


# ---- a repair of the active version ----

ISSUERS = {
    "entra": "https://login.microsoftonline.com/00000000-0000-4000-8000-000000000006/v2.0",
    "okta_custom": "https://id.example.com/oauth2/default", "google": GOOGLE_ISSUER,
    "keycloak": "https://id.example.com/realms/main"}
EXTRA = {"groups_jsonpath": "$.x", "allowed_email_domains": ["example.com"],
         "email_claim": "mail"}


def active(preset: str = "entra", people: dict | None = None, tier: str = "Personal",
           **oidc) -> dict:
    """A version of the first setup, with more settings in `oidc`."""
    form = {**SIGN_INS[preset][0]}
    form["issuer"] = ISSUERS.get(form["preset"], form["issuer"])
    document = build_document(answered(preset, sign_in=form, extras={**EXTRAS, "tier": tier},
                                       **({"people": people} if people else {})))
    document["gateway"]["oidc"].update(oidc)
    document["gateway"]["admin"]["blocked_message"] = "ask us"
    return json.loads(json.dumps(document))


def change(document: dict, step: str = "sign_in", secrets: dict | None = None, **form) -> dict:
    """The answers of the version, with one step sent again."""
    old = answers_of(document)
    fields = {k: "\n".join(v) if isinstance(v, list) else "on" if v is True else v
              for k, v in old[step].items()}
    if step == "people":
        fields = {"allowed_groups": "", **fields}
    elif fields["preset"] == "other":
        fields = {**OTHER, **fields}
    new = check_step(step, {**fields, **form}, old)
    return {**new, "secrets": secrets} if secrets else new


@pytest.mark.parametrize("preset", SIGN_INS)
@pytest.mark.parametrize("oidc", [{}, EXTRA], ids=["as it was", "with more settings"])
def test_a_version_gives_the_answers_that_give_it_again(preset, oidc):
    document = active(preset, GOOGLE_PEOPLE if preset == "google" else None, **oidc)
    answers = answers_of(document)
    chosen = SIGN_INS[preset][0]["preset"]
    # Nothing in the document says that it is Pocket ID.
    assert answers["sign_in"]["preset"] == ("other" if chosen == "pocket_id" else chosen)
    assert set(answers) == {"sign_in", "people"}
    assert build_document(answers, document) == document
    assert first_unfinished(answers, True, document) is None
    assert missing_secrets(answers, document) == []
    kept, dropped = unasked(answers, document)
    assert (kept, dropped) == (sorted(oidc), [])
    # The same after the person saved the form without a change.
    assert build_document(change(document), document) == document


@pytest.mark.parametrize("oidc", [
    {"scopes": ["openid"]}, {"groups_claim": "roles"}, {"userinfo_fallback": True}])
def test_a_setting_that_the_form_of_a_service_does_not_show_makes_it_another_provider(oidc):
    document = active("entra", **oidc)
    sign_in = answers_of(document)["sign_in"]
    assert sign_in["preset"] == "other" and oidc.items() <= sign_in.items()
    assert build_document(answers_of(document), document) == document


@pytest.mark.parametrize("oidc", [
    {"userinfo_fallback": False}, {"groups_claim": ""}, {"scope_on_refresh": True},
    {"google_groups": {"service_account_json_path": "${X}", "admin_email": "a@example.com",
                       "more": 1}}])
def test_a_setting_that_no_form_can_say_stays_while_nothing_changes(oidc):
    document = active("okta_org", **oidc)
    assert build_document(answers_of(document), document) == document


def test_a_repair_changes_only_the_sign_in_and_the_admin_groups():
    document = active(**EXTRA, client_secret="${MY_OWN_NAME}")
    answers = change(document, client_id="right-client")
    answers["people"] = {"admin_groups": ["right"], "allowed_groups": ["staff"]}
    before = copy.deepcopy(document)
    new = build_document(answers, document)
    assert document == before
    assert new["gateway"]["oidc"] == {
        **before["gateway"]["oidc"], "client_id": "right-client",
        "allowed_groups": ["staff", "right"]}
    assert new["gateway"]["admin"] == {"admin_groups": ["right"], "blocked_message": "ask us"}
    assert list(new) == list(before) and list(new["gateway"]) == list(before["gateway"])
    for section in set(before) - {"gateway"}:
        assert json.dumps(new[section]) == json.dumps(before[section])
    for section in set(before["gateway"]) - {"oidc", "admin"}:
        assert json.dumps(new["gateway"][section]) == json.dumps(before["gateway"][section])


@pytest.mark.parametrize("tier", TIERS)
def test_a_repair_keeps_the_tier(tier):
    document = active(tier=tier)
    new = build_document(change(document, client_id="right-client"), document)
    assert json.dumps(new["policy"]) == json.dumps(document["policy"]) and tier_of(new) == tier


def test_an_admin_group_that_may_not_sign_in_is_added():
    """The page promises it, and a version from an import can lack it."""
    document = active(allowed_groups=["staff"])
    assert answers_of(document)["people"] == {"admin_groups": ["admins"],
                                              "allowed_groups": ["staff"]}
    new = build_document(answers_of(document), document)
    assert new["gateway"]["oidc"]["allowed_groups"] == ["staff", "admins"]


def test_another_choice_on_the_same_server_replaces_the_settings_of_the_old_one():
    document = active("okta_org", **EXTRA)
    answers = change(document, preset="okta_custom", issuer=ISSUERS["okta_custom"])
    assert build_document(answers, document)["gateway"]["oidc"] == {
        "issuer": ISSUERS["okta_custom"], "client_id": "example-client",
        "client_secret": "${OIDC_CLIENT_SECRET}", "scope_on_refresh": True, **EXTRA}


@pytest.mark.parametrize("old, fixed, people", [
    ("okta_org", {"scopes": " ".join(GROUP_SCOPES), "userinfo_fallback": "on"}, PEOPLE),
    ("okta_custom", {}, PEOPLE),
    ("google", {"scopes": "openid profile email"}, GOOGLE_PEOPLE)])
def test_another_provider_keeps_what_its_form_does_not_ask_for(old, fixed, people):
    """Such as `scope_on_refresh`, without which Okta's sessions end early."""
    document = active(old, people)
    oidc = document["gateway"]["oidc"]
    form = {**OTHER, "preset": "other", "issuer": oidc["issuer"], "client_id": oidc["client_id"]}
    answers = check_step("sign_in", {**form, **fixed}, answers_of(document))
    assert unasked(answers, document)[0] and unasked(answers, document)[1] == []
    assert build_document(answers, document) == document


def test_another_server_starts_clean_apart_from_who_may_sign_in():
    document = active(**EXTRA, client_secret="${MY_OWN_NAME}")
    answers = change(document, preset="pocket_id", issuer="https://new.example.com")
    assert unasked(answers, document) == (["allowed_email_domains"],
                                          ["email_claim", "groups_jsonpath"])
    assert missing_secrets(answers, document) == ["oidc_client_secret"]
    assert first_unfinished(answers, True, document) == "sign_in"
    assert first_unfinished(answers, False, document) is None      # then a variable does it
    assert build_document(answers, document)["gateway"]["oidc"] == {
        "issuer": "https://new.example.com", "client_id": "example-client",
        "client_secret": "${OIDC_CLIENT_SECRET}", "scopes": GROUP_SCOPES,
        "allowed_email_domains": ["example.com"]}
    saved = {**answers, "secrets": {"oidc_client_secret": "oidc_client_secret.0123abcd"}}
    assert first_unfinished(saved, True, document) is None
    assert build_document(saved, document)["gateway"]["oidc"]["client_secret"] == (
        "${file:/secrets/oidc_client_secret.0123abcd}")


@pytest.mark.parametrize("issuer", [None, "https://new.example.com"])
def test_the_settings_that_no_form_shows_can_be_left_out(issuer):
    document = active(**EXTRA, scopes=["openid"])
    answers = change(document, leave_out="on", **({"issuer": issuer} if issuer else {}))
    assert unasked(answers, document) == ([], sorted(EXTRA))
    new = build_document(answers, document)
    old = {k: v for k, v in document["gateway"]["oidc"].items() if k not in EXTRA}
    assert new["gateway"]["oidc"] == {**old, **({"issuer": issuer} if issuer else {})}
    assert {**new, "gateway": 0} == {**document, "gateway": 0}
    # The published version matches the answers, so the sign-in can follow.
    assert build_document(answers, new) == new and unasked(answers, new) == ([], [])
    # Without the choice, the next save keeps them again.
    fields = {**OTHER, **{k: v for k, v in answers["sign_in"].items() if k != "leave_out"},
              "issuer": document["gateway"]["oidc"]["issuer"], "scopes": "openid"}
    assert build_document(check_step("sign_in", fields, answers), document) == document


def with_certificate(**oidc) -> dict:
    document = active(token_endpoint_auth_method="private_key_jwt", client_assertion={
        "private_key_pem": "${KEY_PEM}", "certificate_pem": "${CERT_PEM}"}, **oidc)
    del document["gateway"]["oidc"]["client_secret"]
    return document


def test_leaving_the_settings_out_drops_a_client_certificate_too():
    document = with_certificate()
    answers = change(document, leave_out="on")
    assert missing_secrets(answers, document) == ["oidc_client_secret"]
    assert first_unfinished(answers, True, document) == "sign_in"
    oidc = build_document(answers, document)["gateway"]["oidc"]
    assert set(oidc) == {"issuer", "client_id", "client_secret"}


def test_a_new_key_for_the_same_server_replaces_only_the_old_one():
    document = active("google", GOOGLE_PEOPLE, client_secret="${MY_OWN_NAME}")
    old = document["gateway"]["oidc"]
    file = "google_service_account.0123abcd"
    new = build_document(change(document, secrets={"google_service_account": file}), document)
    assert new["gateway"]["oidc"] == {**old, "google_groups": {
        **old["google_groups"], "service_account_json_path": f"/secrets/{file}"}}
    file = "oidc_client_secret.0123abcd"
    new = build_document(change(document, secrets={"oidc_client_secret": file}), document)
    assert new["gateway"]["oidc"] == {**old, "client_secret": f"${{file:/secrets/{file}}}"}


def test_a_change_of_the_people_keeps_the_google_key():
    document = active("google", GOOGLE_PEOPLE)
    groups = document["gateway"]["oidc"]["google_groups"]
    groups["service_account_json_path"] = "/etc/example/reader.json"
    new = build_document(change(document, "people", admin_groups="other@example.com"), document)
    assert new["gateway"]["admin"]["admin_groups"] == ["other@example.com"]
    assert new["gateway"]["oidc"]["google_groups"] == groups


def test_a_sign_in_without_a_client_secret_stays_without_one():
    document = with_certificate()
    new = build_document(change(document, client_id="right"), document)
    assert new["gateway"]["oidc"] == {**document["gateway"]["oidc"], "client_id": "right"}
    render_checked(new)


PASTED = {"oidc_client_secret": "oidc_client_secret.0123abcd"}


@pytest.mark.parametrize("form", [{}, {"client_id": "right"}])
def test_a_pasted_client_secret_replaces_a_client_certificate(form):
    document = with_certificate(**EXTRA)
    answers = change(document, secrets=PASTED, **form)
    assert unasked(answers, document) == (
        sorted(EXTRA), ["client_assertion", "token_endpoint_auth_method"])
    new = build_document(answers, document)
    render_checked(new)
    assert new["gateway"]["oidc"] == {
        "issuer": ISSUERS["entra"], "client_id": "example-client", **EXTRA, **form,
        "client_secret": "${file:/secrets/oidc_client_secret.0123abcd}"}
    assert build_document(answers, new) == new and unasked(answers, new) == (sorted(EXTRA), [])


def test_a_pasted_client_secret_keeps_how_the_gateway_sends_it():
    document = active(token_endpoint_auth_method="client_secret_post")
    answers = change(document, secrets=PASTED)
    assert unasked(answers, document) == (["token_endpoint_auth_method"], [])
    oidc = build_document(answers, document)["gateway"]["oidc"]
    assert oidc["token_endpoint_auth_method"] == "client_secret_post"


@pytest.mark.parametrize("gateway", [
    {"admin": "x"}, {"admin": {"admin_groups": "x"}}, {"admin": {"admin_groups": [7, "${X}"]}},
    {"admin": None, "oidc": None}, {"oidc": ["x"]},
    {"oidc": {"issuer": 7, "client_id": {}, "allowed_groups": "x", "google_groups": 1}}])
def test_a_damaged_version_can_be_repaired(gateway):
    document = active()
    broken = {**document, "gateway": {**document["gateway"], **gateway}}
    answers = answers_of(broken)
    # Either a page asks again, or the version changes.
    assert first_unfinished(answers, True, broken) or build_document(answers, broken) != broken
    unasked(answers, broken)
    answers = check_step("sign_in", {**SIGN_INS["entra"][0], "issuer": ISSUERS["entra"]}, answers)
    answers = check_step("people", PEOPLE, answers)
    new = build_document({**answers, "secrets": {
        "oidc_client_secret": "oidc_client_secret.0123abcd"}}, broken)
    render_checked(new)
    assert new["gateway"]["admin"]["admin_groups"] == ["admins"]


def test_a_reference_to_a_group_must_be_written_out():
    document = active()
    document["gateway"]["admin"]["admin_groups"] = ["admins", "${ADMINS}"]
    with pytest.raises(StepError, match="admin_groups must not hold"):
        build_document(answers_of(document), document)


def test_a_repair_needs_a_list_while_a_row_is_less_strict():
    from tests.test_tiers import grant, rows
    row = grant("lab", "Personal")
    document = rows("Company", row, allowed_groups=["lab", "authors"])
    blank = answers_of(document)
    del blank["people"]["allowed_groups"]
    with pytest.raises(ConfigError, match="the gateway can't name everybody else"):
        build_document(blank, document)
    document["gateway"]["oidc"]["allowed_email_domains"] = ["example.com"]
    with pytest.raises(ConfigError, match="the gateway can't name everybody else"):
        build_document(blank, document)
