"""The typed catalog editor: one row per model, an older version's [1m] twin always moving with
its row."""
import copy
from pathlib import Path

import pytest
import yaml

from app.control_plane import catalog as c
from app.control_plane import validate_gateway_config as v
from app.control_plane.model import ConfigError, render_gateway_yaml

FIXTURE = Path(__file__).parent / "fixtures" / "gateway.full.yaml"


def doc() -> dict:
    return {"gateway": yaml.safe_load(FIXTURE.read_text())}


def ids(d: dict) -> list[str]:
    return [m["id"] for m in d["gateway"]["models"]]


def test_the_fixture_starts_with_five_bare_rows_and_four_twins():
    d = doc()
    assert len([i for i in ids(d) if not i.endswith("[1m]")]) == 5
    assert len([i for i in ids(d) if i.endswith("[1m]")]) == 4


def test_add_writes_one_row_and_the_result_validates():
    d = c.add_model(doc(), "claude-opus-6", "Opus 6")
    assert ids(d) == ids(doc()) + ["claude-opus-6"]
    assert d["gateway"]["models"][-1] == {
        "id": "claude-opus-6", "label": "Opus 6", "upstream_model": {"anthropic": "claude-opus-6"}}
    # The validator is the authority: the edit must survive it.
    assert v.validate_text(render_gateway_yaml(d)) == []


@pytest.mark.parametrize("upstreams,key", [
    ([{"provider": "bedrock", "region": "us-east-1"}, {"provider": "anthropic"}], "bedrock"),
    ([{"provider": "anthropic", "name": "house"}], "house"),
    ([], "anthropic"), (["x"], "anthropic"), (None, "anthropic"),
])
def test_add_keys_the_row_by_the_first_upstreams_name(upstreams, key):
    d = doc()
    d["gateway"]["upstreams"] = upstreams
    row = c.add_model(d, "claude-opus-6", "Opus 6")["gateway"]["models"][-1]
    assert row["upstream_model"] == {key: "claude-opus-6"}


def test_add_does_not_mutate_the_caller_s_document():
    d = doc()
    before = copy.deepcopy(d)
    c.add_model(d, "claude-opus-6", "Opus 6")
    assert d == before


@pytest.mark.parametrize("bad,reason", [
    ("claude-opus-5", "already"),          # duplicate bare row
    ("claude-opus-5[1m]", "[1m]"),         # caller must pass the BARE id
    ("", "required"),
    ("Claude Opus 6", "lowercase"),        # ids are lowercase/dash by convention
])
def test_add_refuses_bad_ids(bad, reason):
    with pytest.raises(ConfigError) as e:
        c.add_model(doc(), bad, "Opus 6")
    assert reason in str(e.value)


def test_add_refuses_an_empty_label():
    with pytest.raises(ConfigError):
        c.add_model(doc(), "claude-opus-6", "   ")


def test_relabel_moves_both_halves_together():
    d = c.relabel_model(doc(), "claude-opus-5", "Opus 5.1")
    rows = {m["id"]: m for m in d["gateway"]["models"]}
    assert rows["claude-opus-5"]["label"] == rows["claude-opus-5[1m]"]["label"] == "Opus 5.1"
    assert v.validate_text(render_gateway_yaml(d)) == []


def test_relabel_a_row_with_no_twin_is_fine():
    d = c.relabel_model(doc(), "claude-haiku-4-5", "Haiku 4.5.1")
    rows = {m["id"]: m for m in d["gateway"]["models"]}
    assert rows["claude-haiku-4-5"]["label"] == "Haiku 4.5.1"
    assert v.validate_text(render_gateway_yaml(d)) == []


def test_remove_takes_an_older_versions_twin_with_the_row():
    new = c.remove_model(doc(), "claude-opus-4-8")
    assert ids(new) == [i for i in ids(doc()) if "opus-4-8" not in i]
    assert v.validate_text(render_gateway_yaml(new)) == []


def test_add_then_remove_round_trips():
    added = c.add_model(doc(), "claude-opus-6", "Opus 6")
    assert ids(c.remove_model(added, "claude-opus-6")) == ids(doc())


def test_removing_the_auto_mode_model_is_allowed_and_warned_about():
    d = doc()
    env = d["gateway"]["managed"]["policies"][-1]["cli"]["env"]
    env["ANTHROPIC_DEFAULT_SONNET_MODEL"] = "claude-opus-5[1m]"
    text = render_gateway_yaml(c.remove_model(d, "claude-sonnet-5"))
    assert v.validate_text(text) == []
    warnings = v.warn_text(text)
    assert len(warnings) == 1 and "claude-sonnet-5 is missing" in warnings[0], warnings


def test_remove_refuses_an_unknown_row():
    with pytest.raises(ConfigError) as e:
        c.remove_model(doc(), "claude-nope-9")
    assert "not in the catalog" in str(e.value)


def test_promote_moves_the_pair_to_the_front_and_keeps_the_rest_in_order():
    d = doc()
    before = ids(d)
    new = c.promote_model(d, "claude-opus-4-8")
    assert ids(new)[:2] == ["claude-opus-4-8", "claude-opus-4-8[1m]"]
    rest = [i for i in before if "opus-4-8" not in i]
    assert ids(new)[2:] == rest
    assert ids(d) == before                      # input untouched
    assert v.validate_text(render_gateway_yaml(new)) == []


def test_promote_moves_a_row_with_no_twin_alone():
    new = c.promote_model(doc(), "claude-haiku-4-5")
    assert ids(new)[:2] == ["claude-haiku-4-5", "claude-opus-5"]


def test_promote_refuses_the_row_that_is_already_first():
    with pytest.raises(ConfigError, match="already the first row"):
        c.promote_model(doc(), "claude-opus-5")


def test_promote_refuses_an_unknown_id_and_a_twin():
    with pytest.raises(ConfigError, match="not in the catalog"):
        c.promote_model(doc(), "claude-nope-1")
    with pytest.raises(ConfigError):
        c.promote_model(doc(), "claude-opus-5[1m]")


def test_catalog_view_is_one_entry_per_bare_row():
    view = c.catalog_view(c.add_model(doc(), "claude-opus-6", "Opus 6"))
    assert [e["id"] for e in view] == [
        i for i in ids(doc()) if not i.endswith("[1m]")] + ["claude-opus-6"]
    assert view[-1] == {"id": "claude-opus-6", "label": "Opus 6",
                        "upstream_model": {"anthropic": "claude-opus-6"}}


@pytest.mark.parametrize("stored", ["claude-opus-6", None, ["x"]])
def test_catalog_view_shows_no_ids_for_a_malformed_map(stored):
    d = c.add_model(doc(), "claude-opus-6", "Opus 6")
    d["gateway"]["models"][-1]["upstream_model"] = stored
    assert c.catalog_view(d)[-1]["upstream_model"] == {}


def test_catalog_view_on_a_document_with_no_models_section():
    assert c.catalog_view({"gateway": {}}) == []


# (label, document, operation) -- shapes a stored version could hold. The validator
# refuses a non-mapping row, so no row created through a route can look like these; a row
# edited in the database can. `_catalog_save` catches ConfigError and nothing else, so an
# AttributeError here reaches the admin as a bare 500 with no message.
BAD_DOCS = [
    ("no gateway section", {}, "add"),
    ("gateway is null", {"gateway": None}, "add"),
    ("gateway is a string", {"gateway": "nope"}, "add"),
    ("models is a mapping", {"gateway": {"models": {}}}, "add"),
    ("a row is a string", {"gateway": {"models": ["x", {"id": "claude-opus-5"}]}}, "relabel"),
    ("a row is null", {"gateway": {"models": [None, {"id": "claude-opus-9"}]}}, "remove"),
]


def test_add_model_handles_a_null_models_key_instead_of_500ing():
    """`models: null` is NOT malformed -- _rows() maps a missing key AND a null one to [],
    so an add must SUCCEED. setdefault would return None when the key exists with value
    None, and .extend() would then raise AttributeError -> a bare 500 (_catalog_save
    catches ConfigError only)."""
    out = c.add_model({"gateway": {"models": None}}, "claude-opus-6", "Opus 6")
    assert [r["id"] for r in out["gateway"]["models"]] == ["claude-opus-6"]


@pytest.mark.parametrize("label,document,op", BAD_DOCS, ids=[la for la, _, _ in BAD_DOCS])
def test_a_malformed_document_is_a_banner_not_a_traceback(label, document, op):
    with pytest.raises(ConfigError):
        if op == "add":
            c.add_model(document, "claude-opus-6", "Opus 6")
        elif op == "relabel":
            c.relabel_model(document, "claude-opus-5", "X")
        else:
            c.remove_model(document, "claude-opus-9")


def test_catalog_view_stays_renderable_on_a_malformed_document():
    """READ is tolerant where WRITE refuses: the page must still render (the save path supplies
    the banner) rather than 500 on a document the editor cannot repair."""
    assert c.catalog_view({"gateway": {"models": ["not-a-row"]}}) == []
    assert c.catalog_view({"gateway": None}) == []


# ---- a model on several providers -------------------------------------------------------------

def two_providers() -> dict:
    d = doc()
    d["gateway"]["upstreams"] = [
        {"provider": "anthropic", "name": "direct", "auth": {"api_key": "${DIRECT_KEY}"}},
        {"provider": "bedrock", "name": "cloud", "region": "us-east-1", "auth": {}}]
    for row in d["gateway"]["models"]:
        row["upstream_model"] = {"direct": row["id"].removesuffix("[1m]")}
    assert v.validate_text(render_gateway_yaml(d)) == []
    return d


def ids_by_row(d: dict) -> dict:
    return {m["id"]: m["upstream_model"] for m in d["gateway"]["models"]}


@pytest.mark.parametrize("upstreams,names", [
    ([{"provider": "anthropic", "name": "my cloud: eu.1"}, {"provider": "bedrock"}],
     ["my cloud: eu.1", "bedrock"]),
    (None, []), ([], []), (["x"], []), ({"provider": "anthropic"}, []), ([{}], []),
    ([{"provider": "anthropic"}, "x"], []), ([{"provider": "anthropic", "name": 5}], []),
])
def test_upstream_names(upstreams, names):
    assert c.upstream_names({"gateway": {"upstreams": upstreams}}) == names


@pytest.mark.parametrize("document", [{}, {"gateway": None}, {"gateway": "text"}, {"gateway": {}}])
def test_upstream_names_without_a_usable_section(document):
    assert c.upstream_names(document) == []


def test_add_writes_the_ids_it_is_given():
    given = {"direct": "claude-opus-6", "cloud": "my-deployment"}
    d = c.add_model(two_providers(), "claude-opus-6", "Opus 6", given)
    assert d["gateway"]["models"][-1]["upstream_model"] == given
    assert v.validate_text(render_gateway_yaml(d)) == []


@pytest.mark.parametrize("blank", [None, {}, {"direct": "", "cloud": "  "}])
def test_add_without_ids_uses_the_models_own_on_the_first_provider(blank):
    d = c.add_model(two_providers(), "claude-opus-6", "Opus 6", blank)
    assert d["gateway"]["models"][-1]["upstream_model"] == {"direct": "claude-opus-6"}


def test_map_replaces_the_whole_map_of_a_row_and_its_twin():
    d = two_providers()
    before = copy.deepcopy(d)
    new = c.map_model(d, "claude-opus-5", {"direct": " ", "cloud": " anthropic.claude-x-v1:0 "})
    assert d == before
    want = ids_by_row(before)
    want["claude-opus-5"] = want["claude-opus-5[1m]"] = {"cloud": "anthropic.claude-x-v1:0"}
    assert ids_by_row(new) == want
    assert v.validate_text(render_gateway_yaml(new)) == []


@pytest.mark.parametrize("provider_id", [
    "arn:aws:bedrock:us-east-1:111111111111:provisioned-model/abc", "anthropic.claude-x-v1:0",
    "My Deployment"])
def test_a_providers_id_is_any_text(provider_id):
    for d in (c.map_model(two_providers(), "claude-haiku-4-5", {"cloud": provider_id}),
              c.add_model(two_providers(), "claude-opus-6", "Opus 6", {"cloud": provider_id})):
        assert {"cloud": provider_id} in ids_by_row(d).values()
        assert v.validate_text(render_gateway_yaml(d)) == []


@pytest.mark.parametrize("ids_given,reason", [
    ({"elsewhere": "secret-looking"}, "not the name of a provider"),
    ({"elsewhere": ""}, "not the name of a provider"),
    ({"direct": "secret-looking[1m]"}, "without [1m]"),
    ({"direct": "secret-looking[1m]-x"}, "without [1m]"),
])
def test_add_and_map_refuse_a_bad_map_without_quoting_it(ids_given, reason):
    for call in (lambda: c.map_model(two_providers(), "claude-opus-5", ids_given),
                 lambda: c.add_model(two_providers(), "claude-opus-6", "Opus 6", ids_given)):
        with pytest.raises(ConfigError) as e:
            call()
        assert "upstream_model" in str(e.value) and reason in str(e.value)
        assert "secret-looking" not in str(e.value) and "elsewhere" not in str(e.value)


@pytest.mark.parametrize("blank", [{}, {"direct": "", "cloud": " "}])
def test_map_refuses_every_field_blank(blank):
    with pytest.raises(ConfigError, match="at least one provider must serve the model"):
        c.map_model(two_providers(), "claude-opus-5", blank)


def test_map_refuses_an_unknown_model():
    with pytest.raises(ConfigError, match="not in the catalog"):
        c.map_model(two_providers(), "claude-nope-9", {"direct": "x"})


def test_catalog_problem_names_the_section_that_cannot_be_edited():
    assert c.catalog_problem(two_providers()) == ""
    assert "gateway.models" in c.catalog_problem({"gateway": {"models": ["x"]}})
    assert "gateway.upstreams" in c.catalog_problem({"gateway": {"upstreams": "x"}})


def test_add_and_relabel_preserve_a_policy_and_mcp_section():
    """The deepcopy makes this true by construction; nothing else asserts it. An edit that
    silently drops a whole section looks like a success, so the property is
    worth pinning rather than trusting."""
    d = doc()
    d["policy"] = {"base": {"minimumVersion": "2.1.198"}}
    d["mcp"] = {"catalog": {"learn": {"transport": "http", "url": "https://x.example.com"}},
                "grants": []}
    before = copy.deepcopy(d)
    for out in (c.add_model(d, "claude-opus-6", "Opus 6"),
                c.relabel_model(d, "claude-opus-5", "Opus 5.1"),
                c.remove_model(c.add_model(d, "claude-opus-6", "Opus 6"), "claude-opus-6")):
        assert out["policy"] == before["policy"]
        assert out["mcp"] == before["mcp"]
    # Drop the deepcopy and `out["policy"] == d["policy"]` still passes -- both sides move
    # together. _catalog_save hands in base["document"] directly, so the property that matters
    # is that the CALLER's document is untouched.
    assert d == before
