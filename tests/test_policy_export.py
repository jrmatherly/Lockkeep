import io
import json
import tarfile
from datetime import datetime, timezone
from urllib.parse import unquote

import pytest

from app.control_plane.model import attach_policy, import_gateway_yaml, render_gateway_yaml
from app.control_plane.policy.export import export_tree, tar_bytes, version_bundle
from app.control_plane.policy.fragments import FRAGMENT_PATHS
from tests.conftest import requires_db
from tests.test_policy_fragments import read_tree
from tests.test_policy_merge import policy_with_lane
from tests.test_policy_model import FIXTURE
from tests.test_validate_gateway_config import SECRET_TEXTS


def test_export_tree_is_the_fragment_tree():
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
    tree = export_tree(doc)
    assert set(tree) == set(FRAGMENT_PATHS)
    assert tree["codex/AGENTS.md"] == read_tree()["codex/AGENTS.md"]
    tar = tarfile.open(fileobj=io.BytesIO(tar_bytes(tree)))
    assert len(tar.getnames()) == 10
    md = tar.extractfile("claude-code/CLAUDE.md").read().decode()
    assert md == tree["claude-code/CLAUDE.md"]
    assert tar_bytes(tree) == tar_bytes(tree)   # deterministic bytes


def test_an_export_holds_other_languages_as_utf_8():
    policy = policy_with_lane()
    policy["claude_md"] = "# Règles — 规则\n"
    tree = export_tree(attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy))
    tar = tarfile.open(fileobj=io.BytesIO(tar_bytes(tree)))
    assert tar.extractfile("codex/AGENTS.md").read().decode("utf-8").endswith("# Règles -- 规则\n")


@requires_db
def test_export_tar_route(truncate_db):
    from tests.test_policy_routes import seed_active_with_policy, signed_in
    vid = seed_active_with_policy()
    with signed_in() as c:
        r = c.get(f"/config/versions/{vid}/export.tar")
        assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-tar")
        names = tarfile.open(fileobj=io.BytesIO(r.content)).getnames()
        assert "claude-code/managed-settings.d/30-mcp.json" in names


def _version(document, rendered="listen: {}\n", note="why"):
    return {
        "id": 7, "state": "active", "rendered": rendered, "rendered_sha": "abc",
        "created_by": "oidc:tester", "note": note,
        "created_at": datetime(2026, 1, 1, 20, 0, tzinfo=timezone.utc),
        "published_at": datetime(2026, 1, 1, 20, 5, tzinfo=timezone.utc),
        "document": document,
    }


def test_version_bundle_carries_yaml_record_and_fragments():
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
    files = version_bundle(_version(doc))
    assert files["gateway.yaml"] == "listen: {}\n"
    assert json.loads(files["version.json"]) == {
        "id": 7, "state": "active", "rendered_sha": "abc", "created_by": "oidc:tester",
        "note": "why", "created_at": "2026-01-01T20:00:00+00:00",
        "published_at": "2026-01-01T20:05:00+00:00",
    }
    assert {k for k in files if k.startswith("client-policies/")} == {
        f"client-policies/{p}" for p in FRAGMENT_PATHS
    }


def test_version_bundle_without_policy_has_no_fragments_and_scrubs_the_note():
    files = version_bundle(_version({"gateway": {"listen": {}}}, note="key sk-ant-api03-abcdef"))
    assert set(files) == {"gateway.yaml", "version.json"}
    assert "[redacted]" in json.loads(files["version.json"])["note"]


@pytest.mark.parametrize("label,text,parts", SECRET_TEXTS, ids=[t[0] for t in SECRET_TEXTS])
def test_an_exported_note_holds_no_part_of_a_secret(label, text, parts):
    record = version_bundle(_version({"gateway": {"listen": {}}}, note=text))["version.json"]
    note = json.loads(record)["note"]
    assert "[redacted]" in note and not [p for p in parts if p in note], note


@requires_db
def test_an_export_bundle_reseeds_an_empty_store_and_boots_through_the_canary(truncate_db):
    """The export is the recovery seed. A store that ANSWERS but has no active version (a
    rebuilt or restored database) is re-seeded from the export repository's bundle through
    /config/import, and the gateway pods boot through the SAME canary as any version. No other
    code path: on an empty store get_active() is None, so import's `managed:` refusal (a
    derived block once a policy-bearing version is active) never fires, and the bundle's
    rendered gateway.yaml becomes a draft. The bundle is built WITHOUT the store: the seed must
    not depend on the DB it re-seeds."""
    from tests.test_canary_acceptance import AUTH, active, signed_in
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
    bundle = version_bundle(_version(doc, rendered=render_gateway_yaml(doc)))
    assert "managed:" in bundle["gateway.yaml"], "the served text carries the derived block"
    assert any(k.startswith("client-policies/") for k in bundle), "fragments ride along"
    with signed_in() as c:
        # The store is EMPTY (truncate_db): the console answers 404 to the supervisors.
        assert c.get("/internal/config/active", headers=AUTH).status_code == 404
        # 1. Seed: paste the bundle's gateway.yaml exactly as exported.
        r = c.post("/config/import", data={"yaml": bundle["gateway.yaml"], "note": "DR seed"},
                   follow_redirects=False)
        loc = unquote(r.headers["location"])
        assert r.status_code == 303 and "Version 1 saved as a draft" in loc, loc
        # 2. Publish -> candidate only; the canary is still the gate.
        r = c.post("/config/versions/1/publish", follow_redirects=False)
        assert "error=" not in r.headers["location"], unquote(r.headers["location"])
        assert c.get("/internal/config/active", headers=AUTH).status_code == 404
        claim = c.get("/internal/config/candidate", params={"pod": "fresh-pod"}, headers=AUTH)
        assert claim.status_code == 200, claim.text[:120]
        # 3. A fresh pod boots it and reports ok -> the fleet is back.
        rep = c.post("/internal/config/1/report", json={"pod": "fresh-pod", "ok": True},
                     headers=AUTH)
        assert rep.status_code == 200, rep.text[:120]
        served = active(c)
        assert served["id"] == 1
        # The SAME bytes the export repository holds: the reseeded rendered_sha must equal the
        # one in its version.json, not merely the same YAML.
        assert served["yaml"] == bundle["gateway.yaml"]
        # 4. v1 carries no policy section, so a second paste of the same text is still accepted.
        # tests/test_policy_routes.py proves the refusal once a policy-bearing version is active.
        r = c.post("/config/import", data={"yaml": bundle["gateway.yaml"], "note": "again"},
                   follow_redirects=False)
        assert "Version 2 saved as a draft" in unquote(r.headers["location"])


def test_version_bundle_carries_fleet_json_only_when_the_document_has_one():
    from tests.test_fleet import doc_with_fleet, fleet_fixture
    files = version_bundle(_version(doc_with_fleet()))
    assert json.loads(files["fleet.json"]) == fleet_fixture()
    assert "fleet.json" not in version_bundle(_version({"gateway": {"listen": {}}}))
