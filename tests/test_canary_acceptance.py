"""The `models` editor publishes through
the SAME canary as any other version -- draft -> candidate -> claimed by a pod -> reported ok
-> active. Asserted end-to-end over HTTP, including the supervisor legs, so it cannot pass by
the console simply flipping its own state column."""
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

import yaml
from fastapi.testclient import TestClient

from app.main import app
from tests.conftest import admin_claims, requires_db, session_cookie
from tests.test_routes import ADD_MODEL

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = Path(__file__).parent / "fixtures" / "gateway.full.yaml"
AUTH = {"Authorization": "Bearer test-supervisor-token"}


def signed_in() -> TestClient:
    c = TestClient(app)
    c.cookies.set("session", session_cookie(admin_claims()))
    return c


def active(c) -> dict:
    """The served version, asserting the response shape FIRST. Without this a regression that
    breaks the canary makes `.json()` raise JSONDecodeError on a 204/404 body, and the test
    dies with a parse error instead of the assertion that names the property. Found by
    mutation-testing this file (submit_candidate -> 'active')."""
    r = c.get("/internal/config/active", headers=AUTH)
    assert r.status_code == 200, f"no served version: HTTP {r.status_code} {r.text[:120]}"
    return r.json()


@requires_db
def test_a_models_edit_reaches_active_only_through_the_canary(truncate_db):
    with signed_in() as c:
        # 1. A base version to edit.
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "base"},
               follow_redirects=False)
        c.post("/config/versions/1/publish", follow_redirects=False)
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/internal/config/1/report", json={"pod": "p", "ok": True}, headers=AUTH)

        # 2. THE EDITOR writes v2 as a draft -- not active, not served.
        r = c.post("/config/models/add", data=ADD_MODEL,
                   follow_redirects=False)
        assert r.status_code == 303 and "success=" in r.headers["location"]
        served = active(c)
        assert served["id"] == 1
        assert "claude-opus-6" not in served["yaml"], "an edit must not serve before its canary"

        # 3. Publish it: candidate, still not served.
        c.post("/config/versions/2/publish", follow_redirects=False)
        assert active(c)["id"] == 1, "publish alone must not serve -- the canary is the gate"

        # 4. A pod claims the candidate and gets the EDITED text to boot.
        claim = c.get("/internal/config/candidate", params={"pod": "canary-1"}, headers=AUTH)
        assert claim.status_code == 200, (
            f"no candidate to canary: HTTP {claim.status_code} -- publish did not stage one")
        claimed = claim.json()
        assert claimed["id"] == 2
        assert "claude-opus-6" in claimed["yaml"]

        # 5. The pod reports a good boot -> and only now is it active and served.
        c.post("/internal/config/2/report", json={"pod": "canary-1", "ok": True}, headers=AUTH)
        served = active(c)
        assert served["id"] == 2
        rows = {m["id"] for m in yaml.safe_load(served["yaml"])["models"]}
        assert "claude-opus-6" in rows

        # 6. What comes out the FAR end still satisfies the gate, checked as a pipeline would:
        # the validator file as a SUBPROCESS, not the in-process import. render_checked
        # asserts the save-time property; this asserts the served-text property, and it is the
        # assertion that fails if the editor and the gate ever drift apart.
        proof = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate-gateway-config.py"), "-"],
            input=served["yaml"], capture_output=True, text=True)
        assert proof.returncode == 0, proof.stderr


@requires_db
def test_a_models_edit_that_fails_its_canary_does_not_serve(truncate_db):
    """The other half of the gate: a bad boot must leave the previous version serving."""
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "base"},
               follow_redirects=False)
        c.post("/config/versions/1/publish", follow_redirects=False)
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/internal/config/1/report", json={"pod": "p", "ok": True}, headers=AUTH)

        c.post("/config/models/add", data=ADD_MODEL,
               follow_redirects=False)
        c.post("/config/versions/2/publish", follow_redirects=False)
        c.get("/internal/config/candidate", params={"pod": "canary-1"}, headers=AUTH)
        c.post("/internal/config/2/report",
               json={"pod": "canary-1", "ok": False, "failure": "boot refused"}, headers=AUTH)

        served = active(c)
        assert served["id"] == 1 and "claude-opus-6" not in served["yaml"]
        assert "failed" in c.get("/config").text


@requires_db
def test_the_editor_cannot_write_a_version_the_validator_would_refuse(truncate_db):
    """The editor is not a way around the gate."""
    with signed_in() as c:
        c.post("/config/import", data={"yaml": FIXTURE.read_text(), "note": "base"},
               follow_redirects=False)
        r = c.post("/config/models/remove?version=1", data={"model_id": "claude-opus-5"},
                   follow_redirects=False)
        assert "names a model that is not in models" in unquote(r.headers["location"])
        # No candidate exists -> the supervisor API answers 204, not 404
        # (candidate_config in internal_api.py).
        assert c.get("/internal/config/candidate", params={"pod": "p"},
                     headers=AUTH).status_code == 204


@requires_db
def test_another_upstream_publishes_through_the_canary_over_a_policy_bearing_active(truncate_db):
    """Swapping the upstream. With a policy-bearing active version, config_import refuses a
    pasted managed: block, so you paste the active YAML with
    managed: deleted and only the upstream changed, and the policy-derived block rides along.
    Same canary legs as the models test; it is the only /config/import paste canaried over a
    policy-bearing active (the fleet routes canary typed saves over one)."""
    from tests.test_mcp_routes import seed_active
    seed_active()                                      # v1: policy-bearing, active
    d = yaml.safe_load(FIXTURE.read_text())
    d.pop("managed")                   # derived from /config/policy; a pasted one is refused
    d["upstreams"] = [{"provider": "anthropic",
                       "base_url": "https://models.example.com",
                       "auth": {"api_key": "${OTHER_UPSTREAM_KEY}"}}]
    text = yaml.safe_dump(d, sort_keys=False, allow_unicode=True, width=1000)
    with signed_in() as c:
        before = yaml.safe_load(active(c)["yaml"])           # v1 as served, for the diff below
        r = c.post("/config/import", data={"yaml": text, "note": "another upstream"},
                   follow_redirects=False)
        assert r.status_code == 303 and "success=" in r.headers["location"], \
            unquote(r.headers["location"])
        assert active(c)["id"] == 1, "a draft must not serve"
        c.post("/config/versions/2/publish", follow_redirects=False)
        assert active(c)["id"] == 1, "publish alone must not serve -- the canary is the gate"
        claim = c.get("/internal/config/candidate", params={"pod": "canary-1"}, headers=AUTH)
        assert claim.status_code == 200, (
            f"no candidate to canary: HTTP {claim.status_code} -- publish did not stage one")
        assert claim.json()["id"] == 2
        c.post("/internal/config/2/report", json={"pod": "canary-1", "ok": True}, headers=AUTH)
        served = active(c)
        assert served["id"] == 2
        doc = yaml.safe_load(served["yaml"])
        assert doc["upstreams"] == [{"provider": "anthropic",
                                     "base_url": "https://models.example.com",
                                     "auth": {"api_key": "${OTHER_UPSTREAM_KEY}"}}]
        # ONLY the upstream moved: every other section, the policy-derived managed: block
        # included, is byte-for-byte what v1 served.
        assert {k: val for k, val in doc.items() if k != "upstreams"} == \
            {k: val for k, val in before.items() if k != "upstreams"}
        # And the served text clears the validator run as a script (a subprocess, not the
        # import): this upstream + policy-derived combination is run through it nowhere else.
        proof = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate-gateway-config.py"), "-"],
            input=served["yaml"], capture_output=True, text=True)
        assert proof.returncode == 0, proof.stderr


@requires_db
def test_the_settings_of_a_group_reach_active_through_the_canary(truncate_db):
    d = yaml.safe_load(FIXTURE.read_text())
    row = {"match": {"groups": d["oidc"]["allowed_groups"][:1]},
           "cli": {"permissions": {"deny": ["WebFetch"]}}, "desktop": {"chatTabEnabled": True}}
    d["managed"]["policies"].insert(0, row)
    with signed_in() as c:
        r = c.post("/config/import", data={"yaml": yaml.safe_dump(d), "note": "a group"},
                   follow_redirects=False)
        assert "success=" in r.headers["location"], unquote(r.headers["location"])
        c.post("/config/versions/1/publish", follow_redirects=False)
        c.get("/internal/config/candidate", params={"pod": "p"}, headers=AUTH)
        c.post("/internal/config/1/report", json={"pod": "p", "ok": True}, headers=AUTH)
        assert yaml.safe_load(active(c)["yaml"])["managed"]["policies"][0] == row

        row["cli"]["apiKeyHelper"] = "x"
        r = c.post("/config/import", data={"yaml": yaml.safe_dump(d), "note": "refused"},
                   follow_redirects=False)
        assert "managed.policies[0]: cli must not set apiKeyHelper" in unquote(
            r.headers["location"])
