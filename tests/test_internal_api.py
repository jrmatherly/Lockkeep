import asyncio

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.control_plane.internal_api import FAILURE_MAX, stored_failure
from app.control_plane.secret_files import SecretFiles
from app.control_plane.store import Store
from app.main import app
from tests.conftest import TEST_DB, requires_db
from tests.test_validate_gateway_config import SECRET_TEXTS

pytestmark = requires_db
AUTH = {"Authorization": "Bearer test-supervisor-token"}


def seed(sha: str = "sha-1") -> int:
    async def go():
        s = await Store.open(TEST_DB)
        v = await s.create_version(
            {"gateway": {"listen": {}}}, "listen: {}\n", sha, "oidc:tester", "seed"
        )
        await s.submit_candidate(v["id"])
        await s.close()
        return v["id"]

    return asyncio.run(go())


def test_requires_bearer(truncate_db):
    with TestClient(app) as c:
        assert c.get("/internal/config/active").status_code == 401
        bad = {"Authorization": "Bearer nope"}
        assert c.get("/internal/config/active", headers=bad).status_code == 401


def test_no_active_is_404(truncate_db):
    with TestClient(app) as c:
        assert c.get("/internal/config/active", headers=AUTH).status_code == 404


def test_candidate_claim_and_report_promotes(truncate_db):
    vid = seed()
    with TestClient(app) as c:
        r = c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        assert r.status_code == 200
        body = r.json()
        assert body["id"] == vid and body["sha256"] == "sha-1" and body["yaml"] == "listen: {}\n"
        # A second pod gets nothing while pod-a holds the canary.
        r2 = c.get("/internal/config/candidate", params={"pod": "pod-b"}, headers=AUTH)
        assert r2.status_code == 204
        r3 = c.post(
            f"/internal/config/{vid}/report",
            json={"pod": "pod-a", "ok": True, "failure": None},
            headers=AUTH,
        )
        assert r3.status_code == 200 and r3.json()["state"] == "active"
        r4 = c.get("/internal/config/active", headers=AUTH)
        assert r4.status_code == 200 and r4.json()["id"] == vid


def test_report_failure_records_reason(truncate_db):
    vid = seed("sha-2")
    with TestClient(app) as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        r = c.post(
            f"/internal/config/{vid}/report",
            json={"pod": "pod-a", "ok": False, "failure": "readyz timeout\nboot: bad key"},
            headers=AUTH,
        )
        assert r.status_code == 200 and r.json()["state"] == "failed"


def test_report_from_wrong_pod_is_409(truncate_db):
    vid = seed("sha-3")
    with TestClient(app) as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        r = c.post(
            f"/internal/config/{vid}/report",
            json={"pod": "pod-b", "ok": True, "failure": None},
            headers=AUTH,
        )
        assert r.status_code == 409


def test_non_ascii_bearer_is_401_not_500(truncate_db):
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/internal/config/active", headers={b"authorization": b"Bearer caf\xe9"})
        assert r.status_code == 401


def test_internal_is_closed_when_control_plane_disabled(truncate_db, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "control_plane_token", "")
    with TestClient(app) as c:
        c.app.state.store = None
        for headers in ({}, AUTH, {"Authorization": "Bearer "}):
            assert c.get("/internal/config/active", headers=headers).status_code == 401


def test_no_candidate_is_204(truncate_db):
    with TestClient(app) as c:
        r = c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        assert r.status_code == 204


def test_failure_text_is_redacted_of_credential_shapes(truncate_db):
    vid = seed("sha-4")
    with TestClient(app) as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        c.post(
            f"/internal/config/{vid}/report",
            json={"pod": "pod-a", "ok": False,
                  "failure": "connect postgres://user:hunter2@db/x failed; key sk-abcdefghijkl"},
            headers=AUTH,
        )

    async def go():
        s = await Store.open(TEST_DB)
        v = await s.get_version(vid)
        await s.close()
        return v["failure"]

    failure = asyncio.run(go())
    assert "hunter2" not in failure and "sk-abcdefghijkl" not in failure
    assert "[redacted]" in failure


@pytest.mark.parametrize("label,text,parts", SECRET_TEXTS, ids=[t[0] for t in SECRET_TEXTS])
def test_a_stored_failure_holds_no_part_of_a_secret(truncate_db, label, text, parts):
    vid = seed("sha-5")
    with TestClient(app) as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        c.post(f"/internal/config/{vid}/report",
               json={"pod": "pod-a", "ok": False, "failure": text}, headers=AUTH)

    async def go():
        s = await Store.open(TEST_DB)
        stored = (await s.get_version(vid))["failure"], (await s.list_audit())[0]["detail"]
        await s.close()
        return stored

    failure, detail = asyncio.run(go())
    assert "[redacted]" in failure and detail["failure"] == failure
    assert not [p for p in parts if p in failure], failure


# Nothing marks key text that has lost both its BEGIN and its END line.
SPLITTABLE = [t for t in SECRET_TEXTS if t[0] != "a PEM cut off at the start"]


@pytest.mark.parametrize("label,text,parts", SPLITTABLE, ids=[t[0] for t in SPLITTABLE])
def test_a_secret_split_by_the_length_cap_is_still_removed(label, text, parts):
    for inside in range(0, len(text) + 1, 3):
        padding = ("word " * FAILURE_MAX)[:FAILURE_MAX - inside - 1] + " "
        stored = stored_failure(padding + text + " more" * 10)
        assert len(stored) <= FAILURE_MAX + 100
        assert not [p for p in parts if p in stored], (inside, stored[-200:])
    assert stored_failure("boot: refused") == "boot: refused"


def _report_failure(text: str) -> tuple:
    """What the version and the audit log hold after a replica reported this failure."""
    vid = seed("sha-6")
    with TestClient(app) as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        r = c.post(f"/internal/config/{vid}/report",
                   json={"pod": "pod-a", "ok": False, "failure": text}, headers=AUTH)
        assert r.status_code == 200 and r.json()["state"] == "failed"

    async def go():
        s = await Store.open(TEST_DB)
        stored = (await s.get_version(vid))["failure"], (await s.list_audit())[0]["detail"]
        await s.close()
        return stored

    return asyncio.run(go())


@pytest.mark.parametrize("padding", [0, FAILURE_MAX - 20], ids=["short", "cut inside the key"])
def test_a_stored_failure_holds_no_key_from_a_file(truncate_db, tmp_path, monkeypatch, padding):
    key = "correct-horse battery-staple"       # no known shape, and a space where a cut may land
    SecretFiles(tmp_path).write("provider_proxy_key", key)
    monkeypatch.setattr(settings, "secrets_dir", str(tmp_path))
    text = ("word " * FAILURE_MAX)[:padding] + f"{key} was refused"
    failure, detail = _report_failure(text)
    assert "[redacted]" in failure and detail["failure"] == failure
    assert "correct" not in failure and "staple" not in failure


@pytest.mark.parametrize("label", ["PRIVATE", "EXAMPLE"])
@pytest.mark.parametrize("quoted", ["\r\n", "\n", "\\r\\n"], ids=["CRLF", "LF", "escaped"])
@pytest.mark.parametrize("lines", [["first-part", "second-part"],
                                   ["CorrectHunterBatteryStaple" * 2, "ShortEnd=="]],
                         ids=["short lines", "a short last line"])
def test_a_stored_failure_holds_no_key_with_windows_line_breaks(
        tmp_path, monkeypatch, label, quoted, lines):
    key = [f"-----BEGIN {label} KEY-----", *lines, f"-----END {label} KEY-----"]
    monkeypatch.setattr(settings, "secrets_dir", str(tmp_path))
    for saved in (key, lines):                  # with and without the marks of a PEM
        SecretFiles(tmp_path).write("provider_proxy_key", "\r\n".join(saved))
        stored = stored_failure(f"bad key {quoted.join(saved)} was refused")
        assert "[redacted]" in stored and "was refused" in stored
        assert not [line for line in lines if line in stored], stored
        for file in SecretFiles(tmp_path).list():
            SecretFiles(tmp_path).delete(file.file)


def test_a_report_is_stored_without_its_text_when_a_key_file_cannot_be_read(
        truncate_db, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(settings, "secrets_dir", str(tmp_path / "missing"))
    failure, detail = _report_failure("some-key was refused")
    assert "not stored" in failure and detail["failure"] == failure
    assert "some-key" not in failure + caplog.text
    assert "missing" in caplog.text


def test_internal_is_503_while_a_configured_store_is_down(truncate_db):
    with TestClient(app) as c:
        saved = c.app.state.store
        c.app.state.store = None
        try:
            r = c.get("/internal/config/active", headers=AUTH)
        finally:
            c.app.state.store = saved
        assert r.status_code == 503
        assert r.json()["detail"] == "control plane database unavailable"


def test_internal_maps_a_pool_error_to_503(truncate_db, monkeypatch):
    from psycopg_pool import PoolTimeout

    async def timeout():
        raise PoolTimeout("couldn't get a connection after 10.00 sec")

    with TestClient(app) as c:
        monkeypatch.setattr(c.app.state.store, "get_active", timeout)
        r = c.get("/internal/config/active", headers=AUTH)
        assert r.status_code == 503
        assert r.json()["detail"] == "control plane database unavailable"


def test_active_poll_records_the_pods_current_sha(truncate_db):
    vid = seed()
    with TestClient(app) as c:
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        c.post(f"/internal/config/{vid}/report", json={"pod": "pod-a", "ok": True}, headers=AUTH)
        r = c.get("/internal/config/active", headers=AUTH,
                  params={"pod": "pod-a", "current_sha": "sha-1", "current_id": vid})
        assert r.status_code == 200
        # a booting pod with nothing applied yet sends EMPTY values and is still recorded
        r2 = c.get("/internal/config/active", headers=AUTH,
                   params={"pod": "pod-b", "current_sha": "", "current_id": ""})
        assert r2.status_code == 200

    async def rows():
        s = await Store.open(TEST_DB)
        out = [(p["pod"], p["current_sha"], p["current_id"]) for p in await s.list_pods()]
        await s.close()
        return out

    assert asyncio.run(rows()) == [("pod-a", "sha-1", vid), ("pod-b", None, None)]


EXPORT = {"Authorization": "Bearer test-export-token"}


def _publish(vid: int, c: TestClient) -> None:
    c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
    c.post(f"/internal/config/{vid}/report", json={"pod": "pod-a", "ok": True}, headers=AUTH)


def test_export_routes_need_the_export_token_not_the_supervisor_token(truncate_db, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    with TestClient(app) as c:
        assert c.get("/internal/config/versions").status_code == 401
        assert c.get("/internal/config/versions", headers=AUTH).status_code == 401
        assert c.get("/internal/config/versions", headers=EXPORT).status_code == 200


def test_export_routes_are_401_when_no_export_token_is_configured(truncate_db, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "")
    with TestClient(app) as c:
        assert c.get("/internal/config/versions", headers=EXPORT).status_code == 401


def test_versions_listing_is_ndjson_in_publish_order(truncate_db, monkeypatch):
    import json
    from app.config import settings
    from app.control_plane.store import STATES_PUBLISHED
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    with TestClient(app) as c:
        r = c.get("/internal/config/versions", headers=EXPORT)
        assert r.status_code == 200 and r.text == ""     # empty listing: empty 200 body
        a = seed("sha-a")                                # id 1
        c.get("/internal/config/candidate", params={"pod": "pod-a"}, headers=AUTH)
        c.post(f"/internal/config/{a}/report", headers=AUTH,
               json={"pod": "pod-a", "ok": False, "failure": "x"})   # v1 FAILED
        b = seed("sha-b")                                # id 2, published first
        _publish(b, c)
        d = seed("sha-c")
        _publish(d, c)                                   # b -> superseded
        r = c.get("/internal/config/versions", headers=EXPORT)
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("application/x-ndjson")
        lines = [json.loads(line) for line in r.text.splitlines()]
        # 'superseded' pinned AT THE WIRE (a store-layer refactor could move the
        # mapping); the emittable set is the vocabulary promised in the contract doc.
        assert [(x["id"], x["state"]) for x in lines] == [(b, "superseded"), (d, "active")]
        assert set(STATES_PUBLISHED) == {"active", "superseded"}
        assert {x["state"] for x in lines} <= set(STATES_PUBLISHED)
        assert list(lines[0]) == ["id", "state", "rendered_sha", "published_at"]
        assert r.text.startswith('{"id": ')


def test_version_export_is_a_tar_for_published_versions_only(truncate_db, monkeypatch):
    import io
    import tarfile
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    a = seed("sha-a")
    with TestClient(app) as c:
        assert c.get(f"/internal/config/versions/{a}/export", headers=EXPORT).status_code == 409
        _publish(a, c)
        r = c.get(f"/internal/config/versions/{a}/export", headers=EXPORT)
        assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-tar")
        tar = tarfile.open(fileobj=io.BytesIO(r.content))
        assert set(tar.getnames()) == {"gateway.yaml", "version.json"}   # seed has no policy
        assert tar.extractfile("gateway.yaml").read() == b"listen: {}\n"
        assert c.get("/internal/config/versions/999/export", headers=EXPORT).status_code == 404


def test_booting_pod_is_recorded_even_with_no_active_version(truncate_db):
    with TestClient(app) as c:
        r = c.get("/internal/config/active", headers=AUTH,
                  params={"pod": "pod-a", "current_sha": "", "current_id": ""})
        assert r.status_code == 404

    async def rows():
        s = await Store.open(TEST_DB)
        out = [(p["pod"], p["current_sha"], p["current_id"]) for p in await s.list_pods()]
        await s.close()
        return out

    assert asyncio.run(rows()) == [("pod-a", None, None)]


def test_bad_current_id_is_a_422_not_a_500_or_a_503(truncate_db):
    with TestClient(app) as c:
        for bad in ("abc", "\u00b2", "99999999999", "-1"):
            r = c.get("/internal/config/active", headers=AUTH,
                      params={"pod": "pod-a", "current_sha": "", "current_id": bad})
            assert r.status_code == 422, bad
            assert repr(bad) in r.json()["detail"]


def test_a_programming_error_is_not_masked_as_unavailable(truncate_db, monkeypatch, caplog):
    """Only OperationalError (a transient) becomes 503; a schema/SQL bug is a 500 and is logged."""
    import psycopg

    async def broken():
        raise psycopg.errors.UndefinedColumn('column "nope" does not exist')

    with TestClient(app) as c:
        monkeypatch.setattr(c.app.state.store, "get_active", broken)
        r = c.get("/internal/config/active", headers=AUTH)
    assert r.status_code == 500 and r.json()["detail"] == "control plane database error"
    assert "UndefinedColumn (SQLSTATE 42703)" in caplog.text and "in broken" in caplog.text


def test_export_token_is_refused_on_every_supervisor_route(truncate_db, monkeypatch):
    # The credential handed to the export consumers (the export job, the Office service) must
    # not reach any route that can mutate: claim (a GET that writes), report (promotes with no
    # canary), or active (?pod= upserts pod_status).
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    vid = seed()
    with TestClient(app) as c:
        assert c.get("/internal/config/active", headers=EXPORT).status_code == 401
        assert c.get("/internal/config/active", headers=EXPORT,
                     params={"pod": "pod-x"}).status_code == 401
        assert c.get("/internal/config/candidate", headers=EXPORT,
                     params={"pod": "pod-x"}).status_code == 401
        assert c.post(f"/internal/config/{vid}/report", headers=EXPORT,
                      json={"pod": "pod-x", "ok": True}).status_code == 401


def test_export_reads_leave_no_trace(truncate_db, monkeypatch):
    # Both export routes must leave config_versions, pod_status and audit_events
    # byte-identical: no state change, no audit row (reads leave no actor).
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    a = seed("sha-a")
    with TestClient(app) as c:
        _publish(a, c)

        async def snapshot():
            s = await Store.open(TEST_DB)
            audit = [(r["actor"], r["action"], r["version_id"])
                     for r in await s.list_audit(limit=100)]
            pods = [(p["pod"], p["current_sha"]) for p in await s.list_pods()]
            versions = [(v["id"], v["state"]) for v in await s.list_published()]
            await s.close()
            return audit, pods, versions

        before = asyncio.run(snapshot())
        assert c.get("/internal/config/versions", headers=EXPORT).status_code == 200
        assert c.get(f"/internal/config/versions/{a}/export",
                     headers=EXPORT).status_code == 200
        assert asyncio.run(snapshot()) == before


def test_null_published_at_degrades_to_json_null_not_500(truncate_db, monkeypatch):
    # published_at is plain-nullable and its backfill ran once; a hand-edited or
    # restored row must not take down the listing or the export. One NULL row exercises both
    # guards through the real path: the NDJSON line and the tar's version.json.
    import io
    import json
    import tarfile
    import psycopg
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    a = seed("sha-a")
    with TestClient(app) as c:
        _publish(a, c)
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("UPDATE control_plane.config_versions SET published_at = NULL")
        r = c.get("/internal/config/versions", headers=EXPORT)
        assert r.status_code == 200
        assert json.loads(r.text.splitlines()[0])["published_at"] is None
        r = c.get(f"/internal/config/versions/{a}/export", headers=EXPORT)
        assert r.status_code == 200
        tar = tarfile.open(fileobj=io.BytesIO(r.content))
        assert json.loads(tar.extractfile("version.json").read())["published_at"] is None


def test_pod_names_are_bounded_to_the_k8s_shape(truncate_db):
    # pod becomes a text PK (pod_status), canary_pod, and the audit actor -- bound it
    # at the door. Two probes: one pattern violation, one length violation (the only two
    # constraints). The bearer dependency resolves before parameter validation, so a
    # bad name without a token is 401, never a pre-auth 422 oracle -- asserted, not assumed.
    with TestClient(app) as c:
        assert c.get("/internal/config/candidate", params={"pod": "Pod-A"}).status_code == 401
        for bad in ("Pod-A", "a" * 254):
            assert c.get("/internal/config/active", headers=AUTH,
                         params={"pod": bad}).status_code == 422, bad
            assert c.get("/internal/config/candidate", headers=AUTH,
                         params={"pod": bad}).status_code == 422, bad
            assert c.post("/internal/config/1/report", headers=AUTH,
                          json={"pod": bad, "ok": True}).status_code == 422, bad
        assert c.get("/internal/config/candidate", headers=AUTH,
                     params={"pod": "gateway-0000000000-aaaaa"}).status_code == 204


def test_canary_claim_audits_once_not_per_poll(truncate_db):
    # The claim writes canary_pod on config_versions -- a mutation, so it needs an audit
    # trail (pod_status is telemetry and has none): a stolen claim stalls
    # every publish invisibly. One row per fresh claim (first claim or steal), naming
    # the previous holder; owner re-polls are seconds apart and stay silent.
    import psycopg
    vid = seed()
    with TestClient(app) as c:
        assert c.get("/internal/config/candidate", headers=AUTH,
                     params={"pod": "pod-a"}).status_code == 200
        assert c.get("/internal/config/candidate", headers=AUTH,
                     params={"pod": "pod-a"}).status_code == 200   # re-poll: no new row
        with psycopg.connect(TEST_DB, autocommit=True) as conn:   # age the claim past
            conn.execute("UPDATE control_plane.config_versions "  # STALE_CLAIM (5 min)
                         "SET state_at = now() - interval '6 minutes' "
                         "WHERE state = 'candidate'")
        assert c.get("/internal/config/candidate", headers=AUTH,
                     params={"pod": "pod-b"}).status_code == 200   # steal: audited

    async def claims():
        s = await Store.open(TEST_DB)
        rows = [(r["actor"], r["action"], r["version_id"], r["detail"]["previous_pod"])
                for r in await s.list_audit(limit=100) if r["action"] == "canary_claim"]
        await s.close()
        return rows

    assert asyncio.run(claims()) == [
        ("supervisor:pod-b", "canary_claim", vid, "pod-a"),   # newest-first: the steal
        ("supervisor:pod-a", "canary_claim", vid, None),      # the first claim
    ]


def seed_fleet() -> int:
    """A version WITH a fleet section, promoted to active the way the store does it."""
    from tests.test_fleet import doc_with_fleet

    async def go():
        s = await Store.open(TEST_DB)
        v = await s.create_version(doc_with_fleet(), "listen: {}\n", "abc", "oidc:t", "fleet")
        await s.submit_candidate(v["id"])
        await s.claim_candidate("p")
        await s.report_candidate(v["id"], "p", True, None)
        await s.close()
        return v["id"]

    return asyncio.run(go())


def test_active_fleet_is_export_token_only_and_404s_without_a_section(truncate_db, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "control_plane_export_token", "test-export-token")
    with TestClient(app) as c:
        r = c.get("/internal/config/active/fleet", headers=EXPORT)
        assert r.status_code == 404 and r.json() == {"detail": "no active version"}
        vid = seed()                                   # submitted, no fleet section
        _publish(vid, c)
        r = c.get("/internal/config/active/fleet", headers=EXPORT)
        assert r.status_code == 404 and r.json() == {"detail": "no fleet section"}
        vid = seed_fleet()
        r = c.get("/internal/config/active/fleet", headers=EXPORT)
        assert r.status_code == 200 and r.json()["id"] == vid and r.json()["sha256"] == "abc"
        assert set(r.json()["fleet"]) == {"policy", "mcp", "inference"}
        assert c.get("/internal/config/active/fleet", headers=AUTH).status_code == 401
        assert c.get("/internal/config/active/fleet").status_code == 401
        assert c.get("/internal/config/active", headers=AUTH).status_code == 200  # untouched
    from tests.test_routes import _store_run
    assert all(a["action"] != "fleet_read" for a in _store_run(lambda s: s.list_audit()))
