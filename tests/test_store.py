import asyncio

import psycopg
import pytest

from app.control_plane.store import Store, StoreError
from tests.conftest import TEST_DB, requires_db

pytestmark = requires_db


def run(coro):
    return asyncio.run(coro)


async def _open() -> Store:
    return await Store.open(TEST_DB)


async def _new(store: Store, sha: str = "sha-1", note: str = "") -> int:
    v = await store.create_version(
        document={"gateway": {"listen": {"public_url": "https://x"}}},
        rendered="listen:\n  public_url: https://x\n",
        rendered_sha=sha,
        created_by="oidc:admin-sub-1",
        note=note,
    )
    return v["id"]


def test_migrations_are_idempotent(truncate_db):
    async def go():
        s1 = await _open()
        await s1.close()
        s2 = await _open()
        await s2.close()

    run(go())
    with psycopg.connect(TEST_DB) as conn:
        names = [r[0] for r in conn.execute(
            "SELECT name FROM control_plane.schema_migrations ORDER BY name")]
    assert names == ["001_init.sql", "002_document_json.sql", "003_published_at_pod_status.sql",
                     "004_setup.sql", "005_pod_may_differ.sql"]


def test_a_dead_connection_fails_soon(truncate_db):
    """Without these, a query on a connection that a firewall forgot waits for 15 minutes."""
    async def go():
        s = await _open()
        async with s._pool.connection() as conn:
            options = conn.info.get_parameters()
        await s.close()
        return options

    options = run(go())
    assert options["tcp_user_timeout"] == "10000"            # ms
    assert int(options["keepalives_idle"]) <= 60             # before a firewall forgets it


def test_the_database_finds_every_key_file_that_a_version_may_need(truncate_db):
    from app.control_plane.secret_files import files_used
    from tests.test_secret_files import KEY_PATHS, OWN_PATHS, UNUSUAL_PATHS
    documents = [{"a": "${file:/secrets/key.00000001}", "b": ["/secrets/sa_2.0123abcd"]},
                 {"a": "${KEY}", "b": OWN_PATHS, "c": [f"${{file:{p}}}" for p in OWN_PATHS]}]
    documents += [{"a": text} for p in KEY_PATHS + UNUSUAL_PATHS
                  for text in (p, f"${{file:{p}}}")]

    async def go():
        s = await _open()
        for document in documents:
            await s.create_version(document, "", "sha", "x", "")
        rows = await s.key_file_uses()
        await s.close()
        return rows

    rows = run(go())
    assert [(r["id"], r["state"], r["published_at"]) for r in reversed(rows)] == [
        (i + 1, "draft", None) for i in range(len(documents))]
    found = [set(r["files"]) for r in reversed(rows)]
    assert all(files >= files_used(d) for files, d in zip(found, documents, strict=True))
    assert found[0] == {"key.00000001", "sa_2.0123abcd"}
    assert found[2:] == [{"key.00000001"}] * 18


def test_create_is_draft_and_listed(truncate_db):
    async def go():
        s = await _open()
        vid = await _new(s, note="first")
        v = await s.get_version(vid)
        assert v["state"] == "draft" and v["note"] == "first"
        assert v["created_by"] == "oidc:admin-sub-1"
        assert v["document"] == {"gateway": {"listen": {"public_url": "https://x"}}}
        assert [x["id"] for x in await s.list_versions()] == [vid]
        assert await s.get_active() is None
        await s.close()

    run(go())


def test_publish_lifecycle(truncate_db):
    async def go():
        s = await _open()
        v1 = await _new(s, "sha-1")
        await s.submit_candidate(v1)
        assert await s.claim_candidate("pod-a") is not None
        # Only the claiming pod sees the candidate afterwards.
        assert await s.claim_candidate("pod-b") is None
        assert (await s.claim_candidate("pod-a"))["id"] == v1
        active = await s.report_candidate(v1, "pod-a", ok=True, failure=None)
        assert active["state"] == "active"
        assert (await s.get_active())["id"] == v1

        v2 = await _new(s, "sha-2")
        await s.submit_candidate(v2)
        await s.claim_candidate("pod-a")
        failed = await s.report_candidate(v2, "pod-a", ok=False, failure="boot failed")
        assert failed["state"] == "failed" and failed["failure"] == "boot failed"
        assert (await s.get_active())["id"] == v1  # untouched

        v3 = await _new(s, "sha-3")
        await s.submit_candidate(v3)
        await s.claim_candidate("pod-b")
        await s.report_candidate(v3, "pod-b", ok=True, failure=None)
        assert (await s.get_active())["id"] == v3
        assert (await s.get_version(v1))["state"] == "superseded"
        await s.close()

    run(go())


def test_only_one_candidate_at_a_time(truncate_db):
    async def go():
        s = await _open()
        v1 = await _new(s, "sha-1")
        v2 = await _new(s, "sha-2")
        await s.submit_candidate(v1)
        with pytest.raises(StoreError, match="already the candidate"):
            await s.submit_candidate(v2)
        await s.close()

    run(go())


def test_report_requires_the_claiming_pod(truncate_db):
    async def go():
        s = await _open()
        v1 = await _new(s)
        await s.submit_candidate(v1)
        await s.claim_candidate("pod-a")
        with pytest.raises(StoreError, match="not the canary"):
            await s.report_candidate(v1, "pod-b", ok=True, failure=None)
        await s.close()

    run(go())


def test_stale_claim_is_reclaimable(truncate_db):
    """A canary pod that dies mid-canary must not block publishing forever."""
    async def go():
        s = await _open()
        v1 = await _new(s)
        await s.submit_candidate(v1)
        await s.claim_candidate("pod-dead")
        assert await s.claim_candidate("pod-b") is None
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute(
                "UPDATE control_plane.config_versions "
                "SET state_at = now() - interval '6 minutes' WHERE id = %s", (v1,)
            )
        claimed = await s.claim_candidate("pod-b")
        assert claimed is not None and claimed["canary_pod"] == "pod-b"
        # The old pod's late report is refused.
        with pytest.raises(StoreError, match="not the canary"):
            await s.report_candidate(v1, "pod-dead", ok=True, failure=None)
        await s.close()

    run(go())


def test_cancel_candidate_returns_to_draft(truncate_db):
    async def go():
        s = await _open()
        v1 = await _new(s)
        await s.submit_candidate(v1)
        await s.claim_candidate("pod-a")
        v = await s.cancel_candidate(v1)
        assert v["state"] == "draft" and v["canary_pod"] is None
        with pytest.raises(StoreError, match="is not the candidate"):
            await s.cancel_candidate(v1)
        await s.close()

    run(go())


def test_active_cannot_be_resubmitted(truncate_db):
    async def go():
        s = await _open()
        v1 = await _new(s)
        await s.submit_candidate(v1)
        await s.claim_candidate("pod-a")
        await s.report_candidate(v1, "pod-a", ok=True, failure=None)
        with pytest.raises(StoreError, match="cannot be published"):
            await s.submit_candidate(v1)
        await s.close()

    run(go())


def test_audit_round_trip(truncate_db):
    async def go():
        s = await _open()
        await s.audit("oidc:admin-sub-1", "import", 7, {"note": "n"})
        rows = await s.list_audit()
        assert rows[0]["actor"] == "oidc:admin-sub-1"
        assert rows[0]["action"] == "import"
        assert rows[0]["version_id"] == 7
        assert rows[0]["detail"] == {"note": "n"}
        await s.close()

    run(go())


def test_report_after_cancel_is_refused_and_no_candidate_claims_none(truncate_db):
    async def go():
        s = await _open()
        assert await s.claim_candidate("pod-a") is None
        v1 = await _new(s)
        await s.submit_candidate(v1)
        await s.claim_candidate("pod-a")
        await s.cancel_candidate(v1)
        with pytest.raises(StoreError, match="is not the candidate"):
            await s.report_candidate(v1, "pod-a", ok=True, failure=None)
        await s.close()

    run(go())


def test_document_key_order_survives_round_trip(truncate_db):
    """Migration 002: `document` is json, not jsonb -- key order is content."""
    async def go():
        s = await _open()
        doc = {"gateway": {"zeta": 1, "alpha": {"y": 1, "b": 2}, "listen": 3}}
        v = await s.create_version(doc, "x", "sha", "oidc:t", "")
        got = await s.get_version(v["id"])
        await s.close()
        return got["document"]

    got = run(go())
    assert list(got["gateway"]) == ["zeta", "alpha", "listen"]
    assert list(got["gateway"]["alpha"]) == ["y", "b"]


def test_migrate_as_owner_role_without_database_create(truncate_db):
    """A database admin may pre-create `control_plane` owned by our role and grant NO CREATE on
    the database. `CREATE SCHEMA IF NOT EXISTS` fails there (ACL check precedes the
    existence check); the guarded form must migrate cleanly as that role."""
    from urllib.parse import urlsplit, urlunsplit

    role, pw = "cp_probe_role", "probe"
    parts = urlsplit(TEST_DB)
    host = parts.hostname + (f":{parts.port}" if parts.port else "")
    role_url = urlunsplit(parts._replace(netloc=f"{role}:{pw}@{host}"))
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        if not conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user"
                            ).fetchone()[0]:
            pytest.skip("needs a superuser test role (CREATE ROLE / REASSIGN OWNED)")
        if conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
            conn.execute(f"REASSIGN OWNED BY {role} TO CURRENT_USER")   # a previous aborted run
            conn.execute(f"DROP OWNED BY {role}")
            conn.execute(f"DROP ROLE {role}")
        conn.execute(f"CREATE ROLE {role} LOGIN PASSWORD '{pw}'")   # DDL: no bind params
        conn.execute("DROP SCHEMA IF EXISTS control_plane CASCADE")
        conn.execute(f"CREATE SCHEMA control_plane AUTHORIZATION {role}")
        can_create = conn.execute(
            "SELECT has_database_privilege(%s, current_database(), 'CREATE')", (role,)
        ).fetchone()[0]
    try:
        assert can_create is False, "test premise: the role must lack CREATE on the database"

        async def go():
            s = await Store.open(role_url)
            await s.close()
        run(go())
        with psycopg.connect(TEST_DB) as conn:
            names = [r[0] for r in conn.execute(
                "SELECT name FROM control_plane.schema_migrations ORDER BY name")]
        assert names == ["001_init.sql", "002_document_json.sql",
                         "003_published_at_pod_status.sql", "004_setup.sql",
                         "005_pod_may_differ.sql"]
    finally:
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute(f"REASSIGN OWNED BY {role} TO CURRENT_USER")
            conn.execute(f"DROP OWNED BY {role}")
            conn.execute(f"DROP ROLE {role}")


def test_migrate_creates_the_schema_when_absent(truncate_db):
    """The compose stack (superuser) and any fresh database still auto-create."""
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS control_plane CASCADE")

    async def go():
        s = await _open()
        await s.close()
    run(go())
    with psycopg.connect(TEST_DB) as conn:
        names = [r[0] for r in conn.execute(
            "SELECT name FROM control_plane.schema_migrations ORDER BY name")]
    assert names == ["001_init.sql", "002_document_json.sql", "003_published_at_pod_status.sql",
                     "004_setup.sql", "005_pod_may_differ.sql"]


def test_list_published_is_publish_ordered_not_id_ordered(truncate_db):
    async def go():
        s = await _open()
        a = await _new(s, "sha-a")                      # id 1, published SECOND
        b = await _new(s, "sha-b")                      # id 2, published FIRST
        await s.submit_candidate(b)
        await s.claim_candidate("p")
        await s.report_candidate(b, "p", True, None)
        await s.submit_candidate(a)
        await s.claim_candidate("p")
        await s.report_candidate(a, "p", True, None)
        await _new(s, "sha-c")                          # id 3 stays a draft
        rows = await s.list_published()
        active = await s.get_active()
        await s.close()
        return [(r["id"], r["state"]) for r in rows], rows, active

    order, rows, active = run(go())
    assert order == [(2, "superseded"), (1, "active")]
    # published_at is set once at promotion: the superseded row keeps its own, earlier value.
    assert rows[0]["published_at"] < rows[1]["published_at"] == active["published_at"]
    assert rows[0]["published_at"] < rows[0]["state_at"]     # state_at moved on supersession
    assert "rendered" not in rows[0] and "document" not in rows[0]   # projection holds


def test_record_pod_upserts_and_lists(truncate_db):
    async def go():
        s = await _open()
        await s.record_pod("pod-a", "sha-1", 1)
        await s.record_pod("pod-b", None, None)
        await s.record_pod("pod-a", "sha-2", 2)          # upsert, not a second row
        rows = await s.list_pods()
        await s.close()
        return [(r["pod"], r["current_sha"], r["current_id"]) for r in rows]

    assert run(go()) == [("pod-a", "sha-2", 2), ("pod-b", None, None)]


def test_superseded_is_not_directly_publishable(truncate_db):
    """Its export tag exists already; rollback (a new id) is the way back."""
    async def go():
        s = await _open()
        a = await _new(s, "sha-a")
        b = await _new(s, "sha-b")
        for vid in (a, b):
            await s.submit_candidate(vid)
            await s.claim_candidate("p")
            await s.report_candidate(vid, "p", True, None)
        try:
            await s.submit_candidate(a)
        except StoreError as e:
            assert "cannot be published from its state" in str(e)
        else:
            raise AssertionError("superseded was re-published")
        finally:
            await s.close()

    run(go())


def test_a_claim_says_what_the_replica_may_run_from_then_on(truncate_db):
    async def go():
        s = await _open()

        async def rows():
            return [(r["pod"], r["current_sha"], r["current_id"]) for r in await s.list_pods()]
        vid = await _new(s, "sha-new")
        await s.submit_candidate(vid)
        await s.claim_candidate("pod-a")
        first = await rows()
        await s.record_pod("pod-a", "sha-old", None)
        assert await s.claim_candidate("pod-b") is None      # it gets nothing, so it runs nothing
        await s.claim_candidate("pod-a")                     # offered again
        again = await rows()
        await s.close()
        return first, again, [("pod-a", "sha-new", vid)]

    first, again, expected = run(go())
    assert first == again == expected


def test_pod_status_windows(truncate_db):
    """Three facts in one table: a read never prunes and flags rows past STALE_POD on
    the DB's clock; a canarying pod (dark up to ~8 min at the supervisor's ceiling) is
    neither flagged nor pruned; a write prunes only past PRUNE_POD, so a replica that
    is serving but cannot reach the console stays visible as stale for a day."""
    async def go():
        s = await _open()
        for pod, age in (("canarying", "8 minutes"), ("silent", "30 minutes"),
                         ("lingering", "23 hours"), ("gone", "25 hours")):
            await s.record_pod(pod, "sha-1", 1)
            async with s._pool.connection() as conn:
                await conn.execute(   # `interval %s` is literal-only syntax; cast instead
                    "UPDATE control_plane.pod_status SET seen_at = now() - %s::interval "
                    "WHERE pod = %s", (age, pod))
        after_read = [(r["pod"], r["stale"]) for r in await s.list_pods()]
        await s.record_pod("other", "sha-1", 1)
        after_write = [r["pod"] for r in await s.list_pods()]
        await s.record_pod("silent", "sha-1", 1)   # a silent pod that polls again recovers
        recovered = [r["stale"] for r in await s.list_pods() if r["pod"] == "silent"]
        await s.close()
        return after_read, after_write, recovered

    after_read, after_write, recovered = run(go())
    assert after_read == [("canarying", False), ("gone", True),
                          ("lingering", True), ("silent", True)]
    assert after_write == ["canarying", "lingering", "other", "silent"]
    assert recovered == [False]


def test_migration_003_backfills_published_at_from_the_canary_report(truncate_db):
    """The one-time upgrade of existing rows: a superseded row gets its own canary_ok time,
    which is earlier than its rewritten state_at, so publish order survives."""
    async def publish_two():
        s = await _open()
        a = await _new(s, "sha-a")
        b = await _new(s, "sha-b")
        for vid in (b, a):                               # id 2 first, then id 1
            await s.submit_candidate(vid)
            await s.claim_candidate("p")
            await s.report_candidate(vid, "p", True, None)
            await s.audit("supervisor:p", "canary_ok", vid, {})
        await s.close()

    run(publish_two())
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.config_versions SET published_at = NULL")
        conn.execute("DELETE FROM control_plane.schema_migrations "
                     "WHERE name = '003_published_at_pod_status.sql'")

    async def reopen():
        s = await _open()                                # re-applies 003 -> backfill
        rows = await s.list_published()
        await s.close()
        return rows

    rows = run(reopen())
    assert [(r["id"], r["state"]) for r in rows] == [(2, "superseded"), (1, "active")]
    assert all(r["published_at"] is not None for r in rows)
    assert rows[0]["published_at"] < rows[0]["state_at"]


@pytest.mark.parametrize("result", ["active", "failed", None])
def test_migration_004_finishes_setup_only_on_a_database_with_an_active_version(
        truncate_db, result):
    async def upgrade():
        s = await _open()
        vid = await _new(s)
        if result:
            await s.submit_candidate(vid)
            await s.claim_candidate("p")
            await s.report_candidate(vid, "p", result == "active", None)
        await s.close()
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("DROP TABLE control_plane.setup")
            conn.execute("DELETE FROM control_plane.schema_migrations "
                         "WHERE name = '004_setup.sql'")
        s = await _open()
        setup = await s.get_setup()
        await s.close()
        return setup

    setup = run(upgrade())
    assert (setup["completed_at"] is not None) == (result == "active")
    assert setup["answers"] == {} and setup["completed_by"] is None


def test_setup_keeps_answers_until_it_is_complete(truncate_db):
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.setup SET completed_at = NULL")

    async def go():
        s = await _open()
        await s.save_setup_answers({"people": {"admin_groups": ["authors"]}})
        await s.save_setup_answers({"people": {"admin_groups": ["second"]}})
        saved = await s.get_setup()
        await s.complete_setup("oidc:admin-sub-1", "digest-1", reopened_with="2026-01-01")
        first = await s.get_setup()
        await s.complete_setup("oidc:admin-sub-2", "digest-2")
        second = await s.get_setup()
        audit = await s.list_audit()
        await s.close()
        return saved, first, second, audit

    saved, first, second, audit = run(go())
    assert saved["answers"] == {"people": {"admin_groups": ["second"]}}
    assert saved["completed_at"] is None
    assert first["answers"] == {} and first["completed_at"] is not None
    assert (first["completed_by"], first["proven_sign_in"], first["reopened_with"]) == (
        "oidc:admin-sub-1", "digest-1", "2026-01-01")
    # The last value that was used stays, or an old one would open setup again.
    assert (second["proven_sign_in"], second["reopened_with"]) == ("digest-2", "2026-01-01")
    assert [(e["actor"], e["action"]) for e in audit] == [
        ("oidc:admin-sub-2", "setup_complete"), ("oidc:admin-sub-1", "setup_complete")]


def test_owner_repoll_refreshes_the_claim_so_it_is_not_stealable(truncate_db):
    """The heartbeat: an owner re-poll moves state_at, so a long canary is never stolen
    mid-run. A re-poll that stopped writing would leave every other test green."""
    async def go():
        s = await _open()
        v1 = await _new(s)
        await s.submit_candidate(v1)
        await s.claim_candidate("pod-a")
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute(
                "UPDATE control_plane.config_versions "
                "SET state_at = now() - interval '6 minutes' WHERE id = %s", (v1,)
            )
        repoll = await s.claim_candidate("pod-a")             # owner: refreshes, not fresh
        assert repoll is not None and repoll["previous_pod"] == "pod-a"
        assert await s.claim_candidate("pod-b") is None       # the heartbeat held
        await s.close()

    run(go())


def test_after_the_update_each_replica_must_say_again_what_it_runs(truncate_db):
    """What an older console handed out isn't known."""
    async def settled(s):
        return ((await s.settled_version()) or {}).get("id")

    async def go():
        s = await _open()
        vid = await _new(s, "sha-1")
        await s.submit_candidate(vid)
        await s.claim_candidate("p")
        during = await settled(s)
        await s.report_candidate(vid, "p", True, None)
        before = await settled(s)
        await s.close()
        with psycopg.connect(TEST_DB, autocommit=True) as conn:
            conn.execute("ALTER TABLE control_plane.pod_status DROP COLUMN may_differ")
            conn.execute("DELETE FROM control_plane.schema_migrations "
                         "WHERE name = '005_pod_may_differ.sql'")
        s = await _open()
        after = await settled(s)
        await s.record_pod("p", "sha-1", vid, may_differ=False)
        said = await settled(s)
        await s.close()
        return during, before, after, said, vid
    during, before, after, said, vid = run(go())
    assert (during, before, after, said) == (None, vid, None, vid)
