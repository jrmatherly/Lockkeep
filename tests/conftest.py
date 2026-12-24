"""Test bootstrap. Settings need the required variables below before app.main
imports; DB-backed tests run only when CONTROL_PLANE_TEST_DATABASE_URL is set
(dev/docker-compose.yml provides the cp_test database on :5434)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time

import pytest
from itsdangerous import TimestampSigner

os.environ.setdefault("SESSION_SECRET_KEY", "test-session-secret")
os.environ.setdefault("GATEWAY_BASE_URL", "https://gateway.example.com")

TEST_DB = os.environ.get("CONTROL_PLANE_TEST_DATABASE_URL", "")
if TEST_DB:
    # The pair validator in Settings requires both or neither.
    os.environ["CONTROL_PLANE_DATABASE_URL"] = TEST_DB
    os.environ["CONTROL_PLANE_TOKEN"] = "test-supervisor-token"

requires_db = pytest.mark.skipif(
    not TEST_DB, reason="set CONTROL_PLANE_TEST_DATABASE_URL to run DB-backed tests"
)

ADMIN_GROUP = "11111111-2222-3333-4444-555555555555"
# The admin groups in the two gateway fixtures. A publish needs one of the version's own groups.
FIXTURE_GROUPS = ["authors", "00000000-0000-4000-8000-000000000004"]


def gateway_token(claims: dict) -> str:
    """A token as the gateway issues it. Nothing here checks its signature."""
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"e30.{payload}.test-bearer"


def session_cookie(claims: dict) -> str:
    """Build a `session` cookie exactly as starlette's SessionMiddleware signs it,
    so route tests can act as a signed-in admin without a gateway."""
    session = {
        "gateway_token": gateway_token(claims),
        "gateway_token_expires_at": time.time() + 3600,
    }
    data = base64.b64encode(json.dumps(session).encode("utf-8"))
    return TimestampSigner(os.environ["SESSION_SECRET_KEY"]).sign(data).decode("utf-8")


def admin_claims() -> dict:
    return {"sub": "admin-sub-1", "email": "admin@example.test",
            "groups": [ADMIN_GROUP, *FIXTURE_GROUPS]}


@pytest.fixture(autouse=True)
def _test_admin_is_admin(monkeypatch):
    """Every start of the app and every accepted version sets the groups again, from documents
    that don't name the test admin's group. test_admin_gate.py uses the real function."""
    monkeypatch.setattr("app.auth.admin_groups_of", lambda document: [ADMIN_GROUP])


# One fixed key, any value. Session-level advisory locks release when the connection
# drops, so a killed or crashed run cannot wedge the next one -- no stale-lockfile mode.
CP_TEST_LOCK = 0x63705F74657374


def finish_setup(conn) -> None:
    """Otherwise every page of a new database leads to the setup. The migrations come first,
    because a new database has no tables yet."""
    from app.control_plane.store import Store

    async def migrate():
        await (await Store.open(TEST_DB)).close()

    asyncio.run(migrate())
    conn.execute("UPDATE control_plane.setup SET answers = '{}', completed_at = now(), "
                 "completed_by = NULL, reopened_with = NULL, proven_sign_in = NULL")


@pytest.fixture(scope="session", autouse=True)
def _exclusive_test_db():
    """The DB suite is SINGLE-RUNNER against cp_test. Refuse to start a second one.

    Every DB test shares one `control_plane` schema: `truncate_db` below TRUNCATEs it
    with RESTART IDENTITY (so tests assert absolute version ids), two tests DROP THE
    SCHEMA outright, and the one-active/one-candidate indexes are database-wide
    singletons. A concurrent runner therefore corrupts both runs, with failures such as
    `UndefinedTable` that look like a broken schema. The guard turns
    that into one legible line.
    """
    if not TEST_DB:
        yield
        return
    import psycopg

    conn = psycopg.connect(TEST_DB, autocommit=True)
    held = conn.execute("SELECT pg_try_advisory_lock(%s)", (CP_TEST_LOCK,)).fetchone()[0]
    if not held:
        conn.close()
        pytest.exit("another pytest run holds cp_test -- this suite is SINGLE-RUNNER "
                    "against one database; wait for it, or point "
                    "CONTROL_PLANE_TEST_DATABASE_URL at your own", 1)
    try:
        finish_setup(conn)
        yield
    finally:
        conn.close()


@pytest.fixture
def truncate_db():
    """Empty the control-plane tables before a DB test, and leave a finished setup.

    RESTART IDENTITY is load-bearing: tests assert ABSOLUTE version ids (`Version 1`,
    `[(2, "superseded"), (1, "active")]`), which is why a concurrent runner shows up as
    a confusing version mismatch rather than an obvious database error. See
    `_exclusive_test_db` above -- the suite is single-runner by construction.
    """
    if not TEST_DB:
        pytest.skip("no test database")
    import psycopg

    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        finish_setup(conn)
        conn.execute("TRUNCATE control_plane.config_versions, control_plane.audit_events, "
                     "control_plane.pod_status RESTART IDENTITY")
    yield
