"""Control-plane persistence: one JSON document per config version with a
draft -> candidate -> active lifecycle, plus the audit trail
(mutations only, actor oidc:<sub>). Rows are returned as dicts
(psycopg dict_row) -- Jinja and callers read keys; no mirror dataclass.

Migrations: psycopg 3 sends a PARAMETERLESS query with the simple protocol, so
a migration file with several statements executes as one call.
A parameterised multi-statement query fails --
never add %s to a migration execute.

`document` is `json`, not `jsonb`, so key order survives a read-back:
typed edits re-render the document and export its fragments, and a reordered
key is a content change. The `rendered` text is canonical: rollback copies it.
"""

from __future__ import annotations

import logging
import traceback
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Json, Jsonb
from psycopg_pool import AsyncConnectionPool

from app.control_plane.secret_files import MAY_USE

MIGRATIONS_DIR = Path(__file__).parent / "migrations"

# A superseded version is NOT directly re-publishable: its v<id> tag already exists in the
# export repo (the tag set is the export cursor), so a second promotion would set a
# second published_at that nothing exports. Rolling back copies it into a NEW id (routes.py),
# which exports cleanly -- that is the sanctioned path.
STATES_PUBLISHABLE = ["draft", "failed"]
# What the export API means by "published": the set list_published lists AND the export
# route serves. ONE literal for both surfaces -- as two, drift advertises ids whose
# export 409s. Contract: docs/export-api-contract.md (additive-only vocabulary).
STATES_PUBLISHED = ("active", "superseded")
# A canary claim older than this is reclaimable: the pod that held it is gone
# (k8s replaces pods under new names), and nothing else could ever report.
STALE_CLAIM = "5 minutes"
# pod_status windows. A live pod can go quiet between two active polls for
# POLL_SECONDS + apply + POLL_SECONDS (+ a dead-child ready wait at the next tick): the
# apply worst case is a candidate that hangs AND whose restore hangs, 2 x READY_TIMEOUT
# + 2 x STOP_TIMEOUT + 12 s -- ~5 min at the supervisor's 30/60/30 defaults,
# ~8 min when the two add up to their limit of 140 (gateway/supervisor.py main). A claim
# and a good report refresh seen_at too, so back-to-back publishes don't add up. Past
# STALE_POD a row is no longer evidence of what the fleet serves; /config says `stale` and stops
# judging its sha. Pruning is a SEPARATE, longer window: a replica that serves but
# cannot reach the console (401 after a token change, a network policy edit) stays Ready, and its
# stale row on its last sha is the only place that shows it. Prune bounds clutter from
# rolling updates (one orphan row per replica), nothing else.
# If rolls get frequent enough that a day of orphans clutters
# the table, PRUNE_POD is the knob -- never STALE_POD.
STALE_POD = "10 minutes"
PRUNE_POD = "24 hours"
# A replica whose last poll is older doesn't count as asking for a config, and the first setup then
# says that no gateway asks. A replica that tries a version doesn't poll for a minute or two.
QUIET_POD = "2 minutes"

# A firewall can drop an idle connection without telling either side. The keepalives stop it from
# doing so. If it happens anyway, the query fails after 10 s (in ms, on Linux only), and not after
# the kernel's 15 minutes. A timeout around the query can't do this, because psycopg waits for the
# end of a cancelled query.
DEAD_CONNECTION = {"keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 10,
                   "keepalives_count": 3, "tcp_user_timeout": 10_000}


class StoreError(RuntimeError):
    """A lifecycle transition the current state does not allow."""


def error_text(e: Exception) -> str:
    """What a page or the log may say about a database error: its class and SQLSTATE. The server's
    own text can quote the document (DETAIL: Failing row contains ...). A failed connection has no
    SQLSTATE, and its text says why."""
    name, sqlstate = type(e).__name__, getattr(e, "sqlstate", None)
    if sqlstate:
        return f"{name} (SQLSTATE {sqlstate})"
    return f"{name}: {e}" if isinstance(e, psycopg.OperationalError) else name


def log_error(e: Exception, where: str = "") -> None:
    """The error with its stack. Not logger.exception: that adds the server's own text."""
    logging.getLogger("uvicorn.error").error(
        "control plane database error%s: %s\n%s", where, error_text(e),
        "".join(traceback.format_tb(e.__traceback__)))


class Store:
    def __init__(self, pool: AsyncConnectionPool):
        self._pool = pool
        # Filled by model.count_warnings. Here, because version IDs repeat between databases.
        self.warning_counts: dict[tuple[int, str], int] = {}

    @classmethod
    async def open(cls, url: str) -> "Store":
        # timeout bounds how long a request (or startup) waits for a connection
        # when the DB is down -- 30 s default would trip the liveness probe.
        pool = AsyncConnectionPool(
            url, min_size=1, max_size=4, open=False, timeout=10,
            kwargs={"row_factory": dict_row, **DEAD_CONNECTION},
        )
        await pool.open()
        store = cls(pool)
        try:
            await store._migrate()
        except BaseException:
            await pool.close()   # lifespan keeps the process up; do not leak the session
            raise
        return store

    async def close(self) -> None:
        await self._pool.close()

    async def _migrate(self) -> None:
        async with self._pool.connection() as conn:
            # Not `CREATE SCHEMA IF NOT EXISTS`: Postgres checks CREATE-on-database
            # BEFORE the existence short-circuit, so a role that only OWNS a
            # pre-created schema (with no database-level CREATE) gets "permission
            # denied". Test existence first; create only when it is really absent.
            cur = await conn.execute(
                "SELECT 1 FROM pg_namespace WHERE nspname = 'control_plane'"
            )
            # Check-then-create: two consoles booting at once against an absent schema
            # would race; the loser's UniqueViolation/DuplicateSchema surfaces as
            # store_error (the lifespan keeps the pod up and opens the store again).
            # Unreachable with one console replica; IF NOT EXISTS has the same race.
            if await cur.fetchone() is None:
                await conn.execute("CREATE SCHEMA control_plane")
            await conn.execute(
                "CREATE TABLE IF NOT EXISTS control_plane.schema_migrations "
                "(name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
            )
            for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
                cur = await conn.execute(
                    "SELECT 1 FROM control_plane.schema_migrations WHERE name = %s",
                    (path.name,),
                )
                if await cur.fetchone():
                    continue
                try:
                    await conn.execute(path.read_text())
                except psycopg.Error as e:
                    raise RuntimeError(f"migration {path.name} failed: {error_text(e)}") from e
                await conn.execute(
                    "INSERT INTO control_plane.schema_migrations (name) VALUES (%s)",
                    (path.name,),
                )

    # ---- versions ----

    async def create_version(
        self, document: dict, rendered: str, rendered_sha: str, created_by: str, note: str
    ) -> dict:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "INSERT INTO control_plane.config_versions "
                "(created_by, note, state, document, rendered, rendered_sha) "
                "VALUES (%s, %s, 'draft', %s, %s, %s) RETURNING *",
                (created_by, note, Json(document), rendered, rendered_sha),
            )
            return await cur.fetchone()

    async def get_version(self, version_id: int) -> dict | None:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT * FROM control_plane.config_versions WHERE id = %s", (version_id,)
            )
            return await cur.fetchone()

    async def list_versions(self, limit: int | None = 50) -> list[dict]:
        """The newest `limit` versions PLUS the active and candidate rows however old
        (the /config pod check and the Cancel button need them), newest first.
        limit=None = every version (Postgres reads LIMIT NULL as no limit)."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT * FROM control_plane.config_versions WHERE id IN ("
                "SELECT id FROM control_plane.config_versions ORDER BY id DESC LIMIT %s"
                ") OR state IN ('active', 'candidate') ORDER BY id DESC",
                (limit,),
            )
            return await cur.fetchall()

    async def count_versions(self) -> int:
        async with self._pool.connection() as conn:
            cur = await conn.execute("SELECT count(*) AS n FROM control_plane.config_versions")
            return (await cur.fetchone())["n"]

    async def get_active(self) -> dict | None:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT * FROM control_plane.config_versions WHERE state = 'active'"
            )
            return await cur.fetchone()

    async def list_published(self) -> list[dict]:
        """Every version that reached active, in publish order (a NULL published_at --
        a row modified out of band -- sorts LAST, then by id). published_at is set once
        at promotion; state_at is not usable for ordering (rewritten on supersession)
        but is projected for callers that want the supersession time. rendered and
        document are NOT projected: megabytes nothing downstream of the listing reads."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT id, state, rendered_sha, published_at, state_at "
                "FROM control_plane.config_versions "
                "WHERE state = ANY(%s) ORDER BY published_at NULLS LAST, id",
                (list(STATES_PUBLISHED),),
            )
            return await cur.fetchall()

    async def superseded_sign_ins(self) -> list[dict]:
        """The earlier versions with the sections that `sign_in_digest` reads, the last one that
        ran first."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT id, document #> '{gateway,oidc}' AS oidc, "
                "document #> '{gateway,listen}' AS listen "
                "FROM control_plane.config_versions WHERE state = 'superseded' "
                "ORDER BY published_at DESC NULLS LAST, id DESC"
            )
            return await cur.fetchall()

    async def earlier_versions(self, limit: int, also: int | None) -> list[dict]:
        """Version `also`, then the last `limit` versions that ran before the active one, the last
        one first."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "WITH earlier AS (SELECT *, row_number() OVER "
                "(ORDER BY published_at DESC NULLS LAST, id DESC) AS place "
                "FROM control_plane.config_versions WHERE state = 'superseded') "
                "SELECT * FROM earlier WHERE place <= %s OR id = %s "
                "ORDER BY id IS NOT DISTINCT FROM %s DESC, place", (limit, also, also)
            )
            return await cur.fetchall()

    async def key_file_uses(self) -> list[dict]:
        """Every version with the key files that it may need, newest first. This finds more than
        `files_used`: the name at the end of any path counts. The database searches, because all
        documents together can be large."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT id, state, published_at, ARRAY(SELECT DISTINCT found[1] FROM "
                "regexp_matches(document::text, %s, 'g') AS found) AS files "
                "FROM control_plane.config_versions ORDER BY id DESC", (MAY_USE.pattern,)
            )
            return await cur.fetchall()

    # ---- pod status (what each replica runs, and whether it may run something else) ----

    async def record_pod(
        self, pod: str, current_sha: str | None, current_id: int | None, may_differ: bool = False
    ) -> None:
        """What the replica runs. `may_differ` when it gets another config with the answer: it may
        run that one until its next active poll or a good report says what it runs."""
        async with self._pool.connection() as conn:
            await self._record_pod(conn, pod, current_sha, current_id, may_differ)

    @staticmethod
    async def _record_pod(conn, pod: str, current_sha: str | None, current_id: int | None,
                          may_differ: bool) -> None:
        await conn.execute(
            "INSERT INTO control_plane.pod_status "
            "(pod, current_sha, current_id, may_differ, seen_at) "
            "VALUES (%s, %s, %s, %s, now()) ON CONFLICT (pod) DO UPDATE SET "
            "current_sha = EXCLUDED.current_sha, current_id = EXCLUDED.current_id, "
            "may_differ = EXCLUDED.may_differ, seen_at = now()",
            (pod, current_sha, current_id, may_differ),
        )
        # Write path only -- a read never mutates -- so when nothing polls, rows
        # survive and list_pods' `stale` is what keeps the page truthful.
        await conn.execute(
            "DELETE FROM control_plane.pod_status "
            f"WHERE seen_at < now() - interval '{PRUNE_POD}'"
        )

    async def list_pods(self) -> list[dict]:
        async with self._pool.connection() as conn:
            # `stale` on the DB's clock -- the one that wrote seen_at.
            cur = await conn.execute(
                f"SELECT *, seen_at < now() - interval '{STALE_POD}' AS stale "
                "FROM control_plane.pod_status ORDER BY pod"
            )
            return await cur.fetchall()

    async def settled_version(self) -> dict | None:
        """The active version, when at least one replica isn't stale, and each of those runs it and
        can't run another config. See `may_differ` in `record_pod` and `claim_candidate`. A replica
        that tries a candidate counts even when it is stale: it may still run the candidate.
        `last_claim` changes with each try, so a try that ended between two calls shows."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "WITH live AS (SELECT current_sha, may_differ FROM control_plane.pod_status "
                f"WHERE seen_at >= now() - interval '{STALE_POD}') "
                "SELECT *, (SELECT max(id) FROM control_plane.audit_events "
                "WHERE action = 'canary_claim') AS last_claim "
                "FROM control_plane.config_versions active WHERE state = 'active' "
                "AND EXISTS (SELECT 1 FROM live) AND NOT EXISTS (SELECT 1 FROM live "
                "WHERE may_differ OR current_sha IS DISTINCT FROM active.rendered_sha) "
                "AND NOT EXISTS (SELECT 1 FROM control_plane.config_versions "
                "WHERE state = 'candidate' AND canary_pod IS NOT NULL)"
            )
            return await cur.fetchone()

    async def gateway_polls(self) -> bool:
        """Whether any replica has asked for its config lately. One that tries a version doesn't,
        so its claim counts until another replica may take it over."""
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT EXISTS (SELECT 1 FROM control_plane.pod_status "
                f"WHERE seen_at > now() - interval '{QUIET_POD}') "
                "OR EXISTS (SELECT 1 FROM control_plane.config_versions "
                "WHERE state = 'candidate' AND canary_pod IS NOT NULL "
                f"AND state_at >= now() - interval '{STALE_CLAIM}') AS polls"
            )
            return (await cur.fetchone())["polls"]

    async def submit_candidate(self, version_id: int) -> dict:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT id FROM control_plane.config_versions WHERE state = 'candidate'"
            )
            existing = await cur.fetchone()
            if existing:
                raise StoreError(
                    f"version {existing['id']} is already the candidate; "
                    "wait until its try ends, or stop the try"
                )
            try:
                cur = await conn.execute(
                    "UPDATE control_plane.config_versions SET state = 'candidate', "
                    "state_at = now(), canary_pod = NULL, failure = NULL "
                    "WHERE id = %s AND state = ANY(%s) RETURNING *",
                    (version_id, STATES_PUBLISHABLE),
                )
            except psycopg.errors.UniqueViolation:
                raise StoreError("another version became the candidate first") from None
            row = await cur.fetchone()
            if not row:
                raise StoreError(f"version {version_id} cannot be published from its state")
            return row

    async def claim_candidate(self, pod: str) -> dict | None:
        """The first pod to ask owns the canary; every other pod sees nothing
        until the report lands -- unless the claim is stale (the canary pod
        died), in which case the next pod takes it over. Re-polls by the owner
        refresh state_at, so a live canary is never stolen mid-run. A FRESH claim
        (first claim, or a steal) writes a supervisor:<pod> canary_claim audit row
        naming the previous holder, in the SAME transaction as the claim -- the
        trail cannot lag the mutation; an owner re-poll (seconds apart, or its own
        stale claim after a restart) writes nothing. The self-join reads the
        pre-update canary_pod in the one statement. Two CONCURRENT polls from the
        SAME pod can both read a NULL snapshot and both audit -- supervisors poll
        sequentially, so that needs an anomalous sender; a duplicate row, never a
        lost claim.

        The pod's `pod_status` row names the candidate in the same transaction, each time the pod
        gets it. From then on the pod may run it or not, until its good report or its next active
        poll: a cancel, a failure or a steal doesn't tell when the pod goes back."""
        async with self._pool.connection() as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "UPDATE control_plane.config_versions v "
                    "SET canary_pod = %s, state_at = now() "
                    "FROM control_plane.config_versions old "
                    "WHERE old.id = v.id AND v.state = 'candidate' "
                    "AND (v.canary_pod IS NULL OR v.canary_pod = %s "
                    f"OR v.state_at < now() - interval '{STALE_CLAIM}') "
                    "RETURNING v.*, old.canary_pod AS previous_pod",
                    (pod, pod),
                )
                row = await cur.fetchone()
                if row is not None and row["previous_pod"] != pod:
                    await conn.execute(
                        "INSERT INTO control_plane.audit_events "
                        "(actor, action, version_id, detail) VALUES (%s, %s, %s, %s)",
                        (f"supervisor:{pod}", "canary_claim", row["id"],
                         Jsonb({"previous_pod": row["previous_pod"]})),
                    )
                if row is not None:
                    await self._record_pod(conn, pod, row["rendered_sha"], row["id"],
                                           may_differ=True)
                return row

    async def report_candidate(
        self, version_id: int, pod: str, ok: bool, failure: str | None
    ) -> dict:
        async with self._pool.connection() as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    "SELECT * FROM control_plane.config_versions "
                    "WHERE id = %s AND state = 'candidate' FOR UPDATE",
                    (version_id,),
                )
                row = await cur.fetchone()
                if not row:
                    raise StoreError(f"version {version_id} is not the candidate")
                if row["canary_pod"] != pod:
                    raise StoreError(f"{pod} is not the canary for version {version_id}")
                if ok:
                    # Supersede first: the partial unique index allows one active.
                    await conn.execute(
                        "UPDATE control_plane.config_versions SET state = 'superseded', "
                        "state_at = now() WHERE state = 'active'"
                    )
                    cur = await conn.execute(
                        "UPDATE control_plane.config_versions SET state = 'active', "
                        "state_at = now(), published_at = now() WHERE id = %s RETURNING *",
                        (version_id,),
                    )
                    await self._record_pod(conn, pod, row["rendered_sha"], version_id,
                                           may_differ=False)
                else:
                    cur = await conn.execute(
                        "UPDATE control_plane.config_versions SET state = 'failed', "
                        "failure = %s, state_at = now() WHERE id = %s RETURNING *",
                        (failure or "unknown failure", version_id),
                    )
                return await cur.fetchone()

    async def cancel_candidate(self, version_id: int) -> dict:
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "UPDATE control_plane.config_versions SET state = 'draft', "
                "canary_pod = NULL, state_at = now() "
                "WHERE id = %s AND state = 'candidate' RETURNING *",
                (version_id,),
            )
            row = await cur.fetchone()
            if not row:
                raise StoreError(f"version {version_id} is not the candidate")
            return row

    # ---- setup (one row, from migration 004) ----

    async def get_setup(self) -> dict:
        async with self._pool.connection() as conn:
            cur = await conn.execute("SELECT * FROM control_plane.setup")
            return await cur.fetchone()

    async def save_setup_answers(self, answers: dict) -> None:
        async with self._pool.connection() as conn:
            await conn.execute("UPDATE control_plane.setup SET answers = %s", (Jsonb(answers),))

    async def set_proven_sign_in(self, digest: str) -> None:
        async with self._pool.connection() as conn:
            await conn.execute("UPDATE control_plane.setup SET proven_sign_in = %s", (digest,))

    async def complete_setup(
        self, actor: str, proven_sign_in: str, reopened_with: str | None = None
    ) -> None:
        """Finish the setup and drop its answers. Without `reopened_with`, the last one stays."""
        async with self._pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    "UPDATE control_plane.setup SET answers = '{}', completed_at = now(), "
                    "completed_by = %s, proven_sign_in = %s, "
                    "reopened_with = COALESCE(%s, reopened_with)",
                    (actor, proven_sign_in, reopened_with),
                )
                await conn.execute(
                    "INSERT INTO control_plane.audit_events (actor, action) "
                    "VALUES (%s, 'setup_complete')",
                    (actor,),
                )

    # ---- audit ----

    async def audit(self, actor: str, action: str, version_id: int | None, detail: dict) -> None:
        async with self._pool.connection() as conn:
            await conn.execute(
                "INSERT INTO control_plane.audit_events (actor, action, version_id, detail) "
                "VALUES (%s, %s, %s, %s)",
                (actor, action, version_id, Jsonb(detail)),
            )

    async def list_audit(self, limit: int | None = 20) -> list[dict]:
        # limit=None = every event (LIMIT NULL).
        async with self._pool.connection() as conn:
            cur = await conn.execute(
                "SELECT * FROM control_plane.audit_events ORDER BY id DESC LIMIT %s", (limit,)
            )
            return await cur.fetchall()

    async def count_audit(self) -> int:
        async with self._pool.connection() as conn:
            cur = await conn.execute("SELECT count(*) AS n FROM control_plane.audit_events")
            return (await cur.fetchone())["n"]
