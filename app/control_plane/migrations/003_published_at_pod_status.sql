-- Two things:
-- (1) published_at: set ONCE when a candidate is promoted. state_at is rewritten on
--     supersession in the same transaction as the promotion, so it cannot order history
--     and cannot be "the publish time" for a superseded row. Backfilled from the
--     canary_ok audit rows (the promotion is the report), else state_at.
ALTER TABLE control_plane.config_versions ADD COLUMN IF NOT EXISTS published_at timestamptz;
UPDATE control_plane.config_versions v
   SET published_at = COALESCE(
         (SELECT max(a.at) FROM control_plane.audit_events a
           WHERE a.version_id = v.id AND a.action = 'canary_ok'),
         v.state_at)
 WHERE v.state IN ('active', 'superseded') AND v.published_at IS NULL;
-- (2) pod_status: each supervisor reports the sha/id it serves on its active poll; the
--     served-vs-active view reads this, never the binary's normalised config.load hash.
CREATE TABLE IF NOT EXISTS control_plane.pod_status (
  pod         text PRIMARY KEY,
  current_sha text,
  current_id  integer,
  seen_at     timestamptz NOT NULL DEFAULT now()
);
