-- One document per version; the partial unique indexes make
-- "at most one active" and "at most one candidate" database facts, not app logic
-- (zero actives is a designed state: the supervisor boots from its fallback file).
CREATE TABLE IF NOT EXISTS control_plane.config_versions (
  id           serial PRIMARY KEY,
  created_at   timestamptz NOT NULL DEFAULT now(),
  created_by   text NOT NULL,
  note         text NOT NULL DEFAULT '',
  state        text NOT NULL
               CHECK (state IN ('draft', 'candidate', 'active', 'failed', 'superseded')),
  document     jsonb NOT NULL,
  rendered     text NOT NULL,
  rendered_sha text NOT NULL,
  canary_pod   text,
  failure      text,
  state_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS config_versions_one_active
  ON control_plane.config_versions ((state)) WHERE state = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS config_versions_one_candidate
  ON control_plane.config_versions ((state)) WHERE state = 'candidate';

CREATE TABLE IF NOT EXISTS control_plane.audit_events (
  id         serial PRIMARY KEY,
  at         timestamptz NOT NULL DEFAULT now(),
  actor      text NOT NULL,
  action     text NOT NULL,
  version_id integer,
  detail     jsonb NOT NULL DEFAULT '{}'::jsonb
);
