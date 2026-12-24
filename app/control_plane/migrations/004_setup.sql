-- One row, for the first setup of the console. A database that already has an active version
-- was set up without it, so its setup counts as finished.
CREATE TABLE control_plane.setup (
  id              boolean PRIMARY KEY DEFAULT true CHECK (id),
  answers         jsonb NOT NULL DEFAULT '{}',
  completed_at    timestamptz,
  completed_by    text,
  reopened_with   text,   -- marks what last opened a finished setup again. NULL: nothing did
  proven_sign_in  text
);
INSERT INTO control_plane.setup (completed_at, completed_by)
  SELECT CASE WHEN EXISTS (SELECT 1 FROM control_plane.config_versions WHERE state = 'active')
              THEN now() END, NULL;
