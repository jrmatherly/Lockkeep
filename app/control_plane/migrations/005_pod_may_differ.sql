-- true: the console handed the replica a config, and the replica hasn't said since which one it
-- runs. So it may run another one than its row says. Also for the rows that are here now: nobody
-- noted what their replicas were handed.
ALTER TABLE control_plane.pod_status
  ADD COLUMN IF NOT EXISTS may_differ boolean NOT NULL DEFAULT true;
