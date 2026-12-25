-- true: the replica may run another config than its row says, because the console handed it one
-- since. Also for the rows that are here now: nobody noted what their replicas were handed.
ALTER TABLE control_plane.pod_status
  ADD COLUMN IF NOT EXISTS may_differ boolean NOT NULL DEFAULT true;
