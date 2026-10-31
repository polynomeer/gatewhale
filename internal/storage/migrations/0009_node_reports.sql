-- GateWhale migration 0009: each node's last reported resources and
-- running versions (S7-04a). Each heartbeat replaces the row; the versions
-- are what the engine says it runs, next to the acknowledged state in
-- node_policy_state, so a difference between the two can be shown. They
-- are for display only and never decide a deployment or readiness. The
-- resources are null when the engine did not measure them; engines before
-- S7-04a send zero memory.

CREATE TABLE node_reports (
  node_id uuid PRIMARY KEY REFERENCES nodes(id),
  active_jobs bigint CHECK (active_jobs >= 0),
  queue_depth bigint CHECK (queue_depth >= 0),
  rss_bytes bigint CHECK (rss_bytes > 0),
  CHECK ((active_jobs IS NULL) = (rss_bytes IS NULL) AND (queue_depth IS NULL) = (rss_bytes IS NULL)),
  versions jsonb NOT NULL CHECK (jsonb_typeof(versions) = 'array'),
  reported_at timestamptz NOT NULL DEFAULT now()
);
