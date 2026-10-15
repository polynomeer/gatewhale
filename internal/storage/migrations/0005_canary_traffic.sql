-- GateWhale migration 0005: canary traffic criteria (S5-01b).
-- Nodes report cumulative counters per route and policy version in their
-- heartbeats; the deployment worker captures them when a canary
-- observation starts and judges the canary on the difference (docs/05
-- section 7).

CREATE TABLE node_traffic (
  node_id uuid NOT NULL REFERENCES nodes(id),
  route_id uuid NOT NULL,
  version_id uuid NOT NULL,
  boot_id uuid NOT NULL,
  requests bigint NOT NULL CHECK (requests >= 0),
  engine_errors bigint NOT NULL CHECK (engine_errors >= 0 AND engine_errors <= requests),
  latency_buckets bigint[] NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, route_id, version_id)
);

CREATE TABLE canary_baselines (
  deployment_id uuid NOT NULL REFERENCES deployments(id),
  node_id uuid NOT NULL,
  route_id uuid NOT NULL,
  -- NULL when the node had reported no traffic for the route yet.
  boot_id uuid,
  requests bigint NOT NULL CHECK (requests >= 0),
  engine_errors bigint NOT NULL CHECK (engine_errors >= 0),
  latency_buckets bigint[] NOT NULL,
  captured_at timestamptz NOT NULL DEFAULT now(),
  -- When the first baseline was captured, and how often the canary's
  -- engine restarted since; a restart recaptures the counters but never
  -- moves the observation deadline.
  observation_started_at timestamptz NOT NULL,
  canary_restarts integer NOT NULL DEFAULT 0 CHECK (canary_restarts >= 0),
  PRIMARY KEY (deployment_id, node_id),
  FOREIGN KEY (deployment_id, node_id) REFERENCES deployment_nodes(deployment_id, node_id)
);

ALTER TABLE deployments DROP CONSTRAINT deployments_failure_reason_check;
ALTER TABLE deployments ADD CONSTRAINT deployments_failure_reason_check
  CHECK (failure_reason IN ('node_rejected','deadline_exceeded','rollback_requested','internal_error','canary_failed'));
