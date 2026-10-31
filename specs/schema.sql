-- GateWhale migration 0001: initial schema (S3-05, ADR015).
-- Applied by internal/storage.Migrate inside one transaction; never edit an
-- applied migration, add a new numbered file instead. specs/schema.sql is an
-- exact copy (TestSchemaSpecMatchesMigrations).

CREATE TABLE sites (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  hostname text NOT NULL UNIQUE
    -- Same rule as internal/routing NewTable: lowercase DNS name.
    CHECK (hostname ~ '^[a-z0-9][a-z0-9.-]*[a-z0-9]$'
       AND length(hostname) <= 253 AND position('..' IN hostname) = 0),
  proxy_generation bigint NOT NULL CHECK (proxy_generation > 0),
  topology jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE routes (
  id uuid PRIMARY KEY,
  site_id uuid NOT NULL REFERENCES sites(id),
  path_type text NOT NULL CHECK (path_type IN ('exact','segment_prefix')),
  -- Same rule as internal/routing NewTable: letters, digits, and
  -- -._~!$&()*+=:@ in non-empty segments, no dot segments, at most 8192
  -- bytes, and a segment_prefix other than / does not end with /.
  path_value text NOT NULL
    CHECK (path_value ~ '^/([A-Za-z0-9._~!$&()*+=:@-]+(/[A-Za-z0-9._~!$&()*+=:@-]+)*/?)?$'
       AND octet_length(path_value) <= 8192
       AND path_value !~ '(^|/)[.][.]?(/|$)'),
  origin_ref text NOT NULL,
  CHECK (path_type <> 'segment_prefix' OR path_value = '/' OR right(path_value,1) <> '/'),
  UNIQUE (site_id, path_type, path_value),
  UNIQUE (id, site_id)
);

CREATE TABLE site_memberships (
  site_id uuid NOT NULL REFERENCES sites(id),
  subject text NOT NULL,
  role text NOT NULL CHECK (role IN ('owner','operator','analyst','viewer')),
  PRIMARY KEY (site_id, subject)
);

CREATE TABLE policies (
  id uuid PRIMARY KEY,
  site_id uuid NOT NULL REFERENCES sites(id),
  route_id uuid NOT NULL UNIQUE,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (route_id, site_id) REFERENCES routes(id,site_id),
  UNIQUE (id,site_id)
);

CREATE TABLE policy_versions (
  id uuid PRIMARY KEY,
  policy_id uuid NOT NULL,
  site_id uuid NOT NULL,
  version_no bigint NOT NULL CHECK (version_no > 0),
  content jsonb NOT NULL,
  canonical_content bytea NOT NULL,
  content_hash char(64) NOT NULL CHECK (content_hash ~ '^[a-f0-9]{64}$'),
  -- The stored canonical bytes are what the hash names (docs/05 section 5).
  CHECK (encode(sha256(canonical_content), 'hex') = content_hash),
  created_by text NOT NULL,
  reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (policy_id,site_id) REFERENCES policies(id,site_id),
  UNIQUE (policy_id,version_no),
  UNIQUE (id,policy_id,site_id),
  UNIQUE (id,content_hash)
);

CREATE FUNCTION gatewhale_reject_version_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'policy_versions is immutable';
END;
$$;

CREATE TRIGGER policy_versions_immutable
BEFORE UPDATE OR DELETE ON policy_versions
FOR EACH ROW EXECUTE FUNCTION gatewhale_reject_version_mutation();

CREATE TABLE validations (
  id uuid PRIMARY KEY,
  version_id uuid NOT NULL,
  content_hash char(64) NOT NULL,
  status text NOT NULL CHECK (status IN ('queued','running','passed','failed')),
  report jsonb NOT NULL DEFAULT '{}'::jsonb,
  report_hash char(64),
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  FOREIGN KEY (version_id,content_hash) REFERENCES policy_versions(id,content_hash),
  UNIQUE (id,version_id,content_hash),
  CHECK (report_hash IS NULL OR report_hash ~ '^[a-f0-9]{64}$')
);

-- A finished validation is evidence for deployments; it cannot change or
-- disappear afterwards.
CREATE FUNCTION gatewhale_reject_finished_validation_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' OR OLD.status IN ('passed','failed') THEN
    RAISE EXCEPTION 'finished validations are immutable';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER validations_finished_immutable
BEFORE UPDATE OR DELETE ON validations
FOR EACH ROW EXECUTE FUNCTION gatewhale_reject_finished_validation_change();

CREATE TABLE nodes (
  id uuid PRIMARY KEY,
  name text NOT NULL UNIQUE,
  certificate_subject text NOT NULL UNIQUE,
  proxy_generation bigint NOT NULL CHECK (proxy_generation > 0),
  ready boolean NOT NULL DEFAULT false,
  last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE node_sites (
  node_id uuid NOT NULL REFERENCES nodes(id),
  site_id uuid NOT NULL REFERENCES sites(id),
  PRIMARY KEY (node_id,site_id)
);

CREATE TABLE deployments (
  id uuid PRIMARY KEY,
  site_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  version_id uuid NOT NULL,
  content_hash char(64) NOT NULL,
  validation_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('rollout','rollback')),
  rollback_of uuid,
  state text NOT NULL CHECK (state IN
    ('CREATED','PREPARING','CANARY','ROLLING_OUT','SUCCEEDED','FAILED','CANCELLED')),
  created_by text NOT NULL,
  reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (version_id,policy_id,site_id)
    REFERENCES policy_versions(id,policy_id,site_id),
  FOREIGN KEY (validation_id,version_id,content_hash)
    REFERENCES validations(id,version_id,content_hash),
  UNIQUE (id,policy_id,site_id),
  CHECK ((kind='rollout' AND rollback_of IS NULL)
      OR (kind='rollback' AND rollback_of IS NOT NULL))
);
ALTER TABLE deployments ADD CONSTRAINT rollback_same_policy
  FOREIGN KEY (rollback_of,policy_id,site_id)
  REFERENCES deployments(id,policy_id,site_id);

CREATE UNIQUE INDEX one_running_deployment_per_policy
ON deployments(policy_id)
WHERE state IN ('CREATED','PREPARING','CANARY','ROLLING_OUT');

CREATE TABLE deployment_nodes (
  deployment_id uuid NOT NULL,
  node_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  site_id uuid NOT NULL,
  desired_version_id uuid NOT NULL,
  active_version_id uuid,
  phase text NOT NULL CHECK (phase IN ('pending','prepared','active','rejected')),
  reason_code text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (deployment_id,node_id),
  FOREIGN KEY (deployment_id,policy_id,site_id)
    REFERENCES deployments(id,policy_id,site_id),
  FOREIGN KEY (node_id,site_id) REFERENCES node_sites(node_id,site_id),
  FOREIGN KEY (desired_version_id,policy_id,site_id)
    REFERENCES policy_versions(id,policy_id,site_id),
  FOREIGN KEY (active_version_id,policy_id,site_id)
    REFERENCES policy_versions(id,policy_id,site_id)
);

CREATE TABLE node_policy_state (
  node_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  site_id uuid NOT NULL,
  active_version_id uuid,
  bundle_digest char(64),
  generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id,policy_id),
  FOREIGN KEY (node_id,site_id) REFERENCES node_sites(node_id,site_id),
  FOREIGN KEY (policy_id,site_id) REFERENCES policies(id,site_id),
  FOREIGN KEY (active_version_id,policy_id,site_id)
    REFERENCES policy_versions(id,policy_id,site_id),
  CHECK (bundle_digest IS NULL OR bundle_digest ~ '^[a-f0-9]{64}$')
);

CREATE TABLE node_acks (
  delivery_id uuid PRIMARY KEY,
  deployment_id uuid NOT NULL,
  node_id uuid NOT NULL,
  phase text NOT NULL CHECK (phase IN ('prepared','active','rejected')),
  request_hash char(64) NOT NULL CHECK (request_hash ~ '^[a-f0-9]{64}$'),
  payload jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (deployment_id,node_id)
    REFERENCES deployment_nodes(deployment_id,node_id)
);

CREATE TABLE audit_events (
  id uuid PRIMARY KEY,
  site_id uuid REFERENCES sites(id),
  actor text NOT NULL,
  action text NOT NULL,
  resource_id uuid NOT NULL,
  request_id text NOT NULL,
  detail jsonb NOT NULL,
  occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_site_time ON audit_events(site_id,occurred_at DESC,id DESC);

-- Audit records and node acknowledgements are append-only.
CREATE FUNCTION gatewhale_reject_append_only_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER audit_events_append_only
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION gatewhale_reject_append_only_change();

CREATE TRIGGER node_acks_append_only
BEFORE UPDATE OR DELETE ON node_acks
FOR EACH ROW EXECUTE FUNCTION gatewhale_reject_append_only_change();

CREATE TABLE outbox (
  id uuid PRIMARY KEY,
  aggregate_id uuid NOT NULL,
  kind text NOT NULL,
  payload jsonb NOT NULL,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  available_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_pending ON outbox(available_at,created_at)
WHERE delivered_at IS NULL;

CREATE TABLE idempotency_keys (
  subject text NOT NULL,
  method text NOT NULL,
  path text NOT NULL,
  key text NOT NULL,
  request_hash char(64) NOT NULL CHECK (request_hash ~ '^[a-f0-9]{64}$'),
  state text NOT NULL CHECK (state IN ('running','completed')),
  status_code integer,
  response jsonb,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (subject,method,path,key)
);

CREATE TABLE security_events (
  event_id uuid PRIMARY KEY,
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  site_id uuid REFERENCES sites(id),
  request_id text NOT NULL,
  decision text NOT NULL CHECK (decision IN ('allow','block','error','cancelled')),
  inspection text NOT NULL CHECK (inspection IN ('complete','incomplete','not_started')),
  payload jsonb NOT NULL,
  CHECK (decision <> 'allow' OR inspection = 'complete')
);
CREATE INDEX security_site_time
ON security_events(site_id,occurred_at DESC,event_id DESC);

-- 실제 배포 전 추가할 사항입니다.
-- 1. 마이그레이션 역할과 런타임 역할을 분리하고 최소 권한을 부여합니다.
-- 2. 완료된 검증 결과의 변조 방지 및 감사와 outbox 원자성을 시험합니다.
-- 3. node active 상태, ACK, 정책 참조 소속은 API 트랜잭션에서도 검증합니다.
-- 4. content와 canonical_content의 동일성은 저장 시 검증합니다. canonical_content와
--    content_hash의 일치는 위 CHECK가 강제합니다.
-- 5. updated_at은 변경 쿼리에서 명시적으로 갱신합니다.

-- GateWhale migration 0002: signed bundles and node deliveries (S4-02).
-- Bundles hold the exact signed bytes nodes download; deliveries are the
-- prepare and activate commands of specs/node-protocol.md section 1.

CREATE TABLE bundles (
  digest char(64) PRIMARY KEY CHECK (digest ~ '^[a-f0-9]{64}$'),
  site_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  version_id uuid NOT NULL,
  content bytea NOT NULL CHECK (octet_length(content) <= 33554432),
  created_at timestamptz NOT NULL DEFAULT now(),
  -- The digest names exactly these bytes.
  CHECK (encode(sha256(content), 'hex') = digest),
  FOREIGN KEY (version_id, policy_id, site_id) REFERENCES policy_versions(id, policy_id, site_id),
  UNIQUE (digest, version_id, policy_id, site_id)
);

CREATE TRIGGER bundles_immutable
BEFORE UPDATE OR DELETE ON bundles
FOR EACH ROW EXECUTE FUNCTION gatewhale_reject_append_only_change();

-- Lets deliveries name the deployment row together with its policy and
-- site, so a delivery cannot mix one site's deployment with another's.
ALTER TABLE deployment_nodes ADD UNIQUE (deployment_id, node_id, policy_id, site_id);

CREATE TABLE node_deliveries (
  delivery_id uuid PRIMARY KEY,
  node_id uuid NOT NULL,
  deployment_id uuid NOT NULL,
  site_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  version_id uuid NOT NULL,
  phase text NOT NULL CHECK (phase IN ('prepare','activate')),
  bundle_digest char(64) NOT NULL,
  proxy_generation bigint NOT NULL CHECK (proxy_generation > 0),
  -- Per-node desired-state generation; it only grows (node-protocol 1).
  generation bigint NOT NULL CHECK (generation > 0),
  deadline_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  -- The bundle and the deployment row must belong to the delivery's own
  -- site, policy, and version.
  FOREIGN KEY (deployment_id, node_id, policy_id, site_id)
    REFERENCES deployment_nodes(deployment_id, node_id, policy_id, site_id),
  FOREIGN KEY (bundle_digest, version_id, policy_id, site_id)
    REFERENCES bundles(digest, version_id, policy_id, site_id),
  FOREIGN KEY (node_id, site_id) REFERENCES node_sites(node_id, site_id)
);
CREATE INDEX node_deliveries_node ON node_deliveries(node_id, generation);

CREATE TRIGGER node_deliveries_immutable
BEFORE UPDATE OR DELETE ON node_deliveries
FOR EACH ROW EXECUTE FUNCTION gatewhale_reject_append_only_change();

-- GateWhale migration 0003: deployment progress (S4-04).
-- The worker moves deployments through the states of docs/05 section 6.
-- The database refuses any other transition and any change to a finished
-- deployment, so a worker bug or a stale writer cannot revive or rewrite
-- a deployment.

ALTER TABLE deployments ADD COLUMN failure_reason text
  CHECK (failure_reason IN ('node_rejected','deadline_exceeded','rollback_requested','internal_error'));
ALTER TABLE deployments ADD CONSTRAINT failure_reason_only_when_failed
  CHECK ((state = 'FAILED') = (failure_reason IS NOT NULL));

CREATE FUNCTION gatewhale_deployment_transition() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'deployments are never deleted' USING ERRCODE = 'check_violation';
  END IF;
  IF (NEW.id, NEW.site_id, NEW.policy_id, NEW.version_id, NEW.content_hash, NEW.validation_id,
      NEW.kind, NEW.rollback_of, NEW.created_by, NEW.reason, NEW.created_at)
     IS DISTINCT FROM
     (OLD.id, OLD.site_id, OLD.policy_id, OLD.version_id, OLD.content_hash, OLD.validation_id,
      OLD.kind, OLD.rollback_of, OLD.created_by, OLD.reason, OLD.created_at) THEN
    RAISE EXCEPTION 'deployment identity is immutable' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND NOT (
       (OLD.state = 'CREATED'     AND NEW.state IN ('PREPARING','FAILED','CANCELLED')) OR
       (OLD.state = 'PREPARING'   AND NEW.state IN ('CANARY','FAILED','CANCELLED')) OR
       (OLD.state = 'CANARY'      AND NEW.state IN ('ROLLING_OUT','FAILED')) OR
       (OLD.state = 'ROLLING_OUT' AND NEW.state IN ('SUCCEEDED','FAILED'))) THEN
    RAISE EXCEPTION 'deployment state % cannot become %', OLD.state, NEW.state USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.state IN ('SUCCEEDED','FAILED','CANCELLED') THEN
    RAISE EXCEPTION 'finished deployments are immutable' USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER deployments_transition
BEFORE UPDATE OR DELETE ON deployments
FOR EACH ROW EXECUTE FUNCTION gatewhale_deployment_transition();

-- GateWhale migration 0004: what a node reports running (S4-06).
-- The deployment worker exempts only nodes that run no policy at all from
-- the readiness requirement before a canary; every other target must be
-- ready (docs/05 section 6).

ALTER TABLE nodes ADD COLUMN active_policies integer NOT NULL DEFAULT 0
  CHECK (active_policies >= 0 AND active_policies <= 1000);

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

-- GateWhale migration 0006: outcome counters in node traffic (S7-02a,
-- ADR027). Heartbeats add cumulative blocked, would_block, refused, and
-- incomplete counts per route and policy version; the three outcomes do
-- not overlap. Rows from older heartbeats read as zero.

ALTER TABLE node_traffic
  ADD COLUMN blocked bigint NOT NULL DEFAULT 0,
  ADD COLUMN would_block bigint NOT NULL DEFAULT 0,
  ADD COLUMN refused bigint NOT NULL DEFAULT 0,
  ADD COLUMN incomplete bigint NOT NULL DEFAULT 0,
  ADD CONSTRAINT node_traffic_outcomes CHECK (
    blocked >= 0 AND would_block >= 0 AND refused >= 0 AND incomplete >= 0
    AND blocked + would_block + refused <= requests AND incomplete <= requests);

-- GateWhale migration 0007: one-minute traffic history per site and route
-- (S7-02b, ADR027). Each heartbeat adds the difference from the node's
-- previous counters to the current minute; the control plane deletes rows
-- older than the retention period.

CREATE TABLE traffic_minutes (
  site_id uuid NOT NULL REFERENCES sites(id),
  route_id uuid NOT NULL,
  minute timestamptz NOT NULL,
  requests bigint NOT NULL CHECK (requests >= 0),
  blocked bigint NOT NULL CHECK (blocked >= 0),
  would_block bigint NOT NULL CHECK (would_block >= 0),
  refused bigint NOT NULL CHECK (refused >= 0),
  incomplete bigint NOT NULL CHECK (incomplete >= 0 AND incomplete <= requests),
  engine_errors bigint NOT NULL CHECK (engine_errors >= 0 AND engine_errors <= requests),
  CHECK (blocked + would_block + refused <= requests),
  PRIMARY KEY (site_id, route_id, minute)
);

CREATE INDEX traffic_minutes_minute ON traffic_minutes (minute);

-- GateWhale migration 0008: event collection status (S7-03a, ADR028).
-- Each heartbeat replaces the node's last report of its security event
-- queue: the events waiting and the losses by reason since the engine
-- started. The receive-time index serves the last-received query.

CREATE TABLE node_event_output (
  node_id uuid PRIMARY KEY REFERENCES nodes(id),
  boot_id uuid NOT NULL,
  queued bigint NOT NULL CHECK (queued >= 0),
  dropped jsonb NOT NULL CHECK (jsonb_typeof(dropped) = 'object'),
  reported_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX security_site_received ON security_events (site_id, received_at DESC);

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

-- GateWhale migration 0010: find a node's deployment rows by node (S7-04b).
-- The node view reads each node's latest row per policy; the existing keys
-- all start with the deployment.

CREATE INDEX deployment_nodes_node ON deployment_nodes (node_id, policy_id);
