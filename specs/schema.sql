-- GateWhale v0.1 초기 DDL 초안입니다.
-- PostgreSQL에서 실제 마이그레이션 시험과 권한 설정을 수행한 뒤 사용합니다.
-- UUID는 애플리케이션이 생성합니다. 단일 조직 설치이며 사이트 격리를 적용합니다.
BEGIN;

CREATE TABLE sites (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  hostname text NOT NULL UNIQUE,
  proxy_generation bigint NOT NULL CHECK (proxy_generation > 0),
  topology jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE routes (
  id uuid PRIMARY KEY,
  site_id uuid NOT NULL REFERENCES sites(id),
  path_type text NOT NULL CHECK (path_type IN ('exact','segment_prefix')),
  path_value text NOT NULL CHECK (left(path_value,1) = '/'),
  origin_ref text NOT NULL,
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
-- 4. content와 canonical_content 및 content_hash의 동일성은 저장 시 검증합니다.
-- 5. updated_at은 변경 쿼리에서 명시적으로 갱신합니다.
COMMIT;
