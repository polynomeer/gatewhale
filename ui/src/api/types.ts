// Response shapes of specs/openapi.yaml used by the screens.

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

export interface Route {
  id: string;
  site_id: string;
  path_type: string;
  path_value: string;
  origin_ref: string;
}

export interface Site {
  id: string;
  name: string;
  hostname: string;
  proxy_generation: number;
  routes: Route[];
  created_at: string;
}

export interface Policy {
  id: string;
  site_id: string;
  route_id: string;
  name: string;
  created_at: string;
}

export interface Exception {
  id: string;
  exact_path: string;
  method: string;
  rule_id: number;
  target: { collection: string; name: string };
  reason: string;
  owner: string;
  expires_at: string;
}

export interface PolicyContent {
  site_id: string;
  route_id: string;
  mode: string;
  exceptions?: Exception[];
  [key: string]: unknown;
}

export interface PolicyVersion {
  id: string;
  site_id: string;
  policy_id: string;
  version_no: number;
  content: PolicyContent;
  content_hash: string;
  created_at: string;
  created_by: string;
}

export interface Validation {
  id: string;
  version_id: string;
  content_hash: string;
  status: "queued" | "running" | "passed" | "failed";
  checks: { name: string; status: string; code: string }[];
}

export interface DeploymentNode {
  node_id: string;
  desired_version_id: string;
  active_version_id: string | null;
  phase: "pending" | "prepared" | "active" | "rejected";
  reason_code: string | null;
  updated_at: string;
  // The first node in ID order is the canary (docs/05 section 7).
  stage: "canary" | "rollout";
  // Set on a single deployment only: commands sent and acknowledgements
  // received, in command order, on the control server's clock.
  history?: DeliveryRecord[];
}

export interface DeliveryRecord {
  command: "prepare" | "activate";
  generation: number;
  issued_at: string;
  deadline_at: string;
  ack: { phase: "prepared" | "active" | "rejected"; received_at: string; reason_code: string | null } | null;
}

export interface Deployment {
  id: string;
  site_id: string;
  policy_id: string;
  version_id: string;
  validation_id: string;
  kind: "rollout" | "rollback";
  rollback_of: string | null;
  state: string;
  failure_reason: string | null;
  partially_applied: boolean;
  nodes: DeploymentNode[];
  created_at: string;
  reason: string;
}

export interface NodeStatus {
  id: string;
  name: string;
  proxy_generation: number;
  last_seen_at: string | null;
  ready: boolean;
  assigned_site_ids: string[];
  // Acknowledged active versions (node_policy_state).
  active_versions: { policy_id: string; version_id: string; content_hash: string; bundle_digest: string | null }[];
  // The node's last heartbeat report, display only; null before the first.
  report: NodeReport | null;
  // The node's row in the latest deployment of each policy that targeted it.
  deliveries: NodeDelivery[];
}

export interface NodeReport {
  reported_at: string;
  // Null when the engine did not measure them.
  resources: { active_jobs: number; queue_depth: number; memory_bytes: number } | null;
  versions: { policy_id: string; version_id: string; bundle_digest: string }[];
}

export interface NodeDelivery {
  policy_id: string;
  site_id: string;
  deployment_id: string;
  deployment_state: "CREATED" | "PREPARING" | "CANARY" | "ROLLING_OUT" | "SUCCEEDED" | "FAILED" | "CANCELLED";
  desired_version_id: string;
  active_version_id: string | null;
  phase: "pending" | "prepared" | "active" | "rejected";
  reason_code: string | null;
  updated_at: string;
}

export interface MatchedRule {
  rule_id: number;
  category: string;
  target_name: string;
}

export interface SecurityEvent {
  event_id: string;
  request_id: string;
  occurred_at: string;
  site_id: string | null;
  route_id: string | null;
  policy_version_id: string | null;
  decision: string;
  inspection: string;
  reason_code: string;
  mode: string | null;
  would_block: boolean;
  matched_rules: MatchedRule[];
}

export interface AuditEvent {
  id: string;
  actor: string;
  action: string;
  resource_id: string;
  occurred_at: string;
  detail: Record<string, unknown>;
}

export interface TrafficCounts {
  requests: number;
  blocked: number;
  would_block: number;
  refused: number;
  incomplete: number;
  engine_errors: number;
}

// TrafficSummary is GET /v1/sites/{site_id}/traffic (ADR027). series holds
// only buckets with records; a missing bucket is not a proven zero.
export interface TrafficSummary {
  site_id: string;
  from: string;
  to: string;
  bucket: "minute" | "hour";
  last_recorded_at: string | null;
  totals: TrafficCounts;
  series: (TrafficCounts & { start: string })[];
}

// EventCollection is GET /v1/sites/{site_id}/event-collection (ADR028).
// Null means nothing received or reported, never zero.
export interface EventCollection {
  site_id: string;
  checked_at: string;
  last_received_at: string | null;
  last_occurred_at: string | null;
  lag_seconds: number | null;
  event_loss: {
    nodes_assigned: number;
    nodes_reporting: number;
    oldest_report_at: string | null;
    queued: number | null;
    dropped_total: number | null;
    dropped: Record<string, number>;
  };
}
