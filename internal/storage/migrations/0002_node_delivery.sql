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
