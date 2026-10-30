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
