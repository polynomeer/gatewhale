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
