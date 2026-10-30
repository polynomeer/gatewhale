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
