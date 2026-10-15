-- GateWhale migration 0004: what a node reports running (S4-06).
-- The deployment worker exempts only nodes that run no policy at all from
-- the readiness requirement before a canary; every other target must be
-- ready (docs/05 section 6).

ALTER TABLE nodes ADD COLUMN active_policies integer NOT NULL DEFAULT 0
  CHECK (active_policies >= 0 AND active_policies <= 1000);
