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
