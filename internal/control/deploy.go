package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/storage"
	"github.com/polynomeer/gatewhale/third_party/coreruleset"
)

// Outbox message kinds.
const (
	KindValidationRequested = "validation.requested"
	KindDeploymentCreated   = "deployment.created"
)

// ValidationInput starts a validation (POST /v1/policy-versions/{id}/validations).
type ValidationInput struct {
	Reason string `json:"reason"`
}

// ValidationView is a validation as the API returns it.
type ValidationView struct {
	ID          string        `json:"id"`
	VersionID   string        `json:"version_id"`
	ContentHash string        `json:"content_hash"`
	Status      string        `json:"status"`
	ReportHash  *string       `json:"report_hash"`
	Checks      []CheckResult `json:"checks"`
	CreatedAt   time.Time     `json:"created_at"`
}

// CheckResult is one validation check.
type CheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Code   string `json:"code"`
}

// RequestValidation queues a validation of a version; the worker runs it.
func (s *Service) RequestValidation(ctx context.Context, a Actor, key, versionID string, in ValidationInput) (ValidationView, error) {
	var out ValidationView
	if !uuidPattern.MatchString(versionID) {
		return out, ErrNotFound
	}
	if len(in.Reason) < 10 || len(in.Reason) > 1000 || hasControl(in.Reason) {
		return out, &ValidationError{Problems: []string{"reason out of range"}}
	}
	id := storage.NewID()
	err := s.idempotent(ctx, a, key, "POST", "/v1/policy-versions/"+versionID+"/validations", in, &out, 202, func(tx *storage.Tx) (any, error) {
		v, err := tx.GetVersion(ctx, versionID)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if err := tx.InsertValidation(ctx, id, versionID, v.ContentHash); err != nil {
			return nil, err
		}
		payload, _ := json.Marshal(map[string]string{"validation_id": id})
		if err := tx.Enqueue(ctx, id, KindValidationRequested, payload); err != nil {
			return nil, err
		}
		return ValidationView{ID: id, VersionID: versionID, ContentHash: v.ContentHash, Status: "queued", Checks: []CheckResult{}, CreatedAt: s.now().UTC()},
			s.audit(ctx, tx, a, &v.SiteID, "validation.request", id, map[string]any{"version_id": versionID, "reason": in.Reason})
	})
	return out, err
}

// GetValidation returns a validation and its report checks.
func (s *Service) GetValidation(ctx context.Context, id string) (ValidationView, error) {
	var out ValidationView
	if !uuidPattern.MatchString(id) {
		return out, ErrNotFound
	}
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		v, err := tx.GetValidation(ctx, id, false)
		if errors.Is(err, storage.ErrNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out = ValidationView{ID: v.ID, VersionID: v.VersionID, ContentHash: v.ContentHash, Status: v.Status, ReportHash: v.ReportHash, Checks: []CheckResult{}, CreatedAt: v.CreatedAt.UTC()}
		var report struct {
			Checks []CheckResult `json:"checks"`
		}
		if json.Unmarshal(v.Report, &report) == nil && report.Checks != nil {
			out.Checks = report.Checks
		}
		return nil
	})
	return out, err
}

// EngineFactory compiles the inspection engine a validation checks the
// policy with; the control binary passes the same Coraza factory the
// engine uses.
type EngineFactory = policy.EngineFactory

// SetValidationEngine sets the engine factory validations compile with.
func (s *Service) SetValidationEngine(f EngineFactory) { s.engine = f }

// MaxOutboxAttempts bounds retries of one message. After the last failed
// attempt a validation is recorded as failed with an internal error code,
// so no message is retried forever.
const MaxOutboxAttempts = 10

// ProcessOutbox handles at most one due message and reports whether it
// found one. The message, its effects, and its delivery mark commit in one
// transaction, so a worker that dies midway leaves the message for the
// next run and the effect is never applied twice (T24). Other workers skip
// a message one of them holds. A panic in the work is turned into an error,
// so it rolls back and is retried like any other failure.
func (s *Service) ProcessOutbox(ctx context.Context) (bool, error) {
	found := false
	var claimed *storage.OutboxMessage
	err := s.store.InTx(ctx, func(tx *storage.Tx) (err error) {
		kinds := []string{KindValidationRequested}
		if s.signer != nil {
			// Without a signing key rollouts wait in the outbox.
			kinds = append(kinds, KindDeploymentCreated)
		}
		m, err := tx.ClaimOutbox(ctx, kinds)
		if err != nil || m == nil {
			return err
		}
		found, claimed = true, m
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("control: outbox %s panicked: %v", m.Kind, r)
			}
		}()
		switch m.Kind {
		case KindValidationRequested:
			if err := s.runValidation(ctx, tx, m.AggregateID); err != nil {
				return err
			}
		case KindDeploymentCreated:
			if err := s.startDeployment(ctx, tx, m.AggregateID); err != nil {
				return err
			}
		}
		return tx.MarkDelivered(ctx, m.ID)
	})
	if err == nil || claimed == nil {
		return found, err
	}
	// The work rolled back. Record the attempt on a fresh context, so even a
	// shutdown that cancelled ctx counts it.
	bg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var rerr error
	if claimed.Attempts+1 >= MaxOutboxAttempts {
		rerr = s.store.InTx(bg, func(tx *storage.Tx) error {
			switch claimed.Kind {
			case KindValidationRequested:
				if err := s.giveUpValidation(bg, tx, claimed.AggregateID); err != nil {
					return err
				}
			case KindDeploymentCreated:
				if err := s.giveUpDeployment(bg, tx, claimed.AggregateID); err != nil {
					return err
				}
			}
			return tx.MarkDelivered(bg, claimed.ID)
		})
	} else {
		delay := time.Duration(claimed.Attempts+1) * 5 * time.Second
		rerr = s.store.InTx(bg, func(tx *storage.Tx) error { return tx.RetryLater(bg, claimed.ID, delay) })
	}
	return found, errors.Join(err, rerr)
}

// giveUpValidation records a validation that could not be processed as
// failed, unless it already finished.
func (s *Service) giveUpValidation(ctx context.Context, tx *storage.Tx, id string) error {
	val, err := tx.GetValidation(ctx, id, true)
	if err != nil || val.Status == "passed" || val.Status == "failed" {
		return err
	}
	return s.finishValidation(ctx, tx, val, []CheckResult{{Name: "processing", Status: "failed", Code: "internal_error"}}, "failed")
}

// runValidation checks the stored version as a deployment would use it and
// records the report. A validation that already finished is left as is.
func (s *Service) runValidation(ctx context.Context, tx *storage.Tx, validationID string) error {
	val, err := tx.GetValidation(ctx, validationID, true)
	if err != nil {
		return err
	}
	if val.Status == "passed" || val.Status == "failed" {
		return nil
	}
	ver, err := tx.GetVersion(ctx, val.VersionID)
	if err != nil {
		return err
	}
	checks := []CheckResult{}
	add := func(name string, err error, code string) bool {
		if err != nil {
			checks = append(checks, CheckResult{Name: name, Status: "failed", Code: code})
			return false
		}
		checks = append(checks, CheckResult{Name: name, Status: "passed", Code: "ok"})
		return true
	}
	_, hash, cerr := policy.Canonical(ver.Canonical)
	if cerr == nil && (hash != ver.ContentHash || hash != val.ContentHash) {
		cerr = errors.New("hash mismatch")
	}
	ok := add("canonical_hash", cerr, "hash_mismatch")
	pol, verr := policy.Validate(ver.Canonical, s.now())
	ok = add("schema_and_semantics", verr, "invalid_policy") && ok
	if verr == nil {
		// A version stored before the support scope narrowed (ADR022)
		// cannot be validated for deployment.
		ok = add("support_scope", pol.CheckSupported(), "outside_support_scope") && ok
	} else {
		checks = append(checks, CheckResult{Name: "support_scope", Status: "skipped", Code: "earlier_check_failed"})
	}
	var snap *policy.Snapshot
	if ok {
		var berr error
		if s.engine == nil {
			berr = errors.New("no validation engine configured")
		} else {
			snap, berr = policy.Build([][]byte{ver.Canonical}, s.engine)
		}
		ok = add("engine_compile", berr, "compile_failed") && ok
	} else {
		checks = append(checks, CheckResult{Name: "engine_compile", Status: "skipped", Code: "earlier_check_failed"})
	}
	// The operator's approved known-good requests must pass with this
	// version (docs/05 section 7); nodes judge them again before going live.
	if ok {
		var nerr error
		for _, c := range snap.Policies() {
			if err := c.JudgeNormal(ctx, 1); err != nil {
				nerr = err
			}
		}
		ok = add("normal_requests", nerr, "normal_request_blocked") && ok
	} else {
		checks = append(checks, CheckResult{Name: "normal_requests", Status: "skipped", Code: "earlier_check_failed"})
	}
	status := "failed"
	if ok {
		status = "passed"
	}
	return s.finishValidation(ctx, tx, val, checks, status)
}

// finishValidation stores the report and its hash. The hash is over the
// report's canonical bytes (policy.Canonical), so anyone can recompute it
// from the stored jsonb, whose own serialization PostgreSQL chooses. The
// report names the Coraza module and CRS tree that compiled the policy.
func (s *Service) finishValidation(ctx context.Context, tx *storage.Tx, val storage.ValidationRow, checks []CheckResult, status string) error {
	raw, err := json.Marshal(map[string]any{"checks": checks, "content_hash": val.ContentHash,
		"validated_at": s.now().UTC().Format(time.RFC3339), "engine": engineIdentity()})
	if err != nil {
		return err
	}
	canonical, hash, err := policy.Canonical(raw)
	if err != nil {
		return err
	}
	return tx.FinishValidation(ctx, val.ID, status, canonical, hash)
}

var engineIdentity = sync.OnceValue(func() map[string]string {
	id := map[string]string{"coraza": "unknown", "crs_tree_sha256": "unknown"}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/corazawaf/coraza/v3" {
				id["coraza"] = d.Version
			}
		}
	}
	if sum, err := coreruleset.TreeSHA256(coreruleset.FS); err == nil {
		id["crs_tree_sha256"] = sum
	}
	return id
})

// DeploymentInput starts a rollout (POST /v1/deployments).
type DeploymentInput struct {
	SiteID        string   `json:"site_id"`
	PolicyID      string   `json:"policy_id"`
	VersionID     string   `json:"version_id"`
	ValidationID  string   `json:"validation_id"`
	TargetNodeIDs []string `json:"target_node_ids"`
	Reason        string   `json:"reason"`
}

// DeploymentView is a deployment as the API returns it.
type DeploymentView struct {
	ID            string  `json:"id"`
	SiteID        string  `json:"site_id"`
	PolicyID      string  `json:"policy_id"`
	VersionID     string  `json:"version_id"`
	ValidationID  string  `json:"validation_id"`
	Kind          string  `json:"kind"`
	RollbackOf    *string `json:"rollback_of"`
	State         string  `json:"state"`
	FailureReason *string `json:"failure_reason"`
	// PartiallyApplied marks a failed deployment that some node activated
	// or may have activated: an activate command was sent and not
	// rejected. It errs toward true, because a node can apply a command it
	// fetched before the failure; node_policy_state shows what each node
	// acknowledged running (docs/08 section 3).
	PartiallyApplied bool       `json:"partially_applied"`
	Nodes            []NodeView `json:"nodes"`
	CreatedAt        time.Time  `json:"created_at"`
	Reason           string     `json:"reason"`
}

// NodeView is one target node's progress. Stage is the node's rollout
// stage: the first node in ID order is the canary (docs/05 section 7).
// History is set on a single deployment only.
type NodeView struct {
	NodeID           string            `json:"node_id"`
	DesiredVersionID string            `json:"desired_version_id"`
	ActiveVersionID  *string           `json:"active_version_id"`
	Phase            string            `json:"phase"`
	ReasonCode       *string           `json:"reason_code"`
	UpdatedAt        time.Time         `json:"updated_at"`
	Stage            string            `json:"stage"`
	History          *[]DeliveryRecord `json:"history,omitempty"`
}

// DeliveryRecord is one command sent to a node and its acknowledgement,
// null until the node acknowledges it. Times are the control server's.
type DeliveryRecord struct {
	Command    string     `json:"command"`
	Generation int64      `json:"generation"`
	IssuedAt   time.Time  `json:"issued_at"`
	DeadlineAt time.Time  `json:"deadline_at"`
	Ack        *AckRecord `json:"ack"`
}

// AckRecord is a node's acknowledgement of a command.
type AckRecord struct {
	Phase      string    `json:"phase"`
	ReceivedAt time.Time `json:"received_at"`
	ReasonCode *string   `json:"reason_code"`
}

// Rollout stages of a target node.
const (
	StageCanary  = "canary"
	StageRollout = "rollout"
)

// CreateDeployment starts a rollout of a version whose validation passed
// for the same content (docs/07 section 3). One deployment per policy may
// be in progress; a second one is a conflict. The deployment.created outbox
// message starts the rollout and AdvanceDeployments drives it.
func (s *Service) CreateDeployment(ctx context.Context, a Actor, key string, in DeploymentInput) (DeploymentView, error) {
	var out DeploymentView
	for _, id := range append([]string{in.SiteID, in.PolicyID, in.VersionID, in.ValidationID}, in.TargetNodeIDs...) {
		if !uuidPattern.MatchString(id) {
			return out, &ValidationError{Problems: []string{"ids must be lowercase UUIDs"}}
		}
	}
	seen := map[string]bool{}
	for _, n := range in.TargetNodeIDs {
		if seen[n] {
			return out, &ValidationError{Problems: []string{"target_node_ids repeats a node"}}
		}
		seen[n] = true
	}
	if len(in.TargetNodeIDs) == 0 || len(in.TargetNodeIDs) > 1000 || len(in.Reason) < 10 || len(in.Reason) > 1000 || hasControl(in.Reason) {
		return out, &ValidationError{Problems: []string{"target_node_ids or reason out of range"}}
	}
	id := storage.NewID()
	err := s.idempotent(ctx, a, key, "POST", "/v1/deployments", in, &out, 202, func(tx *storage.Tx) (any, error) {
		ver, err := tx.GetVersion(ctx, in.VersionID)
		if errors.Is(err, storage.ErrNotFound) || (err == nil && (ver.SiteID != in.SiteID || ver.PolicyID != in.PolicyID)) {
			return nil, &ValidationError{Problems: []string{"version_id does not belong to policy_id and site_id"}}
		}
		if err != nil {
			return nil, err
		}
		val, err := tx.GetValidation(ctx, in.ValidationID, false)
		if errors.Is(err, storage.ErrNotFound) || (err == nil && val.VersionID != ver.ID) {
			return nil, &ValidationError{Problems: []string{"validation_id does not validate version_id"}}
		}
		if err != nil {
			return nil, err
		}
		if val.Status != "passed" || val.ContentHash != ver.ContentHash {
			return nil, &ValidationError{Problems: []string{"the validation has not passed for this content"}}
		}
		if err := versionInScope(ver.Canonical); err != nil {
			return nil, err
		}
		if err := s.sameProxyGeneration(ctx, tx, ver.SiteID, in.TargetNodeIDs); err != nil {
			return nil, err
		}
		err = tx.InsertDeployment(ctx, id, ver.SiteID, ver.PolicyID, ver.ID, ver.ContentHash, val.ID, a.Subject, in.Reason, in.TargetNodeIDs)
		var ref *storage.ErrReference
		if errors.As(err, &ref) {
			return nil, &ValidationError{Problems: []string{"every target node must be assigned to the site"}}
		}
		if err != nil {
			return nil, conflictOn(err)
		}
		payload, _ := json.Marshal(map[string]string{"deployment_id": id})
		if err := tx.Enqueue(ctx, id, KindDeploymentCreated, payload); err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, a, &ver.SiteID, "deployment.create", id, map[string]any{"version_id": ver.ID, "validation_id": val.ID, "nodes": len(in.TargetNodeIDs), "reason": in.Reason}); err != nil {
			return nil, err
		}
		row, err := tx.GetDeployment(ctx, id)
		if err != nil {
			return nil, err
		}
		return deploymentView(row), nil
	})
	return withStages(out), err
}

// GetDeployment returns a deployment and its nodes.
func (s *Service) GetDeployment(ctx context.Context, id string) (DeploymentView, error) {
	var out DeploymentView
	if !uuidPattern.MatchString(id) {
		return out, ErrNotFound
	}
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		// One snapshot, so a node's phase and its acknowledgements agree.
		if err := tx.RepeatableRead(ctx); err != nil {
			return err
		}
		row, err := tx.GetDeployment(ctx, id)
		if errors.Is(err, storage.ErrNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		history, err := tx.DeploymentHistory(ctx, id)
		if err != nil {
			return err
		}
		out = withHistory(deploymentView(row), history)
		return nil
	})
	return out, err
}

func deploymentView(d storage.DeploymentRow) DeploymentView {
	v := DeploymentView{ID: d.ID, SiteID: d.SiteID, PolicyID: d.PolicyID, VersionID: d.VersionID, ValidationID: d.ValidationID,
		Kind: d.Kind, RollbackOf: d.RollbackOf, State: d.State, FailureReason: d.FailureReason, CreatedAt: d.CreatedAt.UTC(), Reason: d.Reason, Nodes: []NodeView{}}
	// d.Nodes is in node ID order, as the rollout worker reads it.
	for i, n := range d.Nodes {
		if d.State == "FAILED" && (n.Phase == "active" || d.ActivationIssued) {
			v.PartiallyApplied = true
		}
		stage := StageRollout
		if i == 0 {
			stage = StageCanary
		}
		v.Nodes = append(v.Nodes, NodeView{NodeID: n.NodeID, DesiredVersionID: n.DesiredVersionID, ActiveVersionID: n.ActiveVersionID,
			Phase: n.Phase, ReasonCode: n.ReasonCode, UpdatedAt: n.UpdatedAt.UTC(), Stage: stage})
	}
	return v
}

// withStages names the stage of nodes in a response stored before stages
// existed, so an idempotent replay after an upgrade still has them; the
// stored nodes are in node ID order.
func withStages(v DeploymentView) DeploymentView {
	for i := range v.Nodes {
		if v.Nodes[i].Stage == "" {
			v.Nodes[i].Stage = StageRollout
			if i == 0 {
				v.Nodes[i].Stage = StageCanary
			}
		}
	}
	return v
}

// withHistory adds each node's commands and acknowledgements.
func withHistory(v DeploymentView, records []storage.DeliveryRecord) DeploymentView {
	by := map[string][]DeliveryRecord{}
	for _, r := range records {
		rec := DeliveryRecord{Command: r.Command, Generation: r.Generation, IssuedAt: r.IssuedAt.UTC(), DeadlineAt: r.DeadlineAt.UTC()}
		if r.AckPhase != nil && r.AckReceivedAt != nil {
			rec.Ack = &AckRecord{Phase: *r.AckPhase, ReceivedAt: r.AckReceivedAt.UTC(), ReasonCode: r.AckReason}
		}
		by[r.NodeID] = append(by[r.NodeID], rec)
	}
	for i := range v.Nodes {
		h := by[v.Nodes[i].NodeID]
		if h == nil {
			h = []DeliveryRecord{}
		}
		v.Nodes[i].History = &h
	}
	return v
}

// ResourceRole returns the actor's role on the site of a version,
// validation, or deployment in one query; missing resources give RoleNone.
func (s *Service) ResourceRole(ctx context.Context, a Actor, kind, id string) (Role, error) {
	if !uuidPattern.MatchString(id) || a.Subject == "" {
		return RoleNone, nil
	}
	var r Role
	err := s.store.InTx(ctx, func(tx *storage.Tx) error {
		var name string
		var err error
		switch kind {
		case "version":
			name, err = tx.VersionRole(ctx, a.Subject, id)
		case "validation":
			name, err = tx.ValidationRole(ctx, a.Subject, id)
		case "deployment":
			name, err = tx.DeploymentRole(ctx, a.Subject, id)
		default:
			return fmt.Errorf("control: unknown resource kind %s", kind)
		}
		r = roleNames[name]
		return err
	})
	return r, err
}

// RollbackInput starts a rollback (POST /v1/deployments/{id}/rollback).
type RollbackInput struct {
	TargetVersionID string `json:"target_version_id"`
	ValidationID    string `json:"validation_id"`
	Reason          string `json:"reason"`
}

// CreateRollback starts a new deployment of an earlier version of the same
// policy to the nodes of deploymentID. The target must have succeeded in an
// earlier deployment of that policy and have a passed validation of its
// content, and every node must have last reported (by heartbeat, or at
// registration) the site's current proxy generation.
// A deployment still in progress is ended as failed with
// rollback_requested; another running deployment of the policy is a
// conflict.
func (s *Service) CreateRollback(ctx context.Context, a Actor, key, deploymentID string, in RollbackInput) (DeploymentView, error) {
	var out DeploymentView
	if !uuidPattern.MatchString(deploymentID) {
		return out, ErrNotFound
	}
	if !uuidPattern.MatchString(in.TargetVersionID) || !uuidPattern.MatchString(in.ValidationID) {
		return out, &ValidationError{Problems: []string{"ids must be lowercase UUIDs"}}
	}
	if len(in.Reason) < 10 || len(in.Reason) > 1000 || hasControl(in.Reason) {
		return out, &ValidationError{Problems: []string{"reason out of range"}}
	}
	id := storage.NewID()
	err := s.idempotent(ctx, a, key, "POST", "/v1/deployments/"+deploymentID+"/rollback", in, &out, 202, func(tx *storage.Tx) (any, error) {
		cur, err := tx.GetDeployment(ctx, deploymentID)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		// Serialize with other deployment changes of the policy, then
		// re-read the deployment under its own lock.
		if err := tx.LockPolicy(ctx, cur.PolicyID); err != nil {
			return nil, err
		}
		if cur, err = tx.LockDeploymentWait(ctx, deploymentID); err != nil {
			return nil, err
		}
		ver, err := tx.GetVersion(ctx, in.TargetVersionID)
		if errors.Is(err, storage.ErrNotFound) || (err == nil && ver.PolicyID != cur.PolicyID) {
			return nil, &ValidationError{Problems: []string{"target_version_id is not a version of the deployment's policy"}}
		}
		if err != nil {
			return nil, err
		}
		if ver.ID == cur.VersionID {
			return nil, &ValidationError{Problems: []string{"target_version_id is the version being rolled back"}}
		}
		ok, err := tx.VersionSucceededBefore(ctx, cur.PolicyID, ver.ID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &ValidationError{Problems: []string{"target_version_id was never deployed successfully"}}
		}
		val, err := tx.GetValidation(ctx, in.ValidationID, false)
		if errors.Is(err, storage.ErrNotFound) || (err == nil && (val.VersionID != ver.ID || val.Status != "passed" || val.ContentHash != ver.ContentHash)) {
			return nil, &ValidationError{Problems: []string{"validation_id is not a passed validation of target_version_id"}}
		}
		if err != nil {
			return nil, err
		}
		if err := versionInScope(ver.Canonical); err != nil {
			return nil, err
		}
		nodes := make([]string, 0, len(cur.Nodes))
		for _, n := range cur.Nodes {
			nodes = append(nodes, n.NodeID)
		}
		if err := s.sameProxyGeneration(ctx, tx, cur.SiteID, nodes); err != nil {
			return nil, err
		}
		// Rolling back a deployment still in progress ends it as failed
		// with rollback_requested in this transaction; its remaining
		// commands leave the nodes' desired state (docs/05 section 6).
		switch cur.State {
		case "CREATED", "PREPARING", "CANARY", "ROLLING_OUT":
			reason := FailRollbackRequested
			if err := tx.SetDeploymentState(ctx, cur.ID, "FAILED", &reason); err != nil {
				return nil, err
			}
			if err := s.audit(ctx, tx, a, &cur.SiteID, "deployment.fail", cur.ID, map[string]any{"from": cur.State, "failure_reason": reason}); err != nil {
				return nil, err
			}
		}
		err = tx.InsertRollback(ctx, id, cur.SiteID, cur.PolicyID, ver.ID, ver.ContentHash, val.ID, a.Subject, in.Reason, cur.ID, nodes)
		var ref *storage.ErrReference
		if errors.As(err, &ref) {
			return nil, &ValidationError{Problems: []string{"a node of the deployment is no longer assigned to the site"}}
		}
		if err != nil {
			return nil, conflictOn(err)
		}
		payload, _ := json.Marshal(map[string]string{"deployment_id": id})
		if err := tx.Enqueue(ctx, id, KindDeploymentCreated, payload); err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, a, &cur.SiteID, "deployment.rollback", id, map[string]any{"rollback_of": cur.ID, "version_id": ver.ID, "reason": in.Reason}); err != nil {
			return nil, err
		}
		row, err := tx.GetDeployment(ctx, id)
		if err != nil {
			return nil, err
		}
		return deploymentView(row), nil
	})
	return withStages(out), err
}

// sameProxyGeneration refuses target nodes that do not serve the site's
// current proxy generation; the bundle is built for that generation.
func (s *Service) sameProxyGeneration(ctx context.Context, tx *storage.Tx, siteID string, nodes []string) error {
	off, err := tx.NodesOffGeneration(ctx, siteID, nodes)
	if err != nil {
		return err
	}
	if len(off) > 0 {
		return &ValidationError{Problems: []string{"target nodes do not serve the site's current proxy generation"}}
	}
	return nil
}

// versionInScope refuses to deploy or roll back to a version outside the
// v0.1 support scope (ADR022), even with a validation that passed before
// the scope narrowed; validations do not expire. Parse, not Validate, so an
// exception that expired since does not block a rollback.
func versionInScope(canonical []byte) error {
	p, err := policy.Parse(canonical)
	if err == nil {
		err = p.CheckSupported()
	}
	if err != nil {
		return &ValidationError{Problems: []string{err.Error()}}
	}
	return nil
}
