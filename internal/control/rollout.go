package control

import (
	"context"
	"errors"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/storage"
)

// RolloutConfig sets the deployment worker's deadlines and canary gate.
type RolloutConfig struct {
	// PrepareTimeout and ActivateTimeout bound how long a node may take to
	// acknowledge a command; a node that misses it fails the deployment.
	PrepareTimeout  time.Duration
	ActivateTimeout time.Duration
	// CanaryWindow is how long the canary node must run the new version,
	// ready and heartbeating within HeartbeatFresh, before the rest of the
	// nodes activate it (docs/05 section 7).
	CanaryWindow   time.Duration
	HeartbeatFresh time.Duration
}

// DefaultRollout are the initial values: two minutes per phase and the
// five minute canary window of docs/05 section 7.
var DefaultRollout = RolloutConfig{PrepareTimeout: 2 * time.Minute, ActivateTimeout: 2 * time.Minute,
	CanaryWindow: 5 * time.Minute, HeartbeatFresh: 15 * time.Second}

// workerActor records the worker's transitions in the audit log.
var workerActor = Actor{Subject: "system:deployment-worker"}

// Failure reasons of a FAILED deployment.
const (
	FailNodeRejected     = "node_rejected"
	FailDeadlineExceeded = "deadline_exceeded"
	FailInternalError    = "internal_error"
	// FailRollbackRequested ends a running deployment that is rolled back.
	FailRollbackRequested = "rollback_requested"
)

// SetBundleSigner sets the key deployments sign bundles with. Without one
// the service does not start rollouts.
func (s *Service) SetBundleSigner(sg bundle.Signer) { s.signer = &sg }

// SetRollout replaces the rollout deadlines and canary gate.
func (s *Service) SetRollout(c RolloutConfig) { s.rollout = c }

// startDeployment handles deployment.created: it signs the bundle of the
// version for the site's proxy generation and sends prepare commands to
// every target node, then moves the deployment to PREPARING, all in the
// outbox message's transaction. A deployment that already left CREATED is
// left as is, so a repeated message changes nothing.
func (s *Service) startDeployment(ctx context.Context, tx *storage.Tx, id string) error {
	d, err := tx.LockDeployment(ctx, id)
	if err != nil {
		return err
	}
	if d.State != "CREATED" {
		return nil
	}
	if s.signer == nil {
		return errors.New("control: no bundle signing key configured")
	}
	canonical, err := tx.VersionCanonical(ctx, d.VersionID)
	if err != nil {
		return err
	}
	proxyGen, err := tx.SiteProxyGeneration(ctx, d.SiteID)
	if err != nil {
		return err
	}
	b, digest, err := bundle.Build(*s.signer, bundle.Manifest{SiteID: d.SiteID, PolicyID: d.PolicyID, PolicyVersionID: d.VersionID,
		EngineVersion: buildinfo.EngineVersion, CRSCommit: buildinfo.CRSCommit, ProxyGeneration: uint64(proxyGen)}, canonical)
	if err != nil {
		return err
	}
	if err := tx.InsertBundle(ctx, digest, d.SiteID, d.PolicyID, d.VersionID, b); err != nil {
		return err
	}
	now, err := tx.Now(ctx)
	if err != nil {
		return err
	}
	for _, n := range d.Nodes {
		if _, err := tx.IssueDelivery(ctx, storage.NewDelivery{DeliveryID: storage.NewID(), NodeID: n.NodeID, DeploymentID: d.ID,
			SiteID: d.SiteID, PolicyID: d.PolicyID, VersionID: d.VersionID, Phase: "prepare", BundleDigest: digest,
			ProxyGeneration: proxyGen, Deadline: now.Add(s.rollout.PrepareTimeout)}); err != nil {
			return err
		}
	}
	if err := tx.SetDeploymentState(ctx, d.ID, "PREPARING", nil); err != nil {
		return err
	}
	return s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.prepare", d.ID,
		map[string]any{"bundle_digest": digest, "proxy_generation": proxyGen, "nodes": len(d.Nodes)})
}

// giveUpDeployment fails a deployment whose start could not be processed.
func (s *Service) giveUpDeployment(ctx context.Context, tx *storage.Tx, id string) error {
	d, err := tx.GetDeployment(ctx, id)
	if err != nil || d.State != "CREATED" {
		return err
	}
	return s.fail(ctx, tx, d, FailInternalError)
}

func (s *Service) fail(ctx context.Context, tx *storage.Tx, d storage.DeploymentRow, reason string) error {
	if err := tx.SetDeploymentState(ctx, d.ID, "FAILED", &reason); err != nil {
		return err
	}
	return s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.fail", d.ID, map[string]any{"from": d.State, "failure_reason": reason})
}

// AdvanceDeployments moves every running deployment as far as the node
// acknowledgements allow and returns how many changed state. It keeps no
// state of its own: everything comes from the database, so a restarted
// worker resumes where the last one stopped (docs/05 section 6). Each
// deployment is advanced in its own transaction under a row lock that
// other workers skip.
func (s *Service) AdvanceDeployments(ctx context.Context) (int, error) {
	var ids []string
	after := "00000000-0000-0000-0000-000000000000"
	for {
		var page []string
		if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
			var err error
			page, err = tx.RunningDeployments(ctx, after, 100)
			return err
		}); err != nil {
			return 0, err
		}
		ids = append(ids, page...)
		if len(page) < 100 {
			break
		}
		after = page[len(page)-1]
	}
	changed := 0
	var errs []error
	for _, id := range ids {
		err := s.store.InTx(ctx, func(tx *storage.Tx) error {
			d, err := tx.LockDeployment(ctx, id)
			if errors.Is(err, storage.ErrLocked) {
				return nil
			}
			if err != nil {
				return err
			}
			moved, err := s.advance(ctx, tx, d)
			if moved {
				changed++
			}
			return err
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return changed, errors.Join(errs...)
}

// advance applies the transitions of docs/05 section 6 that the current
// acknowledgements allow. The first node in ID order is the canary.
func (s *Service) advance(ctx context.Context, tx *storage.Tx, d storage.DeploymentRow) (bool, error) {
	if d.State == "CREATED" || len(d.Nodes) == 0 {
		// CREATED is started by its outbox message.
		return false, nil
	}
	now, err := tx.Now(ctx)
	if err != nil {
		return false, err
	}
	issued, err := tx.DeploymentDeliveries(ctx, d.ID)
	if err != nil {
		return false, err
	}
	latest := map[[2]string]storage.IssuedDelivery{}
	for _, i := range issued {
		latest[[2]string{i.NodeID, i.Phase}] = i
	}
	for _, n := range d.Nodes {
		if n.Phase == "rejected" {
			return true, s.fail(ctx, tx, d, FailNodeRejected)
		}
	}
	// overdue reports a node whose command for phase passed its deadline
	// without the acknowledgement the deployment waits for.
	overdue := func(n storage.DeploymentNodeRow, phase, want string) bool {
		i, ok := latest[[2]string{n.NodeID, phase}]
		return ok && n.Phase != want && !now.Before(i.Deadline)
	}
	activate := func(n storage.DeploymentNodeRow) error {
		prep, ok := latest[[2]string{n.NodeID, "prepare"}]
		if !ok {
			return errors.New("control: node has no prepare command")
		}
		if _, issued := latest[[2]string{n.NodeID, "activate"}]; issued {
			return nil
		}
		_, err := tx.IssueDelivery(ctx, storage.NewDelivery{DeliveryID: storage.NewID(), NodeID: n.NodeID, DeploymentID: d.ID,
			SiteID: d.SiteID, PolicyID: d.PolicyID, VersionID: d.VersionID, Phase: "activate", BundleDigest: prep.BundleDigest,
			ProxyGeneration: proxyGenerationOf(issued, n.NodeID), Deadline: now.Add(s.rollout.ActivateTimeout)})
		return err
	}
	canary := d.Nodes[0]
	moved := false
	// status reports whether a node's heartbeat arrived recently, whether
	// it is ready, and whether it runs no policy at all; a node without any
	// valid policy is unready until a deployment gives it one (T20).
	status := func(n storage.DeploymentNodeRow) (fresh, ready, empty bool, err error) {
		st, err := tx.NodeSeen(ctx, n.NodeID)
		fresh = err == nil && st.LastSeen != nil && now.Sub(*st.LastSeen) <= s.rollout.HeartbeatFresh
		return fresh, fresh && st.Ready, st.ActivePolicies == 0, err
	}

	switch d.State {
	case "PREPARING":
		all := true
		for _, n := range d.Nodes {
			if n.Phase != "prepared" {
				all = false
				if overdue(n, "prepare", "prepared") {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
			}
		}
		if !all {
			return false, nil
		}
		// Every target must be heartbeating and ready before the canary
		// activates (docs/05 section 6, minimum healthy nodes); the prepare
		// deadline still bounds the wait. A node that runs no policy at all
		// is exempt from readiness, because it cannot be ready until it
		// receives one (T20).
		for _, n := range d.Nodes {
			fresh, ready, empty, err := status(n)
			if err != nil {
				return false, err
			}
			if !fresh || (!ready && !empty) {
				if i := latest[[2]string{n.NodeID, "prepare"}]; !now.Before(i.Deadline) {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
				return false, nil
			}
		}
		if err := activate(canary); err != nil {
			return false, err
		}
		if err := tx.SetDeploymentState(ctx, d.ID, "CANARY", nil); err != nil {
			return false, err
		}
		// With one node the canary is the whole deployment; it has no
		// canary effect and is recorded as such (docs/05 section 7).
		return true, s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.canary", d.ID,
			map[string]any{"canary_node_id": canary.NodeID, "single_node": len(d.Nodes) == 1})

	case "CANARY":
		if canary.Phase != "active" {
			if overdue(canary, "activate", "active") {
				return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
			}
			return false, nil
		}
		_, ok, _, err := status(canary)
		if err != nil {
			return false, err
		}
		if now.Sub(canary.UpdatedAt) < s.rollout.CanaryWindow || !ok {
			// A canary that is not healthy by the end of the window plus
			// the activate timeout ends the deployment instead of holding
			// the policy forever (docs/05 section 7).
			if !now.Before(canary.UpdatedAt.Add(s.rollout.CanaryWindow + s.rollout.ActivateTimeout)) {
				return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
			}
			return false, nil
		}
		for _, n := range d.Nodes[1:] {
			if err := activate(n); err != nil {
				return false, err
			}
		}
		if err := tx.SetDeploymentState(ctx, d.ID, "ROLLING_OUT", nil); err != nil {
			return false, err
		}
		if err := s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.roll_out", d.ID, map[string]any{"nodes": len(d.Nodes) - 1}); err != nil {
			return false, err
		}
		moved = true
		fallthrough

	case "ROLLING_OUT":
		// Success needs every node's real active acknowledgement and every
		// node ready again; a node that is not ready by its activate
		// deadline fails the deployment.
		for _, n := range d.Nodes {
			if n.Phase != "active" {
				if overdue(n, "activate", "active") {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
				return moved, nil
			}
			_, ready, _, err := status(n)
			if err != nil {
				return false, err
			}
			if !ready {
				if i := latest[[2]string{n.NodeID, "activate"}]; !now.Before(i.Deadline) {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
				return moved, nil
			}
		}
		if err := tx.SetDeploymentState(ctx, d.ID, "SUCCEEDED", nil); err != nil {
			return false, err
		}
		return true, s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.succeed", d.ID, map[string]any{"nodes": len(d.Nodes)})
	}
	return false, nil
}

// proxyGenerationOf returns the proxy generation of the node's prepare
// command, which the activate command repeats.
func proxyGenerationOf(issued []storage.IssuedDelivery, nodeID string) int64 {
	for _, i := range issued {
		if i.NodeID == nodeID && i.Phase == "prepare" {
			return i.ProxyGeneration
		}
	}
	return 0
}
