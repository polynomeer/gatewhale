//go:build postgres

package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/storage"
)

type rollout struct {
	fixture
	pub   ed25519.PublicKey
	nodes []string
	depID string
}

// newRollout creates validated version, n nodes of the site, and a
// deployment to all of them, with a signer and a zero canary window.
func newRollout(t *testing.T, n int) rollout {
	t.Helper()
	f := newFixture(t, "policy.detect-only.json")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.svc.SetBundleSigner(bundle.Signer{KeyID: "release-1", Key: priv})
	f.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, CanaryWindow: 0, HeartbeatFresh: time.Hour})
	v := f.validate(t, "val")
	drain(t, f.svc)
	r := rollout{fixture: f, pub: pub}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("00000000-0000-4000-8000-0000000000e%d", i+1)
		f.pool.Exec(ctx, `INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,$2,$2,1)`, id, fmt.Sprintf("node-%d", i+1))
		f.pool.Exec(ctx, `INSERT INTO node_sites (node_id,site_id) VALUES ($1,$2)`, id, f.siteID)
		r.nodes = append(r.nodes, id)
	}
	for _, n := range r.nodes {
		r.heartbeat(t, n)
	}
	d, err := f.svc.CreateDeployment(ctx, alice, idem("d1"), DeploymentInput{SiteID: f.siteID, PolicyID: f.policyID,
		VersionID: f.versionID, ValidationID: v.ID, TargetNodeIDs: r.nodes, Reason: "roll out the first version"})
	if err != nil {
		t.Fatal(err)
	}
	r.depID = d.ID
	return r
}

func drain(t *testing.T, s *Service) {
	t.Helper()
	for i := 0; i < 20; i++ {
		found, err := s.ProcessOutbox(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			return
		}
	}
	t.Fatal("outbox did not drain")
}

func (r rollout) state(t *testing.T) DeploymentView {
	t.Helper()
	d, err := r.svc.GetDeployment(ctx, r.depID)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (r rollout) advance(t *testing.T) int {
	t.Helper()
	n, err := r.svc.AdvanceDeployments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// ack acknowledges the node's command for phase as the node API does.
func (r rollout) ack(t *testing.T, node, phase, result string) {
	t.Helper()
	var delivery string
	if err := r.pool.QueryRow(ctx, `SELECT delivery_id FROM node_deliveries WHERE deployment_id=$1 AND node_id=$2 AND phase=$3 ORDER BY generation DESC LIMIT 1`,
		r.depID, node, phase).Scan(&delivery); err != nil {
		t.Fatalf("no %s command for %s: %v", phase, node, err)
	}
	var reason *string
	if result == "rejected" {
		code := "compile_failed"
		reason = &code
	}
	err := r.svc.store.InTx(ctx, func(tx *storage.Tx) error {
		d, err := tx.NodeDelivery(ctx, node, delivery)
		if err != nil {
			return err
		}
		if _, err := tx.RecordAck(ctx, d, node, result, fmt.Sprintf("%064x", time.Now().UnixNano()), []byte(`{}`)); err != nil {
			return err
		}
		_, err = tx.ApplyAck(ctx, d, node, result, reason)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (r rollout) heartbeat(t *testing.T, node string) {
	t.Helper()
	if err := r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, node, true) }); err != nil {
		t.Fatal(err)
	}
}

func (r rollout) commands(t *testing.T, node string) []string {
	t.Helper()
	rows, _ := r.pool.Query(ctx, `SELECT phase || ':' || generation FROM node_deliveries WHERE node_id=$1 ORDER BY generation`, node)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func TestRolloutThroughCanaryToSuccess(t *testing.T) {
	r := newRollout(t, 2)
	drain(t, r.svc)
	if st := r.state(t); st.State != "PREPARING" {
		t.Fatalf("after start: %s", st.State)
	}
	// The signed bundle verifies against the signing key for the site's
	// proxy generation and the deployed version.
	var digest string
	var content []byte
	r.pool.QueryRow(ctx, `SELECT b.digest, b.content FROM bundles b JOIN node_deliveries d ON d.bundle_digest=b.digest WHERE d.deployment_id=$1 LIMIT 1`, r.depID).Scan(&digest, &content)
	if _, err := bundle.Verify(content, map[string]ed25519.PublicKey{"release-1": r.pub}, bundle.Expect{SiteID: r.siteID, PolicyID: r.policyID,
		VersionID: r.versionID, Digest: digest, EngineVersion: buildinfo.EngineVersion, CRSCommit: buildinfo.CRSCommit, ProxyGeneration: 1}, bundle.DefaultLimits); err != nil {
		t.Fatalf("deployment bundle does not verify: %v", err)
	}
	if r.advance(t) != 0 {
		t.Fatal("advanced without acknowledgements")
	}
	r.ack(t, r.nodes[0], "prepare", "prepared")
	if r.advance(t) != 0 || r.state(t).State != "PREPARING" {
		t.Fatal("advanced with one node prepared")
	}
	r.ack(t, r.nodes[1], "prepare", "prepared")
	if r.advance(t) != 1 || r.state(t).State != "CANARY" {
		t.Fatalf("all prepared: %s", r.state(t).State)
	}
	// Only the canary is told to activate.
	if got := r.commands(t, r.nodes[1]); len(got) != 1 {
		t.Fatalf("non-canary commands %v", got)
	}
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false) })
	r.ack(t, r.nodes[0], "activate", "active")
	if r.advance(t) != 0 {
		t.Fatal("rolled out while the canary reports unready")
	}
	r.heartbeat(t, r.nodes[0])
	if r.advance(t) != 1 || r.state(t).State != "ROLLING_OUT" {
		t.Fatalf("canary healthy: %s", r.state(t).State)
	}
	r.ack(t, r.nodes[1], "activate", "active")
	if r.advance(t) != 1 || r.state(t).State != "SUCCEEDED" {
		t.Fatalf("all active: %s", r.state(t).State)
	}
	if got := fmt.Sprint(r.commands(t, r.nodes[0])); got != "[prepare:1 activate:2]" {
		t.Fatalf("canary commands %s", got)
	}
	var transitions int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE resource_id=$1 AND actor='system:deployment-worker'`, r.depID).Scan(&transitions)
	if transitions != 4 {
		t.Fatalf("%d worker audit records, want 4", transitions)
	}
}

func TestCanaryGate(t *testing.T) {
	r := newRollout(t, 2)
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, CanaryWindow: time.Hour, HeartbeatFresh: time.Hour})
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	r.advance(t)
	r.ack(t, r.nodes[0], "activate", "active")
	r.heartbeat(t, r.nodes[0])
	if r.advance(t) != 0 || r.state(t).State != "CANARY" {
		t.Fatal("rolled out before the canary window")
	}
	// A canary that stopped reporting ready holds the rollout.
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, CanaryWindow: 0, HeartbeatFresh: time.Hour})
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false) })
	if r.advance(t) != 0 || r.state(t).State != "CANARY" {
		t.Fatal("rolled out with an unready canary")
	}
}

func TestRolloutFailures(t *testing.T) {
	t.Run("rejected", func(t *testing.T) {
		r := newRollout(t, 2)
		drain(t, r.svc)
		r.ack(t, r.nodes[0], "prepare", "prepared")
		r.ack(t, r.nodes[1], "prepare", "rejected")
		if r.advance(t) != 1 {
			t.Fatal("rejection not applied")
		}
		if st := r.state(t); st.State != "FAILED" || st.FailureReason == nil || *st.FailureReason != FailNodeRejected {
			t.Fatalf("state %s %v", st.State, st.FailureReason)
		}
		if got := r.commands(t, r.nodes[0]); len(got) != 1 {
			t.Fatalf("a failed deployment issued %v", got)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		r := newRollout(t, 2)
		r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Millisecond, ActivateTimeout: time.Hour, HeartbeatFresh: time.Hour})
		drain(t, r.svc)
		time.Sleep(20 * time.Millisecond)
		r.ack(t, r.nodes[0], "prepare", "prepared") // too late: recorded without effect
		if r.advance(t) != 1 {
			t.Fatal("deadline not applied")
		}
		if st := r.state(t); st.State != "FAILED" || *st.FailureReason != FailDeadlineExceeded {
			t.Fatalf("state %s", st.State)
		}
	})
	t.Run("single node", func(t *testing.T) {
		r := newRollout(t, 1)
		drain(t, r.svc)
		r.ack(t, r.nodes[0], "prepare", "prepared")
		r.advance(t)
		r.ack(t, r.nodes[0], "activate", "active")
		r.heartbeat(t, r.nodes[0])
		if r.advance(t) != 1 || r.state(t).State != "SUCCEEDED" {
			t.Fatalf("single node: %s", r.state(t).State)
		}
		var single bool
		r.pool.QueryRow(ctx, `SELECT (detail->>'single_node')::boolean FROM audit_events WHERE resource_id=$1 AND action='deployment.canary'`, r.depID).Scan(&single)
		if !single {
			t.Fatal("a single-node canary is not marked as having no canary effect")
		}
	})
}

// A worker that stops between transitions loses nothing: a new service on
// the same database resumes, and concurrent workers apply each transition
// once (docs/05 section 6).
func TestRolloutResumesAfterRestart(t *testing.T) {
	r := newRollout(t, 2)
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")

	restarted := NewService(storage.NewStore(r.pool))
	restarted.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, HeartbeatFresh: time.Hour})
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := restarted.AdvanceDeployments(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if st := r.state(t); st.State != "CANARY" {
		t.Fatalf("after restart: %s", st.State)
	}
	var canaries, activates int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE resource_id=$1 AND action='deployment.canary'`, r.depID).Scan(&canaries)
	r.pool.QueryRow(ctx, `SELECT count(*) FROM node_deliveries WHERE deployment_id=$1 AND phase='activate'`, r.depID).Scan(&activates)
	if canaries != 1 || activates != 1 {
		t.Fatalf("%d canary transitions and %d activate commands, want 1 each", canaries, activates)
	}
}

// Node generations only grow, across deployments and concurrent issuers.
func TestNodeGenerationsAreMonotonic(t *testing.T) {
	r := newRollout(t, 1)
	drain(t, r.svc)
	var digest string
	r.pool.QueryRow(ctx, `SELECT bundle_digest FROM node_deliveries WHERE deployment_id=$1`, r.depID).Scan(&digest)
	var wg sync.WaitGroup
	gens := make(chan int64, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.svc.store.InTx(ctx, func(tx *storage.Tx) error {
				g, err := tx.IssueDelivery(ctx, storage.NewDelivery{DeliveryID: storage.NewID(), NodeID: r.nodes[0], DeploymentID: r.depID,
					SiteID: r.siteID, PolicyID: r.policyID, VersionID: r.versionID, Phase: "prepare", BundleDigest: digest,
					ProxyGeneration: 1, Deadline: time.Now().Add(time.Hour)})
				if err == nil {
					gens <- g
				}
				return err
			})
		}()
	}
	wg.Wait()
	close(gens)
	seen := map[int64]bool{}
	for g := range gens {
		if seen[g] || g < 2 {
			t.Fatalf("generation %d repeated or not above the first command", g)
		}
		seen[g] = true
	}
	if len(seen) != 10 {
		t.Fatalf("%d distinct generations, want 10", len(seen))
	}
}

// A failed deployment withdraws its remaining commands, and a canary that
// never becomes healthy ends the deployment instead of holding the policy.
func TestFailureWithdrawsCommandsAndCanaryTimesOut(t *testing.T) {
	r := newRollout(t, 2)
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	r.advance(t)
	var pending int
	r.pool.QueryRow(ctx, `SELECT count(*) FROM node_deliveries WHERE deployment_id=$1 AND phase='activate'`, r.depID).Scan(&pending)
	if pending != 1 {
		t.Fatalf("%d activate commands", pending)
	}
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Millisecond, CanaryWindow: time.Millisecond, HeartbeatFresh: time.Hour})
	r.ack(t, r.nodes[0], "activate", "active")
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false) })
	time.Sleep(20 * time.Millisecond)
	if r.advance(t) != 1 {
		t.Fatal("an unhealthy canary did not time out")
	}
	if st := r.state(t); st.State != "FAILED" || *st.FailureReason != FailDeadlineExceeded {
		t.Fatalf("state %s", st.State)
	}

	// A second rollout fails while node 2 still has an unacknowledged
	// command; the command leaves node 2's desired state.
	r2 := newRollout(t, 2)
	drain(t, r2.svc)
	r2.ack(t, r2.nodes[0], "prepare", "rejected")
	var listed int
	count := func() int {
		r2.svc.store.InTx(ctx, func(tx *storage.Tx) error {
			ds, _, err := tx.PendingDeliveries(ctx, r2.nodes[1], 100)
			listed = len(ds)
			return err
		})
		return listed
	}
	if count() != 1 {
		t.Fatal("node 2 has no pending prepare before the failure")
	}
	r2.advance(t)
	if r2.state(t).State != "FAILED" || count() != 0 {
		t.Fatalf("state %s, node 2 still lists %d commands", r2.state(t).State, listed)
	}
}

func TestUnhealthyTargetsHoldTheCanary(t *testing.T) {
	r := newRollout(t, 2)
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, HeartbeatFresh: time.Hour})
	drain(t, r.svc)
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[1], false) })
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	if r.advance(t) != 0 || r.state(t).State != "PREPARING" {
		t.Fatal("canary activated with an unready target")
	}
	r.heartbeat(t, r.nodes[1])
	if r.advance(t) != 1 || r.state(t).State != "CANARY" {
		t.Fatal("canary not activated once every target was ready")
	}
}
