//go:build postgres

package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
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
	payload := []byte(`{"reason_code":null}`)
	if result == "rejected" {
		code := "compile_failed"
		reason = &code
		payload = []byte(`{"reason_code":"compile_failed"}`)
	}
	err := r.svc.store.InTx(ctx, func(tx *storage.Tx) error {
		d, err := tx.NodeDelivery(ctx, node, delivery)
		if err != nil {
			return err
		}
		if _, err := tx.RecordAck(ctx, d, node, result, fmt.Sprintf("%064x", time.Now().UnixNano()), payload); err != nil {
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
	if err := r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, node, true, 1, 1) }); err != nil {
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
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false, 1, 1) })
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
	// prepare, canary, canary_result, roll_out, succeed
	if transitions != 5 {
		t.Fatalf("%d worker audit records, want 5", transitions)
	}
}

// A single deployment names each node's stage and lists its commands with
// their acknowledgements; a list leaves the history out.
func TestDeploymentStagesAndHistory(t *testing.T) {
	r := newRollout(t, 3)
	drain(t, r.svc)
	for _, n := range r.nodes {
		r.ack(t, n, "prepare", "prepared")
		r.heartbeat(t, n)
	}
	if r.advance(t) != 1 || r.state(t).State != "CANARY" {
		t.Fatalf("not at the canary: %s", r.state(t).State)
	}
	st := r.state(t)
	if len(st.Nodes) != 3 || st.Nodes[0].Stage != StageCanary || st.Nodes[1].Stage != StageRollout || st.Nodes[2].Stage != StageRollout ||
		st.Nodes[0].NodeID > st.Nodes[1].NodeID {
		t.Fatalf("stages: %+v", st.Nodes)
	}
	canary := *st.Nodes[0].History
	if len(canary) != 2 || canary[0].Command != "prepare" || canary[0].Ack == nil || canary[0].Ack.Phase != "prepared" ||
		canary[0].Ack.ReceivedAt.Before(canary[0].IssuedAt) || canary[1].Command != "activate" || canary[1].Ack != nil ||
		canary[1].Generation <= canary[0].Generation || !canary[1].DeadlineAt.After(canary[1].IssuedAt) {
		t.Fatalf("canary history: %+v", canary)
	}
	if h := *st.Nodes[1].History; len(h) != 1 || h[0].Command != "prepare" || h[0].Ack == nil {
		t.Fatalf("rollout node history: %+v", h)
	}
	// A refusal keeps its reason in the history.
	r.ack(t, st.Nodes[0].NodeID, "activate", "rejected")
	canary = *r.state(t).Nodes[0].History
	if a := canary[1].Ack; a == nil || a.Phase != "rejected" || a.ReasonCode == nil || *a.ReasonCode != "compile_failed" {
		t.Fatalf("refused activation: %+v", canary[1])
	}
	page, err := r.svc.ListDeployments(ctx, r.siteID, "", 10, "")
	if err != nil || len(page.Items) != 1 || page.Items[0].Nodes[0].History != nil || page.Items[0].Nodes[0].Stage != StageCanary {
		t.Fatalf("list: %v %+v", err, page.Items)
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
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, CanaryWindow: 0, HeartbeatFresh: time.Hour, CanaryDeadline: time.Hour})
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false, 1, 1) })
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
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false, 1, 1) })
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

func TestSilentTargetsHoldTheCanary(t *testing.T) {
	r := newRollout(t, 2)
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Hour, HeartbeatFresh: 200 * time.Millisecond})
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	time.Sleep(300 * time.Millisecond)
	r.heartbeat(t, r.nodes[0])
	if r.advance(t) != 0 || r.state(t).State != "PREPARING" {
		t.Fatal("canary activated while a target was silent")
	}
	// A target that runs a policy but reports unready (a stalled engine, a
	// cache that failed verification) holds the canary.
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[1], false, 1, 1) })
	if r.advance(t) != 0 || r.state(t).State != "PREPARING" {
		t.Fatal("canary activated while a target with a policy was unready")
	}
	// A target that heartbeats but runs no policy at all is unready only
	// because it has none, and may receive the deployment (T20).
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[1], false, 1, 0) })
	if r.advance(t) != 1 || r.state(t).State != "CANARY" {
		t.Fatal("canary not activated for a target that runs no policy")
	}
}

// runToSuccess drives the rollout through every phase with healthy nodes.
func (r rollout) runToSuccess(t *testing.T) {
	t.Helper()
	drain(t, r.svc)
	for _, n := range r.nodes {
		r.ack(t, n, "prepare", "prepared")
	}
	r.advance(t)
	r.ack(t, r.nodes[0], "activate", "active")
	r.heartbeat(t, r.nodes[0])
	r.advance(t)
	for _, n := range r.nodes[1:] {
		r.ack(t, n, "activate", "active")
	}
	r.advance(t)
	if st := r.state(t); st.State != "SUCCEEDED" {
		t.Fatalf("rollout did not succeed: %s", st.State)
	}
}

// newVersion adds a validated version of the fixture's policy.
func (r rollout) newVersion(t *testing.T, label string) (string, string) {
	t.Helper()
	b, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["site_id"], doc["route_id"], doc["mode"] = r.siteID, r.routeID, "block"
	content, _ := json.Marshal(doc)
	ver, err := r.svc.CreateVersion(ctx, alice, idem("v-"+label), r.policyID, VersionInput{Content: content, Reason: "second version under test"})
	if err != nil {
		t.Fatal(err)
	}
	val, err := r.svc.RequestValidation(ctx, alice, idem("val-"+label), ver.ID, ValidationInput{Reason: "check before rollout"})
	if err != nil {
		t.Fatal(err)
	}
	drain(t, r.svc)
	return ver.ID, val.ID
}

func (r rollout) activeOn(t *testing.T, node string) string {
	t.Helper()
	var v string
	r.pool.QueryRow(ctx, `SELECT active_version_id FROM node_policy_state WHERE node_id=$1 AND policy_id=$2`, node, r.policyID).Scan(&v)
	return v
}

// T25: a deployment that some nodes activated shows its partial state,
// and a rollback is a new deployment whose success needs the previous
// version's real active acknowledgements (docs/05 section 6).
func TestT25PartialFailureAndRollback(t *testing.T) {
	r := newRollout(t, 2)
	v1 := r.versionID
	r.runToSuccess(t)
	v1Validation := r.state(t).ValidationID

	v2, v2Validation := r.newVersion(t, "2")
	d2, err := r.svc.CreateDeployment(ctx, alice, idem("d2"), DeploymentInput{SiteID: r.siteID, PolicyID: r.policyID,
		VersionID: v2, ValidationID: v2Validation, TargetNodeIDs: r.nodes, Reason: "roll out the second version"})
	if err != nil {
		t.Fatal(err)
	}
	r.depID = d2.ID
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	r.advance(t)
	r.ack(t, r.nodes[0], "activate", "active")
	r.advance(t) // ROLLING_OUT
	r.ack(t, r.nodes[1], "activate", "rejected")
	r.advance(t)
	st := r.state(t)
	if st.State != "FAILED" || *st.FailureReason != FailNodeRejected || !st.PartiallyApplied {
		t.Fatalf("partial failure: %+v", st)
	}
	byNode := map[string]NodeView{}
	for _, n := range st.Nodes {
		byNode[n.NodeID] = n
	}
	if n := byNode[r.nodes[0]]; n.Phase != "active" || n.ActiveVersionID == nil || *n.ActiveVersionID != v2 {
		t.Fatalf("activated node %+v", n)
	}
	if n := byNode[r.nodes[1]]; n.Phase != "rejected" || n.ReasonCode == nil || *n.ReasonCode != "compile_failed" {
		t.Fatalf("rejecting node %+v", n)
	}
	if r.activeOn(t, r.nodes[0]) != v2 || r.activeOn(t, r.nodes[1]) != v1 {
		t.Fatal("node policy state does not show the mixed versions")
	}

	rb, err := r.svc.CreateRollback(ctx, alice, idem("rb"), d2.ID, RollbackInput{TargetVersionID: v1, ValidationID: v1Validation, Reason: "return to the first version"})
	if err != nil || rb.Kind != "rollback" || rb.RollbackOf == nil || *rb.RollbackOf != d2.ID {
		t.Fatalf("rollback %+v, %v", rb, err)
	}
	r.depID = rb.ID
	r.runToSuccess(t)
	if r.activeOn(t, r.nodes[0]) != v1 || r.activeOn(t, r.nodes[1]) != v1 {
		t.Fatal("the previous version is not active on every node after the rollback")
	}
	// The failed deployment keeps its history.
	if old, _ := r.svc.GetDeployment(ctx, d2.ID); old.State != "FAILED" || !old.PartiallyApplied {
		t.Fatalf("original deployment changed: %+v", old)
	}
}

// Rolling back a deployment in progress ends it with rollback_requested
// and withdraws its remaining commands in the same transaction.
func TestRollbackOfRunningDeployment(t *testing.T) {
	r := newRollout(t, 2)
	v1 := r.versionID
	r.runToSuccess(t)
	v1Validation := r.state(t).ValidationID
	v2, v2Validation := r.newVersion(t, "2")
	d2, err := r.svc.CreateDeployment(ctx, alice, idem("d2"), DeploymentInput{SiteID: r.siteID, PolicyID: r.policyID,
		VersionID: v2, ValidationID: v2Validation, TargetNodeIDs: r.nodes, Reason: "roll out the second version"})
	if err != nil {
		t.Fatal(err)
	}
	r.depID = d2.ID
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	rb, err := r.svc.CreateRollback(ctx, alice, idem("rb"), d2.ID, RollbackInput{TargetVersionID: v1, ValidationID: v1Validation, Reason: "stop the second version"})
	if err != nil {
		t.Fatal(err)
	}
	if st := r.state(t); st.State != "FAILED" || *st.FailureReason != FailRollbackRequested || st.PartiallyApplied {
		t.Fatalf("rolled back deployment %+v", st)
	}
	var listed int
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error {
		ds, _, err := tx.PendingDeliveries(ctx, r.nodes[1], 100)
		for _, d := range ds {
			if d.DeploymentID == d2.ID {
				listed++
			}
		}
		return err
	})
	if listed != 0 {
		t.Fatal("the rolled back deployment still has commands for node 2")
	}
	r.depID = rb.ID
	r.runToSuccess(t)
}

// A node that serves another proxy generation than the site cannot be a
// target: the bundle is built for the site's generation (docs/07 section 3).
func TestTargetsMustServeTheSiteProxyGeneration(t *testing.T) {
	r := newRollout(t, 2)
	v1 := r.versionID
	r.runToSuccess(t)
	v1Validation := r.state(t).ValidationID
	v2, v2Validation := r.newVersion(t, "2")
	// Node 2 now reports serving proxy generation 2.
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[1], true, 2, 1) })
	var ve *ValidationError
	if _, err := r.svc.CreateDeployment(ctx, alice, idem("d2"), DeploymentInput{SiteID: r.siteID, PolicyID: r.policyID,
		VersionID: v2, ValidationID: v2Validation, TargetNodeIDs: r.nodes, Reason: "roll out the second version"}); !errors.As(err, &ve) {
		t.Fatalf("deployment to a node of another generation: %v", err)
	}
	if _, err := r.svc.CreateRollback(ctx, alice, idem("rb"), r.depID, RollbackInput{TargetVersionID: v1, ValidationID: v1Validation, Reason: "roll back across generations"}); !errors.As(err, &ve) {
		t.Fatalf("rollback to a node of another generation: %v", err)
	}
}

// A node that activates after the deployment failed is still shown: the
// late active acknowledgement updates the node's policy state, and the
// failed deployment counts as partially applied (docs/08 section 3).
func TestLateActivationIsVisible(t *testing.T) {
	r := newRollout(t, 2)
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	r.svc.SetRollout(RolloutConfig{PrepareTimeout: time.Hour, ActivateTimeout: time.Millisecond, HeartbeatFresh: time.Hour})
	r.advance(t) // CANARY with an activate command that expires at once
	time.Sleep(20 * time.Millisecond)
	r.advance(t)
	st := r.state(t)
	if st.State != "FAILED" || *st.FailureReason != FailDeadlineExceeded || !st.PartiallyApplied {
		t.Fatalf("expired canary: %+v", st)
	}
	r.ack(t, r.nodes[0], "activate", "active")
	if r.activeOn(t, r.nodes[0]) != r.versionID {
		t.Fatal("a late active acknowledgement did not reach the node policy state")
	}
	if n := r.state(t).Nodes[0]; n.Phase == "active" {
		t.Fatal("a late acknowledgement moved the failed deployment's node row")
	}
}

// Success needs every node ready again after activating.
func TestSuccessNeedsReadyNodes(t *testing.T) {
	r := newRollout(t, 2)
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	r.advance(t)
	r.ack(t, r.nodes[0], "activate", "active")
	r.advance(t)
	r.ack(t, r.nodes[1], "activate", "active")
	r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[1], false, 1, 1) })
	if r.advance(t) != 0 || r.state(t).State != "ROLLING_OUT" {
		t.Fatalf("succeeded with an unready node: %s", r.state(t).State)
	}
	r.heartbeat(t, r.nodes[1])
	if r.advance(t) != 1 || r.state(t).State != "SUCCEEDED" {
		t.Fatalf("not succeeded once ready: %s", r.state(t).State)
	}
}

// traffic records a node's cumulative counters for the fixture's route,
// all requests in one latency bucket.
func (r rollout) traffic(t *testing.T, node, boot string, requests, errs int64, bucket int) {
	t.Helper()
	buckets := make([]int64, len(nodeproto.LatencyBounds)+1)
	buckets[bucket] = requests
	if err := r.svc.store.InTx(ctx, func(tx *storage.Tx) error {
		return tx.RecordTraffic(ctx, node, boot, []storage.RouteCounters{{RouteID: r.routeID, VersionID: r.versionID, Requests: requests, EngineErrors: errs, LatencyBuckets: buckets}})
	}); err != nil {
		t.Fatal(err)
	}
}

// toCanary runs a two-node rollout up to an active, healthy canary with
// the given canary criteria.
func toCanary(t *testing.T, cfg RolloutConfig) rollout {
	t.Helper()
	r := newRollout(t, 2)
	cfg.PrepareTimeout, cfg.ActivateTimeout, cfg.HeartbeatFresh = time.Hour, time.Hour, time.Hour
	r.svc.SetRollout(cfg)
	drain(t, r.svc)
	r.ack(t, r.nodes[0], "prepare", "prepared")
	r.ack(t, r.nodes[1], "prepare", "prepared")
	r.advance(t)
	r.ack(t, r.nodes[0], "activate", "active")
	return r
}

func (r rollout) canaryResult(t *testing.T) map[string]any {
	t.Helper()
	var raw []byte
	r.pool.QueryRow(ctx, `SELECT detail FROM audit_events WHERE resource_id=$1 AND action='deployment.canary_result' ORDER BY occurred_at DESC LIMIT 1`, r.depID).Scan(&raw)
	var m map[string]any
	json.Unmarshal(raw, &m)
	return m
}

const bootA, bootA2, bootB = "00000000-0000-4000-8000-0000000b0071", "00000000-0000-4000-8000-0000000b0072", "00000000-0000-4000-8000-0000000b0073"

// The canary expands only after it judged enough requests with few
// errors and comparable latency (docs/05 section 7).
func TestCanaryTrafficCriteria(t *testing.T) {
	t.Run("passes with enough clean traffic", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 40, 0, 3)
		r.traffic(t, r.nodes[1], bootB, 500, 0, 3)
		if r.advance(t) != 0 || r.state(t).State != "CANARY" {
			t.Fatal("expanded without canary traffic")
		}
		r.traffic(t, r.nodes[0], bootA, 139, 0, 3) // 99 since the observation began
		if r.advance(t) != 0 {
			t.Fatal("expanded below the minimum request count")
		}
		r.traffic(t, r.nodes[0], bootA, 160, 0, 3)
		r.traffic(t, r.nodes[1], bootB, 700, 0, 3)
		if r.advance(t) != 1 || r.state(t).State != "ROLLING_OUT" {
			t.Fatalf("not expanded: %s", r.state(t).State)
		}
		if res := r.canaryResult(t); res["result"] != "passed" || res["requests"] != float64(120) || res["baseline_p95_seconds"] == nil {
			t.Fatalf("canary result %v", res)
		}
	})
	t.Run("errors stop it early", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 1000, CanaryWindow: time.Hour, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.advance(t)
		r.traffic(t, r.nodes[0], bootA, 50, 5, 3)
		if r.advance(t) != 1 || r.state(t).State != "FAILED" || *r.state(t).FailureReason != FailCanary || r.canaryResult(t)["result"] != "error_rate" {
			t.Fatalf("errors did not stop the canary: %s %v", r.state(t).State, r.canaryResult(t))
		}
	})
	t.Run("slower than the other nodes", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.traffic(t, r.nodes[1], bootB, 0, 0, 3)
		r.advance(t)
		r.traffic(t, r.nodes[0], bootA, 200, 0, 6) // up to 100 ms
		r.traffic(t, r.nodes[1], bootB, 200, 0, 3) // up to 10 ms
		if r.advance(t) != 1 || *r.state(t).FailureReason != FailCanary || r.canaryResult(t)["result"] != "latency" {
			t.Fatalf("slow canary not failed: %v", r.canaryResult(t))
		}
	})
	t.Run("a small absolute difference is not slower", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.traffic(t, r.nodes[1], bootB, 0, 0, 3)
		r.advance(t)
		r.traffic(t, r.nodes[0], bootA, 200, 0, 2) // 2.5 to 5 ms
		r.traffic(t, r.nodes[1], bootB, 200, 0, 1) // 1 to 2.5 ms
		if r.advance(t) != 1 || r.state(t).State != "ROLLING_OUT" || r.canaryResult(t)["result"] != "passed" {
			t.Fatalf("a canary 2.5 ms slower at millisecond latency failed: %s %v", r.state(t).State, r.canaryResult(t))
		}
	})
	t.Run("too little traffic by the deadline", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: 50 * time.Millisecond})
		r.traffic(t, r.nodes[0], bootA, 10, 0, 3)
		r.advance(t)
		time.Sleep(100 * time.Millisecond)
		if r.advance(t) != 1 || *r.state(t).FailureReason != FailCanary || r.canaryResult(t)["result"] != "insufficient_traffic" {
			t.Fatalf("idle canary not failed: %v", r.canaryResult(t))
		}
	})
	t.Run("a restarted canary starts the observation over", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.advance(t)
		r.traffic(t, r.nodes[0], bootA, 90, 0, 3)
		r.advance(t)
		r.traffic(t, r.nodes[0], bootA2, 50, 0, 3) // restarted: counters reset
		if r.advance(t) != 0 || r.state(t).State != "CANARY" {
			t.Fatal("requests from before a restart counted")
		}
		r.traffic(t, r.nodes[0], bootA2, 149, 0, 3)
		if r.advance(t) != 0 {
			t.Fatal("expanded with 99 requests since the restart")
		}
		r.traffic(t, r.nodes[0], bootA2, 150, 0, 3)
		if r.advance(t) != 1 || r.state(t).State != "ROLLING_OUT" {
			t.Fatalf("not expanded after the restart: %s", r.state(t).State)
		}
	})
}

func TestCanaryCriteriaEdges(t *testing.T) {
	t.Run("traffic for another version does not count", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.advance(t)
		buckets := make([]int64, len(nodeproto.LatencyBounds)+1)
		buckets[3] = 500
		r.svc.store.InTx(ctx, func(tx *storage.Tx) error {
			return tx.RecordTraffic(ctx, r.nodes[0], bootA, []storage.RouteCounters{{RouteID: r.routeID,
				VersionID: "00000000-0000-4000-8000-0000000000ff", Requests: 500, LatencyBuckets: buckets}})
		})
		if r.advance(t) != 0 || r.state(t).State != "CANARY" {
			t.Fatal("another version's requests counted for the canary")
		}
	})
	t.Run("a crash-looping canary fails", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: time.Hour})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.advance(t)
		for i := 0; i < 4; i++ {
			r.traffic(t, r.nodes[0], fmt.Sprintf("00000000-0000-4000-8000-0000000c000%d", i), 1, 0, 3)
			r.advance(t)
		}
		if r.state(t).State != "FAILED" || r.canaryResult(t)["result"] != "restarts" {
			t.Fatalf("crash loop: %s %v", r.state(t).State, r.canaryResult(t))
		}
	})
	t.Run("an unready canary fails at the observation deadline", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{CanaryMinRequests: 100, CanaryDeadline: 50 * time.Millisecond})
		r.traffic(t, r.nodes[0], bootA, 0, 0, 3)
		r.advance(t)
		r.svc.store.InTx(ctx, func(tx *storage.Tx) error { return tx.RecordHeartbeat(ctx, r.nodes[0], false, 1, 1) })
		time.Sleep(100 * time.Millisecond)
		if r.advance(t) != 1 || *r.state(t).FailureReason != FailCanary || r.canaryResult(t)["result"] != "unhealthy" {
			t.Fatalf("unready canary: %v", r.canaryResult(t))
		}
	})
	t.Run("criteria off are recorded as off", func(t *testing.T) {
		r := toCanary(t, RolloutConfig{})
		if r.advance(t) != 1 || r.canaryResult(t)["result"] != "criteria_disabled" {
			t.Fatalf("result %v", r.canaryResult(t))
		}
	})
}

func TestQuantile(t *testing.T) {
	b := make([]int64, len(nodeproto.LatencyBounds)+1)
	b[3] = 100 // all in (0.005, 0.01]
	if q := quantile(b, 0.95); q < 0.0097 || q > 0.0098 {
		t.Fatalf("p95 %v", q)
	}
	b[len(b)-1] = 1000 // most slower than the last bound
	if q := quantile(b, 0.95); !math.IsInf(q, 1) {
		t.Fatalf("p95 %v, want +Inf", q)
	}
}
