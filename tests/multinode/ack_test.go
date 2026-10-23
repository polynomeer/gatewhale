//go:build multinode

package multinode

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/control"
)

// summarize reports ACK times in seconds: from the moment the control
// plane issued a node's activate command to the node's active ACK.
func summarize(v []float64) map[string]any {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	q := func(p float64) float64 {
		if len(s) == 0 {
			return -1
		}
		return s[int(math.Ceil(p*float64(len(s))))-1]
	}
	sum := 0.0
	for _, x := range s {
		sum += x
	}
	return map[string]any{"samples": len(s), "p50_seconds": q(0.5), "p95_seconds": q(0.95), "max_seconds": q(1), "mean_seconds": sum / float64(max(len(s), 1)), "values_seconds": s}
}

// newVersion creates and validates a version of the dev root policy whose
// event field names differ by tag, so every deployment ships a new bundle.
func (s *stack) newVersion(t *testing.T, tag string) (string, string) {
	t.Helper()
	content, err := os.ReadFile("../../deploy/dev/policies/dev-app-root.json")
	if err != nil {
		t.Fatal(err)
	}
	c := strings.Replace(string(content), `"body_bytes": 65536`, `"body_bytes": 2048`, 1)
	c = strings.Replace(c, `"q",`, `"q", "json.ack`+tag+`",`, 1)
	ver, err := s.svc.CreateVersion(ctx, tester, "ack-measure-version-"+tag, s.policyID, control.VersionInput{Content: []byte(c), Reason: "a version for the ACK measurement"})
	if err != nil {
		t.Fatal(err)
	}
	val, err := s.svc.RequestValidation(ctx, tester, "ack-measure-validation-"+tag, ver.ID, control.ValidationInput{Reason: "validate before rollout"})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 60*time.Second, "validation", func() bool {
		s.svc.ProcessOutbox(ctx)
		v, err := s.svc.GetValidation(ctx, val.ID)
		if err == nil && v.Status == "failed" {
			t.Fatalf("validation failed: %+v", v.Checks)
		}
		return err == nil && v.Status == "passed"
	})
	return ver.ID, val.ID
}

// ackSeconds returns the activation ACK times of the deployments' nodes.
func (s *stack) ackSeconds(t *testing.T, deployments []string) []float64 {
	t.Helper()
	rows, err := s.pool.Query(ctx, `SELECT extract(epoch FROM a.received_at - d.created_at)::float8
		FROM node_deliveries d JOIN node_acks a ON a.delivery_id = d.delivery_id
		WHERE d.phase = 'activate' AND a.phase = 'active' AND d.deployment_id = ANY($1::uuid[])`, deployments)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []float64
	for rows.Next() {
		var v float64
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// S6-07, NF04 and NF05: on two healthy nodes, every activation of a new
// version and every rollback to a version the nodes have cached is
// acknowledged as active within 60 s of the activate command. Run with
// make test-ack-times (GW_ACK_RUNS deployments and rollbacks).
func TestS6AckTimes(t *testing.T) {
	runs, _ := strconv.Atoi(os.Getenv("GW_ACK_RUNS"))
	if runs <= 0 {
		t.Skip("needs GW_ACK_RUNS (make test-ack-times)")
	}
	s := connect(t)
	defer s.pool.Close()
	s.seed(t)
	eventually(t, 30*time.Second, "both nodes to heartbeat", func() bool {
		var n int
		s.pool.QueryRow(ctx, `SELECT count(*) FROM nodes WHERE last_seen_at > now() - interval '15 seconds'`).Scan(&n)
		return n == 2
	})
	base, baseVal := s.versionID, s.valID
	s.deploy(t, "ack-measure-deploy-base", nodeA, nodeB)

	var deploys, rollbacks []string
	for i := 1; i <= runs; i++ {
		s.versionID, s.valID = s.newVersion(t, strconv.Itoa(i))
		d := s.deploy(t, fmt.Sprintf("ack-measure-deploy-%03d", i), nodeA, nodeB)
		deploys = append(deploys, d.ID)
		key := fmt.Sprintf("ack-measure-rollback-%03d", i)
		r, err := s.svc.CreateRollback(ctx, tester, key, d.ID, control.RollbackInput{TargetVersionID: base, ValidationID: baseVal, Reason: "roll back to the cached base version"})
		if err != nil {
			t.Fatal(err)
		}
		r = s.await(t, key, r, nodeA, nodeB)
		rollbacks = append(rollbacks, r.ID)
	}

	activation, rollback := s.ackSeconds(t, deploys), s.ackSeconds(t, rollbacks)
	result := map[string]any{"runs": runs, "nodes": 2, "activation": summarize(activation), "rollback": summarize(rollback),
		"measured_from": "node_deliveries.created_at of the activate command", "measured_to": "node_acks.received_at of the active ACK"}
	b, _ := json.MarshalIndent(result, "", "  ")
	if out := os.Getenv("GW_ACK_OUT"); out != "" {
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s", b)
	if len(activation) != 2*runs || len(rollback) != 2*runs {
		t.Fatalf("samples: %d activations, %d rollbacks, want %d each", len(activation), len(rollback), 2*runs)
	}
	for name, v := range map[string][]float64{"NF04 activation": activation, "NF05 rollback": rollback} {
		for _, x := range v {
			if x >= 60 {
				t.Errorf("%s ACK took %.1f s, target under 60 s", name, x)
			}
		}
	}
}
