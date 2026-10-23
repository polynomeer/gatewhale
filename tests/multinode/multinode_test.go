//go:build multinode

// Package multinode runs the S4 exit tests on the two-node stack of
// deploy/multinode (make test-multinode): a signed policy reaches both
// data nodes through the control plane, requests keep being judged with it
// while the control plane and its database are down (T19), a node without
// a valid local policy stays unready and fails closed (T20), and only the
// data nodes' network reaches the origin (T29). Requests go through the
// real Envoys and engines; delivery is read from the recording origin.
package multinode

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/control"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/storage"
)

const (
	siteID   = "00000000-0000-4000-8000-000000000001"
	routeID  = "00000000-0000-4000-8000-000000000101"
	nodeA    = "00000000-0000-4000-8000-00000000a001"
	nodeB    = "00000000-0000-4000-8000-00000000b001"
	siteHost = "app.gatewhale.test"
	dbURL    = "postgres://postgres@127.0.0.1:25432/postgres?sslmode=disable"
	origin   = "http://127.0.0.1:28081"
	sqli     = "1' OR '1'='1"
)

var (
	ctx     = context.Background()
	proxies = map[string]string{"a": "http://127.0.0.1:10001", "b": "http://127.0.0.1:10002"}
	tester  = control.Actor{Subject: "multinode-test", RequestID: "multinode"}
)

func compose(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-f", "../../deploy/multinode/compose.yaml"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// composeExit runs a compose command and returns its exit code.
func composeExit(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-f", "../../deploy/multinode/compose.yaml"}, args...)...)
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	}
	if err != nil {
		t.Fatalf("docker compose %v: %v", args, err)
	}
	return 0, string(out)
}

func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

var client = &http.Client{Timeout: 10 * time.Second}

// failClosed is Envoy's answer when ext_proc has no healthy engine: the
// filter does not fail open and the request ends before the origin.
const failClosed = http.StatusInternalServerError

// engineHealth returns the health_flags Envoy reports for its engine, or
// "" while the engine's address is not resolved (a restarting engine).
func engineHealth(t *testing.T, envoy string) string {
	t.Helper()
	out := compose(t, "exec", "-T", envoy, "bash", "-c",
		`exec 3<>/dev/tcp/127.0.0.1/9901; printf 'GET /clusters HTTP/1.1\r\nHost: admin\r\nConnection: close\r\n\r\n' >&3; cat <&3`)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "gatewhale_engine::") && strings.Contains(l, "::health_flags::") {
			return strings.TrimSpace(l[strings.LastIndex(l, "::")+2:])
		}
	}
	return ""
}

func countLog(t *testing.T, service, msg string) int {
	t.Helper()
	n := 0
	for _, l := range logLines(t, service) {
		if strings.Contains(l, msg) {
			n++
		}
	}
	return n
}

// send makes one request through a node's Envoy and returns the status, or
// 0 when the connection failed.
func send(t *testing.T, node, path, testID string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, proxies[node]+path, nil)
	req.Host = siteHost
	req.Header.Set("X-Gatewhale-Test-Id", testID)
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

// delivered reports whether the origin recorded the test ID.
func delivered(t *testing.T, testID string) bool {
	t.Helper()
	resp, err := client.Get(origin + "/records/" + url.PathEscape(testID))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true
	case http.StatusNotFound:
		return false
	}
	t.Fatalf("origin /records returned %d", resp.StatusCode)
	return false
}

var seq int

// check sends a benign and an attack request through the node and
// requires the benign one delivered and the attack blocked before the
// origin.
func check(t *testing.T, node, label string) {
	t.Helper()
	seq++
	ok := fmt.Sprintf("%s-%s-ok-%d", label, node, seq)
	if code := send(t, node, "/search?q=whale", ok); code != http.StatusOK || !delivered(t, ok) {
		t.Fatalf("%s node %s benign: status %d delivered %v", label, node, code, delivered(t, ok))
	}
	bad := fmt.Sprintf("%s-%s-attack-%d", label, node, seq)
	if code := send(t, node, "/search?q="+url.QueryEscape(sqli), bad); code != http.StatusForbidden || delivered(t, bad) {
		t.Fatalf("%s node %s attack: status %d delivered %v", label, node, code, delivered(t, bad))
	}
}

func coraza(c policy.EngineConfig) (inspection.Engine, error) {
	return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold})
}

type stack struct {
	pool      *pgxpool.Pool
	svc       *control.Service
	policyID  string
	versionID string
	valID     string
}

// connect waits for the control plane to have migrated the database.
func connect(t *testing.T) *stack {
	t.Helper()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 60*time.Second, "control plane migrations", func() bool {
		var n int
		return pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&n) == nil && n >= 3
	})
	svc := control.NewService(storage.NewStore(pool))
	svc.SetValidationEngine(coraza)
	return &stack{pool: pool, svc: svc}
}

// seed registers the dev site and route with the IDs the Envoy config
// attaches, and the two nodes with their certificate subjects.
func (s *stack) seed(t *testing.T) {
	t.Helper()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'dev app',$2,1,'{}')`, []any{siteID, siteHost}},
		{`INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,'segment_prefix','/','origin')`, []any{routeID, siteID}},
		{`INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'node-a','node-a',1),($2,'node-b','node-b',1)`, []any{nodeA, nodeB}},
		{`INSERT INTO node_sites (node_id,site_id) VALUES ($1,$3),($2,$3)`, []any{nodeA, nodeB, siteID}},
	} {
		if _, err := s.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	pol, err := s.svc.CreatePolicy(ctx, tester, "multinode-policy-1", siteID, control.PolicyInput{RouteID: routeID, Name: "root", Reason: "protect the dev app root"})
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile("../../deploy/dev/policies/dev-app-root.json")
	if err != nil {
		t.Fatal(err)
	}
	// The dev policy allows 64 KiB bodies for the integration boundary
	// tests; the management API accepts only the v0.1 support scope.
	content = []byte(strings.Replace(string(content), `"body_bytes": 65536`, `"body_bytes": 2048`, 1))
	ver, err := s.svc.CreateVersion(ctx, tester, "multinode-version-1", pol.ID, control.VersionInput{Content: content, Reason: "the dev root policy"})
	if err != nil {
		t.Fatal(err)
	}
	val, err := s.svc.RequestValidation(ctx, tester, "multinode-validation-1", ver.ID, control.ValidationInput{Reason: "validate before rollout"})
	if err != nil {
		t.Fatal(err)
	}
	// The control container's worker or this one runs the validation.
	eventually(t, 60*time.Second, "validation", func() bool {
		s.svc.ProcessOutbox(ctx)
		v, err := s.svc.GetValidation(ctx, val.ID)
		if err == nil && v.Status == "failed" {
			t.Fatalf("validation failed: %+v", v.Checks)
		}
		return err == nil && v.Status == "passed"
	})
	s.policyID, s.versionID, s.valID = pol.ID, ver.ID, val.ID
}

func (s *stack) deploy(t *testing.T, key string, nodes ...string) control.DeploymentView {
	t.Helper()
	d, err := s.svc.CreateDeployment(ctx, tester, key, control.DeploymentInput{SiteID: siteID, PolicyID: s.policyID,
		VersionID: s.versionID, ValidationID: s.valID, TargetNodeIDs: nodes, Reason: "deploy the dev root policy"})
	if err != nil {
		t.Fatal(err)
	}
	return s.await(t, key, d, nodes...)
}

// await waits for a deployment to succeed, sending benign traffic through
// its nodes while the canary observes.
func (s *stack) await(t *testing.T, key string, d control.DeploymentView, nodes ...string) control.DeploymentView {
	t.Helper()
	// The canary must judge -canary-min-requests requests with the new
	// version before the rollout expands (docs/05 section 7), so benign
	// traffic goes through the target nodes while it runs.
	targets := map[string]string{nodeA: "a", nodeB: "b"}
	eventually(t, 120*time.Second, "deployment to succeed", func() bool {
		v, err := s.svc.GetDeployment(ctx, d.ID)
		if err == nil && v.State == "FAILED" {
			t.Fatalf("deployment failed: %+v", v)
		}
		d = v
		if err == nil && v.State == "CANARY" {
			for _, n := range nodes {
				for i := 0; i < 20; i++ {
					send(t, targets[n], "/search?q=whale", fmt.Sprintf("canary-%s-%d", key, time.Now().UnixNano()))
				}
			}
		}
		return err == nil && v.State == "SUCCEEDED"
	})
	return d
}

func logLines(t *testing.T, service string) []string {
	t.Helper()
	var out []string
	sc := bufio.NewScanner(strings.NewReader(compose(t, "logs", "--no-color", "--no-log-prefix", service)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// eventVersions returns the policy_version_id of every security event in
// the engine's event stream that names one.
func eventVersions(t *testing.T, service string) []string {
	t.Helper()
	var out []string
	for _, l := range logLines(t, service) {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["event_id"] != nil {
			if v, ok := m["policy_version_id"].(string); ok {
				out = append(out, v)
			}
		}
	}
	return out
}

func TestTwoNodeRolloutOutageAndIsolation(t *testing.T) {
	s := connect(t)
	defer s.pool.Close()

	// Before any deployment the nodes have no policy: once Envoy answers,
	// it fails closed because the engine reports NOT_SERVING.
	eventually(t, 30*time.Second, "Envoy A to answer", func() bool { return send(t, "a", "/", "pre-deploy-probe") != 0 })
	pre := "pre-deploy"
	if code := send(t, "a", "/search?q=whale", pre); code != failClosed || delivered(t, pre) {
		t.Fatalf("a node without a policy: status %d, want %d without delivery", code, failClosed)
	}

	s.seed(t)
	eventually(t, 30*time.Second, "both nodes to heartbeat", func() bool {
		var n int
		s.pool.QueryRow(ctx, `SELECT count(*) FROM nodes WHERE last_seen_at > now() - interval '15 seconds'`).Scan(&n)
		return n == 2
	})
	d := s.deploy(t, "multinode-deploy-1", nodeA, nodeB)
	for _, n := range d.Nodes {
		if n.Phase != "active" || n.ActiveVersionID == nil || *n.ActiveVersionID != s.versionID {
			t.Fatalf("node after rollout %+v", n)
		}
	}
	eventually(t, 30*time.Second, "both Envoys to see ready engines", func() bool {
		return send(t, "a", "/", "ready-a") == http.StatusOK && send(t, "b", "/", "ready-b") == http.StatusOK
	})
	check(t, "a", "rollout")
	check(t, "b", "rollout")
	// Only one version was ever deployed, so every event that names a
	// version must name it; none carries a hash-derived local ID.
	versions := eventVersions(t, "engine-a")
	if len(versions) == 0 {
		t.Fatal("engine A wrote no security event with a policy version")
	}
	for _, v := range versions {
		if v != s.versionID {
			t.Fatalf("security event policy_version_id %q, want the deployed version %s", v, s.versionID)
		}
	}
	t.Log("signed policy deployed to both nodes through canary; events carry the real version ID")

	t.Run("T19 control plane and database down", func(t *testing.T) {
		compose(t, "stop", "control", "postgres")
		for i := 0; i < 3; i++ {
			check(t, "a", "t19")
			check(t, "b", "t19")
			time.Sleep(time.Second)
		}
		// A restarted engine restores its last known good policy without
		// the control plane.
		compose(t, "restart", "engine-a")
		eventually(t, 60*time.Second, "engine A to serve again from its cache", func() bool {
			return send(t, "a", "/", fmt.Sprintf("t19-restart-%d", time.Now().UnixNano())) == http.StatusOK
		})
		check(t, "a", "t19-restarted")
		restored := false
		for _, l := range logLines(t, "engine-a") {
			restored = restored || strings.Contains(l, `"cached policies restored"`)
		}
		if !restored {
			t.Fatal("engine A did not report restoring cached policies")
		}
		t.Log("both nodes kept judging with the deployed policy while control and PostgreSQL were stopped; engine A restarted from its cache")
	})

	t.Run("T20 restart without a valid local policy", func(t *testing.T) {
		started := countLog(t, "engine-b", `"engine listening"`)
		compose(t, "stop", "engine-b")
		if out := compose(t, "--profile", "tools", "run", "--rm", "wipe-cache-b"); !strings.Contains(out, "entries=0") {
			t.Fatalf("node B's cache was not emptied: %s", out)
		}
		compose(t, "start", "engine-b")
		eventually(t, 30*time.Second, "engine B to start again", func() bool {
			return countLog(t, "engine-b", `"engine listening"`) > started
		})
		// Envoy's health check sees the restarted engine report NOT_SERVING.
		eventually(t, 15*time.Second, "Envoy B to mark its engine unhealthy", func() bool {
			return strings.Contains(engineHealth(t, "envoy-b"), "failed_active_hc")
		})
		for i := 0; i < 5; i++ {
			id := fmt.Sprintf("t20-b-%d", i)
			if code := send(t, "b", "/search?q=whale", id); code != failClosed || delivered(t, id) {
				t.Fatalf("node B without a policy: status %d, want %d without delivery", code, failClosed)
			}
			time.Sleep(500 * time.Millisecond)
		}
		check(t, "a", "t20-other-node")

		// Back online, a new deployment gives node B its policy again.
		compose(t, "start", "postgres", "control")
		s.pool.Reset()
		eventually(t, 60*time.Second, "node B to heartbeat again", func() bool {
			var fresh bool
			return s.pool.QueryRow(ctx, `SELECT last_seen_at > now() - interval '10 seconds' FROM nodes WHERE id=$1`, nodeB).Scan(&fresh) == nil && fresh
		})
		s.deploy(t, "multinode-deploy-2", nodeB)
		eventually(t, 30*time.Second, "node B to serve again", func() bool {
			return send(t, "b", "/", fmt.Sprintf("t20-recovered-%d", time.Now().UnixNano())) == http.StatusOK
		})
		check(t, "b", "t20-recovered")
		t.Log("node B with an emptied cache stayed unready and failed closed until a new deployment")
	})

	t.Run("T29 only the data nodes reach the origin", func(t *testing.T) {
		// Exit status 3 with "not connected" is the probe's own refusal;
		// any other failure means the probe did not run and proves nothing.
		for _, probe := range []string{"probe-edge", "probe-inspect", "probe-nodectl", "probe-db", "probe-testctl"} {
			for _, target := range []string{"origin:8080", "10.231.81.10:8080"} {
				code, out := composeExit(t, "--profile", "probe", "run", "--rm", probe, "-probe", target)
				if code != 3 || !strings.Contains(out, "not connected") {
					t.Fatalf("%s probing %s: exit %d, want 3 (not connected): %s", probe, target, code, out)
				}
			}
		}
		if code, out := composeExit(t, "--profile", "probe", "run", "--rm", "probe-upstream", "-probe", "origin:8080"); code != 0 {
			t.Fatalf("the data node network could not reach the origin (probe broken?): %s", out)
		}
		t.Log("the origin is reachable only from the upstream network the data nodes' Envoys share; testctl shares a network with the origin's query API, and its data port is unreachable there because it binds to the upstream address only")
	})
}
