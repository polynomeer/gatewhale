//go:build postgres

package control

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/policy"
)

func corazaFactory(c policy.EngineConfig) (inspection.Engine, error) {
	return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold})
}

type fixture struct {
	svc                       *Service
	pool                      *pgxpool.Pool
	siteID, routeID, policyID string
	versionID                 string
}

// newFixture creates a site, a policy, and a version of the given example.
func newFixture(t *testing.T, example string) fixture {
	t.Helper()
	svc, pool := newService(t)
	svc.SetValidationEngine(corazaFactory)
	site, err := svc.CreateSite(ctx, alice, idem("s"), siteInput("shop.example"))
	if err != nil {
		t.Fatal(err)
	}
	route := site.Routes[0].ID
	pol, err := svc.CreatePolicy(ctx, alice, idem("p"), site.ID, PolicyInput{RouteID: route, Name: "root", Reason: "protect the root route"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile("../../examples/" + example)
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["site_id"], doc["route_id"] = site.ID, route
	content, _ := json.Marshal(doc)
	ver, err := svc.CreateVersion(ctx, alice, idem("v"), pol.ID, VersionInput{Content: content, Reason: "version under test"})
	if err != nil {
		t.Fatal(err)
	}
	return fixture{svc: svc, pool: pool, siteID: site.ID, routeID: route, policyID: pol.ID, versionID: ver.ID}
}

func (f fixture) validate(t *testing.T, key string) ValidationView {
	t.Helper()
	v, err := f.svc.RequestValidation(ctx, alice, idem(key), f.versionID, ValidationInput{Reason: "check before rollout"})
	if err != nil || v.Status != "queued" {
		t.Fatalf("request validation: %+v, %v", v, err)
	}
	return v
}

func TestValidationRunsOnceThroughTheOutbox(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	v := f.validate(t, "val")
	if again := f.validate(t, "val"); again.ID != v.ID {
		t.Fatal("a repeated request queued a second validation")
	}
	// Several workers at once: exactly one processes the message.
	var wg sync.WaitGroup
	found := make([]bool, 5)
	for i := range found {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, err := f.svc.ProcessOutbox(ctx)
			if err != nil {
				t.Error(err)
			}
			found[i] = ok
		}(i)
	}
	wg.Wait()
	n := 0
	for _, ok := range found {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d workers processed the message, want 1", n)
	}
	got, err := f.svc.GetValidation(ctx, v.ID)
	if err != nil || got.Status != "passed" || got.ReportHash == nil || len(got.Checks) != 5 {
		t.Fatalf("validation = %+v, %v", got, err)
	}
	for _, c := range got.Checks {
		if c.Status != "passed" {
			t.Fatalf("check %+v", c)
		}
	}
	if more, _ := f.svc.ProcessOutbox(ctx); more {
		t.Fatal("the message was delivered twice")
	}
}

// T24 (worker restart): a run that fails midway leaves no effect; the
// message comes back after its delay and the next run completes it.
func TestValidationResumesAfterAFailedRun(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	v := f.validate(t, "val")
	f.svc.SetValidationEngine(func(policy.EngineConfig) (inspection.Engine, error) { panic("worker died") })
	if ok, err := f.svc.ProcessOutbox(ctx); !ok || err == nil {
		t.Fatalf("a panicking run: %v %v; want an error, not a crash", ok, err)
	}
	if got, _ := f.svc.GetValidation(ctx, v.ID); got.Status != "queued" {
		t.Fatalf("a crashed run left status %s", got.Status)
	}
	var attempts int
	f.pool.QueryRow(ctx, "SELECT attempts FROM outbox WHERE aggregate_id = $1", v.ID).Scan(&attempts)
	if attempts != 1 {
		t.Fatalf("attempts = %d after one failed run", attempts)
	}
	f.pool.Exec(ctx, "UPDATE outbox SET available_at = now() WHERE aggregate_id = $1", v.ID)
	f.svc.SetValidationEngine(func(policy.EngineConfig) (inspection.Engine, error) { return nil, errors.New("engine unavailable") })
	if _, err := f.svc.ProcessOutbox(ctx); err != nil {
		t.Fatal(err) // a compile failure is a result, not a retry
	}
	got, _ := f.svc.GetValidation(ctx, v.ID)
	if got.Status != "failed" {
		t.Fatalf("status %s, want failed", got.Status)
	}
	// After the failed run the next message is processed normally.
	v2 := f.validate(t, "val2")
	f.svc.SetValidationEngine(corazaFactory)
	f.pool.Exec(ctx, "UPDATE outbox SET available_at = now() WHERE delivered_at IS NULL")
	if ok, err := f.svc.ProcessOutbox(ctx); !ok || err != nil {
		t.Fatalf("resume: %v %v", ok, err)
	}
	if got, _ := f.svc.GetValidation(ctx, v2.ID); got.Status != "passed" {
		t.Fatalf("resumed validation status %s", got.Status)
	}
}

func TestValidationFailsForExpiredException(t *testing.T) {
	f := newFixture(t, "policy.block-with-exception.json")
	v := f.validate(t, "val")
	f.svc.now = func() time.Time { return time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC) }
	f.svc.ProcessOutbox(ctx)
	got, _ := f.svc.GetValidation(ctx, v.ID)
	if got.Status != "failed" {
		t.Fatalf("status %s, want failed", got.Status)
	}
	codes := map[string]string{}
	for _, c := range got.Checks {
		codes[c.Name] = c.Status
	}
	if codes["schema_and_semantics"] != "failed" || codes["engine_compile"] != "skipped" {
		t.Fatalf("checks %+v", got.Checks)
	}
}

func TestDeployments(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	v := f.validate(t, "val")
	f.svc.ProcessOutbox(ctx)
	const node1, node2, stray = "00000000-0000-4000-8000-0000000000e1", "00000000-0000-4000-8000-0000000000e2", "00000000-0000-4000-8000-0000000000e3"
	for i, n := range []string{node1, node2, stray} {
		f.pool.Exec(ctx, `INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,$2,$2,1)`, n, "node"+string(rune('a'+i)))
	}
	f.pool.Exec(ctx, `INSERT INTO node_sites (node_id,site_id) VALUES ($1,$3),($2,$3)`, node1, node2, f.siteID)
	in := DeploymentInput{SiteID: f.siteID, PolicyID: f.policyID, VersionID: f.versionID, ValidationID: v.ID, TargetNodeIDs: []string{node1, node2}, Reason: "roll out the first version"}

	var ve *ValidationError
	stranger := in
	stranger.TargetNodeIDs = []string{node1, stray}
	if _, err := f.svc.CreateDeployment(ctx, alice, idem("d0"), stranger); !errors.As(err, &ve) {
		t.Fatalf("node of another site: %v", err)
	}
	other := in
	other.PolicyID = "00000000-0000-4000-8000-000000000999"
	if _, err := f.svc.CreateDeployment(ctx, alice, idem("d0b"), other); !errors.As(err, &ve) {
		t.Fatalf("version of another policy: %v", err)
	}

	d, err := f.svc.CreateDeployment(ctx, alice, idem("d1"), in)
	if err != nil || d.State != "CREATED" || len(d.Nodes) != 2 || d.Nodes[0].Phase != "pending" {
		t.Fatalf("deployment = %+v, %v", d, err)
	}
	// T24: the same request again returns the same deployment; another
	// request while it runs is refused, not queued.
	if again, err := f.svc.CreateDeployment(ctx, alice, idem("d1"), in); err != nil || again.ID != d.ID {
		t.Fatalf("replay: %+v, %v", again, err)
	}
	if _, err := f.svc.CreateDeployment(ctx, alice, idem("d2"), in); !errors.Is(err, ErrConflict) {
		t.Fatalf("second running deployment: %v", err)
	}
	var created int
	f.pool.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE kind = 'deployment.created'`).Scan(&created)
	if created != 1 {
		t.Fatalf("%d deployment.created messages, want 1", created)
	}

	// A validation that has not passed cannot be deployed.
	finish(t, f, d.ID, "SUCCEEDED")
	v2 := f.validate(t, "val2")
	notYet := in
	notYet.ValidationID = v2.ID
	if _, err := f.svc.CreateDeployment(ctx, alice, idem("d3"), notYet); !errors.As(err, &ve) {
		t.Fatalf("queued validation deployed: %v", err)
	}
}

// A message that keeps failing ends: after MaxOutboxAttempts the
// validation is recorded as failed and the message delivered.
func TestPoisonMessageEnds(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	v := f.validate(t, "val")
	f.svc.SetValidationEngine(func(policy.EngineConfig) (inspection.Engine, error) { panic("always") })
	f.pool.Exec(ctx, "UPDATE outbox SET attempts = $1 WHERE aggregate_id = $2", MaxOutboxAttempts-1, v.ID)
	f.svc.ProcessOutbox(ctx)
	got, _ := f.svc.GetValidation(ctx, v.ID)
	if got.Status != "failed" || len(got.Checks) != 1 || got.Checks[0].Code != "internal_error" {
		t.Fatalf("validation = %+v", got)
	}
	if more, _ := f.svc.ProcessOutbox(ctx); more {
		t.Fatal("the poison message is still pending")
	}
}

// report_hash is recomputable from the stored report.
func TestReportHashIsRecomputable(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	v := f.validate(t, "val")
	f.svc.ProcessOutbox(ctx)
	var stored []byte
	var hash string
	f.pool.QueryRow(ctx, "SELECT report::text, report_hash FROM validations WHERE id = $1", v.ID).Scan(&stored, &hash)
	_, recomputed, err := policy.Canonical(stored)
	if err != nil || recomputed != hash {
		t.Fatalf("recomputed %s, %v; stored %s", recomputed, err, hash)
	}
	var report map[string]any
	json.Unmarshal(stored, &report)
	engine, _ := report["engine"].(map[string]any)
	if engine["crs_tree_sha256"] == "unknown" || engine["crs_tree_sha256"] == nil {
		t.Fatalf("report does not name the CRS tree: %v", report["engine"])
	}
}

func TestRollbackTargetsAnEarlierSucceededVersion(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	const node = "00000000-0000-4000-8000-0000000000e1"
	f.pool.Exec(ctx, `INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'n1','n1',1)`, node)
	f.pool.Exec(ctx, `INSERT INTO node_sites (node_id,site_id) VALUES ($1,$2)`, node, f.siteID)
	v1 := f.versionID
	val1 := f.validate(t, "val1")
	f.svc.ProcessOutbox(ctx)
	d1, err := f.svc.CreateDeployment(ctx, alice, idem("d1"), DeploymentInput{SiteID: f.siteID, PolicyID: f.policyID, VersionID: v1, ValidationID: val1.ID, TargetNodeIDs: []string{node}, Reason: "roll out version one"})
	if err != nil {
		t.Fatal(err)
	}
	finish(t, f, d1.ID, "SUCCEEDED")

	b, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["site_id"], doc["route_id"], doc["mode"] = f.siteID, f.routeID, "block"
	content, _ := json.Marshal(doc)
	v2, err := f.svc.CreateVersion(ctx, alice, idem("v2"), f.policyID, VersionInput{Content: content, Reason: "switch to block mode"})
	if err != nil {
		t.Fatal(err)
	}
	f.versionID = v2.ID
	val2 := f.validate(t, "val2")
	f.svc.ProcessOutbox(ctx)
	d2, err := f.svc.CreateDeployment(ctx, alice, idem("d2"), DeploymentInput{SiteID: f.siteID, PolicyID: f.policyID, VersionID: v2.ID, ValidationID: val2.ID, TargetNodeIDs: []string{node}, Reason: "roll out version two"})
	if err != nil {
		t.Fatal(err)
	}
	finish(t, f, d2.ID, "FAILED")

	var ve *ValidationError
	for name, in := range map[string]RollbackInput{
		"current version":  {TargetVersionID: v2.ID, ValidationID: val2.ID, Reason: "roll back to itself"},
		"wrong validation": {TargetVersionID: v1, ValidationID: val2.ID, Reason: "validation of another version"},
	} {
		if _, err := f.svc.CreateRollback(ctx, alice, idem("r-"+name), d2.ID, in); !errors.As(err, &ve) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r, err := f.svc.CreateRollback(ctx, alice, idem("r"), d2.ID, RollbackInput{TargetVersionID: v1, ValidationID: val1.ID, Reason: "block mode broke checkout"})
	if err != nil || r.Kind != "rollback" || r.RollbackOf == nil || *r.RollbackOf != d2.ID || r.VersionID != v1 || len(r.Nodes) != 1 {
		t.Fatalf("rollback = %+v, %v", r, err)
	}
	// Version two never succeeded, so rolling "back" to it is refused.
	finish(t, f, r.ID, "SUCCEEDED")
	if _, err := f.svc.CreateRollback(ctx, alice, idem("r2"), r.ID, RollbackInput{TargetVersionID: v2.ID, ValidationID: val2.ID, Reason: "never succeeded before"}); !errors.As(err, &ve) {
		t.Fatalf("rollback to a never-succeeded version: %v", err)
	}
}

// finish walks a deployment through the allowed states to a final one;
// the database refuses any shortcut (migration 0003).
func finish(t *testing.T, f fixture, id, final string) {
	t.Helper()
	steps := []string{"PREPARING", "CANARY", "ROLLING_OUT", "SUCCEEDED"}
	if final == "FAILED" {
		steps = []string{"PREPARING"}
	}
	for _, st := range steps {
		if _, err := f.pool.Exec(ctx, `UPDATE deployments SET state=$2 WHERE id=$1`, id, st); err != nil {
			t.Fatal(err)
		}
	}
	if final == "FAILED" {
		if _, err := f.pool.Exec(ctx, `UPDATE deployments SET state='FAILED', failure_reason='node_rejected' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
}

// S5-04c: a version that blocks one of its own approved normal requests
// fails validation before any deployment, and a version that lets them
// through passes (docs/05 section 7). ADR022: a PL2 version is refused when
// it is created, because only PL1 is inside the v0.1 support scope.
func TestValidationJudgesApprovedNormalRequests(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	markdown := map[string]any{"name": "article with a link", "method": "POST", "path": "/api/articles", "content_type": "application/json",
		"body": `{"title":"Packing list","body":"See [the guide](https://example.com/guide) for more."}`}
	// An operator mistake: an approved "normal" request that PL1 blocks.
	injection := map[string]any{"name": "search mistaken for normal", "method": "GET", "path": "/api/articles?q=1%27%20OR%20%271%27%3D%271"}
	content := func(pl int, normal ...any) []byte {
		b, _ := os.ReadFile("../../examples/policy.detect-only.json")
		var doc map[string]any
		json.Unmarshal(b, &doc)
		doc["site_id"], doc["route_id"], doc["mode"] = f.siteID, f.routeID, "block"
		doc["crs"].(map[string]any)["paranoia_level"] = pl
		doc["exceptions"] = []any{}
		doc["normal_requests"] = normal
		out, _ := json.Marshal(doc)
		return out
	}
	var ve *ValidationError
	_, err := f.svc.CreateVersion(ctx, alice, idem("v-pl2"), f.policyID, VersionInput{Content: content(2, markdown), Reason: "version at paranoia level 2"})
	if !errors.As(err, &ve) || !strings.Contains(strings.Join(ve.Problems, " "), "support scope") {
		t.Fatalf("PL2 version: %v, want a support scope validation error", err)
	}
	for _, c := range []struct {
		label, want string
		normal      []any
	}{{"markdown", "passed", []any{markdown}}, {"injection", "failed", []any{markdown, injection}}} {
		v, err := f.svc.CreateVersion(ctx, alice, idem("v-"+c.label), f.policyID, VersionInput{Content: content(1, c.normal...), Reason: "version with approved requests"})
		if err != nil {
			t.Fatal(err)
		}
		val, err := f.svc.RequestValidation(ctx, alice, idem("val-"+c.label), v.ID, ValidationInput{Reason: "check the approved requests"})
		if err != nil {
			t.Fatal(err)
		}
		f.svc.ProcessOutbox(ctx)
		got, _ := f.svc.GetValidation(ctx, val.ID)
		codes := map[string]string{}
		for _, ch := range got.Checks {
			codes[ch.Name] = ch.Code
		}
		if got.Status != c.want || codes["support_scope"] != "ok" {
			t.Fatalf("%s: status %s, checks %+v", c.label, got.Status, got.Checks)
		}
		if c.want == "failed" && codes["normal_requests"] != "normal_request_blocked" {
			t.Fatalf("%s: checks %+v", c.label, got.Checks)
		}
	}
}

// ADR022: a PL2 version stored, and even validated, before the support scope
// narrowed can neither pass a new validation nor be deployed with its old
// passed validation. The rows are seeded directly because the service no
// longer creates PL2 versions.
func TestVersionOutsideSupportScopeIsNotDeployed(t *testing.T) {
	f := newFixture(t, "policy.detect-only.json")
	b, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["site_id"], doc["route_id"] = f.siteID, f.routeID
	doc["crs"].(map[string]any)["paranoia_level"] = 2
	doc["exceptions"] = []any{}
	content, _ := json.Marshal(doc)
	canonical, hash, err := policy.Canonical(content)
	if err != nil {
		t.Fatal(err)
	}
	const versionID, oldValidation = "00000000-0000-4000-8000-0000000000a2", "00000000-0000-4000-8000-0000000000b2"
	const node = "00000000-0000-4000-8000-0000000000e1"
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason)
			VALUES ($1,$2,$3,99,$4::jsonb,$5,$6,'alice','version from before ADR022')`, []any{versionID, f.policyID, f.siteID, string(content), canonical, hash}},
		{`INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'queued')`, []any{oldValidation, versionID, hash}},
		{`UPDATE validations SET status='passed', report='{}'::jsonb, report_hash=$2, finished_at=now() WHERE id=$1`, []any{oldValidation, hash}},
		{`INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'nodea','nodea',1)`, []any{node}},
		{`INSERT INTO node_sites (node_id,site_id) VALUES ($1,$2)`, []any{node, f.siteID}},
	} {
		if _, err := f.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}

	val, err := f.svc.RequestValidation(ctx, alice, idem("val-pl2"), versionID, ValidationInput{Reason: "revalidate an old version"})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.ProcessOutbox(ctx)
	got, _ := f.svc.GetValidation(ctx, val.ID)
	codes := map[string]string{}
	for _, ch := range got.Checks {
		codes[ch.Name] = ch.Code
	}
	if got.Status != "failed" || codes["support_scope"] != "outside_support_scope" || codes["engine_compile"] != "earlier_check_failed" {
		t.Fatalf("revalidation: status %s, checks %+v", got.Status, got.Checks)
	}

	var ve *ValidationError
	in := DeploymentInput{SiteID: f.siteID, PolicyID: f.policyID, VersionID: versionID, ValidationID: oldValidation, TargetNodeIDs: []string{node}, Reason: "deploy an old validation"}
	if _, err := f.svc.CreateDeployment(ctx, alice, idem("d-pl2"), in); !errors.As(err, &ve) || !strings.Contains(strings.Join(ve.Problems, " "), "support scope") {
		t.Fatalf("deployment with an old passed validation: %v, want a support scope validation error", err)
	}
	if count(t, f.pool, "deployments") != 0 {
		t.Fatal("a refused deployment left a row behind")
	}
}
