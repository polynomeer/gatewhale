//go:build postgres

package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/polynomeer/gatewhale/internal/routing"
)

// These tests need a disposable PostgreSQL server; `make test-postgres`
// starts one from the pinned image and sets GW_POSTGRES_URL.

var ctx = context.Background()

// freshDB creates an empty database for one test and drops it afterwards.
func freshDB(t *testing.T) *pgx.Conn {
	t.Helper()
	admin := os.Getenv("GW_POSTGRES_URL")
	if admin == "" {
		t.Fatal("GW_POSTGRES_URL is not set; run make test-postgres")
	}
	ac, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	rand.Read(b[:])
	name := "gw_test_" + hex.EncodeToString(b[:])
	if _, err := ac.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = name
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close(ctx)
		ac.Exec(ctx, "DROP DATABASE "+name)
		ac.Close(ctx)
	})
	return c
}

func migrated(t *testing.T) *pgx.Conn {
	t.Helper()
	c := freshDB(t)
	if _, err := Migrate(ctx, c); err != nil {
		t.Fatal(err)
	}
	return c
}

func mustExec(t *testing.T, c *pgx.Conn, sql string, args ...any) {
	t.Helper()
	if _, err := c.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", strings.Fields(sql)[0], err)
	}
}

func mustFail(t *testing.T, c *pgx.Conn, what, sql string, args ...any) {
	t.Helper()
	if _, err := c.Exec(ctx, sql, args...); err == nil {
		t.Errorf("%s: accepted", what)
	}
}

const (
	siteA   = "00000000-0000-4000-8000-00000000000a"
	siteB   = "00000000-0000-4000-8000-00000000000b"
	routeA  = "00000000-0000-4000-8000-0000000000a1"
	routeB  = "00000000-0000-4000-8000-0000000000b1"
	policyA = "00000000-0000-4000-8000-0000000000a2"
	policyB = "00000000-0000-4000-8000-0000000000b2"
	verA    = "00000000-0000-4000-8000-0000000000a3"
	verB    = "00000000-0000-4000-8000-0000000000b3"
	valA    = "00000000-0000-4000-8000-0000000000a4"
)

var canonical = []byte(`{"a":1}`)

func hashOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// seed creates two sites, each with a route, a policy, and a version.
func seed(t *testing.T, c *pgx.Conn) {
	t.Helper()
	for _, s := range []struct{ site, host, route, policy, ver string }{{siteA, "a.example", routeA, policyA, verA}, {siteB, "b.example", routeB, policyB, verB}} {
		mustExec(t, c, `INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'s',$2,1,'{}')`, s.site, s.host)
		mustExec(t, c, `INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,'segment_prefix','/','o')`, s.route, s.site)
		mustExec(t, c, `INSERT INTO policies (id,site_id,route_id,name) VALUES ($1,$2,$3,'p')`, s.policy, s.site, s.route)
		mustExec(t, c, `INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason)
			VALUES ($1,$2,$3,1,'{"a":1}',$4,$5,'tester','initial version')`, s.ver, s.policy, s.site, canonical, hashOf(canonical))
	}
}

func TestMigrateFreshThenIdempotent(t *testing.T) {
	c := freshDB(t)
	all, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	done, err := Migrate(ctx, c)
	if err != nil || len(done) != len(all) || done[0] != 1 || done[len(done)-1] != len(all) {
		t.Fatalf("first run applied %v, %v", done, err)
	}
	done, err = Migrate(ctx, c)
	if err != nil || len(done) != 0 {
		t.Fatalf("second run applied %v, %v", done, err)
	}
}

func TestMigrateRefusesChangedOrUnknownMigrations(t *testing.T) {
	c := migrated(t)
	mustExec(t, c, `UPDATE schema_migrations SET sha256 = repeat('0', 64) WHERE version = 1`)
	if _, err := Migrate(ctx, c); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("changed migration: %v", err)
	}
	c = migrated(t)
	mustExec(t, c, `INSERT INTO schema_migrations (version,name,sha256) VALUES (999,'future',repeat('0',64))`)
	if _, err := Migrate(ctx, c); err == nil || !strings.Contains(err.Error(), "does not know") {
		t.Fatalf("unknown migration: %v", err)
	}
}

func TestPolicyVersionsAreImmutableAndHashed(t *testing.T) {
	c := migrated(t)
	seed(t, c)
	mustFail(t, c, "update version", `UPDATE policy_versions SET reason = 'changed reason' WHERE id = $1`, verA)
	mustFail(t, c, "delete version", `DELETE FROM policy_versions WHERE id = $1`, verA)
	mustFail(t, c, "hash of other bytes", `INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason)
		VALUES (gen_random_uuid(),$1,$2,2,'{"a":2}',$3,$4,'tester','second version')`, policyA, siteA, []byte(`{"a":2}`), hashOf(canonical))
}

// Composite foreign keys keep every reference inside one site (INV05).
func TestCompositeKeysKeepSitesApart(t *testing.T) {
	c := migrated(t)
	seed(t, c)
	mustFail(t, c, "policy on another site's route",
		`INSERT INTO policies (id,site_id,route_id,name) VALUES (gen_random_uuid(),$1,$2,'p')`, siteA, routeB)
	mustFail(t, c, "version under another site",
		`INSERT INTO policy_versions (id,policy_id,site_id,version_no,content,canonical_content,content_hash,created_by,reason)
		VALUES (gen_random_uuid(),$1,$2,2,'{}',$3,$4,'tester','cross site version')`, policyA, siteB, canonical, hashOf(canonical))
	mustExec(t, c, `INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'passed')`, valA, verA, hashOf(canonical))
	mustFail(t, c, "deployment of another policy's version",
		`INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,state,created_by,reason)
		VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,'rollout','CREATED','tester','deploy')`, siteB, policyB, verA, hashOf(canonical), valA)
}

func TestOneRunningDeploymentPerPolicy(t *testing.T) {
	c := migrated(t)
	seed(t, c)
	mustExec(t, c, `INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'passed')`, valA, verA, hashOf(canonical))
	insert := `INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,state,created_by,reason)
		VALUES ($1,$2,$3,$4,$5,$6,'rollout',$7,'tester','deploy')`
	first := "00000000-0000-4000-8000-0000000000d1"
	mustExec(t, c, insert, first, siteA, policyA, verA, hashOf(canonical), valA, "CREATED")
	mustFail(t, c, "second running deployment", insert, "00000000-0000-4000-8000-0000000000d2", siteA, policyA, verA, hashOf(canonical), valA, "PREPARING")
	for _, st := range []string{"PREPARING", "CANARY", "ROLLING_OUT", "SUCCEEDED"} {
		mustExec(t, c, `UPDATE deployments SET state = $2 WHERE id = $1`, first, st)
	}
	mustExec(t, c, insert, "00000000-0000-4000-8000-0000000000d3", siteA, policyA, verA, hashOf(canonical), valA, "CREATED")
}

func TestFinishedValidationsAndAuditAreAppendOnly(t *testing.T) {
	c := migrated(t)
	seed(t, c)
	mustExec(t, c, `INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'running')`, valA, verA, hashOf(canonical))
	mustExec(t, c, `UPDATE validations SET status = 'passed', finished_at = now() WHERE id = $1`, valA)
	mustFail(t, c, "change a finished validation", `UPDATE validations SET status = 'failed' WHERE id = $1`, valA)
	mustFail(t, c, "delete a finished validation", `DELETE FROM validations WHERE id = $1`, valA)
	mustExec(t, c, `INSERT INTO audit_events (id,site_id,actor,action,resource_id,request_id,detail) VALUES (gen_random_uuid(),$1,'tester','create',$2,'r1','{}')`, siteA, policyA)
	mustFail(t, c, "update audit", `UPDATE audit_events SET actor = 'other'`)
	mustFail(t, c, "delete audit", `DELETE FROM audit_events`)
}

// The database refuses exactly the hostnames and routes routing.NewTable
// refuses, so a stored route can always be loaded.
func TestRouteChecksMatchRouting(t *testing.T) {
	c := migrated(t)
	hosts := []string{"app.example", "a1.b-c.example", "App.example", "app..example", "-app.example", "app.example.", "a", "app.example:80"}
	for i, h := range hosts {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", 100+i)
		_, err := c.Exec(ctx, `INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'s',$2,1,'{}')`, id, h)
		_, rerr := routing.NewTable([]routing.Site{{ID: id, Hostname: h, Routes: []routing.Route{{ID: "r", Type: routing.SegmentPrefix, Value: "/"}}}})
		if (err == nil) != (rerr == nil) {
			t.Errorf("hostname %q: database %v, routing %v", h, err, rerr)
		}
	}
	mustExec(t, c, `INSERT INTO sites (id,name,hostname,proxy_generation,topology) VALUES ($1,'s','routes.example',1,'{}')`, siteA)
	paths := []struct {
		typ, value string
	}{
		{"exact", "/"}, {"segment_prefix", "/"}, {"exact", "/api/orders"}, {"exact", "/api/orders/"}, {"segment_prefix", "/api"},
		{"segment_prefix", "/api/"}, {"exact", "/a//b"}, {"exact", "/a/../b"}, {"exact", "/a/./b"}, {"exact", "/a%2Fb"},
		{"exact", "/a?b"}, {"exact", "/a'b"}, {"exact", "api"}, {"exact", "/" + strings.Repeat("a", 8192)}, {"exact", "/~user/x:y@z"},
		{"regex", "/api"},
	}
	for i, p := range paths {
		_, err := c.Exec(ctx, `INSERT INTO routes (id,site_id,path_type,path_value,origin_ref) VALUES ($1,$2,$3,$4,'o')`,
			fmt.Sprintf("00000000-0000-4000-8000-%012d", 200+i), siteA, p.typ, p.value)
		_, rerr := routing.NewTable([]routing.Site{{ID: "s", Hostname: "routes.example", Routes: []routing.Route{{ID: "r", Type: routing.PathType(p.typ), Value: p.value}}}})
		if (err == nil) != (rerr == nil) {
			t.Errorf("%s %q: database %v, routing %v", p.typ, p.value[:min(len(p.value), 40)], err, rerr)
		}
	}
}

func TestBundleAndDeliveryIntegrity(t *testing.T) {
	c := migrated(t)
	seed(t, c)
	content := []byte("bundle")
	if _, err := c.Exec(ctx, `INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)`, hashOf([]byte("other")), siteA, policyA, verA, content); err == nil {
		t.Fatal("a bundle whose digest does not match its content was stored")
	}
	if _, err := c.Exec(ctx, `INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)`, hashOf(content), siteB, policyA, verA, content); err == nil {
		t.Fatal("a bundle was stored under another site's policy")
	}
	mustExec(t, c, `INSERT INTO bundles (digest,site_id,policy_id,version_id,content) VALUES ($1,$2,$3,$4,$5)`, hashOf(content), siteA, policyA, verA, content)
	if _, err := c.Exec(ctx, `UPDATE bundles SET content = $1, digest = $2`, []byte("x"), hashOf([]byte("x"))); err == nil {
		t.Fatal("a stored bundle was changed")
	}
	if _, err := c.Exec(ctx, `DELETE FROM bundles`); err == nil {
		t.Fatal("a stored bundle was deleted")
	}
}

// The database allows only the transitions of docs/05 section 6 and keeps
// finished deployments as they ended (migration 0003).
func TestDeploymentTransitions(t *testing.T) {
	c := migrated(t)
	seed(t, c)
	mustExec(t, c, `INSERT INTO validations (id,version_id,content_hash,status) VALUES ($1,$2,$3,'passed')`, valA, verA, hashOf(canonical))
	const dep = "00000000-0000-4000-8000-0000000000d9"
	mustExec(t, c, `INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,state,created_by,reason)
		VALUES ($1,$2,$3,$4,$5,$6,'rollout','CREATED','t','deploy')`, dep, siteA, policyA, verA, hashOf(canonical), valA)
	refused := func(sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err == nil {
			t.Fatalf("allowed: %s %v", sql, args)
		}
	}
	refused(`UPDATE deployments SET state='SUCCEEDED' WHERE id=$1`, dep)
	refused(`UPDATE deployments SET state='CANARY' WHERE id=$1`, dep)
	refused(`UPDATE deployments SET state='FAILED' WHERE id=$1`, dep)
	refused(`UPDATE deployments SET failure_reason='node_rejected' WHERE id=$1`, dep)
	refused(`UPDATE deployments SET version_id=$2 WHERE id=$1`, dep, verB)
	refused(`DELETE FROM deployments WHERE id=$1`, dep)
	mustExec(t, c, `UPDATE deployments SET state='PREPARING' WHERE id=$1`, dep)
	mustExec(t, c, `UPDATE deployments SET state='FAILED', failure_reason='deadline_exceeded' WHERE id=$1`, dep)
	refused(`UPDATE deployments SET state='PREPARING', failure_reason=NULL WHERE id=$1`, dep)
	refused(`UPDATE deployments SET failure_reason='internal_error' WHERE id=$1`, dep)
}
