//go:build postgres

package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/storage"
)

var ctx = context.Background()

// newService migrates a fresh database and returns a service over it with
// a pool for concurrency tests.
func newService(t *testing.T) (*Service, *pgxpool.Pool) {
	t.Helper()
	admin := os.Getenv("GW_POSTGRES_URL")
	if admin == "" {
		t.Fatal("GW_POSTGRES_URL is not set; run make test-postgres")
	}
	ap, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	rand.Read(b[:])
	name := "gw_ctl_" + hex.EncodeToString(b[:])
	if _, err := ap.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(admin)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		ap.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		ap.Close()
	})
	if _, err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	svc := NewService(storage.NewStore(pool))
	svc.now = func() time.Time { return time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC) }
	if err := svc.SetCursorKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	return svc, pool
}

var alice = Actor{Subject: "alice", RequestID: "req-1"}

func siteInput(host string) SiteInput {
	return SiteInput{Name: "shop", Hostname: host, ProxyGeneration: 1, Reason: "register the shop site",
		Routes: []RouteInput{{PathType: "segment_prefix", PathValue: "/", OriginRef: "shop-origin"}, {PathType: "segment_prefix", PathValue: "/api", OriginRef: "shop-api"}}}
}

func count(t *testing.T, pool *pgxpool.Pool, table string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCreateSiteIsIdempotentAndAudited(t *testing.T) {
	svc, pool := newService(t)
	s1, err := svc.CreateSite(ctx, alice, idem("k1"), siteInput("shop.example"))
	if err != nil || len(s1.Routes) != 2 {
		t.Fatalf("create: %+v, %v", s1, err)
	}
	s2, err := svc.CreateSite(ctx, alice, idem("k1"), siteInput("shop.example"))
	if err != nil || s2.ID != s1.ID {
		t.Fatalf("replay returned %+v, %v; want the first site", s2, err)
	}
	if count(t, pool, "sites") != 1 || count(t, pool, "routes") != 2 || count(t, pool, "audit_events") != 1 {
		t.Fatal("replay created rows")
	}
	other := siteInput("shop.example")
	other.Name = "renamed"
	if _, err := svc.CreateSite(ctx, alice, idem("k1"), other); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("same key, other request: %v", err)
	}
	// Keys are scoped by subject: another caller's identical key is new work.
	_, err = svc.CreateSite(ctx, Actor{Subject: "bob", RequestID: "req-2"}, idem("k1"), siteInput("shop.example"))
	if !errors.Is(err, ErrConflict) || strings.Contains(err.Error(), "_key") {
		t.Fatalf("duplicate hostname by another subject: %v (constraint names must not appear)", err)
	}
	if count(t, pool, "idempotency_keys") != 1 {
		t.Fatal("a failed request left an idempotency key behind")
	}
}

func TestCreateSiteRejectsInvalidRoutes(t *testing.T) {
	svc, pool := newService(t)
	bad := siteInput("shop.example")
	bad.Routes = append(bad.Routes, RouteInput{PathType: "segment_prefix", PathValue: "/api", OriginRef: "dup"})
	var ve *ValidationError
	if _, err := svc.CreateSite(ctx, alice, idem("k"), bad); !errors.As(err, &ve) {
		t.Fatalf("duplicate route: %v", err)
	}
	if count(t, pool, "sites") != 0 || count(t, pool, "audit_events") != 0 {
		t.Fatal("a refused site left rows behind")
	}
	if _, err := svc.CreateSite(ctx, alice, "", siteInput("shop.example")); !errors.As(err, &ve) {
		t.Fatalf("missing Idempotency-Key: %v", err)
	}
}

// Concurrent requests with one key do the work once and all see the result.
func TestConcurrentDuplicatesRunOnce(t *testing.T) {
	svc, pool := newService(t)
	var wg sync.WaitGroup
	ids := make([]string, 8)
	errs := make([]error, 8)
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := svc.CreateSite(ctx, alice, idem("same-key"), siteInput("race.example"))
			ids[i], errs[i] = s.ID, err
		}(i)
	}
	wg.Wait()
	for i := range ids {
		if errs[i] != nil || ids[i] != ids[0] {
			t.Fatalf("request %d: %q, %v; want %q", i, ids[i], errs[i], ids[0])
		}
	}
	if count(t, pool, "sites") != 1 || count(t, pool, "audit_events") != 1 {
		t.Fatal("concurrent duplicates created more than one site")
	}
}

func policyContent(siteID, routeID string) json.RawMessage {
	b, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["site_id"], doc["route_id"] = siteID, routeID
	out, _ := json.MarshalIndent(doc, "", "    ")
	return out
}

func TestCreatePolicyAndVersions(t *testing.T) {
	svc, pool := newService(t)
	site, _ := svc.CreateSite(ctx, alice, idem("s"), siteInput("shop.example"))
	other, _ := svc.CreateSite(ctx, alice, idem("o"), siteInput("other.example"))
	route := site.Routes[1].ID

	if _, err := svc.CreatePolicy(ctx, alice, idem("p0"), site.ID, PolicyInput{RouteID: other.Routes[0].ID, Name: "api", Reason: "protect the api route"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy on another site's route: %v", err)
	}
	pol, err := svc.CreatePolicy(ctx, alice, idem("p1"), site.ID, PolicyInput{RouteID: route, Name: "api", Reason: "protect the api route"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreatePolicy(ctx, alice, idem("p2"), site.ID, PolicyInput{RouteID: route, Name: "api2", Reason: "second policy, same route"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second policy for a route: %v", err)
	}

	v1, err := svc.CreateVersion(ctx, alice, idem("v1"), pol.ID, VersionInput{Content: policyContent(site.ID, route), Reason: "first detect-only version"})
	if err != nil || v1.VersionNo != 1 || len(v1.ContentHash) != 64 {
		t.Fatalf("v1: %+v, %v", v1, err)
	}
	v2, err := svc.CreateVersion(ctx, alice, idem("v2"), pol.ID, VersionInput{Content: policyContent(site.ID, route), Reason: "same content, new version"})
	if err != nil || v2.VersionNo != 2 || v2.ContentHash != v1.ContentHash {
		t.Fatalf("v2: %+v, %v", v2, err)
	}
	// The stored canonical bytes hash to content_hash (schema CHECK) and
	// differ from the indented submission.
	var stored, canonical []byte
	pool.QueryRow(ctx, "SELECT content::text, canonical_content FROM policy_versions WHERE id=$1", v1.ID).Scan(&stored, &canonical)
	if strings.Contains(string(canonical), "\n") || len(canonical) == 0 {
		t.Fatalf("canonical content not canonical: %q", canonical)
	}

	var ve *ValidationError
	if _, err := svc.CreateVersion(ctx, alice, idem("v3"), pol.ID, VersionInput{Content: policyContent(other.ID, other.Routes[0].ID), Reason: "content for another site"}); !errors.As(err, &ve) {
		t.Fatalf("content naming another site: %v", err)
	}
	if _, err := svc.CreateVersion(ctx, alice, idem("v4"), pol.ID, VersionInput{Content: json.RawMessage(`{"schema_version":1}`), Reason: "incomplete policy content"}); !errors.As(err, &ve) {
		t.Fatalf("invalid content: %v", err)
	}
	if _, err := svc.CreateVersion(ctx, alice, idem("v5"), "00000000-0000-4000-8000-000000000999", VersionInput{Content: policyContent(site.ID, route), Reason: "unknown policy id"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown policy: %v", err)
	}
	var audits int
	pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE action = 'policy_version.create'").Scan(&audits)
	if audits != 2 {
		t.Fatalf("%d version audit records, want 2", audits)
	}
}

func TestInputsThatMustNotReachTheDatabase(t *testing.T) {
	svc, pool := newService(t)
	site, _ := svc.CreateSite(ctx, alice, idem("s"), siteInput("shop.example"))
	for name, id := range map[string]string{"not a uuid": "abc", "empty": "", "uppercase": strings.ToUpper(site.ID)} {
		if _, err := svc.CreatePolicy(ctx, alice, idem("p-")+name, id, PolicyInput{RouteID: site.Routes[0].ID, Name: "x", Reason: "malformed site id"}); !errors.Is(err, ErrNotFound) {
			t.Errorf("site id %s: %v", name, err)
		}
		if _, err := svc.CreatePolicy(ctx, alice, idem("r-")+name, site.ID, PolicyInput{RouteID: id, Name: "x", Reason: "malformed route id"}); !errors.Is(err, ErrNotFound) {
			t.Errorf("route id %s: %v", name, err)
		}
		if _, err := svc.CreateVersion(ctx, alice, idem("v-")+name, id, VersionInput{Content: json.RawMessage(`{}`), Reason: "malformed policy id"}); !errors.Is(err, ErrNotFound) {
			t.Errorf("policy id %s: %v", name, err)
		}
	}
	var ve *ValidationError
	for _, key := range []string{"has space", "tab\tkey", "caf\xc3\xa9", "\xff", strings.Repeat("k", 129), "short-key"} {
		if _, err := svc.CreateSite(ctx, alice, key, siteInput("other.example")); !errors.As(err, &ve) {
			t.Errorf("Idempotency-Key %q: %v", key, err)
		}
	}
	if _, err := svc.CreateSite(ctx, Actor{RequestID: "r"}, idem("k"), siteInput("other.example")); err == nil {
		t.Error("empty subject accepted")
	}
	if _, err := svc.CreateSite(ctx, Actor{Subject: "s"}, idem("k"), siteInput("other.example")); err == nil {
		t.Error("empty request id accepted")
	}
	if count(t, pool, "sites") != 1 {
		t.Fatal("refused requests created sites")
	}
}

// A replay returns the stored result even after an exception in the
// content has expired (docs/07 section 1).
func TestVersionReplayAfterExceptionExpiry(t *testing.T) {
	svc, _ := newService(t)
	site, _ := svc.CreateSite(ctx, alice, idem("s"), siteInput("shop.example"))
	pol, _ := svc.CreatePolicy(ctx, alice, idem("p"), site.ID, PolicyInput{RouteID: site.Routes[0].ID, Name: "root", Reason: "protect the root route"})
	b, _ := os.ReadFile("../../examples/policy.block-with-exception.json")
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["site_id"], doc["route_id"] = site.ID, site.Routes[0].ID
	content, _ := json.Marshal(doc)
	in := VersionInput{Content: content, Reason: "version with a short-lived exception"}
	v1, err := svc.CreateVersion(ctx, alice, idem("v"), pol.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC) } // after the example's expiry
	v2, err := svc.CreateVersion(ctx, alice, idem("v"), pol.ID, in)
	if err != nil || v2.ID != v1.ID {
		t.Fatalf("replay after expiry: %+v, %v", v2, err)
	}
	var ve *ValidationError
	if _, err := svc.CreateVersion(ctx, alice, idem("v-new"), pol.ID, in); !errors.As(err, &ve) {
		t.Fatalf("a new request with an expired exception: %v", err)
	}
}

func TestConcurrentVersionsAreNumberedInOrder(t *testing.T) {
	svc, pool := newService(t)
	site, _ := svc.CreateSite(ctx, alice, idem("s"), siteInput("shop.example"))
	pol, _ := svc.CreatePolicy(ctx, alice, idem("p"), site.ID, PolicyInput{RouteID: site.Routes[0].ID, Name: "root", Reason: "protect the root route"})
	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = svc.CreateVersion(ctx, alice, idem(fmt.Sprintf("v%d", i)), pol.ID, VersionInput{Content: policyContent(site.ID, site.Routes[0].ID), Reason: "concurrent version creation"})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("version %d: %v", i, err)
		}
	}
	var n, maxNo int
	pool.QueryRow(ctx, "SELECT count(*), max(version_no) FROM policy_versions WHERE policy_id=$1", pol.ID).Scan(&n, &maxNo)
	if n != 10 || maxNo != 10 {
		t.Fatalf("%d versions, highest number %d; want 10 and 10", n, maxNo)
	}
}

// idem turns a short test label into an Idempotency-Key of spec length.
func idem(label string) string { return "idempotency-key-" + label }
