//go:build postgres

package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/control"
	"github.com/polynomeer/gatewhale/internal/storage"
)

const (
	issuer   = "https://idp.gatewhale.test"
	audience = "gatewhale-api"
)

var ctx = context.Background()

type env struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	pool *pgxpool.Pool
}

func setup(t *testing.T) *env {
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
	name := "gw_api_" + hex.EncodeToString(b[:])
	if _, err := ap.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig(admin)
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}},
		&oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256}})
	svc := control.NewService(storage.NewStore(pool))
	if err := svc.SetCursorKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	s := NewServer(svc, OIDC{Verifier: verifier}, []string{"root"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		srv.Close()
		pool.Close()
		ap.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		ap.Close()
	})
	return &env{srv: srv, key: key, pool: pool}
}

func (e *env) token(t *testing.T, sub string, mutate func(*jwt.Claims)) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: e.key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := jwt.Claims{Issuer: issuer, Subject: sub, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}
	if mutate != nil {
		mutate(&c)
	}
	raw, err := jwt.Signed(signer).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type reply struct {
	status  int
	header  http.Header
	body    map[string]any
	rawBody string
}

func (e *env) do(t *testing.T, method, path, token, key string, body any) reply {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := reply{status: resp.StatusCode, header: resp.Header, rawBody: string(raw)}
	json.Unmarshal(raw, &r.body)
	return r
}

func site(host string) map[string]any {
	return map[string]any{"name": "shop", "hostname": host, "proxy_generation": 1, "reason": "register the shop site",
		"routes": []map[string]any{{"path_type": "segment_prefix", "path_value": "/", "origin_ref": "o"}}}
}

func assertProblem(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.status != status || r.header.Get("Content-Type") != "application/problem+json" || r.body["code"] != code ||
		r.body["status"] != float64(status) || len(r.body["request_id"].(string)) != 32 || !strings.HasPrefix(r.body["type"].(string), "https://") {
		t.Fatalf("got %d %s %s; want %d %s problem", r.status, r.header.Get("Content-Type"), r.rawBody, status, code)
	}
}

func TestBearerTokensAreVerified(t *testing.T) {
	e := setup(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := *e
	forged.key = other
	cases := map[string]string{
		"no token":       "",
		"not a JWT":      "abc.def.ghi",
		"expired":        e.token(t, "root", func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }),
		"wrong audience": e.token(t, "root", func(c *jwt.Claims) { c.Audience = jwt.Audience{"other-api"} }),
		"wrong issuer":   e.token(t, "root", func(c *jwt.Claims) { c.Issuer = "https://evil.test" }),
		"other key":      forged.token(t, "root", nil),
		"no subject":     e.token(t, "", nil),
	}
	for name, tok := range cases {
		r := e.do(t, "POST", "/v1/sites", tok, idem("k-")+name, site("a.example"))
		assertProblem(t, r, 401, "unauthorized")
		if !strings.HasPrefix(r.header.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: no WWW-Authenticate", name)
		}
	}
	var n int
	e.pool.QueryRow(ctx, "SELECT count(*) FROM sites").Scan(&n)
	if n != 0 {
		t.Fatal("an unauthenticated request created a site")
	}
}

// T23 (management API): roles decide what a caller may do; another site's
// resources look missing, whatever IDs the caller puts in the request.
func TestSiteRolesAndIsolation(t *testing.T) {
	e := setup(t)
	root, mallory := e.token(t, "root", nil), e.token(t, "mallory", nil)

	assertProblem(t, e.do(t, "POST", "/v1/sites", mallory, idem("k1"), site("a.example")), 403, "forbidden")
	r := e.do(t, "POST", "/v1/sites", root, idem("k1"), site("a.example"))
	if r.status != 201 || r.header.Get("Location") != "/v1/sites/"+r.body["id"].(string) {
		t.Fatalf("create site: %d %s", r.status, r.rawBody)
	}
	siteA := r.body["id"].(string)
	routeA := r.body["routes"].([]any)[0].(map[string]any)["id"].(string)
	r = e.do(t, "POST", "/v1/sites", root, idem("k2"), site("b.example"))
	siteB := r.body["id"].(string)

	// The creator owns the site and can read it; mallory cannot even see it,
	// and the answer is the same as for a site that does not exist.
	if r := e.do(t, "GET", "/v1/sites/"+siteA, root, "", nil); r.status != 200 || r.body["hostname"] != "a.example" {
		t.Fatalf("owner read: %d %s", r.status, r.rawBody)
	}
	hidden := e.do(t, "GET", "/v1/sites/"+siteA, mallory, "", nil)
	missing := e.do(t, "GET", "/v1/sites/00000000-0000-4000-8000-000000000000", mallory, "", nil)
	assertProblem(t, hidden, 404, "not_found")
	assertProblem(t, missing, 404, "not_found")
	if hidden.body["title"] != missing.body["title"] || hidden.body["detail"] != missing.body["detail"] {
		t.Fatal("a hidden site is distinguishable from a missing one")
	}

	// A viewer may read but not write; an operator may write.
	e.pool.Exec(ctx, `INSERT INTO site_memberships (site_id,subject,role) VALUES ($1,'vera','viewer'),($1,'otto','operator'),($2,'mallory','operator')`, siteA, siteB)
	pol := map[string]any{"route_id": routeA, "name": "root", "reason": "protect the root route"}
	assertProblem(t, e.do(t, "POST", "/v1/sites/"+siteA+"/policies", e.token(t, "vera", nil), idem("p1"), pol), 403, "forbidden")
	r = e.do(t, "POST", "/v1/sites/"+siteA+"/policies", e.token(t, "otto", nil), idem("p1"), pol)
	if r.status != 201 {
		t.Fatalf("operator creates policy: %d %s", r.status, r.rawBody)
	}
	policyA := r.body["id"].(string)

	// mallory operates site B only: site A's route through site B's path,
	// and site A's policy, are both reported missing.
	assertProblem(t, e.do(t, "POST", "/v1/sites/"+siteB+"/policies", mallory, idem("p2"), pol), 404, "not_found")
	content, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(content, &doc)
	doc["site_id"], doc["route_id"] = siteA, routeA
	ver := map[string]any{"content": doc, "reason": "version from another site"}
	assertProblem(t, e.do(t, "POST", "/v1/policies/"+policyA+"/versions", mallory, idem("v1"), ver), 404, "not_found")

	r = e.do(t, "POST", "/v1/policies/"+policyA+"/versions", e.token(t, "otto", nil), idem("v1"), map[string]any{"content": doc, "reason": "first detect-only version"})
	if r.status != 201 || r.body["version_no"] != float64(1) || !strings.HasPrefix(r.header.Get("Location"), "/v1/policy-versions/") {
		t.Fatalf("operator creates version: %d %s", r.status, r.rawBody)
	}
}

func TestProblemResponses(t *testing.T) {
	e := setup(t)
	root := e.token(t, "root", nil)
	assertProblem(t, e.do(t, "POST", "/v1/sites", root, idem("k"), "{not json"), 400, "malformed_json")
	extra := site("a.example")
	extra["topology"] = "x"
	assertProblem(t, e.do(t, "POST", "/v1/sites", root, idem("k"), extra), 400, "malformed_json")
	assertProblem(t, e.do(t, "POST", "/v1/sites", root, idem("k"), `{"name":"a"} {}`), 400, "malformed_json")
	bad := site("A.example")
	r := e.do(t, "POST", "/v1/sites", root, idem("k"), bad)
	assertProblem(t, r, 422, "validation_failed")
	if len(r.body["validation_errors"].([]any)) == 0 {
		t.Fatal("422 without validation_errors")
	}
	assertProblem(t, e.do(t, "POST", "/v1/sites", root, "", site("a.example")), 422, "validation_failed")
	if r := e.do(t, "POST", "/v1/sites", root, idem("k"), site("a.example")); r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.rawBody)
	}
	changed := site("a.example")
	changed["name"] = "other"
	assertProblem(t, e.do(t, "POST", "/v1/sites", root, idem("k"), changed), 409, "idempotency_conflict")
	r = e.do(t, "POST", "/v1/sites", root, idem("k2"), site("a.example"))
	assertProblem(t, r, 409, "conflict")
	if strings.Contains(r.rawBody, "_key") || strings.Contains(r.rawBody, "duplicate") {
		t.Fatalf("conflict leaks database detail: %s", r.rawBody)
	}
	assertProblem(t, e.do(t, "GET", "/v1/unknown", root, "", nil), 404, "not_found")
	assertProblem(t, e.do(t, "POST", "/v1/policies/not-a-uuid/versions", root, idem("k"), map[string]any{"content": map[string]any{}, "reason": "malformed policy id"}), 404, "not_found")
}

func TestTokenEdgeCases(t *testing.T) {
	e := setup(t)
	b64 := func(v any) string { j, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(j) }
	claims := map[string]any{"iss": issuer, "sub": "root", "aud": audience, "exp": time.Now().Add(time.Hour).Unix()}
	hs, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("shared-secret-shared-secret-1234")}, nil)
	hsToken, _ := jwt.Signed(hs).Claims(jwt.Claims{Issuer: issuer, Subject: "root", Audience: jwt.Audience{audience}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}).Serialize()
	for name, tok := range map[string]string{
		"alg none":   b64(map[string]any{"alg": "none", "typ": "JWT"}) + "." + b64(claims) + ".",
		"HS256":      hsToken,
		"no expiry":  e.token(t, "root", func(c *jwt.Claims) { c.Expiry = nil }),
		"not before": e.token(t, "root", func(c *jwt.Claims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour)) }),
	} {
		assertProblem(t, e.do(t, "POST", "/v1/sites", tok, idem("k-")+name, site("a.example")), 401, "unauthorized")
	}
	good := e.token(t, "root", nil)
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/sites/00000000-0000-4000-8000-000000000000", nil)
	req.Header.Set("Authorization", "bearer "+good)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 404 {
		t.Fatalf("lowercase scheme: %v %v; want an authenticated 404", resp.StatusCode, err)
	}
	req.Header.Add("Authorization", "Bearer "+good)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 401 {
		t.Fatalf("two Authorization headers: %v %v; want 401", resp.StatusCode, err)
	}
	nul := site("a.example")
	nul["reason"] = "register the shop" + string(rune(0))
	assertProblem(t, e.do(t, "POST", "/v1/sites", good, idem("k-nul"), nul), 422, "validation_failed")
}

func TestValidationAndDeploymentEndpoints(t *testing.T) {
	e := setup(t)
	root, mallory := e.token(t, "root", nil), e.token(t, "mallory", nil)
	r := e.do(t, "POST", "/v1/sites", root, idem("s"), site("a.example"))
	siteA := r.body["id"].(string)
	routeA := r.body["routes"].([]any)[0].(map[string]any)["id"].(string)
	r = e.do(t, "POST", "/v1/sites/"+siteA+"/policies", root, idem("p"), map[string]any{"route_id": routeA, "name": "root", "reason": "protect the root route"})
	policyA := r.body["id"].(string)
	content, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(content, &doc)
	doc["site_id"], doc["route_id"] = siteA, routeA
	r = e.do(t, "POST", "/v1/policies/"+policyA+"/versions", root, idem("v"), map[string]any{"content": doc, "reason": "first detect-only version"})
	versionA := r.body["id"].(string)

	assertProblem(t, e.do(t, "POST", "/v1/policy-versions/"+versionA+"/validations", mallory, idem("x"), map[string]any{"reason": "probe another site"}), 404, "not_found")
	r = e.do(t, "POST", "/v1/policy-versions/"+versionA+"/validations", root, idem("x"), map[string]any{"reason": "check before rollout"})
	if r.status != 202 || r.body["status"] != "queued" || !strings.HasPrefix(r.header.Get("Location"), "/v1/validations/") {
		t.Fatalf("request validation: %d %s", r.status, r.rawBody)
	}
	valID := r.body["id"].(string)
	if g := e.do(t, "GET", "/v1/validations/"+valID, root, "", nil); g.status != 200 || g.body["id"] != valID {
		t.Fatalf("get validation: %d %s", g.status, g.rawBody)
	}
	assertProblem(t, e.do(t, "GET", "/v1/validations/"+valID, mallory, "", nil), 404, "not_found")
	dep := map[string]any{"site_id": siteA, "policy_id": policyA, "version_id": versionA, "validation_id": valID,
		"target_node_ids": []string{"00000000-0000-4000-8000-0000000000e1"}, "reason": "roll out the first version"}
	assertProblem(t, e.do(t, "POST", "/v1/deployments", mallory, idem("d"), dep), 404, "not_found")
	// The validation has not run yet, so the deployment is refused.
	assertProblem(t, e.do(t, "POST", "/v1/deployments", root, idem("d"), dep), 422, "validation_failed")
}

// idem turns a short test label into an Idempotency-Key of spec length.
func idem(label string) string { return "idempotency-key-" + label }

func TestListEndpointsCheckRoles(t *testing.T) {
	e := setup(t)
	root, mallory := e.token(t, "root", nil), e.token(t, "mallory", nil)
	r := e.do(t, "POST", "/v1/sites", root, idem("s"), site("a.example"))
	siteA := r.body["id"].(string)
	e.pool.Exec(ctx, `INSERT INTO site_memberships (site_id,subject,role) VALUES ($1,'vera','viewer')`, siteA)
	now := time.Now().UTC()
	window := "&from=" + now.Add(-time.Hour).Format(time.RFC3339) + "&to=" + now.Add(time.Hour).Format(time.RFC3339)
	if r := e.do(t, "GET", "/v1/security-events?site_id="+siteA+window, e.token(t, "vera", nil), "", nil); r.status != 200 || r.body["items"] == nil {
		t.Fatalf("viewer lists events: %d %s", r.status, r.rawBody)
	}
	assertProblem(t, e.do(t, "GET", "/v1/security-events?site_id="+siteA+window, mallory, "", nil), 404, "not_found")
	assertProblem(t, e.do(t, "GET", "/v1/audit-events?site_id="+siteA+window, e.token(t, "vera", nil), "", nil), 403, "forbidden")
	if r := e.do(t, "GET", "/v1/audit-events?site_id="+siteA+window+"&limit=1", root, "", nil); r.status != 200 || len(r.body["items"].([]any)) != 1 {
		t.Fatalf("owner lists audit: %d %s", r.status, r.rawBody)
	}
	assertProblem(t, e.do(t, "GET", "/v1/audit-events?site_id="+siteA+window+"&cursor=abc", root, "", nil), 400, "invalid_cursor")
	assertProblem(t, e.do(t, "GET", "/v1/audit-events?site_id="+siteA+"&from=yesterday&to=today", root, "", nil), 400, "malformed_query")
}

// The read endpoints the UI uses show only what the caller's site roles
// allow, answer hidden and missing resources alike, and page with signed
// cursors bound to their list (docs/07, docs/08).
func TestReadEndpointsForTheUI(t *testing.T) {
	e := setup(t)
	root, mallory := e.token(t, "root", nil), e.token(t, "mallory", nil)
	var sites, routes []string
	for i, host := range []string{"a.example", "b.example", "c.example"} {
		r := e.do(t, "POST", "/v1/sites", root, idem(fmt.Sprintf("s%d", i)), site(host))
		sites = append(sites, r.body["id"].(string))
		routes = append(routes, r.body["routes"].([]any)[0].(map[string]any)["id"].(string))
	}
	e.pool.Exec(ctx, `INSERT INTO site_memberships (site_id,subject,role) VALUES ($1,'mallory','operator'),($2,'vera','viewer')`, sites[1], sites[0])

	// Sites: only those with a role, paged newest first.
	r := e.do(t, "GET", "/v1/sites?limit=2", root, "", nil)
	if r.status != 200 || len(r.body["items"].([]any)) != 2 || r.body["next_cursor"] == nil {
		t.Fatalf("first page: %d %s", r.status, r.rawBody)
	}
	if first := r.body["items"].([]any)[0].(map[string]any); first["id"] != sites[2] || first["created_at"] == nil {
		t.Fatalf("not newest first: %v", first)
	}
	next := r.body["next_cursor"].(string)
	r = e.do(t, "GET", "/v1/sites?limit=2&cursor="+url.QueryEscape(next), root, "", nil)
	if items := r.body["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != sites[0] || r.body["next_cursor"] != nil {
		t.Fatalf("second page: %s", r.rawBody)
	}
	// A cursor is bound to its caller and list.
	assertProblem(t, e.do(t, "GET", "/v1/sites?limit=2&cursor="+url.QueryEscape(next), mallory, "", nil), 400, "invalid_cursor")
	assertProblem(t, e.do(t, "GET", "/v1/sites/"+sites[0]+"/policies?cursor="+url.QueryEscape(next), root, "", nil), 400, "invalid_cursor")
	if r := e.do(t, "GET", "/v1/sites", mallory, "", nil); len(r.body["items"].([]any)) != 1 || r.body["items"].([]any)[0].(map[string]any)["id"] != sites[1] {
		t.Fatalf("mallory's sites: %s", r.rawBody)
	}

	// Policies and versions of a site mallory cannot see are missing.
	r = e.do(t, "POST", "/v1/sites/"+sites[0]+"/policies", root, idem("p0"), map[string]any{"route_id": routes[0], "name": "root", "reason": "protect the root route"})
	policyA := r.body["id"].(string)
	content, _ := os.ReadFile("../../examples/policy.detect-only.json")
	var doc map[string]any
	json.Unmarshal(content, &doc)
	doc["site_id"], doc["route_id"] = sites[0], routes[0]
	r = e.do(t, "POST", "/v1/policies/"+policyA+"/versions", root, idem("v0"), map[string]any{"content": doc, "reason": "first detect-only version"})
	versionA := r.body["id"].(string)
	if r := e.do(t, "GET", "/v1/sites/"+sites[0]+"/policies", root, "", nil); len(r.body["items"].([]any)) != 1 {
		t.Fatalf("policies: %s", r.rawBody)
	}
	if r := e.do(t, "GET", "/v1/policies/"+policyA, root, "", nil); r.status != 200 || r.body["name"] != "root" || r.body["route_id"] != routes[0] {
		t.Fatalf("policy: %d %s", r.status, r.rawBody)
	}
	if r := e.do(t, "GET", "/v1/policies/"+policyA+"/versions", root, "", nil); len(r.body["items"].([]any)) != 1 {
		t.Fatalf("versions: %s", r.rawBody)
	}
	r = e.do(t, "GET", "/v1/policy-versions/"+versionA, root, "", nil)
	if r.status != 200 || r.body["version_no"] != float64(1) || r.body["content"].(map[string]any)["mode"] != "detect_only" || r.body["created_by"] != "root" {
		t.Fatalf("version: %d %s", r.status, r.rawBody)
	}
	for _, path := range []string{"/v1/sites/" + sites[0] + "/policies", "/v1/policies/" + policyA, "/v1/policies/" + policyA + "/versions",
		"/v1/policy-versions/" + versionA, "/v1/nodes?site_id=" + sites[0], "/v1/deployments?site_id=" + sites[0]} {
		assertProblem(t, e.do(t, "GET", path, mallory, "", nil), 404, "not_found")
	}

	// Nodes: a node serving sites A and B shows mallory only site B and
	// none of site A's policies.
	const node = "00000000-0000-4000-8000-0000000000e1"
	e.pool.Exec(ctx, `INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'n1','n1',1)`, node)
	e.pool.Exec(ctx, `INSERT INTO node_sites (node_id,site_id) VALUES ($1,$2),($1,$3)`, node, sites[0], sites[1])
	e.pool.Exec(ctx, `INSERT INTO node_policy_state (node_id,policy_id,site_id,active_version_id,generation) VALUES ($1,$2,$3,$4,1)`, node, policyA, sites[0], versionA)
	r = e.do(t, "GET", "/v1/nodes", root, "", nil)
	n := r.body["items"].([]any)[0].(map[string]any)
	if len(n["assigned_site_ids"].([]any)) != 2 || len(n["active_versions"].([]any)) != 1 {
		t.Fatalf("root's node view: %s", r.rawBody)
	}
	if n["report"] != nil || len(n["deliveries"].([]any)) != 0 || n["active_versions"].([]any)[0].(map[string]any)["bundle_digest"] != nil {
		t.Fatalf("node without a report or deployment: %s", r.rawBody)
	}
	// The node's last report and its place in the latest deployment of
	// site A's policy: an older deployment it activated, a newer one it
	// refused.
	digest := strings.Repeat("ab", 32)
	var hash string
	if err := e.pool.QueryRow(ctx, `SELECT content_hash FROM policy_versions WHERE id=$1`, versionA).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE node_policy_state SET bundle_digest=$2 WHERE node_id=$1`, []any{node, digest}},
		{`INSERT INTO node_reports (node_id,active_jobs,queue_depth,rss_bytes,versions) VALUES ($1,2,1,52428800,$2::jsonb)`,
			// The second entry claims a version that is not site A's policy's.
			[]any{node, `[{"policy_id":"` + policyA + `","version_id":"` + versionA + `","bundle_digest":"` + digest + `"},` +
				`{"policy_id":"` + policyA + `","version_id":"00000000-0000-4000-8000-0000000000c8","bundle_digest":"` + digest + `"}]`}},
		{`INSERT INTO validations (id,version_id,content_hash,status) VALUES ('00000000-0000-4000-8000-0000000000c9',$1,$2,'passed')`, []any{versionA, hash}},
		{`INSERT INTO deployments (id,site_id,policy_id,version_id,content_hash,validation_id,kind,state,created_by,reason,created_at)
			VALUES ('00000000-0000-4000-8000-0000000000d8',$1,$2,$3,$4,'00000000-0000-4000-8000-0000000000c9','rollout','SUCCEEDED','t','older',now()-interval '1 hour'),
			       ('00000000-0000-4000-8000-0000000000d9',$1,$2,$3,$4,'00000000-0000-4000-8000-0000000000c9','rollout','PREPARING','t','newer',now())`,
			[]any{sites[0], policyA, versionA, hash}},
		{`INSERT INTO deployment_nodes (deployment_id,node_id,policy_id,site_id,desired_version_id,active_version_id,phase,reason_code)
			VALUES ('00000000-0000-4000-8000-0000000000d8',$1,$2,$3,$4,$4,'active',NULL),
			       ('00000000-0000-4000-8000-0000000000d9',$1,$2,$3,$4,NULL,'rejected','compile_failed')`, []any{node, policyA, sites[0], versionA}},
	} {
		if _, err := e.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	r = e.do(t, "GET", "/v1/nodes", root, "", nil)
	n = r.body["items"].([]any)[0].(map[string]any)
	report, _ := n["report"].(map[string]any)
	resources, _ := report["resources"].(map[string]any)
	deliveries, _ := n["deliveries"].([]any)
	if resources["active_jobs"] != float64(2) || resources["queue_depth"] != float64(1) || resources["memory_bytes"] != float64(52428800) ||
		len(report["versions"].([]any)) != 1 || n["active_versions"].([]any)[0].(map[string]any)["bundle_digest"] != digest || len(deliveries) != 1 {
		t.Fatalf("root's node report: %s", r.rawBody)
	}
	if d := deliveries[0].(map[string]any); d["deployment_id"] != "00000000-0000-4000-8000-0000000000d9" || d["phase"] != "rejected" ||
		d["reason_code"] != "compile_failed" || d["active_version_id"] != nil || d["desired_version_id"] != versionA || d["deployment_state"] != "PREPARING" {
		t.Fatalf("latest delivery: %v", d)
	}
	r = e.do(t, "GET", "/v1/nodes", mallory, "", nil)
	n = r.body["items"].([]any)[0].(map[string]any)
	if ids := n["assigned_site_ids"].([]any); len(ids) != 1 || ids[0] != sites[1] || len(n["active_versions"].([]any)) != 0 {
		t.Fatalf("mallory sees another site's assignment or policy: %s", r.rawBody)
	}
	// mallory sees the node's resources but not site A's version or
	// deployment.
	if report, _ := n["report"].(map[string]any); report["resources"] == nil || len(report["versions"].([]any)) != 0 || len(n["deliveries"].([]any)) != 0 ||
		strings.Contains(r.rawBody, policyA) || strings.Contains(r.rawBody, versionA) {
		t.Fatalf("mallory sees site A's running version or deployment: %s", r.rawBody)
	}
	// A report without measured resources says so.
	if _, err := e.pool.Exec(ctx, `UPDATE node_reports SET active_jobs=NULL, queue_depth=NULL, rss_bytes=NULL WHERE node_id=$1`, node); err != nil {
		t.Fatal(err)
	}
	r = e.do(t, "GET", "/v1/nodes", root, "", nil)
	if report := r.body["items"].([]any)[0].(map[string]any)["report"].(map[string]any); report["resources"] != nil {
		t.Fatalf("unmeasured resources: %s", r.rawBody)
	}
	// Node status needs an operator role (docs/07 section 2): a viewer of
	// site A sees no nodes and is refused site A's nodes.
	vera := e.token(t, "vera", nil)
	if r := e.do(t, "GET", "/v1/nodes", vera, "", nil); r.status != 200 || len(r.body["items"].([]any)) != 0 {
		t.Fatalf("viewer's nodes: %d %s", r.status, r.rawBody)
	}
	assertProblem(t, e.do(t, "GET", "/v1/nodes?site_id="+sites[0], vera, "", nil), 403, "forbidden")

	// Deployments of a site: the two made for the node view above. A list
	// names each node's stage without its history; one deployment has the
	// history, empty before any command.
	r = e.do(t, "GET", "/v1/deployments?site_id="+sites[0], root, "", nil)
	if r.status != 200 || len(r.body["items"].([]any)) != 2 {
		t.Fatalf("deployments: %d %s", r.status, r.rawBody)
	}
	listed := r.body["items"].([]any)[0].(map[string]any)["nodes"].([]any)[0].(map[string]any)
	if _, has := listed["history"]; has || listed["stage"] != "canary" {
		t.Fatalf("listed node: %v", listed)
	}
	r = e.do(t, "GET", "/v1/deployments/00000000-0000-4000-8000-0000000000d9", vera, "", nil)
	one, _ := r.body["nodes"].([]any)
	if r.status != 200 || len(one) != 1 {
		t.Fatalf("deployment: %d %s", r.status, r.rawBody)
	}
	if h, has := one[0].(map[string]any)["history"].([]any); !has || len(h) != 0 || one[0].(map[string]any)["stage"] != "canary" {
		t.Fatalf("deployment node: %v", one[0])
	}
	assertProblem(t, e.do(t, "GET", "/v1/deployments", root, "", nil), 404, "not_found")
	// mallory's own site with site A's policy: missing, like a policy that
	// does not exist.
	other := e.do(t, "GET", "/v1/deployments?site_id="+sites[1]+"&policy_id="+policyA, mallory, "", nil)
	none := e.do(t, "GET", "/v1/deployments?site_id="+sites[1]+"&policy_id=00000000-0000-4000-8000-000000000000", mallory, "", nil)
	assertProblem(t, other, 404, "not_found")
	assertProblem(t, none, 404, "not_found")
}

// The site traffic summary is a viewer read of the site's minute history:
// totals and buckets of recorded rows only, bounded periods, and nothing
// of a site the caller cannot see (ADR027).
func TestSiteTraffic(t *testing.T) {
	e := setup(t)
	root, mallory := e.token(t, "root", nil), e.token(t, "mallory", nil)
	r := e.do(t, "POST", "/v1/sites", root, idem("s"), site("a.example"))
	siteA := r.body["id"].(string)
	routeA := r.body["routes"].([]any)[0].(map[string]any)["id"].(string)
	e.pool.Exec(ctx, `INSERT INTO site_memberships (site_id,subject,role) VALUES ($1,'vera','viewer')`, siteA)
	now := time.Now().UTC().Truncate(time.Hour)
	for _, row := range []struct {
		at                         time.Time
		requests, blocked, refused int64
	}{{now.Add(-2*time.Hour + time.Minute), 100, 4, 1}, {now.Add(-2*time.Hour + 5*time.Minute), 50, 1, 0}, {now.Add(-time.Hour), 20, 0, 2}} {
		if _, err := e.pool.Exec(ctx, `INSERT INTO traffic_minutes (site_id,route_id,minute,requests,blocked,would_block,refused,incomplete,engine_errors)
			VALUES ($1,$2,$3,$4,$5,0,$6,$6,0)`, siteA, routeA, row.at, row.requests, row.blocked, row.refused); err != nil {
			t.Fatal(err)
		}
	}
	q := func(from, to time.Time, extra string) string {
		return "/v1/sites/" + siteA + "/traffic?from=" + from.Format(time.RFC3339) + "&to=" + to.Format(time.RFC3339) + extra
	}
	vera := e.token(t, "vera", nil)
	r = e.do(t, "GET", q(now.Add(-3*time.Hour), now, ""), vera, "", nil)
	if r.status != 200 || r.body["bucket"] != "hour" || r.body["last_recorded_at"] == nil {
		t.Fatalf("summary: %d %s", r.status, r.rawBody)
	}
	totals := r.body["totals"].(map[string]any)
	series := r.body["series"].([]any)
	if totals["requests"] != float64(170) || totals["blocked"] != float64(5) || totals["refused"] != float64(3) || len(series) != 2 {
		t.Fatalf("totals %v series %v", totals, series)
	}
	if first := series[0].(map[string]any); first["start"] != now.Add(-2*time.Hour).Format(time.RFC3339) || first["requests"] != float64(150) {
		t.Fatalf("first hour: %v", first)
	}
	if r := e.do(t, "GET", q(now.Add(-3*time.Hour), now, "&bucket=minute"), vera, "", nil); r.status != 200 || len(r.body["series"].([]any)) != 3 {
		t.Fatalf("minutes: %d %s", r.status, r.rawBody)
	}
	// The period is aligned to whole buckets and echoed.
	r = e.do(t, "GET", q(now.Add(-2*time.Hour+30*time.Minute), now.Add(-90*time.Minute+time.Second), ""), vera, "", nil)
	if r.status != 200 || r.body["from"] != now.Add(-2*time.Hour).Format(time.RFC3339) || r.body["to"] != now.Add(-time.Hour).Format(time.RFC3339) ||
		r.body["totals"].(map[string]any)["requests"] != float64(150) {
		t.Fatalf("aligned period: %d %s", r.status, r.rawBody)
	}
	assertProblem(t, e.do(t, "GET", q(now.Add(-7*time.Hour), now, "&bucket=minute"), vera, "", nil), 422, "validation_failed")
	assertProblem(t, e.do(t, "GET", q(now.Add(-9*24*time.Hour), now.Add(-8*24*time.Hour), ""), vera, "", nil), 422, "validation_failed")
	assertProblem(t, e.do(t, "GET", q(now, now.Add(-time.Hour), ""), vera, "", nil), 422, "validation_failed")
	assertProblem(t, e.do(t, "GET", q(now.Add(-time.Hour), now, "&bucket=day"), vera, "", nil), 400, "malformed_query")
	assertProblem(t, e.do(t, "GET", q(now.Add(-time.Hour), now, ""), mallory, "", nil), 404, "not_found")
	// History past the retention is pruned; recent rows stay.
	if _, err := e.pool.Exec(ctx, `INSERT INTO traffic_minutes (site_id,route_id,minute,requests,blocked,would_block,refused,incomplete,engine_errors)
		VALUES ($1,$2,$3,9,0,0,0,0,0)`, siteA, routeA, now.Add(-9*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, err := control.NewService(storage.NewStore(e.pool)).PruneTraffic(ctx); err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	var kept int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM traffic_minutes WHERE site_id=$1`, siteA).Scan(&kept)
	if kept != 3 {
		t.Fatalf("%d rows kept", kept)
	}
	// A site without history says so instead of showing zeros as data.
	r = e.do(t, "POST", "/v1/sites", root, idem("s2"), site("b.example"))
	r = e.do(t, "GET", "/v1/sites/"+r.body["id"].(string)+"/traffic?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Format(time.RFC3339), root, "", nil)
	if r.status != 200 || r.body["last_recorded_at"] != nil || len(r.body["series"].([]any)) != 0 {
		t.Fatalf("empty site: %d %s", r.status, r.rawBody)
	}
}

// A viewer sees the site's last received event, the collection lag, and
// the summed loss reports of its nodes, without node identities; with no
// events or reports the fields are null rather than zero (ADR028).
func TestSiteEventCollection(t *testing.T) {
	e := setup(t)
	root, mallory := e.token(t, "root", nil), e.token(t, "mallory", nil)
	siteA := e.do(t, "POST", "/v1/sites", root, idem("s"), site("a.example")).body["id"].(string)
	siteB := e.do(t, "POST", "/v1/sites", root, idem("s2"), site("b.example")).body["id"].(string)
	e.pool.Exec(ctx, `INSERT INTO site_memberships (site_id,subject,role) VALUES ($1,'vera','viewer')`, siteA)
	vera := e.token(t, "vera", nil)
	path := "/v1/sites/" + siteA + "/event-collection"

	r := e.do(t, "GET", path, vera, "", nil)
	loss, _ := r.body["event_loss"].(map[string]any)
	if r.status != 200 || r.body["last_received_at"] != nil || r.body["lag_seconds"] != nil || loss["nodes_assigned"] != float64(0) ||
		loss["queued"] != nil || loss["dropped_total"] != nil || loss["oldest_report_at"] != nil {
		t.Fatalf("empty site: %d %s", r.status, r.rawBody)
	}

	const n1, n2, n3, n4 = "00000000-0000-4000-8000-0000000000f1", "00000000-0000-4000-8000-0000000000f2", "00000000-0000-4000-8000-0000000000f3", "00000000-0000-4000-8000-0000000000f4"
	for _, n := range []string{n1, n2, n3, n4} {
		if _, err := e.pool.Exec(ctx, `INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,$2,$2,1)`, n, "node-"+n[len(n)-2:]); err != nil {
			t.Fatal(err)
		}
	}
	// n1 and n2 report, n3 is assigned but silent, n4 serves only site B,
	// and n2 also serves site B: its one queue counts in both sites.
	if _, err := e.pool.Exec(ctx, `INSERT INTO node_sites (node_id,site_id) VALUES ($1,$4),($2,$4),($3,$4),($5,$6),($2,$6)`, n1, n2, n3, siteA, n4, siteB); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		node, dropped string
		queued        int64
		age           string
	}{{n1, `{"queue_full_pass": 5, "write_error": 1}`, 3, "1 minute"}, {n2, `{"queue_full_pass": 9223372036854775807}`, 2, "5 seconds"}, {n4, `{"write_error": 100}`, 50, "0 seconds"}} {
		if _, err := e.pool.Exec(ctx, `INSERT INTO node_event_output (node_id,boot_id,queued,dropped,reported_at) VALUES ($1,gen_random_uuid(),$2,$3::jsonb,now()-$4::interval)`,
			row.node, row.queued, row.dropped, row.age); err != nil {
			t.Fatal(err)
		}
	}
	occurred := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i, rec := range []time.Duration{10 * time.Second, 3 * time.Second} {
		if _, err := e.pool.Exec(ctx, `INSERT INTO security_events (event_id,occurred_at,received_at,site_id,request_id,decision,inspection,payload) VALUES (gen_random_uuid(),$1,$2,$3,'r','block','complete','{}')`,
			occurred.Add(time.Duration(i)*time.Minute), occurred.Add(time.Duration(i)*time.Minute+rec), siteA); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.pool.Exec(ctx, `INSERT INTO security_events (event_id,occurred_at,received_at,site_id,request_id,decision,inspection,payload) VALUES (gen_random_uuid(),now(),now(),$1,'r','block','complete','{}')`, siteB); err != nil {
		t.Fatal(err)
	}

	r = e.do(t, "GET", path, vera, "", nil)
	loss, _ = r.body["event_loss"].(map[string]any)
	if r.status != 200 || r.body["last_received_at"] != occurred.Add(time.Minute+3*time.Second).Format(time.RFC3339) ||
		r.body["last_occurred_at"] != occurred.Add(time.Minute).Format(time.RFC3339) || r.body["lag_seconds"] != float64(3) {
		t.Fatalf("collection: %d %s", r.status, r.rawBody)
	}
	dropped, _ := loss["dropped"].(map[string]any)
	if loss["nodes_assigned"] != float64(3) || loss["nodes_reporting"] != float64(2) || loss["queued"] != float64(5) ||
		dropped["queue_full_pass"] != float64(math.MaxInt64) || dropped["write_error"] != float64(1) || len(dropped) != 2 ||
		loss["dropped_total"] != float64(math.MaxInt64) || loss["oldest_report_at"] == nil {
		t.Fatalf("loss: %s", r.rawBody)
	}
	if strings.Contains(r.rawBody, n1) || strings.Contains(r.rawBody, n2) {
		t.Fatalf("node identities exposed: %s", r.rawBody)
	}
	if r.body["checked_at"] == nil || r.body["checked_at"].(string) < r.body["last_received_at"].(string) {
		t.Fatalf("checked at: %s", r.rawBody)
	}
	r = e.do(t, "GET", "/v1/sites/"+siteB+"/event-collection", root, "", nil)
	if loss := r.body["event_loss"].(map[string]any); loss["nodes_assigned"] != float64(2) || loss["queued"] != float64(52) {
		t.Fatalf("site B: %s", r.rawBody)
	}
	// A stored report with a reason outside the protocol reads as no
	// report, not as fewer losses.
	e.pool.Exec(ctx, `UPDATE node_event_output SET dropped='{"sampled": 1}' WHERE node_id=$1`, n1)
	r = e.do(t, "GET", path, vera, "", nil)
	if loss := r.body["event_loss"].(map[string]any); loss["nodes_reporting"] != float64(1) || loss["queued"] != float64(2) {
		t.Fatalf("unknown stored reason: %s", r.rawBody)
	}
	assertProblem(t, e.do(t, "GET", path, mallory, "", nil), 404, "not_found")
	assertProblem(t, e.do(t, "GET", "/v1/sites/not-a-uuid/event-collection", root, "", nil), 404, "not_found")
}
