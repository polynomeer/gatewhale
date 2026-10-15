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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
