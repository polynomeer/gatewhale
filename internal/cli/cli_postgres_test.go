//go:build postgres

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/api"
	"github.com/polynomeer/gatewhale/internal/control"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/storage"
)

// TestCommandsAgainstTheAPI drives gatewhalectl against the real management
// API, database, and validation worker: version, validation with --wait,
// deploy, rollback refusal, and events with --all.
func TestCommandsAgainstTheAPI(t *testing.T) {
	ctx := context.Background()
	admin := os.Getenv("GW_POSTGRES_URL")
	if admin == "" {
		t.Fatal("GW_POSTGRES_URL is not set; run make test-postgres")
	}
	ap, _ := pgxpool.New(ctx, admin)
	var b [6]byte
	rand.Read(b[:])
	name := "gw_cli_" + hex.EncodeToString(b[:])
	ap.Exec(ctx, "CREATE DATABASE "+name)
	cfg, _ := pgxpool.ParseConfig(admin)
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close(); ap.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); ap.Close() })
	if _, err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	svc := control.NewService(storage.NewStore(pool))
	svc.SetCursorKey([]byte("0123456789abcdef0123456789abcdef"))
	svc.SetValidationEngine(func(c policy.EngineConfig) (inspection.Engine, error) {
		return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold})
	})
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		for workerCtx.Err() == nil {
			if found, _ := svc.ProcessOutbox(workerCtx); !found {
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	verifier := oidc.NewVerifier("https://idp.test", &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}}, &oidc.Config{ClientID: "gw", SupportedSigningAlgs: []string{oidc.RS256}})
	srv := httptest.NewServer(api.NewServer(svc, api.OIDC{Verifier: verifier}, []string{"root"}, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler())
	defer srv.Close()
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	token, _ := jwt.Signed(signer).Claims(jwt.Claims{Issuer: "https://idp.test", Subject: "root", Audience: jwt.Audience{"gw"}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}).Serialize()

	post := func(path string, body any) map[string]any {
		j, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", srv.URL+path, bytes.NewReader(j))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Idempotency-Key", "setup-key-"+path)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	site := post("/v1/sites", map[string]any{"name": "shop", "hostname": "shop.example", "proxy_generation": 1, "reason": "register the shop site",
		"routes": []map[string]any{{"path_type": "segment_prefix", "path_value": "/", "origin_ref": "o"}}})
	siteID := site["id"].(string)
	routeID := site["routes"].([]any)[0].(map[string]any)["id"].(string)
	pol := post("/v1/sites/"+siteID+"/policies", map[string]any{"route_id": routeID, "name": "root", "reason": "protect the root route"})
	policyID := pol["id"].(string)

	raw, _ := os.ReadFile(filepath.Join("..", "..", "examples", "policy.detect-only.json"))
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	doc["site_id"], doc["route_id"] = siteID, routeID
	file := filepath.Join(t.TempDir(), "policy.json")
	j, _ := json.Marshal(doc)
	os.WriteFile(file, j, 0o600)

	env := map[string]string{"GW_SERVER": srv.URL, "GW_TOKEN": token}
	cmd := func(want int, args ...string) map[string]any {
		t.Helper()
		var out, errOut bytes.Buffer
		c := &cli{ctx: ctx, env: func(k string) string { return env[k] }, out: &out, errOut: &errOut, client: http.DefaultClient, pollInterval: 50 * time.Millisecond}
		code := ExitOK
		if err := c.run(append([]string{"--output", "json"}, args...)); err != nil {
			code = err.(*exitError).code
		}
		if code != want {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, code, want, out.String(), errOut.String())
		}
		var m map[string]any
		json.Unmarshal(out.Bytes(), &m)
		return m
	}

	cmd(ExitOK, "policy", "validate", "--file", file)
	v := cmd(ExitOK, "version", "create", "--policy", policyID, "--file", file, "--reason", "first detect-only version")
	versionID := v["id"].(string)
	val := cmd(ExitOK, "validation", "run", "--version", versionID, "--reason", "check before rollout", "--wait", "--timeout", "1m")
	if val["status"] != "passed" {
		t.Fatalf("validation = %v", val)
	}
	const node = "00000000-0000-4000-8000-0000000000e1"
	pool.Exec(ctx, `INSERT INTO nodes (id,name,certificate_subject,proxy_generation) VALUES ($1,'n1','n1',1)`, node)
	pool.Exec(ctx, `INSERT INTO node_sites (node_id,site_id) VALUES ($1,$2)`, node, siteID)
	d := cmd(ExitOK, "deploy", "--site", siteID, "--policy", policyID, "--version", versionID, "--validation", val["id"].(string), "--node", node,
		"--reason", "roll out the first version", "--idempotency-key", "same-deploy-key-001")
	if d["state"] != "CREATED" {
		t.Fatalf("deployment = %v", d)
	}
	// Replaying the same request returns the same deployment; without node
	// agents (S4) it does not finish, so --wait times out as a remote
	// failure.
	cmd(ExitRemote, "deploy", "--site", siteID, "--policy", policyID, "--version", versionID, "--validation", val["id"].(string), "--node", node,
		"--reason", "roll out the first version", "--idempotency-key", "same-deploy-key-001", "--wait", "--timeout", "100ms")
	// A second deployment while one runs is a conflict (remote failure).
	cmd(ExitRemote, "deploy", "--site", siteID, "--policy", policyID, "--version", versionID, "--validation", val["id"].(string), "--node", node, "--reason", "another rollout attempt")
	// Rolling back to the only version is refused as input.
	cmd(ExitInput, "rollback", "--deployment", d["id"].(string), "--target-version", versionID, "--validation", val["id"].(string), "--reason", "no earlier version exists")

	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		id := "00000000-0000-4000-8000-00000000000" + string(rune('1'+i))
		pool.Exec(ctx, `INSERT INTO security_events (event_id,occurred_at,site_id,request_id,decision,inspection,payload) VALUES ($1,$2,$3,'r','block','complete',$4::jsonb)`,
			id, now.Add(-time.Duration(i)*time.Minute), siteID, `{"event_id":"`+id+`"}`)
	}
	ev := cmd(ExitOK, "events", "--site", siteID, "--from", now.Add(-time.Hour).Format(time.RFC3339), "--to", now.Add(time.Hour).Format(time.RFC3339), "--limit", "1", "--all")
	if items := ev["items"].([]any); len(items) != 3 || ev["next_cursor"] != nil {
		t.Fatalf("events --all = %v", ev)
	}
	if !strings.HasPrefix(token, "ey") {
		t.Fatal("unexpected token form")
	}
}
