package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func run(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, func(k string) string { return env[k] }, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestPolicyValidateIsLocal(t *testing.T) {
	good := filepath.Join("..", "..", "examples", "policy.detect-only.json")
	if code, out, _ := run(t, nil, "policy", "validate", "--file", good); code != ExitOK || !strings.Contains(out, "content_hash") {
		t.Fatalf("valid policy: %d %s", code, out)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"schema_version":1,"failure_mode":"fail_open"}`), 0o600)
	if code, out, _ := run(t, nil, "--output", "json", "policy", "validate", "--file", bad); code != ExitInput || !strings.Contains(out, `"valid": false`) {
		t.Fatalf("invalid policy: %d %s", code, out)
	}
	// ADR022: PL2 is a valid document but outside the v0.1 support scope.
	b, _ := os.ReadFile(good)
	pl2 := filepath.Join(t.TempDir(), "pl2.json")
	os.WriteFile(pl2, []byte(strings.Replace(string(b), `"paranoia_level": 1`, `"paranoia_level": 2`, 1)), 0o600)
	if code, out, _ := run(t, nil, "--output", "json", "policy", "validate", "--file", pl2); code != ExitInput || !strings.Contains(out, "support scope") {
		t.Fatalf("PL2 policy: %d %s", code, out)
	}
	if code, _, _ := run(t, nil, "policy", "validate"); code != ExitInput {
		t.Fatalf("missing --file: %d", code)
	}
	if code, out, _ := run(t, nil, "--version"); code != ExitOK || !strings.HasPrefix(out, "gatewhalectl 0.1.0 ") {
		t.Fatalf("--version: %d %q", code, out)
	}
	if code, _, _ := run(t, nil, "launch", "rockets"); code != ExitInput {
		t.Fatalf("unknown command: %d", code)
	}
}

func TestConfigurationErrors(t *testing.T) {
	args := []string{"validation", "get", "--id", "00000000-0000-4000-8000-000000000001"}
	if code, _, _ := run(t, map[string]string{"GW_SERVER": "https://api.example"}, args...); code != ExitAuth {
		t.Fatalf("no token: %d", code)
	}
	for _, server := range []string{"http://api.example", "http://127.0.0.1.nip.io:8080", "http://localhost.example.com", "http://localhostevil.net"} {
		if code, _, _ := run(t, map[string]string{"GW_SERVER": server, "GW_TOKEN": "t"}, args...); code != ExitInput {
			t.Errorf("plain http to %s: %d", server, code)
		}
	}
	if code, _, _ := run(t, map[string]string{"GW_TOKEN": "t"}, args...); code != ExitInput {
		t.Fatalf("no server: %d", code)
	}
	// Nothing listens on this port: a connection error.
	if code, _, _ := run(t, map[string]string{"GW_SERVER": "http://127.0.0.1:1", "GW_TOKEN": "t"}, args...); code != ExitConnection {
		t.Fatalf("unreachable server: %d", code)
	}
}

func TestStatusesMapToExitCodes(t *testing.T) {
	var status atomic.Int64
	var gotAuth, gotKey atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		gotKey.Store(r.Header.Get("Idempotency-Key"))
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(int(status.Load()))
		json.NewEncoder(w).Encode(map[string]any{"code": "x", "title": "t", "request_id": "rid", "id": "v1", "status": "queued", "version_no": 1})
	}))
	defer srv.Close()
	env := map[string]string{"GW_SERVER": srv.URL, "GW_TOKEN": "secret-token"}
	file := filepath.Join("..", "..", "examples", "policy.detect-only.json")
	for st, want := range map[int]int{201: ExitOK, 400: ExitInput, 401: ExitAuth, 403: ExitAuth, 404: ExitRemote, 409: ExitRemote, 422: ExitInput, 500: ExitRemote, 503: ExitRemote} {
		status.Store(int64(st))
		code, _, errOut := run(t, env, "version", "create", "--policy", "p", "--file", file, "--reason", "first version")
		if code != want {
			t.Errorf("HTTP %d: exit %d, want %d (%s)", st, code, want, errOut)
		}
		if st >= 400 && !strings.Contains(errOut, "request rid") {
			t.Errorf("HTTP %d: the error does not quote the request id: %s", st, errOut)
		}
		if strings.Contains(errOut, "secret-token") {
			t.Fatal("the token appeared in the output")
		}
	}
	if gotAuth.Load() != "Bearer secret-token" || len(gotKey.Load().(string)) < 16 {
		t.Fatalf("headers: auth %q key %q", gotAuth.Load(), gotKey.Load())
	}
	status.Store(201)
	run(t, env, "version", "create", "--policy", "p", "--file", file, "--reason", "first version", "--idempotency-key", "my-retry-key-0001")
	if gotKey.Load() != "my-retry-key-0001" {
		t.Fatalf("explicit key not sent: %q", gotKey.Load())
	}
}

func TestValidationWaitPolls(t *testing.T) {
	var gets atomic.Int64
	final := "passed"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := "queued"
		if r.Method == "GET" && gets.Add(1) >= 2 {
			status = final
		}
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"id": "val", "status": status})
	}))
	defer srv.Close()
	env := map[string]string{"GW_SERVER": srv.URL, "GW_TOKEN": "t"}
	var out, errOut bytes.Buffer
	c := &cli{ctx: context.Background(), env: func(k string) string { return env[k] }, out: &out, errOut: &errOut, client: http.DefaultClient, pollInterval: time.Millisecond}
	if err := c.run([]string{"validation", "run", "--version", "v", "--reason", "check it", "--wait"}); err != nil || !strings.Contains(out.String(), "passed") {
		t.Fatalf("wait: %v %s", err, out.String())
	}
	final, gets = "failed", atomic.Int64{}
	if err := c.run([]string{"validation", "run", "--version", "v", "--reason", "check it", "--wait"}); err == nil || err.(*exitError).code != ExitRemote {
		t.Fatalf("failed validation: %v", err)
	}
}

// A redirect is never followed, so the token is never resent elsewhere.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	code, _, _ := run(t, map[string]string{"GW_SERVER": srv.URL, "GW_TOKEN": "secret-token"}, "validation", "get", "--id", "x")
	if code != ExitRemote || leaked.Load() {
		t.Fatalf("redirect: exit %d, token forwarded %v", code, leaked.Load())
	}
}
