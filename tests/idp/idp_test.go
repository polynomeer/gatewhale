//go:build idp

// Package idp signs in to the management plane with a real OIDC provider
// (S6-08, ADR025): Dex from deploy/idp issues the tokens, and the control
// plane runs on loopback against the stack's PostgreSQL. make test-idp
// starts the stack and builds the binaries this test runs.
package idp

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/polynomeer/gatewhale/internal/bundle"
)

const (
	issuer   = "https://127.0.0.1:15556/dex"
	control  = "http://127.0.0.1:18443"
	dbURL    = "postgres://postgres@127.0.0.1:35432/postgres?sslmode=disable"
	user     = "operator@gatewhale.test"
	password = "gatewhale-test-password" // the stack's public test value
	uiClient = "gatewhale-ui"
	redirect = control + "/ui/"
)

// client trusts the throwaway CA of the stack's Dex (GW_IDP_CA) and also
// talks to the control plane on loopback; noRedirect stops at each
// redirect so the authorization flow can be followed step by step.
var client, noRedirect = func() (*http.Client, *http.Client) {
	roots := x509.NewCertPool()
	if b, err := os.ReadFile(os.Getenv("GW_IDP_CA")); err == nil {
		roots.AppendCertsFromPEM(b)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr},
		&http.Client{Timeout: 10 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}()

// passwordToken signs the test user in with the password grant.
func passwordToken(t *testing.T, clientID string) string {
	t.Helper()
	resp, err := client.PostForm(issuer+"/token", url.Values{"grant_type": {"password"}, "client_id": {clientID},
		"username": {user}, "password": {password}, "scope": {"openid email"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || resp.StatusCode != 200 || tok.AccessToken == "" {
		t.Fatalf("password grant for %s: %d %v", clientID, resp.StatusCode, err)
	}
	return tok.AccessToken
}

func claims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("token is not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	json.Unmarshal(b, &c)
	return c
}

// api calls the management API with a bearer token.
func api(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, control+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", fmt.Sprintf("idp-test-%d-%s", time.Now().UnixNano(), strings.ReplaceAll(path, "/", "-")))
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// startControl runs the control plane on loopback with Dex as its issuer
// and owner as the installation owner.
func startControl(t *testing.T, owner string) {
	t.Helper()
	runControl(t, owner, "127.0.0.1:18443", issuer, "")
}

// runControl runs a control plane at addr that expects iss, optionally
// with an explicit JWKS URL instead of discovery.
func runControl(t *testing.T, owner, addr, iss, jwks string) {
	t.Helper()
	dir := t.TempDir()
	if err := bundle.GenerateKeyFiles(dir, "idp-test-1"); err != nil {
		t.Fatal(err)
	}
	cursor := make([]byte, 32)
	rand.Read(cursor)
	bin := os.Getenv("GW_CONTROL_BIN")
	args := []string{"-listen=" + addr, "-oidc-issuer=" + iss, "-oidc-audience=" + uiClient, "-oidc-ca-file=" + os.Getenv("GW_IDP_CA"),
		"-install-owners=" + owner, "-bundle-signing-key=" + filepath.Join(dir, "idp-test-1.key"),
		"-ui-dir=" + os.Getenv("GW_UI_DIR"), "-ui-client-id=" + uiClient, "-ui-scope=openid email"}
	if jwks != "" {
		args = append(args, "-oidc-jwks-url="+jwks)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "GW_DATABASE_URL="+dbURL, "GW_CURSOR_KEY="+hex.EncodeToString(cursor))
	logf, _ := os.Create(filepath.Join(os.Getenv("GW_IDP_OUT"), "control-"+strings.ReplaceAll(addr, ":", "-")+".log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", bin, err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait(); logf.Close() })
	deadline := time.Now().Add(30 * time.Second)
	for {
		if resp, err := client.Get("http://" + addr + "/ui/config.json"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("control plane did not start")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ctl runs gatewhalectl with the token and returns its exit code and output.
func ctl(t *testing.T, token string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Getenv("GW_CTL_BIN"), args...)
	cmd.Env = append(os.Environ(), "GW_SERVER="+control, "GW_TOKEN="+token)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		return code, string(out) + stderr.String()
	}
	return code, string(out)
}

func TestS6LoginWithLocalIdP(t *testing.T) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		if resp, err := client.Get(issuer + "/.well-known/openid-configuration"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("Dex did not start")
		}
		time.Sleep(500 * time.Millisecond)
	}
	token := passwordToken(t, uiClient)
	sub, _ := claims(t, token)["sub"].(string)
	if sub == "" {
		t.Fatal("token without a subject")
	}
	startControl(t, sub)
	// The token the expiry case reuses is accepted while it is valid.
	if code, b := api(t, "GET", "/v1/sites", token, nil); code != http.StatusOK {
		t.Fatalf("a valid token got %d %s", code, b)
	}

	t.Run("API with a real token", func(t *testing.T) {
		token := passwordToken(t, uiClient)
		code, b := api(t, "POST", "/v1/sites", token, map[string]any{"name": "idp app", "hostname": "idp.gatewhale.test", "proxy_generation": 1,
			"routes": []map[string]string{{"path_type": "segment_prefix", "path_value": "/", "origin_ref": "origin"}}, "reason": "site for the login test"})
		if code != http.StatusCreated {
			t.Fatalf("create site: %d %s", code, b)
		}
		var site struct {
			ID     string
			Routes []struct{ ID string }
		}
		json.Unmarshal(b, &site)
		code, b = api(t, "POST", "/v1/sites/"+site.ID+"/policies", token, map[string]string{"route_id": site.Routes[0].ID, "name": "root", "reason": "policy for the login test"})
		if code != http.StatusCreated {
			t.Fatalf("create policy: %d %s", code, b)
		}
		var pol struct{ ID string }
		json.Unmarshal(b, &pol)
		if code, b := api(t, "GET", "/v1/sites", token, nil); code != 200 || !bytes.Contains(b, []byte(site.ID)) {
			t.Fatalf("list sites: %d %s", code, b)
		}

		// The CLI with the same kind of token: create and validate a version.
		raw, _ := os.ReadFile("../../examples/policy.detect-only.json")
		var doc map[string]any
		json.Unmarshal(raw, &doc)
		doc["site_id"], doc["route_id"], doc["exceptions"] = site.ID, site.Routes[0].ID, []any{}
		file := filepath.Join(t.TempDir(), "policy.json")
		b, _ = json.Marshal(doc)
		os.WriteFile(file, b, 0o600)
		code, out := ctl(t, passwordToken(t, uiClient), "--output", "json", "version", "create", "--policy", pol.ID, "--file", file, "--reason", "version from the CLI")
		if code != 0 {
			t.Fatalf("gatewhalectl version create: %d %s", code, out)
		}
		var ver struct{ ID string }
		if err := json.Unmarshal([]byte(out), &ver); err != nil || ver.ID == "" {
			t.Fatalf("gatewhalectl version create output: %v %q", err, out)
		}
		code, out = ctl(t, passwordToken(t, uiClient), "--output", "json", "validation", "run", "--version", ver.ID, "--reason", "validate from the CLI", "--wait", "--timeout", "60s")
		if code != 0 || !strings.Contains(out, `"passed"`) {
			t.Fatalf("gatewhalectl validation run: %d %s", code, out)
		}
	})

	t.Run("tokens that must be refused", func(t *testing.T) {
		other := passwordToken(t, "other-app")
		if aud := claims(t, other)["aud"]; aud != "other-app" {
			t.Fatalf("other client's audience %v", aud)
		}
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
		forge := func(iss string) string {
			s, _ := jwt.Signed(signer).Claims(jwt.Claims{Issuer: iss, Subject: sub, Audience: jwt.Audience{uiClient},
				Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now())}).Serialize()
			return s
		}
		fresh := passwordToken(t, uiClient)
		if code, _ := api(t, "GET", "/v1/sites", fresh, nil); code != http.StatusOK {
			t.Fatalf("control: a fresh valid token got %d", code)
		}
		parts := strings.Split(fresh, ".")
		cs := claims(t, fresh)
		cs["sub"] = "someone-else"
		forged, _ := json.Marshal(cs)
		tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(forged) + "." + parts[2]
		for name, tok := range map[string]string{
			"no token":                  "",
			"another client's audience": other,
			"same issuer, foreign key":  forge(issuer),
			"tampered claims":           tampered,
		} {
			if code, b := api(t, "GET", "/v1/sites", tok, nil); code != http.StatusUnauthorized {
				t.Errorf("%s: %d %s", name, code, b)
			}
		}
		// Another issuer, isolated: a control plane that expects another
		// issuer but fetches Dex's real keys refuses a genuine Dex token
		// whose only difference is its issuer.
		runControl(t, sub, "127.0.0.1:18444", "https://127.0.0.1:15557/dex", issuer+"/keys")
		req, _ := http.NewRequest("GET", "http://127.0.0.1:18444/v1/sites", nil)
		req.Header.Set("Authorization", "Bearer "+passwordToken(t, uiClient))
		if resp, err := client.Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("another issuer: %v %v", resp, err)
		} else {
			resp.Body.Close()
		}
		if code, out := ctl(t, other, "events", "--site", "00000000-0000-4000-8000-000000000001", "--from", "2026-01-01T00:00:00Z", "--to", "2026-01-02T00:00:00Z"); code == 0 {
			t.Errorf("gatewhalectl accepted another client's token: %s", out)
		}
	})

	t.Run("UI PKCE authorization code flow", func(t *testing.T) {
		// The UI's own configuration from the control plane.
		code, b := api(t, "GET", "/ui/config.json", "", nil)
		var cfg struct {
			Issuer, ClientID, Scope string
		}
		var raw map[string]string
		json.Unmarshal(b, &raw)
		cfg.Issuer, cfg.ClientID, cfg.Scope = raw["issuer"], raw["client_id"], raw["scope"]
		if code != 200 || cfg.Issuer != issuer || cfg.ClientID != uiClient {
			t.Fatalf("ui config: %d %s", code, b)
		}
		// Discovery as the UI does it (pkce.ts discover): from the UI's
		// origin, the issuer must match and the endpoints must be https.
		origin := control
		dreq, _ := http.NewRequest("GET", cfg.Issuer+"/.well-known/openid-configuration", nil)
		dreq.Header.Set("Origin", origin)
		dresp, err := client.Do(dreq)
		if err != nil {
			t.Fatal(err)
		}
		var disc struct {
			Issuer                string `json:"issuer"`
			AuthorizationEndpoint string `json:"authorization_endpoint"`
			TokenEndpoint         string `json:"token_endpoint"`
		}
		json.NewDecoder(dresp.Body).Decode(&disc)
		dresp.Body.Close()
		if disc.Issuer != cfg.Issuer || !strings.HasPrefix(disc.AuthorizationEndpoint, "https://") || !strings.HasPrefix(disc.TokenEndpoint, "https://") {
			t.Fatalf("discovery: %+v", disc)
		}
		if got := dresp.Header.Get("Access-Control-Allow-Origin"); got != origin && got != "*" {
			t.Fatalf("discovery does not allow the UI origin for a browser fetch: %q", got)
		}
		verifier := base64.RawURLEncoding.EncodeToString(func() []byte { b := make([]byte, 32); rand.Read(b); return b }())
		sum := sha256.Sum256([]byte(verifier))
		state := "state-" + fmt.Sprint(time.Now().UnixNano())
		q := url.Values{"response_type": {"code"}, "client_id": {cfg.ClientID}, "redirect_uri": {redirect}, "scope": {cfg.Scope},
			"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		next := disc.AuthorizationEndpoint + "?" + q.Encode()
		var callback *url.URL
		for i := 0; i < 10 && callback == nil; i++ {
			resp, err := noRedirect.Get(next)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			switch {
			case resp.StatusCode >= 300 && resp.StatusCode < 400:
				loc, _ := resp.Request.URL.Parse(resp.Header.Get("Location"))
				if strings.HasPrefix(loc.String(), redirect) {
					callback = loc
				}
				next = loc.String()
			case resp.StatusCode == 200 && bytes.Contains(body, []byte(`name="password"`)):
				// Dex's login form: post the credentials to the form action.
				action := regexp.MustCompile(`<form[^>]*action="([^"]*)"`).FindSubmatch(body)
				target := resp.Request.URL
				if action != nil && len(action[1]) > 0 {
					target, _ = resp.Request.URL.Parse(strings.ReplaceAll(string(action[1]), "&amp;", "&"))
				}
				r2, err := noRedirect.PostForm(target.String(), url.Values{"login": {user}, "password": {password}})
				if err != nil {
					t.Fatal(err)
				}
				r2.Body.Close()
				loc, _ := target.Parse(r2.Header.Get("Location"))
				if r2.StatusCode < 300 || r2.StatusCode >= 400 {
					t.Fatalf("login post: %d", r2.StatusCode)
				}
				if strings.HasPrefix(loc.String(), redirect) {
					callback = loc
				}
				next = loc.String()
			default:
				t.Fatalf("authorization step %d: %d %.200s", i, resp.StatusCode, body)
			}
		}
		if callback == nil || callback.Query().Get("state") != state || callback.Query().Get("code") == "" {
			t.Fatalf("no authorization code returned to %s (callback %v, state matches %v)", redirect, callback != nil,
				callback != nil && callback.Query().Get("state") == state)
		}
		// The UI's token request: a public client proves possession with the
		// verifier and no secret.
		treq, _ := http.NewRequest("POST", disc.TokenEndpoint, strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {callback.Query().Get("code")},
			"redirect_uri": {redirect}, "client_id": {cfg.ClientID}, "code_verifier": {verifier}}.Encode()))
		treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		treq.Header.Set("Origin", origin)
		resp, err := client.Do(treq)
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != origin && got != "*" {
			t.Fatalf("token endpoint does not allow the UI origin for a browser fetch: %q", got)
		}
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		json.NewDecoder(resp.Body).Decode(&tok)
		resp.Body.Close()
		if resp.StatusCode != 200 || tok.AccessToken == "" {
			t.Fatalf("code exchange: %d", resp.StatusCode)
		}
		if code, b := api(t, "GET", "/v1/sites", tok.AccessToken, nil); code != 200 {
			t.Fatalf("API with the UI's token: %d %s", code, b)
		}
	})

	t.Run("expired token", func(t *testing.T) {
		exp, _ := claims(t, token)["exp"].(float64)
		wait := time.Until(time.Unix(int64(exp), 0)) + 2*time.Second
		if wait > 0 {
			time.Sleep(wait)
		}
		if code, b := api(t, "GET", "/v1/sites", token, nil); code != http.StatusUnauthorized {
			t.Fatalf("expired token: %d %s", code, b)
		}
	})
}
