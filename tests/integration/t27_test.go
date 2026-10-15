//go:build integration

package integration

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// T27: secrets planted in the request line, headers, cookies, and bodies of
// allowed, blocked, and malformed requests appear nowhere in the engine's
// diagnostic log or security events, nor in the proxy's logs (INV08, FR08).
// The origin legitimately receives allowed requests and is not scanned.
func TestT27SecretsNeverLogged(t *testing.T) {
	var raw [8]byte
	rand.Read(raw[:])
	// Each secret is unique per run, so a hit cannot come from older logs.
	secret := func(kind string) string { return "gwt27" + kind + hex.EncodeToString(raw[:]) }
	query, pathSeg, auth, cookie, custom, jsonPw, formTok, badJSON := secret("q"), secret("p"), secret("a"), secret("c"),
		secret("h"), secret("j"), secret("f"), secret("b")

	headers := map[string]string{
		"Authorization": "Bearer " + auth,
		"Cookie":        "session=" + cookie,
		"X-Api-Key":     custom,
	}
	attack := "1' OR '1'='1"
	if engineInspector() == "s0-marker" {
		attack = "GW-S0-BLOCK-BODY"
	}
	cases := []struct {
		name string
		o    sendOpts
	}{
		{"allowed GET", sendOpts{method: http.MethodGet, path: "/t27/" + pathSeg + "?token=" + query, headers: headers}},
		{"allowed JSON", sendOpts{method: http.MethodPost, path: "/api/orders", body: []byte(`{"password":"` + jsonPw + `"}`),
			headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + auth}}},
		{"blocked JSON", sendOpts{method: http.MethodPost, path: "/api/orders", body: []byte(`{"password":"` + jsonPw + `","q":"` + attack + `"}`),
			headers: map[string]string{"Content-Type": "application/json", "Cookie": "session=" + cookie}}},
		{"blocked form", sendOpts{method: http.MethodPost, path: "/upload/notes?token=" + query, body: formBody("token", formTok, "q", attack), headers: headers}},
		{"malformed JSON", sendOpts{method: http.MethodPost, path: "/api/orders", body: []byte(`{"password":"` + badJSON + `"`),
			headers: map[string]string{"Content-Type": "application/json", "X-Api-Key": custom}}},
		{"secret as JSON key", sendOpts{method: http.MethodPost, path: "/api/orders", body: []byte(`{"` + jsonPw + `":"` + attack + `"}`),
			headers: map[string]string{"Content-Type": "application/json"}}},
		{"secret as form key", sendOpts{method: http.MethodPost, path: "/upload/notes", body: []byte(url.QueryEscape(formTok) + "=" + url.QueryEscape(attack))}},
	}
	for _, p := range protocols {
		for _, c := range cases {
			out := runOnBudget(t, "T27", c.name+" "+string(p), p, c.o)
			if engineInspector() != "coraza-crs" {
				continue
			}
			if out.status == http.StatusOK && c.name != "allowed GET" && c.name != "allowed JSON" {
				t.Errorf("%s %s: status 200, want a refusal", c.name, p)
			}
			// A secret used as a field name must reach the event only masked,
			// so the event has to exist and name the field "*".
			if strings.HasPrefix(c.name, "secret as") {
				masked := false
				for _, m := range eventFor(t, out)["matched_rules"].([]any) {
					if strings.HasSuffix(m.(map[string]any)["target_name"].(string), ":*") {
						masked = true
					}
				}
				if !masked {
					t.Errorf("%s %s: no matched rule with a masked field name", c.name, p)
				}
			}
		}
	}
	time.Sleep(500 * time.Millisecond) // let both services flush their logs
	for _, service := range []string{"engine", "envoy"} {
		logs, err := exec.Command("docker", "compose", "-f", composeFile, "logs", "--no-color", service).CombinedOutput()
		if err != nil {
			t.Fatalf("docker compose logs %s: %v", service, err)
		}
		for _, s := range []string{query, pathSeg, auth, cookie, custom, jsonPw, formTok, badJSON} {
			if bytes.Contains(logs, []byte(s)) {
				t.Fatalf("%s log contains a planted secret (%s...)", service, s[:6])
			}
		}
		t.Logf("%s: %d bytes of logs, no planted secret", service, len(logs))
	}
}
