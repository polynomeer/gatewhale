//go:build integration

package integration

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// T21: the dev root policy has one exception: rule 941100 does not inspect
// the JSON field "content" on POST /api/articles. <isindex> matches only that
// rule at PL1, so exactly that request passes; the same payload on an
// adjacent path, with another method, or in another field is still blocked.
func TestS3T21ExceptionScope(t *testing.T) {
	requireInspector(t, "coraza-crs")
	json := map[string]string{"Content-Type": "application/json"}
	excepted := []byte(`{"content":"<isindex>"}`)
	o := runOnBudget(t, "T21", "excepted field", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: excepted, headers: json})
	assertDelivered(t, o, excepted)
	assertEngine(t, o, "allow", "complete")

	blocked := map[string]sendOpts{
		"adjacent path":      {method: http.MethodPost, path: "/api/articles/1", body: excepted, headers: json},
		"prefix-like path":   {method: http.MethodPost, path: "/api/articlesx", body: excepted, headers: json},
		"trailing slash":     {method: http.MethodPost, path: "/api/articles/", body: excepted, headers: json},
		"other field":        {method: http.MethodPost, path: "/api/articles", body: []byte(`{"title":"<isindex>"}`), headers: json},
		"other method query": {method: http.MethodGet, path: "/api/articles?json.content=%3Cisindex%3E"},
		"form field":         {method: http.MethodPost, path: "/api/articles", body: []byte("content=%3Cisindex%3E")},
		// Names that flatten to the excepted JSON field never share its
		// exception (ADR014).
		"query named like the JSON field":      {method: http.MethodPost, path: "/api/articles?json.content=%3Cisindex%3E", body: []byte(`{"title":"ok"}`), headers: json},
		"form field named like the JSON field": {method: http.MethodPost, path: "/api/articles", body: []byte("json.content=%3Cisindex%3E")},
	}
	for name, opts := range blocked {
		o := runOnBudget(t, "T21", name, http1, opts)
		assertNotDelivered(t, o, http.StatusForbidden)
	}
	// Events name only fields the policy declares: json.title is declared,
	// the undeclared form field is masked.
	o = runOnBudget(t, "T21", "declared field name", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: []byte(`{"title":"<isindex>"}`), headers: json})
	assertNotDelivered(t, o, http.StatusForbidden)
	if !hasTarget(eventFor(t, o), "ARGS:json.title") {
		t.Fatal("declared field json.title not named in the event")
	}
	o = runOnBudget(t, "T21", "undeclared field name", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: []byte("content=%3Cisindex%3E")})
	assertNotDelivered(t, o, http.StatusForbidden)
	ev := eventFor(t, o)
	if hasTarget(ev, "ARGS:content") || !hasTarget(ev, "ARGS:*") {
		t.Fatalf("undeclared field not masked: %v", ev["matched_rules"])
	}
}

func hasTarget(ev map[string]any, name string) bool {
	for _, m := range ev["matched_rules"].([]any) {
		if m.(map[string]any)["target_name"] == name {
			return true
		}
	}
	return false
}

// T22: an exception that expires while requests run applies to requests
// that started before its expiry, even when their body arrives after it,
// and to no request that starts later (docs/05 section 4). The dev root
// policy's exception is rewritten in the mounted copy to expire a few
// seconds from now and reloaded.
func TestS3T22ExceptionExpiryPinnedAtRequestStart(t *testing.T) {
	requireInspector(t, "coraza-crs")
	original, err := os.ReadFile(policyCopy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.WriteFile(policyCopy, original, 0o644)
		waitIdle(t)
		reloadEngine(t, true)
	})
	expiry := time.Now().UTC().Add(6 * time.Second).Truncate(time.Second)
	changed := strings.Replace(string(original), `"2099-01-01T00:00:00Z"`, `"`+expiry.Format(time.RFC3339)+`"`, 1)
	if changed == string(original) {
		t.Fatal("could not rewrite the exception expiry")
	}
	os.WriteFile(policyCopy, []byte(changed), 0o644)
	waitIdle(t)
	reloadEngine(t, true)

	body := `{"content":"<isindex>"}`
	json := map[string]string{"Content-Type": "application/json"}
	before := runOnBudget(t, "T22", "before expiry", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: []byte(body), headers: json})
	assertDelivered(t, before, []byte(body))

	// Start a request before expiry and send its body after it.
	id := fmt.Sprintf("T22-straddle-%d", time.Now().UnixNano())
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(conn, "POST /api/articles HTTP/1.1\r\nHost: %s\r\nX-Gatewhale-Test-Id: %s\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", siteHost, id)
	for i := 0; engineDebugState(t).PolicyRefsActive == 0; i++ {
		if i > 50 {
			t.Fatal("the straddling request was not pinned")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if time.Now().After(expiry) {
		t.Skip("the host was too slow to start the request before the expiry; rerun")
	}
	// Send the body in pieces until after the expiry; JSON whitespace
	// chunks keep the stream from idling out (stream_idle_timeout 5s).
	chunk := func(p string) { fmt.Fprintf(conn, "%x\r\n%s\r\n", len(p), p) }
	chunk(`{"content":`)
	for time.Now().Before(expiry.Add(time.Second)) {
		time.Sleep(time.Second)
		chunk(" ")
	}
	chunk(`"<isindex>"}`)
	fmt.Fprint(conn, "0\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("request started before expiry: status %d, want the exception applied", resp.StatusCode)
	}
	if rec := record(t, id); rec == nil {
		t.Fatal("the straddling request did not reach the origin")
	}
	t.Log("request started before the expiry and finished after it: allowed with the exception")

	after := runOnBudget(t, "T22", "after expiry", http1, sendOpts{method: http.MethodPost, path: "/api/articles", body: []byte(body), headers: json})
	assertNotDelivered(t, after, http.StatusForbidden)
}
