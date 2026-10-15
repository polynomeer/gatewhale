//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// S1 tests run against real Coraza v3.8.1 with CRS v4.25.2 under the dev
// policies: dev-app-root.json (block) and dev-app-detect.json (detect_only,
// served under /detect).

var engineDebugURL = envOr("GW_ENGINE_DEBUG_URL", "http://127.0.0.1:19902")

const sqliValue = "1' OR '1'='1"

func formBody(fields ...string) []byte {
	v := url.Values{}
	for i := 0; i+1 < len(fields); i += 2 {
		v.Add(fields[i], fields[i+1])
	}
	return []byte(v.Encode())
}

// bigFormBody is about n bytes of ordinary form data in fields of at most
// 4 KB.
func bigFormBody(n int) []byte {
	chunk := strings.Repeat("the quick brown whale ", 186) // ~4 KB
	var fields []string
	for i := 0; len(fields)/2*len(chunk) < n; i++ {
		fields = append(fields, fmt.Sprintf("note%d", i), chunk)
	}
	return formBody(fields...)
}

// T01 with real CRS: ordinary GET, JSON, and form requests reach the origin
// once and the engine completes both phases with an allow.
func TestS1T01NormalRequests(t *testing.T) {
	requireInspector(t, "coraza-crs")
	cases := []struct {
		name string
		p    protocol
		o    sendOpts
	}{
		{"GET h1", http1, sendOpts{method: http.MethodGet, path: "/search?q=whale+watching"}},
		{"GET h2", h2c, sendOpts{method: http.MethodGet, path: "/search?q=whale+watching"}},
		{"JSON h1", http1, sendOpts{method: http.MethodPost, path: "/api/orders", body: []byte(`{"item":"whale","qty":2}`),
			headers: map[string]string{"Content-Type": "application/json"}}},
		{"form h2", h2c, sendOpts{method: http.MethodPost, path: "/api/orders", body: formBody("item", "whale", "qty", "2")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := runOnBudget(t, "S1T01", c.name, c.p, c.o)
			assertDelivered(t, o, c.o.body)
			if ev := eventFor(t, o); ev["would_block"] != false || ev["reason_code"] != "passed" {
				t.Fatalf("event = %v", ev)
			}
		})
	}
}

// budgetBodyBytes is a body size real CRS inspects within the default 200 ms
// per-message budget on the dev stack. S1-07 measured CRS PL1 at roughly
// 4-6 ms per KB with p90 near the budget on Docker Desktop, so larger
// bodies time out (fail closed); the limit and budget are set in S2-05.
const budgetBodyBytes = 4 << 10

// Ordinary bodies pass real CRS intact over both protocols and framings,
// including HTTP/2 without Content-Length (CRS 920180 risk noted in S1-03).
func TestS1BodiesDelivered(t *testing.T) {
	requireInspector(t, "coraza-crs")
	body := bigFormBody(budgetBodyBytes)
	for _, p := range protocols {
		for _, chunked := range []bool{false, true} {
			name := fmt.Sprintf("%s chunked=%v", p, chunked)
			t.Run(name, func(t *testing.T) {
				o := runOnBudget(t, "S1BODY", name, p, sendOpts{method: http.MethodPost, path: "/upload/notes", body: body, chunked: chunked})
				assertDelivered(t, o, body)
			})
		}
	}
}

// T11: compressed bodies and non-UTF-8 charsets are refused with 415 and
// never reach the origin; HTTP/2 bodies without Content-Length no longer
// match CRS 920180 now that the real protocol reaches CRS.
func TestS1T11UnsupportedEncodingAndCharset(t *testing.T) {
	requireInspector(t, "coraza-crs")
	gzipped := []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03")
	cases := map[string]sendOpts{
		"gzip body":    {method: http.MethodPost, path: "/api/orders", body: gzipped, headers: map[string]string{"Content-Encoding": "gzip"}},
		"utf-16 form":  {method: http.MethodPost, path: "/api/orders", body: formBody("item", "whale"), headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-16"}},
		"gzip no body": {method: http.MethodGet, path: "/search?q=whale", headers: map[string]string{"Content-Encoding": "gzip"}},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			out := runOnBudget(t, "T11", name, http1, o)
			assertNotDelivered(t, out, http.StatusUnsupportedMediaType)
		})
	}
	// Transfer codings other than chunked never reach the origin. Envoy's
	// HTTP/1 codec refuses them before the request exists (501,
	// http1.invalid_transfer_encoding), so the access log line carries no
	// test id and the origin counters are the evidence.
	t.Run("transfer-encoding gzip", func(t *testing.T) {
		id := fmt.Sprintf("T11-te_gzip-%d", time.Now().UnixNano())
		before := stats(t)
		status := rawHTTP1(t, id, "Transfer-Encoding: gzip, chunked\r\n", "3\r\nabc\r\n0\r\n\r\n")
		time.Sleep(300 * time.Millisecond)
		after := stats(t)
		if rec := record(t, id); rec != nil {
			t.Fatalf("origin recorded the request: %+v", rec)
		}
		if after != before {
			t.Fatalf("origin counters moved: %+v -> %+v", before, after)
		}
		if status < 400 {
			t.Fatalf("status = %d, want a refusal", status)
		}
		t.Logf("Transfer-Encoding gzip: proxy answered %d; origin untouched", status)
	})
	t.Run("HTTP/2 body without Content-Length has no 920180", func(t *testing.T) {
		body := formBody("item", "whale")
		out := runOnBudget(t, "T11", "h2 chunked clean", h2c, sendOpts{method: http.MethodPost, path: "/api/orders", body: body, chunked: true})
		assertDelivered(t, out, body)
		for _, m := range eventFor(t, out)["matched_rules"].([]any) {
			if m.(map[string]any)["rule_id"] == float64(920180) {
				t.Fatal("920180 matched an HTTP/2 request")
			}
		}
	})
}

// A body CRS cannot finish within the largest message timeout must still
// never reach the origin unless it was fully inspected and allowed: either
// it is delivered intact, or the proxy gives up (504) and nothing is
// forwarded. The observed status is kept in the evidence file. It uses the
// detect-only route, whose policy allows the 256 KiB maximum body (ADR012),
// so the size is the largest the policy contract permits.
func TestS1OverBudgetBodyFailsClosed(t *testing.T) {
	requireInspector(t, "coraza-crs")
	body := bigFormBody(248 << 10)
	size := len(body)
	o := run(t, "S1BUDGET", fmt.Sprintf("%dKB form", size>>10), http1, sendOpts{method: http.MethodPost, path: "/detect/upload/notes", body: body})
	if o.status == http.StatusOK {
		assertDelivered(t, o, body)
		t.Logf("%d KB body inspected within its (possibly extended) message timeout and delivered intact; the timeout path was not exercised", size>>10)
		return
	}
	assertNotDelivered(t, o, http.StatusGatewayTimeout)
	// The engine finishes later; its record must not claim an allow (INV02).
	v := waitEngineVerdict(t, o.access.RequestID, 20*time.Second)
	if v.Decision == "allow" || v.Inspection == "complete" || v.ReasonCode != "timeout" {
		t.Fatalf("engine recorded %+v for a request the proxy abandoned", v)
	}
	t.Logf("%d KB body: proxy %s after the message budget; origin untouched; engine recorded %s/%s", size>>10, o.access.ResponseCodeDetails, v.Decision, v.ReasonCode)
}

// A body whose inspection takes longer than the base message timeout is
// still allowed: the engine extends the proxy's timer for that body
// (override_message_timeout, ADR012). With the documented 200 ms base a
// ~48 KB form needs about 250-350 ms of CRS time on the dev host (S2-05), so
// a 200 that took longer than the base shows the extension worked.
func TestS1BodyTimeoutExtended(t *testing.T) {
	requireInspector(t, "coraza-crs")
	body := bigFormBody(44 << 10)
	o := runOnBudget(t, "S1EXTEND", fmt.Sprintf("%dKB form", len(body)>>10), http1, sendOpts{method: http.MethodPost, path: "/upload/notes", body: body})
	assertDelivered(t, o, body)
	took := time.Duration(o.access.DurationMS) * time.Millisecond
	if took > messageTimeout {
		t.Logf("%d KB body allowed after %v, past the %v base timeout: extension in effect", len(body)>>10, took, messageTimeout)
	} else {
		t.Logf("%d KB body allowed after %v, within the %v base timeout: extension not exercised", len(body)>>10, took, messageTimeout)
	}
}

// T03 with real CRS: attacks visible in the request line or headers are
// refused and nothing reaches the origin. CRS evaluates blocking in phase 2,
// so for requests with a body the block comes after the body is buffered;
// the origin still receives nothing.
func TestS1T03HeaderAttacksNotDelivered(t *testing.T) {
	requireInspector(t, "coraza-crs")
	cases := []struct {
		name string
		p    protocol
		o    sendOpts
	}{
		{"query SQLi h1", http1, sendOpts{method: http.MethodGet, path: "/search?q=" + url.QueryEscape(sqliValue)}},
		{"query SQLi h2", h2c, sendOpts{method: http.MethodGet, path: "/search?q=" + url.QueryEscape(sqliValue)}},
		{"scanner user agent with body", http1, sendOpts{method: http.MethodPost, path: "/api/orders",
			body: formBody("item", "whale"), headers: map[string]string{"User-Agent": "sqlmap/1.8.4#stable (https://sqlmap.org)"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := runOnBudget(t, "S1T03", c.name, c.p, c.o)
			assertNotDelivered(t, o, http.StatusForbidden)
			assertEngine(t, o, "block", engineCoverage(c.o))
			if ev := eventFor(t, o); ev["reason_code"] != "signature_match" || ev["would_block"] != true || len(ev["matched_rules"].([]any)) == 0 {
				t.Fatalf("event = %v", ev)
			}
		})
	}
}

// engineCoverage is the expected inspection coverage: a body-less request is
// fully inspected at its header answer; CRS blocks in phase 2 either way.
func engineCoverage(o sendOpts) string { return "complete" }

// T04 with real CRS: an attack at the very end of a large body is found
// before anything is forwarded.
func TestS1T04BodyTailAttackNotDelivered(t *testing.T) {
	requireInspector(t, "coraza-crs")
	body := append(bigFormBody(budgetBodyBytes), []byte("&q="+url.QueryEscape(sqliValue))...)
	for _, p := range protocols {
		for _, chunked := range []bool{false, true} {
			name := fmt.Sprintf("%s chunked=%v", p, chunked)
			t.Run(name, func(t *testing.T) {
				o := runOnBudget(t, "S1T04", name, p, sendOpts{method: http.MethodPost, path: "/upload/notes", body: body, chunked: chunked})
				assertNotDelivered(t, o, http.StatusForbidden)
				assertEngine(t, o, "block", "complete")
				if o.engine.BodyBytesSeen != int64(len(body)) {
					t.Fatalf("engine saw %d of %d body bytes", o.engine.BodyBytesSeen, len(body))
				}
			})
		}
	}
}

// T31: the same signature is found identically in detect-only and block
// mode; only forwarding differs. Input rejections stay rejections in
// detect-only (INV07).
func TestS1T31DetectOnlyVersusBlock(t *testing.T) {
	requireInspector(t, "coraza-crs")
	attack := sendOpts{method: http.MethodPost, body: []byte(`{"q":"` + sqliValue + `"}`), headers: map[string]string{"Content-Type": "application/json"}}

	blockOpts := attack
	blockOpts.path = "/api/orders"
	blocked := runOnBudget(t, "T31", "block route", http1, blockOpts)
	assertNotDelivered(t, blocked, http.StatusForbidden)

	detectOpts := attack
	detectOpts.path = "/detect/api/orders"
	detected := runOnBudget(t, "T31", "detect route", http1, detectOpts)
	assertDelivered(t, detected, detectOpts.body)

	be, de := eventFor(t, blocked), eventFor(t, detected)
	if be["mode"] != "block" || be["decision"] != "block" || be["would_block"] != true {
		t.Fatalf("block event = %v", be)
	}
	if de["mode"] != "detect_only" || de["decision"] != "allow" || de["would_block"] != true || de["reason_code"] != "signature_match" || de["inspection"] != "complete" {
		t.Fatalf("detect event = %v", de)
	}
	if fmt.Sprint(be["matched_rules"]) != fmt.Sprint(de["matched_rules"]) {
		t.Fatalf("matched rules differ:\n block  %v\n detect %v", be["matched_rules"], de["matched_rules"])
	}

	malformed := runOnBudget(t, "T31", "detect route malformed JSON", http1, sendOpts{method: http.MethodPost, path: "/detect/api/orders",
		body: []byte(`{"q":`), headers: map[string]string{"Content-Type": "application/json"}})
	assertNotDelivered(t, malformed, http.StatusBadRequest)
	if ev := eventFor(t, malformed); ev["mode"] != "detect_only" || ev["reason_code"] != "invalid_input" {
		t.Fatalf("malformed event = %v", ev)
	}
}

// T16: requests the client abandons mid-body, and HTTP/2 streams reset
// mid-body, release the engine stream and the policy lease; none reaches
// the origin.
func TestS1T16CancellationReleasesResources(t *testing.T) {
	requireInspector(t, "coraza-crs")
	start := waitIdle(t)
	before := stats(t)
	const rounds = 20
	var ids []string
	for i := 0; i < rounds; i++ {
		h1 := fmt.Sprintf("T16-h1-%d-%d", i, time.Now().UnixNano())
		abandonHTTP1(t, h1)
		h2 := fmt.Sprintf("T16-h2-%d-%d", i, time.Now().UnixNano())
		resetH2(t, h2)
		ids = append(ids, h1, h2)
	}
	end := waitIdle(t)
	after := stats(t)
	if after.RawBytesRead != before.RawBytesRead || after.RequestsParsed != before.RequestsParsed {
		t.Fatalf("origin received data from abandoned requests: %+v -> %+v", before, after)
	}
	// Requests that reached the engine ended in a verdict that is not an
	// allow and released their stream and lease. A client that aborts before
	// Envoy opens the ext_proc stream never reaches the engine at all, which
	// is also safe; those are counted, and the stream counter must cover
	// every request that did reach it.
	reasons := map[string]int{}
	seen := 0
	for _, id := range ids {
		a := accessLogFor(t, id)
		if a == nil {
			t.Fatalf("%s: no proxy access log entry", id)
		}
		v := findEngineVerdict(t, a.RequestID, 3*time.Second)
		if v == nil {
			reasons["not seen by engine"]++
			continue
		}
		seen++
		if v.Decision == "allow" || v.Inspection == "complete" {
			t.Fatalf("%s: engine verdict %+v for an abandoned request", id, v)
		}
		reasons[v.Decision+"/"+v.ReasonCode]++
	}
	if got := end.StreamsStarted - start.StreamsStarted; got < int64(seen) {
		t.Fatalf("engine started %d streams but finalized %d abandoned requests", got, seen)
	}
	if seen == 0 {
		t.Fatal("no abandoned request reached the engine; the test exercised nothing")
	}
	t.Logf("%d abandoned HTTP/1.1 and %d reset HTTP/2 requests: outcomes %v; engine %+v", rounds, rounds, reasons, end)
}

type engineState struct {
	StreamsStarted     int64             `json:"streams_started"`
	ActiveStreams      int64             `json:"active_streams"`
	PolicyRefsActive   int               `json:"policy_refs_active"`
	PolicyRefsDraining int               `json:"policy_refs_draining"`
	EventsQueued       int               `json:"events_queued"`
	EventsDropped      map[string]uint64 `json:"events_dropped"`
}

// waitIdle waits until the engine holds no streams and no policy leases.
func waitIdle(t *testing.T) engineState {
	t.Helper()
	var st engineState
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get(engineDebugURL + "/debug/state")
		if err != nil {
			t.Fatal(err)
		}
		json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if st.ActiveStreams == 0 && st.PolicyRefsActive == 0 && st.PolicyRefsDraining == 0 {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("engine did not release resources: %+v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// abandonHTTP1 sends headers and part of a declared body, then closes the
// connection.
func abandonHTTP1(t *testing.T, testID string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /api/orders HTTP/1.1\r\nHost: %s\r\nX-Gatewhale-Test-Id: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100000\r\n\r\nitem=whale", siteHost, testID)
	time.Sleep(50 * time.Millisecond)
	conn.Close()
}

// resetH2 starts an HTTP/2 request with part of its body and then resets
// the stream.
func resetH2(t *testing.T, testID string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte(http2.ClientPreface))
	fr := http2.NewFramer(conn, conn)
	fr.WriteSettings()
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	for _, f := range [][2]string{{":method", "POST"}, {":scheme", "http"}, {":path", "/api/orders"}, {":authority", siteHost},
		{"x-gatewhale-test-id", testID}, {"content-type", "application/x-www-form-urlencoded"}, {"content-length", "100000"}} {
		enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hbuf.Bytes(), EndHeaders: true})
	fr.WriteData(1, false, []byte("item=whale"))
	time.Sleep(50 * time.Millisecond)
	fr.WriteRSTStream(1, http2.ErrCodeCancel)
	time.Sleep(20 * time.Millisecond)
}

// eventFor returns the security event the engine emitted for the request.
func eventFor(t *testing.T, o outcome) map[string]any {
	t.Helper()
	for i := 0; i < 20; i++ {
		var requestID string
		lines := serviceJSONLines(t, "engine")
		for _, l := range lines {
			var f struct {
				Msg            string `json:"msg"`
				RequestID      string `json:"request_id"`
				ProxyRequestID string `json:"proxy_request_id"`
			}
			if json.Unmarshal(l, &f) == nil && f.Msg == "request finalized" && f.ProxyRequestID == o.access.RequestID {
				requestID = f.RequestID
			}
		}
		for _, l := range lines {
			var ev map[string]any
			if requestID != "" && json.Unmarshal(l, &ev) == nil && ev["event_id"] != nil && ev["request_id"] == requestID {
				return ev
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no security event for proxy request %s", o.access.RequestID)
	return nil
}

// Every finalized request produced exactly one security event (S1-06).
// Named to run last in this file.
func TestS1ZZOneEventPerFinalizedRequest(t *testing.T) {
	requireInspector(t, "coraza-crs")
	time.Sleep(500 * time.Millisecond)
	finalized, events := map[string]int{}, map[string]int{}
	for _, l := range serviceJSONLines(t, "engine") {
		var m map[string]any
		if json.Unmarshal(l, &m) != nil {
			continue
		}
		id, _ := m["request_id"].(string)
		switch {
		case m["msg"] == "request finalized":
			finalized[id]++
		case m["event_id"] != nil:
			events[id]++
		}
	}
	if len(finalized) == 0 || len(finalized) != len(events) {
		t.Fatalf("finalized %d requests, %d events", len(finalized), len(events))
	}
	for id, n := range finalized {
		if n != 1 || events[id] != 1 {
			t.Fatalf("request %s finalized %d times with %d events", id, n, events[id])
		}
	}
	t.Logf("%d finalized requests, one event each", len(finalized))
}

// waitEngineVerdict waits for the engine's finalized verdict for a proxy
// request; inspection may finish after the proxy gave up.
func waitEngineVerdict(t *testing.T, proxyRequestID string, limit time.Duration) *engineLine {
	t.Helper()
	v := findEngineVerdict(t, proxyRequestID, limit)
	if v == nil {
		t.Fatalf("no engine verdict for proxy request %s", proxyRequestID)
	}
	return v
}

// findEngineVerdict is waitEngineVerdict without failing when there is none.
func findEngineVerdict(t *testing.T, proxyRequestID string, limit time.Duration) *engineLine {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if v := engineVerdict(t, proxyRequestID); v != nil {
			return v
		}
	}
	return nil
}
