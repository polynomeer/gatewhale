//go:build integration

package integration

import (
	"bytes"
	"net/http"
	"testing"
	"time"
)

// T13: request trailers are rejected before the final allow whether they
// follow a body or not, and whether or not they were declared.
func TestT13TrailersRejected(t *testing.T) {
	requireInspector(t, "s0-marker")
	http1Cases := []struct{ name, head, payload string }{
		{"undeclared after body", "Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\nX-Sig: v\r\n\r\n"},
		{"undeclared without body", "Transfer-Encoding: chunked\r\n", "0\r\nX-Sig: v\r\n\r\n"},
		{"declared after body", "Trailer: X-Sig\r\nTransfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\nX-Sig: v\r\n\r\n"},
		{"declared but absent", "Trailer: X-Sig\r\nTransfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\n\r\n"},
	}
	for _, c := range http1Cases {
		t.Run("HTTP/1.1 "+c.name, func(t *testing.T) {
			o := runWith(t, "T13", "h1 "+c.name, "HTTP/1.1", func(id string) int { return rawHTTP1(t, id, c.head, c.payload) })
			assertTrailerRejected(t, o)
		})
	}

	trailer := [][2]string{{"x-sig", "v"}}
	h2Cases := []struct {
		name   string
		frames []h2Frame
	}{
		{"undeclared after body", []h2Frame{{headers: [][2]string{}}, {data: []byte("abc")}, {headers: trailer, endStream: true}}},
		{"undeclared without body", []h2Frame{{headers: [][2]string{}}, {headers: trailer, endStream: true}}},
		{"declared after body", []h2Frame{{headers: [][2]string{{"trailer", "x-sig"}}}, {data: []byte("abc")}, {headers: trailer, endStream: true}}},
	}
	for _, c := range h2Cases {
		t.Run("HTTP/2 "+c.name, func(t *testing.T) {
			o := runWith(t, "T13", "h2 "+c.name, "HTTP/2.0", func(id string) int { return rawH2C(t, id, c.frames) })
			assertTrailerRejected(t, o)
		})
	}

	// Control: the same raw senders deliver a request without trailers, so
	// the rejections above are caused by the trailers.
	t.Run("HTTP/1.1 control chunked without trailers", func(t *testing.T) {
		o := runWith(t, "T13", "h1 control", "HTTP/1.1", func(id string) int {
			return rawHTTP1(t, id, "Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\n\r\n")
		})
		assertDelivered(t, o, []byte("abc"))
	})
	t.Run("HTTP/2 control body without trailers", func(t *testing.T) {
		o := runWith(t, "T13", "h2 control", "HTTP/2.0", func(id string) int {
			return rawH2C(t, id, []h2Frame{{headers: [][2]string{}}, {data: []byte("abc"), endStream: true}})
		})
		assertDelivered(t, o, []byte("abc"))
	})
}

// T14: with the engine stopped, or dying mid-request, nothing reaches the
// origin and the client gets a server error.
func TestT14EngineFailureFailsClosed(t *testing.T) {
	requireInspector(t, "s0-marker")
	t.Run("engine dies in header phase", func(t *testing.T) {
		before := engineRestartCount(t)
		o := run(t, "T14", "crash header", http1, sendOpts{method: http.MethodGet, path: "/t14?q=GW-S0-CRASH-HEADER"})
		assertNotDelivered(t, o, anyServerError)
		assertEngineCrashed(t, o, before)
	})
	t.Run("engine dies in body phase after header continue", func(t *testing.T) {
		before := engineRestartCount(t)
		o := run(t, "T14", "crash body", http1, sendOpts{method: http.MethodPost, path: "/t14", body: []byte("payload GW-S0-CRASH-BODY")})
		assertNotDelivered(t, o, anyServerError)
		if !engineAnsweredHeaders(t, o.access.RequestID) {
			t.Fatal("engine did not answer the header phase before the body crash; this run did not exercise a mid-stream death")
		}
		assertEngineCrashed(t, o, before)
	})

	t.Run("engine not running", func(t *testing.T) {
		compose(t, "stop", "engine")
		waitEngineDown(t)
		t.Cleanup(func() {
			compose(t, "start", "engine")
			requireReady(t)
		})
		for _, p := range protocols {
			o := run(t, "T14", "engine stopped GET "+string(p), p, sendOpts{method: http.MethodGet, path: "/t14"})
			assertNotDelivered(t, o, anyServerError)
			o = run(t, "T14", "engine stopped POST "+string(p), p, sendOpts{method: http.MethodPost, path: "/t14", body: []byte(`{"a":1}`)})
			assertNotDelivered(t, o, anyServerError)
		}
	})
}

// OQ05 (S2-08): an inspector call that never returns is not cancellable in
// Go, so the engine's watchdog withdraws readiness and exits once the call is
// older than the stall deadline (10 s by default), and the engine is
// restarted. The stuck request and everything during the restart fail
// closed; afterwards normal requests pass again.
func TestStalledInspectionRestartsEngine(t *testing.T) {
	requireInspector(t, "s0-marker")
	before := engineRestartCount(t)
	start := time.Now()
	// Sent once, without the harness's per-message-timeout retry: a stalled
	// request is expected to time out, and a retry would stall the engine a
	// second time and restart it again while the next tests run.
	o := runOnce(t, "STALL", "spin body", string(http1), func(testID string) int {
		status, _ := send(t, http1, testID, sendOpts{method: http.MethodPost, path: "/t14", body: []byte("payload GW-S0-SPIN-BODY")})
		return status
	})
	assertNotDelivered(t, o, anyServerError)
	if o.engine != nil {
		t.Fatalf("engine finalized %+v for a request whose inspection never returned", o.engine)
	}
	for engineRestartCount(t) <= before {
		if time.Since(start) > 60*time.Second {
			t.Fatal("engine was not restarted after a stalled inspection")
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("engine restarted %v after the stalled request was sent", time.Since(start).Round(time.Second))
	found := false
	for _, l := range serviceJSONLines(t, "engine") {
		if bytes.Contains(l, []byte(`"inspection stalled; withdrawing readiness and exiting"`)) {
			found = true
		}
	}
	if !found {
		t.Fatal("engine restarted without the watchdog's stall record")
	}
	requireReady(t)
	after := run(t, "STALL", "after restart", http1, sendOpts{method: http.MethodPost, path: "/t02", body: []byte("a=1")})
	assertDelivered(t, after, []byte("a=1"))
}

// assertTrailerRejected checks the T13 property: the request is refused
// before any byte reaches the origin and the engine never allows it.
//
// Observed on Envoy v1.39.4: when trailers arrive while the header answer is
// in flight, Envoy sometimes closes the ext_proc stream without a trailers
// message and replies 504 once the 200 ms message timeout fires, instead of
// the engine's 400. Both outcomes fail closed, so the external status may be
// 400 or 5xx (docs/02 section 4 does not force one status for proxy-side
// failures); the distribution is kept in the evidence file.
func assertTrailerRejected(t *testing.T, o outcome) {
	t.Helper()
	want := http.StatusBadRequest
	if o.status != http.StatusBadRequest {
		want = anyServerError
	}
	assertNotDelivered(t, o, want)
	if o.engine == nil || o.engine.Decision == "allow" {
		t.Fatalf("engine verdict = %+v, want a non-allow verdict", o.engine)
	}
	if o.status == http.StatusBadRequest && (o.engine.Decision != "block" || o.engine.ReasonCode != "invalid_input") {
		t.Fatalf("engine verdict = %+v, want block invalid_input for a 400", o.engine)
	}
}

// assertEngineCrashed proves a T14 crash case exercised a real engine death:
// no verdict was finalized for the request and Docker restarted the engine.
func assertEngineCrashed(t *testing.T, o outcome, restartsBefore int) {
	t.Helper()
	if o.engine != nil {
		t.Fatalf("engine finalized %+v; the crash marker did not kill the process", o.engine)
	}
	requireReady(t)
	if after := engineRestartCount(t); after <= restartsBefore {
		t.Fatalf("engine restart count %d -> %d; no crash observed", restartsBefore, after)
	}
}
