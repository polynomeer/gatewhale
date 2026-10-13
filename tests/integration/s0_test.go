//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

var protocols = []protocol{http1, h2c}

// T01: a normal GET and an empty-body request reach the origin exactly once,
// and the engine finished both phases (allow + complete).
func TestT01NormalRequestsDeliveredOnce(t *testing.T) {
	requireInspector(t, "s0-marker")
	for _, p := range protocols {
		t.Run(string(p)+" GET", func(t *testing.T) {
			o := run(t, "T01", "get "+string(p), p, sendOpts{method: http.MethodGet, path: "/t01"})
			assertDelivered(t, o, nil)
		})
	}
	t.Run("HTTP/1.1 POST empty body", func(t *testing.T) {
		o := run(t, "T01", "post empty", http1, sendOpts{method: http.MethodPost, path: "/t01", body: []byte{}})
		assertDelivered(t, o, nil)
	})
}

// Allowed bodies reach the origin intact (precondition for T04: blocking is
// not simply "bodies never arrive").
func TestBodiesDeliveredIntact(t *testing.T) {
	requireInspector(t, "s0-marker")
	body := bytes.Repeat([]byte(`{"k":"v"},`), 90_000) // ~900 KB, under the 1 MiB limit
	for _, p := range protocols {
		for _, chunked := range []bool{false, true} {
			name := string(p)
			if chunked {
				name += " chunked"
			}
			t.Run(name, func(t *testing.T) {
				opts := sendOpts{method: http.MethodPost, path: "/t02", body: body, chunked: chunked}
				o := run(t, "ALLOW", "large body "+name, p, opts)
				// Near-limit bodies can exceed the 200 ms per-message budget on
				// Docker Desktop (seen once in ~75 runs). That fails closed (504, no
				// delivery) and is a tuning item for S2-05, so it gets one recorded
				// retry rather than a silently longer timeout.
				if o.status == http.StatusGatewayTimeout && o.rec == nil && strings.Contains(o.access.ResponseCodeDetails, "per-message_timeout") {
					t.Logf("per-message timeout on an allowed body (fail closed, no delivery); retrying once")
					o = run(t, "ALLOW", "large body retry "+name, p, opts)
				}
				assertDelivered(t, o, body)
			})
		}
	}
}

// T03: a header-phase block leaves zero origin headers and body.
func TestT03HeaderBlockNotDelivered(t *testing.T) {
	requireInspector(t, "s0-marker")
	for _, p := range protocols {
		t.Run(string(p)+" query marker", func(t *testing.T) {
			o := run(t, "T03", "query "+string(p), p, sendOpts{method: http.MethodGet, path: "/t03?q=GW-S0-BLOCK-HEADER"})
			assertNotDelivered(t, o, http.StatusForbidden)
			assertEngine(t, o, "block", "incomplete")
		})
		t.Run(string(p)+" header marker with body", func(t *testing.T) {
			o := run(t, "T03", "header with body "+string(p), p, sendOpts{
				method: http.MethodPost, path: "/t03", body: bytes.Repeat([]byte("a"), 64<<10),
				headers: map[string]string{"X-Probe": "GW-S0-BLOCK-HEADER"},
			})
			assertNotDelivered(t, o, http.StatusForbidden)
			assertEngine(t, o, "block", "incomplete")
		})
	}
}

// T04: a signature at the very end of the body is found before anything is
// forwarded; the origin sees neither headers nor body.
func TestT04BodyTailBlockNotDelivered(t *testing.T) {
	requireInspector(t, "s0-marker")
	sizes := map[string]int{"1KiB": 1 << 10, "900KiB": 900 << 10}
	for _, p := range protocols {
		for sizeName, size := range sizes {
			for _, chunked := range []bool{false, true} {
				name := string(p) + " " + sizeName
				if chunked {
					name += " chunked"
				}
				t.Run(name, func(t *testing.T) {
					body := append(bytes.Repeat([]byte("a"), size), []byte("GW-S0-BLOCK-BODY")...)
					o := run(t, "T04", name, p, sendOpts{method: http.MethodPost, path: "/t04", body: body, chunked: chunked})
					assertNotDelivered(t, o, http.StatusForbidden)
					assertEngine(t, o, "block", "complete")
					if o.engine.BodyBytesSeen != int64(len(body)) {
						t.Fatalf("engine saw %d body bytes, want the full %d", o.engine.BodyBytesSeen, len(body))
					}
				})
			}
		}
	}
}

// Envoy must report BUFFERED in protocol_config on every stream so the
// engine can refuse a misconfigured filter (S0-06 decision input).
func TestProtocolConfigReportedOnEveryStream(t *testing.T) {
	requireInspector(t, "s0-marker")
	n := 0
	for _, l := range serviceJSONLines(t, "engine") {
		var e engineLine
		if err := json.Unmarshal(l, &e); err != nil || e.Msg != "ext_proc stream opened" {
			continue
		}
		n++
		if e.BodyMode != "BUFFERED" {
			t.Fatalf("stream for proxy request %s reported protocol_config body mode %q", e.ProxyRequestID, e.BodyMode)
		}
	}
	if n == 0 {
		t.Fatal("no ext_proc streams observed")
	}
	t.Logf("protocol_config BUFFERED on all %d observed streams", n)
}

func assertEngine(t *testing.T, o outcome, decision, inspection string) {
	t.Helper()
	if o.engine == nil {
		t.Fatalf("no engine verdict for proxy request %s", o.access.RequestID)
	}
	if o.engine.Decision != decision || o.engine.Inspection != inspection {
		t.Fatalf("engine verdict = %+v, want %s %s", o.engine, decision, inspection)
	}
}

// A client-chosen X-Request-Id is not adopted: the proxy, engine, and origin
// all carry the Envoy-generated ID (INV08, request correlation).
func TestClientRequestIDNotAdopted(t *testing.T) {
	requireInspector(t, "s0-marker")
	const spoof = "client-chosen-request-id"
	o := run(t, "RID", "spoofed request id", http1, sendOpts{
		method: http.MethodGet, path: "/rid", headers: map[string]string{"X-Request-Id": spoof},
	})
	assertDelivered(t, o, nil)
	if o.access.RequestID == spoof || o.rec.ProxyRequestIDs[0] == spoof || o.engine.ProxyRequestID == spoof {
		t.Fatalf("client request ID adopted: access=%s origin=%v engine=%s", o.access.RequestID, o.rec.ProxyRequestIDs, o.engine.ProxyRequestID)
	}
}
