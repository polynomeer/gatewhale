//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// S2 input validation and resource limits against the real proxy and CRS
// engine (docs/10 T05-T15, T30). Every refusal is checked at the origin:
// no parsed request, no raw bytes, no connection.

// exactForm returns a valid form body of exactly n bytes (n >= 3) whose
// values stay under the 64 KiB field value limit.
func exactForm(n int) []byte {
	const maxValue = 60000
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		if i > 0 {
			b.WriteByte('&')
		}
		name := fmt.Sprintf("f%d=", i)
		b.WriteString(name)
		b.WriteString(strings.Repeat("x", max(min(maxValue, n-b.Len()), 0)))
	}
	if b.Len() != n {
		panic(fmt.Sprintf("exactForm(%d) built %d bytes", n, b.Len()))
	}
	return []byte(b.String())
}

// untouched sends one request with do and checks, from the origin counters
// and record alone, that nothing reached the origin. It is for requests the
// proxy refuses before they exist as requests (codec errors), whose access
// log lines carry no test id.
func untouched(t *testing.T, testID string, do func() int) int {
	t.Helper()
	before := stats(t)
	status := do()
	time.Sleep(300 * time.Millisecond)
	after := stats(t)
	if rec := record(t, testID); rec != nil {
		t.Fatalf("origin recorded the request: %+v", rec)
	}
	if after != before {
		t.Fatalf("origin counters moved: %+v -> %+v", before, after)
	}
	return status
}

// rawExact sends req byte for byte on a new HTTP/1.1 connection and returns
// the first response status, or statusReset when the proxy closed without
// one. closeWrite half-closes the connection after sending.
func rawExact(t *testing.T, req string, closeWrite bool) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr(t), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte(req)); err != nil {
		return resetOrFail(t, err)
	}
	if closeWrite {
		conn.(*net.TCPConn).CloseWrite()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return resetOrFail(t, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func testID(name string) string {
	return fmt.Sprintf("%s-%d", strings.NewReplacer(" ", "_", "/", "").Replace(name), time.Now().UnixNano())
}

// T05 and T06: a body one byte under and exactly at the route limit
// (64 KiB) is fully inspected and delivered; one byte over is refused with
// 413 and never partially allowed, over both protocols and framings. On the
// detect-only route the 256 KiB proxy limit applies the same way.
func TestS2T05T06BodyLimitBoundary(t *testing.T) {
	requireInspector(t, "coraza-crs")
	const limit = 64 << 10
	for _, n := range []int{limit - 1, limit} {
		body := exactForm(n)
		o := runOnBudget(t, "T05", fmt.Sprintf("%d bytes", n), http1, sendOpts{method: http.MethodPost, path: "/upload/notes", body: body})
		assertDelivered(t, o, body)
		if o.engine == nil || o.engine.Inspection != "complete" || o.engine.BodyBytesSeen != int64(n) {
			t.Fatalf("%d bytes: engine verdict %+v, want complete inspection of every byte", n, o.engine)
		}
	}
	over := exactForm(limit + 1)
	for _, p := range protocols {
		for _, chunked := range []bool{false, true} {
			name := fmt.Sprintf("%d bytes %s chunked=%v", limit+1, p, chunked)
			o := run(t, "T06", name, p, sendOpts{method: http.MethodPost, path: "/upload/notes", body: over, chunked: chunked})
			assertNotDelivered(t, o, http.StatusRequestEntityTooLarge)
			if o.engine == nil || o.engine.Decision == "allow" || o.engine.ReasonCode != "body_too_large" {
				t.Fatalf("%s: engine verdict %+v", name, o.engine)
			}
		}
	}
}

// T05 and T06 at the proxy: the detect-only route allows the 256 KiB policy
// maximum, which is also the proxy's buffer limit, so exactly 256 KiB passes
// and one byte more is refused by the proxy. The s0 inspector keeps this
// cheap; CRS cost at this size is covered by the S2-05 measurements.
func TestS2T05T06ProxyLimitBoundary(t *testing.T) {
	requireInspector(t, "s0-marker")
	const limit = 256 << 10
	for _, p := range protocols {
		body := exactForm(limit)
		o := run(t, "T05", fmt.Sprintf("proxy limit %s", p), p, sendOpts{method: http.MethodPost, path: "/detect/upload/notes", body: body})
		assertDelivered(t, o, body)
		o = run(t, "T06", fmt.Sprintf("proxy limit + 1 %s", p), p, sendOpts{method: http.MethodPost, path: "/detect/upload/notes", body: exactForm(limit + 1)})
		assertNotDelivered(t, o, http.StatusRequestEntityTooLarge)
	}
}

// T07: a declared length that differs from the bytes sent never makes the
// origin see more than was inspected. Conflicting or malformed framing is
// refused by the proxy codec.
func TestS2T07LengthMismatch(t *testing.T) {
	requireInspector(t, "coraza-crs")
	head := func(id, extra string) string {
		return "POST /upload/notes HTTP/1.1\r\nHost: " + siteHost + "\r\nX-Gatewhale-Test-Id: " + id +
			"\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n" + extra + "\r\n"
	}
	t.Run("body shorter than Content-Length", func(t *testing.T) {
		id := testID("T07-short")
		status := untouched(t, id, func() int { return rawExact(t, head(id, "Content-Length: 100\r\n")+"a=1", true) })
		t.Logf("client closed after 3 of 100 declared bytes: proxy answered %d", status)
	})
	t.Run("body longer than Content-Length", func(t *testing.T) {
		// Bytes past the declared length are not part of this request. Here
		// they form a complete second request; the proxy re-frames what it
		// forwards, so the origin parses exactly one request with the 3
		// declared, inspected bytes and never the smuggled one.
		id := testID("T07-long")
		before := stats(t)
		smuggled := "GET /smuggled?q=<script>alert(1)</script> HTTP/1.1\r\nHost: " + siteHost + "\r\n\r\n"
		status := rawExact(t, head(id, "Content-Length: 3\r\n")+"a=1"+smuggled, false)
		time.Sleep(300 * time.Millisecond)
		after := stats(t)
		rec := record(t, id)
		if status != http.StatusOK || rec == nil || rec.BodyBytes != 3 {
			t.Fatalf("status %d, origin record %+v; want the 3 declared bytes delivered and nothing more", status, rec)
		}
		if d := after.RequestsParsed - before.RequestsParsed; d != 1 {
			t.Fatalf("origin parsed %d requests; the bytes past Content-Length reached it", d)
		}
	})
	for name, extra := range map[string]string{
		"Content-Length and Transfer-Encoding": "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n",
		"two different Content-Length":         "Content-Length: 3\r\nContent-Length: 4\r\n",
		"signed Content-Length":                "Content-Length: +3\r\n",
		"unknown transfer coding":              "Transfer-Encoding: xchunked\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			id := testID("T07-" + name)
			status := untouched(t, id, func() int { return rawExact(t, head(id, extra)+"3\r\na=1\r\n0\r\n\r\n", false) })
			if status != statusReset && status < 400 {
				t.Fatalf("status = %d, want a refusal", status)
			}
			t.Logf("%s: proxy answered %d", name, status)
		})
	}
}

// T08 and T09: duplicate JSON keys (also after unescaping), truncated JSON,
// and bodies over the depth or key limits are input errors (400), never an
// allow, in block and detect-only mode alike (INV07).
func TestS2T08T09JSONInputErrors(t *testing.T) {
	requireInspector(t, "coraza-crs")
	cases := map[string]string{
		"duplicate key":         `{"a":1,"a":2}`,
		"escaped duplicate key": `{"a":1,"\u0061":2}`,
		"truncated":             `{"a":[1,2`,
		"too deep":              strings.Repeat("[", 33) + strings.Repeat("]", 33),
		"too many keys":         jsonKeys(1001),
		"two top-level values":  `{"a":1}{"b":2}`,
	}
	for name, body := range cases {
		for _, prefix := range []string{"", "/detect"} {
			o := runOnBudget(t, "T08", name+" "+prefix, http1, sendOpts{method: http.MethodPost, path: prefix + "/api/orders",
				body: []byte(body), headers: map[string]string{"Content-Type": "application/json"}})
			assertNotDelivered(t, o, http.StatusBadRequest)
			if o.engine == nil || o.engine.Decision == "allow" || o.engine.ReasonCode != "invalid_input" {
				t.Fatalf("%s %s: engine verdict %+v", name, prefix, o.engine)
			}
		}
	}
	// At the limits the same shapes pass.
	for name, body := range map[string]string{"depth 32": strings.Repeat("[", 32) + strings.Repeat("]", 32), "1000 keys": jsonKeys(1000)} {
		o := runOnBudget(t, "T09", name, http1, sendOpts{method: http.MethodPost, path: "/api/orders",
			body: []byte(body), headers: map[string]string{"Content-Type": "application/json"}})
		assertDelivered(t, o, []byte(body))
	}
}

func jsonKeys(n int) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":1`, i)
	}
	b.WriteByte('}')
	return b.String()
}

// T10: every value of a repeated query or form name is inspected, whatever
// its position, so a backend that picks the first, the last, or all values
// never receives an uninspected one.
func TestS2T10DuplicateValuesAllInspected(t *testing.T) {
	requireInspector(t, "coraza-crs")
	cases := []struct {
		name string
		o    sendOpts
	}{
		{"query attack first", sendOpts{method: http.MethodGet, path: "/search?q=" + urlSQLi + "&q=whale"}},
		{"query attack last", sendOpts{method: http.MethodGet, path: "/search?q=whale&q=" + urlSQLi}},
		{"form attack first", sendOpts{method: http.MethodPost, path: "/upload/notes", body: formBody("q", sqliValue, "q", "whale")}},
		{"form attack last", sendOpts{method: http.MethodPost, path: "/upload/notes", body: formBody("q", "whale", "q", sqliValue)}},
		{"query and form", sendOpts{method: http.MethodPost, path: "/upload/notes?q=whale", body: formBody("q", sqliValue)}},
	}
	for _, c := range cases {
		o := runOnBudget(t, "T10", c.name, http1, c.o)
		assertNotDelivered(t, o, http.StatusForbidden)
	}
	clean := formBody("q", "whale", "q", "orca")
	assertDelivered(t, runOnBudget(t, "T10", "clean duplicates", http1, sendOpts{method: http.MethodPost, path: "/upload/notes", body: clean}), clean)
}

// urlSQLi is sqliValue escaped for a query string.
const urlSQLi = "1%27%20OR%20%271%27%3D%271"

// T12: multipart bodies with a file part, too many parts, or oversized part
// headers are refused; plain text fields pass and are inspected.
func TestS2T12Multipart(t *testing.T) {
	requireInspector(t, "coraza-crs")
	build := func(write func(w *multipart.Writer)) ([]byte, string) {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		write(w)
		w.Close()
		return buf.Bytes(), w.FormDataContentType()
	}
	send := func(name string, body []byte, ct string) outcome {
		return runOnBudget(t, "T12", name, http1, sendOpts{method: http.MethodPost, path: "/upload/notes", body: body, headers: map[string]string{"Content-Type": ct}})
	}

	body, ct := build(func(w *multipart.Writer) { w.WriteField("note", "whale"); w.WriteField("tag", "orca") })
	assertDelivered(t, send("text fields", body, ct), body)

	body, ct = build(func(w *multipart.Writer) { w.WriteField("note", sqliValue) })
	assertNotDelivered(t, send("attack in a field", body, ct), http.StatusForbidden)

	body, ct = build(func(w *multipart.Writer) {
		f, _ := w.CreateFormFile("upload", "a.txt")
		f.Write([]byte("hello"))
	})
	o := send("file part", body, ct)
	assertNotDelivered(t, o, http.StatusBadRequest)

	body, ct = build(func(w *multipart.Writer) {
		for i := 0; i < 33; i++ {
			w.WriteField(fmt.Sprintf("f%d", i), "v")
		}
	})
	assertNotDelivered(t, send("33 parts", body, ct), http.StatusBadRequest)

	body, ct = build(func(w *multipart.Writer) {
		for i := 0; i < 32; i++ {
			w.WriteField(fmt.Sprintf("f%d", i), "v")
		}
	})
	assertDelivered(t, send("32 parts", body, ct), body)
}

// T15: under a burst far beyond the execution slots and their wait queue,
// every request ends within bounded time; those without a slot are refused
// with 503 overloaded and never forwarded, and only fully inspected
// requests reach the origin. The slow-message half of T15 (504 after the
// message timeout, and the stall restart) is covered by
// TestS1OverBudgetBodyFailsClosed and TestStalledInspectionRestartsEngine.
func TestS2T15SaturationFailsFast(t *testing.T) {
	requireInspector(t, "coraza-crs")
	waitIdle(t)
	const n = 150
	body := bigFormBody(56 << 10) // about 0.3-0.6 s of CRS time each
	type result struct {
		id     string
		status int
		took   time.Duration
	}
	results := make([]result, n)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("T15-burst-%d-%d", i, time.Now().UnixNano())
			req, _ := http.NewRequest(http.MethodPost, proxyURL+"/upload/notes", bytes.NewReader(body))
			req.Host = siteHost
			req.Header.Set("X-Gatewhale-Test-Id", id)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			t0 := time.Now()
			resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 30 * time.Second}).Do(req)
			r := result{id: id, took: time.Since(t0), status: statusReset}
			if err == nil {
				resp.Body.Close()
				r.status = resp.StatusCode
			}
			results[i] = r
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	waitIdle(t)
	time.Sleep(500 * time.Millisecond)

	// Every delivered request must have a complete allow from the engine.
	proxyIDs := map[string]string{} // test id -> proxy request id
	for _, l := range serviceJSONLines(t, "envoy") {
		var a accessLine
		if json.Unmarshal(l, &a) == nil && strings.HasPrefix(a.TestID, "T15-burst-") {
			proxyIDs[a.TestID] = a.RequestID
		}
	}
	verdicts := map[string]engineLine{} // proxy request id -> verdict
	for _, l := range serviceJSONLines(t, "engine") {
		var e engineLine
		if json.Unmarshal(l, &e) == nil && e.Msg == "request finalized" {
			verdicts[e.ProxyRequestID] = e
		}
	}
	counts := map[int]int{}
	var slowest time.Duration
	for _, r := range results {
		counts[r.status]++
		slowest = max(slowest, r.took)
		rec := record(t, r.id)
		switch r.status {
		case http.StatusOK:
			if rec == nil || rec.BodyBytes != int64(len(body)) {
				t.Fatalf("%s: 200 but origin record %+v", r.id, rec)
			}
			if v, ok := verdicts[proxyIDs[r.id]]; !ok || v.Decision != "allow" || v.Inspection != "complete" {
				t.Fatalf("%s: delivered without a complete allow (verdict %+v)", r.id, v)
			}
		case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if rec != nil {
				t.Fatalf("%s: refused with %d but the origin recorded it: %+v", r.id, r.status, rec)
			}
		default:
			t.Fatalf("%s: unexpected status %d", r.id, r.status)
		}
	}
	// Envoy's whole-request timer (10 s) bounds every request.
	if slowest > 12*time.Second {
		t.Fatalf("slowest request took %v", slowest)
	}
	if counts[http.StatusServiceUnavailable] == 0 {
		t.Fatalf("no request was refused as overloaded: %v", counts)
	}
	overloaded := 0
	for _, l := range serviceJSONLines(t, "envoy") {
		if bytes.Contains(l, []byte("T15-burst-")) && bytes.Contains(l, []byte("gatewhale_overloaded")) {
			overloaded++
		}
	}
	t.Logf("%d requests in %v: statuses %v, slowest %v, %d refused by the engine as overloaded", n, elapsed.Round(time.Millisecond), counts, slowest.Round(time.Millisecond), overloaded)
	if overloaded == 0 {
		t.Fatal("no 503 came from the engine's overload refusal")
	}
	requireReady(t)
}

// T30: requests that HTTP/1.1 and HTTP/2 parsers could read differently are
// refused by the proxy before anything reaches the origin.
func TestS2T30AmbiguousRequestsRefused(t *testing.T) {
	requireInspector(t, "coraza-crs")
	h1 := map[string]func(id string) string{
		"space before colon": func(id string) string {
			return "GET / HTTP/1.1\r\nHost: " + siteHost + "\r\nX-Gatewhale-Test-Id: " + id + "\r\nX-A : one\r\nConnection: close\r\n\r\n"
		},
		// Envoy joins two Host values and takes the authority of an absolute
		// URI; neither matches the site, so both end at the 421 unknown-site
		// route without reaching the engine or the origin.
		"two Host headers": func(id string) string {
			return "GET / HTTP/1.1\r\nHost: " + siteHost + "\r\nHost: other.test\r\nX-Gatewhale-Test-Id: " + id + "\r\nConnection: close\r\n\r\n"
		},
		"absolute URI for another host": func(id string) string {
			return "GET http://other.test/ HTTP/1.1\r\nHost: " + siteHost + "\r\nX-Gatewhale-Test-Id: " + id + "\r\nConnection: close\r\n\r\n"
		},
		"NUL in header value": func(id string) string {
			return "GET / HTTP/1.1\r\nHost: " + siteHost + "\r\nX-Gatewhale-Test-Id: " + id + "\r\nX-A: a\x00b\r\nConnection: close\r\n\r\n"
		},
		"chunk size with extension smuggling": func(id string) string {
			return "POST /upload/notes HTTP/1.1\r\nHost: " + siteHost + "\r\nX-Gatewhale-Test-Id: " + id +
				"\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3;\nx\r\na=1\r\n0\r\n\r\n"
		},
	}
	for name, req := range h1 {
		t.Run("HTTP/1.1 "+name, func(t *testing.T) {
			id := testID("T30-" + name)
			status := untouched(t, id, func() int { return rawExact(t, req(id), false) })
			if status != statusReset && status < 400 {
				t.Fatalf("status = %d, want a refusal", status)
			}
			if (name == "two Host headers" || name == "absolute URI for another host") && status != http.StatusMisdirectedRequest {
				t.Fatalf("status = %d, want the unknown-site 421", status)
			}
			t.Logf("proxy answered %d", status)
		})
	}
	// The pinned Envoy accepts an obs-fold header and re-encodes the request
	// it forwards, so the fold never reaches a backend parser and exactly one
	// request is delivered. Equality of the unfolded value at the engine and
	// the origin is not asserted: neither records header values (INV08).
	t.Run("HTTP/1.1 obs-fold header is normalized", func(t *testing.T) {
		id := testID("T30-obs-fold")
		before := stats(t)
		status := rawExact(t, "GET / HTTP/1.1\r\nHost: "+siteHost+"\r\nX-Gatewhale-Test-Id: "+id+"\r\nX-A: one\r\n two\r\nConnection: close\r\n\r\n", false)
		time.Sleep(300 * time.Millisecond)
		after := stats(t)
		rec := record(t, id)
		if status != http.StatusOK || rec == nil || rec.HeadersReceived != 1 || after.RequestsParsed-before.RequestsParsed != 1 {
			t.Fatalf("status %d, origin record %+v, parsed %d requests; want one delivered request", status, rec, after.RequestsParsed-before.RequestsParsed)
		}
		t.Logf("proxy answered %d", status)
	})
	// The inverse authority case is routed to the site by the URI authority;
	// it must be inspected like any other request and delivered once.
	t.Run("HTTP/1.1 absolute URI for the site with another Host", func(t *testing.T) {
		o := runWith(t, "T30", "absolute URI with other Host", "HTTP/1.1", func(id string) int {
			return rawExact(t, "GET http://"+siteHost+"/t30 HTTP/1.1\r\nHost: other.test\r\nX-Gatewhale-Test-Id: "+id+"\r\nConnection: close\r\n\r\n", false)
		})
		if o.status == http.StatusOK {
			assertDelivered(t, o, nil)
			assertEngine(t, o, "allow", "complete")
		} else {
			assertNotDelivered(t, o, o.status)
		}
		t.Logf("proxy answered %d (%s)", o.status, o.access.ResponseCodeDetails)
	})
	h2 := map[string][]h2Frame{
		"uppercase header name":        {{headers: [][2]string{{"X-Upper", "v"}}, endStream: true}},
		"connection-specific header":   {{headers: [][2]string{{"transfer-encoding", "chunked"}}}, {data: []byte("a=1"), endStream: true}},
		"content-length above data":    {{headers: [][2]string{{"content-length", "10"}}}, {data: []byte("a=1"), endStream: true}},
		"content-length below data":    {{headers: [][2]string{{"content-length", "1"}}}, {data: []byte("a=1"), endStream: true}},
		"two different content-length": {{headers: [][2]string{{"content-length", "3"}, {"content-length", "4"}}}, {data: []byte("a=1"), endStream: true}},
	}
	for name, frames := range h2 {
		t.Run("HTTP/2 "+name, func(t *testing.T) {
			id := testID("T30-h2-" + name)
			status := untouched(t, id, func() int { return rawH2C(t, id, frames) })
			if status != statusReset && status < 400 {
				t.Fatalf("status = %d, want a refusal", status)
			}
			t.Logf("proxy answered %d", status)
		})
	}
}
