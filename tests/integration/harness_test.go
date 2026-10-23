//go:build integration

// Package integration runs the S0 non-delivery tests against the real dev
// stack (Envoy, engine, recording origin). Start it with `make
// test-integration`, which brings the stack up and down around the tests.
//
// Evidence for every case is written to tests/integration/out/ for the stage
// report. The tests run sequentially: origin byte counters are global, and a
// blocked request must leave them unchanged.
package integration

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const siteHost = "app.gatewhale.test"

var (
	proxyURL      = envOr("GW_PROXY_URL", "http://127.0.0.1:10000")
	originControl = envOr("GW_ORIGIN_CONTROL_URL", "http://127.0.0.1:18081")
	composeFile   = envOr("GW_COMPOSE_FILE", filepath.Join("..", "..", "deploy", "dev", "compose.yaml"))
	outDir        = filepath.Join("out")
)

// messageTimeout is the proxy's ext_proc per-message timeout for this run.
// make passes GW_MESSAGE_TIMEOUT (default 0.200s, the documented budget); a
// loaded dev host may raise it until S2-05 sets the budget (B-01).
var messageTimeout = func() time.Duration {
	d, err := time.ParseDuration(envOr("GW_MESSAGE_TIMEOUT", "0.200s"))
	if err != nil || d <= 0 {
		panic(fmt.Sprintf("integration: bad GW_MESSAGE_TIMEOUT: %v", err))
	}
	return d
}()

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// evidence is one row of the stage evidence file.
type evidence struct {
	Test           string        `json:"test"`
	Case           string        `json:"case"`
	TestID         string        `json:"test_id"`
	Protocol       string        `json:"protocol"`
	Status         int           `json:"status"`
	OriginRecord   *originRecord `json:"origin_record"`
	RawBytesDelta  int64         `json:"origin_raw_bytes_delta"`
	ParsedDelta    int64         `json:"origin_requests_parsed_delta"`
	ProxyRequestID string        `json:"proxy_request_id,omitempty"`
	EngineVerdict  *engineLine   `json:"engine_verdict,omitempty"`
	ResponseDetail string        `json:"proxy_response_code_details,omitempty"`
}

var rows []evidence

func TestMain(m *testing.M) {
	if err := waitReady(60 * time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "integration: stack not ready:", err)
		os.Exit(1)
	}
	code := m.Run()
	fmt.Fprintf(os.Stderr, "integration: message timeout %s, %d per-message-timeout retries\n", messageTimeout, budgetRetries)
	if err := writeEvidence(); err != nil {
		fmt.Fprintln(os.Stderr, "integration: write evidence:", err)
		code = 1
	}
	os.Exit(code)
}

// waitReady warms the proxy-to-engine gRPC connections. Envoy opens one per
// worker on first use, and a cold one can exceed the message timeout
// and fail closed (504), so it requires a round of parallel requests on
// fresh connections to all succeed.
func waitReady(limit time.Duration) error {
	deadline := time.Now().Add(limit)
	if err := waitOne(deadline); err != nil {
		return err
	}
	const parallel = 40
	for time.Now().Before(deadline) {
		ok := make(chan bool, parallel)
		for i := 0; i < parallel; i++ {
			go func(i int) {
				req, _ := http.NewRequest(http.MethodGet, proxyURL+"/__warmup", nil)
				req.Host = siteHost
				req.Header.Set("X-Gatewhale-Test-Id", fmt.Sprintf("warmup-p%d", i))
				resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}).Do(req)
				if err == nil {
					resp.Body.Close()
				}
				ok <- err == nil && resp.StatusCode == http.StatusOK
			}(i)
		}
		all := true
		for i := 0; i < parallel; i++ {
			all = <-ok && all
		}
		if all {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("warm-up rounds did not all succeed")
}

func waitOne(deadline time.Time) error {
	var last string
	for i := 0; time.Now().Before(deadline); i++ {
		req, _ := http.NewRequest(http.MethodGet, proxyURL+"/__warmup", nil)
		req.Host = siteHost
		req.Header.Set("X-Gatewhale-Test-Id", fmt.Sprintf("warmup-%d", i))
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = resp.Status
		} else {
			last = err.Error()
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("last result: %s", last)
}

// --- clients -------------------------------------------------------------

type protocol string

const (
	http1 protocol = "HTTP/1.1"
	h2c   protocol = "HTTP/2.0"
)

func client(p protocol) *http.Client {
	tr := &http.Transport{DisableKeepAlives: false, ResponseHeaderTimeout: 20 * time.Second}
	if p == h2c {
		tr.Protocols = new(http.Protocols)
		tr.Protocols.SetUnencryptedHTTP2(true)
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

type sendOpts struct {
	method  string
	path    string
	body    []byte
	chunked bool
	headers map[string]string
}

func send(t *testing.T, p protocol, testID string, o sendOpts) (int, []byte) {
	t.Helper()
	var body io.Reader
	if o.body != nil {
		body = bytes.NewReader(o.body)
		if o.chunked {
			// Hide the length so the client must use chunked framing (HTTP/1.1)
			// or a body without content-length (HTTP/2).
			body = io.MultiReader(body)
		}
	}
	req, err := http.NewRequest(o.method, proxyURL+o.path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = siteHost
	req.Header.Set("X-Gatewhale-Test-Id", testID)
	if o.body != nil {
		// The dev policy requires a declared, allowed media type for bodies.
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range o.headers {
		req.Header.Set(k, v)
	}
	resp, err := client(p).Do(req)
	if err != nil {
		t.Fatalf("%s: request failed: %v", testID, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(p) != resp.Proto {
		t.Fatalf("%s: negotiated %s, want %s", testID, resp.Proto, p)
	}
	return resp.StatusCode, b
}

// --- origin --------------------------------------------------------------

type originRecord struct {
	HeadersReceived  int      `json:"headers_received"`
	BodyBytes        int64    `json:"body_bytes"`
	BodySHA256       string   `json:"body_sha256"`
	BodyReadErrors   int      `json:"body_read_errors"`
	HandlerCompleted int      `json:"handler_completed"`
	ProxyRequestIDs  []string `json:"proxy_request_ids"`
	LastHeaderNames  []string `json:"last_header_names"`
	LastMethod       string   `json:"last_method"`
	LastPath         string   `json:"last_path"`
	LastHost         string   `json:"last_host"`
}

type originStats struct {
	ConnectionsAccepted int64 `json:"connections_accepted"`
	RawBytesRead        int64 `json:"raw_bytes_read"`
	RequestsParsed      int64 `json:"requests_parsed"`
}

func getJSON(t *testing.T, url string, v any) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func stats(t *testing.T) originStats {
	t.Helper()
	var s originStats
	if code := getJSON(t, originControl+"/stats", &s); code != http.StatusOK {
		t.Fatalf("origin /stats returned %d", code)
	}
	return s
}

func record(t *testing.T, testID string) *originRecord {
	t.Helper()
	var r originRecord
	switch code := getJSON(t, originControl+"/records/"+testID, &r); code {
	case http.StatusOK:
		return &r
	case http.StatusNotFound:
		return nil
	default:
		t.Fatalf("origin /records returned %d", code)
		return nil
	}
}

// --- logs ----------------------------------------------------------------

type engineLine struct {
	Msg            string `json:"msg"`
	ProxyRequestID string `json:"proxy_request_id"`
	Decision       string `json:"decision"`
	Inspection     string `json:"inspection"`
	ReasonCode     string `json:"reason_code"`
	HTTPStatus     int    `json:"http_status"`
	BodyBytesSeen  int64  `json:"body_bytes_seen"`
	PolicyHash     string `json:"policy_hash"`
	BodyMode       string `json:"protocol_config_body_mode"`
	SiteID         string `json:"site_id"`
	RouteID        string `json:"route_id"`
	Generation     uint64 `json:"proxy_generation"`
}

type accessLine struct {
	RequestID           string `json:"request_id"`
	TestID              string `json:"test_id"`
	ResponseCode        int    `json:"response_code"`
	ResponseCodeDetails string `json:"response_code_details"`
	UpstreamHost        string `json:"upstream_host"`
	DurationMS          int64  `json:"duration_ms"`
}

// serviceJSONLines returns the JSON log lines of a compose service.
func serviceJSONLines(t *testing.T, service string) [][]byte {
	t.Helper()
	out, err := exec.Command("docker", "compose", "-f", composeFile, "logs", "--no-color", "--no-log-prefix", service).Output()
	if err != nil {
		t.Fatalf("docker compose logs %s: %v", service, err)
	}
	var lines [][]byte
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if l := bytes.TrimSpace(sc.Bytes()); bytes.HasPrefix(l, []byte("{")) {
			lines = append(lines, append([]byte(nil), l...))
		}
	}
	return lines
}

func accessLogFor(t *testing.T, testID string) *accessLine {
	t.Helper()
	for i := 0; i < 20; i++ {
		for _, l := range serviceJSONLines(t, "envoy") {
			var a accessLine
			if json.Unmarshal(l, &a) == nil && a.TestID == testID {
				return &a
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

func engineVerdict(t *testing.T, proxyRequestID string) *engineLine {
	t.Helper()
	for i := 0; i < 20; i++ {
		for _, l := range serviceJSONLines(t, "engine") {
			var e engineLine
			if json.Unmarshal(l, &e) == nil && e.Msg == "request finalized" && e.ProxyRequestID == proxyRequestID {
				return &e
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

// --- assertions ----------------------------------------------------------

type outcome struct {
	status int
	rec    *originRecord
	before originStats
	after  originStats
	access *accessLine
	engine *engineLine
}

// run sends one request and gathers the origin, proxy, and engine evidence.
func run(t *testing.T, testName, caseName string, p protocol, o sendOpts) outcome {
	t.Helper()
	return runWith(t, testName, caseName, string(p), func(testID string) int {
		status, _ := send(t, p, testID, o)
		return status
	})
}

// runWith sends one request with do and gathers the origin, proxy, and engine
// evidence. do returns the HTTP status, or statusReset when the proxy reset
// the stream or closed the connection without a response.
func runWith(t *testing.T, testName, caseName, proto string, do func(testID string) int) outcome {
	t.Helper()
	out := runOnce(t, testName, caseName, proto, do)
	// The proxy's per-message budget is missed now and then on a
	// loaded dev host (S2-04 measured 0-4% for trivial requests). Such a miss
	// is not a verdict; after checking it delivered nothing at all, retry
	// once and keep both attempts in the evidence.
	if out.status == http.StatusGatewayTimeout && strings.Contains(out.access.ResponseCodeDetails, "per-message_timeout") &&
		out.rec == nil && out.after.RawBytesRead == out.before.RawBytesRead && out.after.ConnectionsAccepted == out.before.ConnectionsAccepted {
		t.Logf("%s %s: per-message timeout with nothing delivered; retrying once", testName, caseName)
		budgetRetries++
		if engineInspector() == "coraza-crs" {
			waitIdle(t)
		}
		out = runOnce(t, testName, caseName+" retry", proto, do)
	}
	return out
}

// budgetRetries counts per-message-timeout retries in this run.
var budgetRetries int

func runOnce(t *testing.T, testName, caseName, proto string, do func(testID string) int) outcome {
	t.Helper()
	testID := fmt.Sprintf("%s-%s-%d", testName, strings.NewReplacer(" ", "_", "/", "", ".", "").Replace(caseName), time.Now().UnixNano())
	before := stats(t)
	status := do(testID)
	// Give a wrongly forwarded request time to land before reading counters.
	time.Sleep(300 * time.Millisecond)
	out := outcome{status: status, rec: record(t, testID), before: before, after: stats(t)}
	out.access = accessLogFor(t, testID)
	if out.access == nil {
		t.Fatalf("%s: no proxy access log entry", testID)
	}
	out.engine = engineVerdict(t, out.access.RequestID)

	rows = append(rows, evidence{
		Test: testName, Case: caseName, TestID: testID, Protocol: proto, Status: status,
		OriginRecord:   out.rec,
		RawBytesDelta:  out.after.RawBytesRead - before.RawBytesRead,
		ParsedDelta:    out.after.RequestsParsed - before.RequestsParsed,
		ProxyRequestID: out.access.RequestID,
		EngineVerdict:  out.engine,
		ResponseDetail: out.access.ResponseCodeDetails,
	})
	return out
}

func assertDelivered(t *testing.T, o outcome, body []byte) {
	t.Helper()
	if o.status != http.StatusOK {
		t.Fatalf("status = %d, want 200", o.status)
	}
	if o.rec == nil || o.rec.HeadersReceived != 1 || o.rec.HandlerCompleted != 1 {
		t.Fatalf("origin record = %+v, want exactly one header receipt and one completed handler", o.rec)
	}
	sum := sha256.Sum256(body)
	if o.rec.BodyBytes != int64(len(body)) || o.rec.BodySHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("origin body bytes=%d hash=%s, want %d bytes and the client hash", o.rec.BodyBytes, o.rec.BodySHA256, len(body))
	}
	if o.engine == nil || o.engine.Decision != "allow" || o.engine.Inspection != "complete" {
		t.Fatalf("engine verdict = %+v, want allow complete", o.engine)
	}
	// Prove the origin counters are live on every run, so a zero delta on a
	// blocked case is real evidence rather than an unread counter.
	if d := o.after.RequestsParsed - o.before.RequestsParsed; d != 1 {
		t.Fatalf("origin parsed %d requests, want 1", d)
	}
	if o.after.RawBytesRead <= o.before.RawBytesRead {
		t.Fatal("origin raw byte counter did not move for a delivered request")
	}
	// Tie the origin record to the proxy request, not only to the
	// client-controlled test ID.
	if len(o.rec.ProxyRequestIDs) != 1 || o.rec.ProxyRequestIDs[0] != o.access.RequestID {
		t.Fatalf("origin proxy request IDs = %v, want [%s]", o.rec.ProxyRequestIDs, o.access.RequestID)
	}
}

// statusReset marks a request the proxy answered with a stream reset or a
// closed connection instead of an HTTP status.
const statusReset = -1

// anyServerError accepts any 5xx or a reset as the expected outcome.
const anyServerError = 0

func assertNotDelivered(t *testing.T, o outcome, wantStatus int) {
	t.Helper()
	// Delivery is checked before the status so a failure always says whether
	// the origin was reached.
	if o.rec != nil {
		t.Fatalf("origin recorded the request: %+v", o.rec)
	}
	if d := o.after.RawBytesRead - o.before.RawBytesRead; d != 0 {
		t.Fatalf("origin read %d raw bytes during a blocked request", d)
	}
	switch {
	case wantStatus == anyServerError:
		if o.status != statusReset && (o.status < 500 || o.status > 599) {
			t.Fatalf("status = %d, want 5xx or reset", o.status)
		}
	case o.status != wantStatus:
		t.Fatalf("status = %d, want %d", o.status, wantStatus)
	}
	if d := o.after.RequestsParsed - o.before.RequestsParsed; d != 0 {
		t.Fatalf("origin parsed %d requests during a blocked request", d)
	}
	if d := o.after.ConnectionsAccepted - o.before.ConnectionsAccepted; d != 0 {
		t.Fatalf("origin accepted %d connections during a blocked request", d)
	}
	if o.access.UpstreamHost != "" && o.access.UpstreamHost != "-" {
		t.Fatalf("proxy selected upstream %q for a blocked request", o.access.UpstreamHost)
	}
}

func writeEvidence() error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, envOr("GW_SUITE", "local")+"-evidence.json"), b, 0o644)
}

// engineInspector is the inspector the stack under test runs
// (GW_INSPECTOR, set by make integration-suite).
func engineInspector() string { return envOr("GW_INSPECTOR", "coraza-crs") }

// requireInspector skips a test written for another engine inspector: the
// S0 tests drive the marker inspector, the S1 tests real Coraza and CRS.
func requireInspector(t *testing.T, name string) {
	t.Helper()
	if got := engineInspector(); got != name {
		t.Skipf("needs the %s inspector; this stack runs %s", name, got)
	}
}

// runOnBudget sends one request on an idle engine; runWith handles a
// per-message-timeout retry.
func runOnBudget(t *testing.T, testName, caseName string, p protocol, o sendOpts) outcome {
	t.Helper()
	if engineInspector() == "coraza-crs" {
		waitIdle(t)
	}
	return run(t, testName, caseName, p, o)
}
