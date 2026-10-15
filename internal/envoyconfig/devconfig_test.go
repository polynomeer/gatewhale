package envoyconfig

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestDevEnvoyConfigKeepsFailClosedSettings guards settings in the dev Envoy
// config whose removal would silently weaken INV01 without breaking any unit
// test. `make envoy-validate` checks the file against the pinned schema and
// the integration tests check behavior; this test fails fast in make check.
func TestDevEnvoyConfigKeepsFailClosedSettings(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "dev", "envoy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	required := map[string]string{
		// Without it, HTTP/1.1 request trailers are dropped and the request is
		// forwarded instead of rejected (observed in S0-07, T13).
		"enable_trailers":            `(?m)^\s+enable_trailers: true\s*$`,
		"request_body_mode BUFFERED": `(?m)^\s+request_body_mode: BUFFERED\s*$`,
		"request_trailer_mode SEND":  `(?m)^\s+request_trailer_mode: SEND\s*$`,
		"failure_mode_allow false":   `(?m)^\s+failure_mode_allow: false\s*$`,
		"observability_mode false":   `(?m)^\s+observability_mode: false\s*$`,
		"use_remote_address true":    `(?m)^\s+use_remote_address: true\s*$`,
		// Readiness: without panic mode off, Envoy would keep sending streams
		// to an engine that withdrew readiness (S2-08).
		"engine gRPC health check":  `(?m)^\s+grpc_health_check: \{\}\s*$`,
		"healthy_panic_threshold 0": `(?m)^\s+healthy_panic_threshold: \{ value: 0 \}\s*$`,
	}
	for name, pattern := range required {
		if !regexp.MustCompile(pattern).Match(b) {
			t.Errorf("deploy/dev/envoy.yaml is missing %s", name)
		}
	}
	forbidden := map[string]string{
		// Any spelling, including flow-style per-route ExtProcPerRoute overrides.
		"failure_mode_allow true": `failure_mode_allow\s*:\s*true`,
		"BUFFERED_PARTIAL":        `BUFFERED_PARTIAL`,
		"clear_route_cache":       `clear_route_cache`,
		"prefix_rewrite":          `prefix_rewrite|regex_rewrite|host_rewrite`,
	}
	for name, pattern := range forbidden {
		if regexp.MustCompile(pattern).Match(b) {
			t.Errorf("deploy/dev/envoy.yaml contains forbidden %s", name)
		}
	}

	// Per-route ExtProcPerRoute overrides may only carry the route identity
	// (ADR011): processing_mode and grpc_service appear once, in the filter.
	for _, key := range []string{"processing_mode", "grpc_service"} {
		if n := len(regexp.MustCompile(key+`\s*:`).FindAll(b, -1)); n != 1 {
			t.Errorf("deploy/dev/envoy.yaml has %d %s entries, want only the filter-level one", n, key)
		}
	}
}

// At debug or trace level Envoy's codec and connection manager logs print
// full request headers, including :path with the query, authorization, and
// cookie, so the proxy must run at info or above (INV08, docs/09 section 6).
// T27 scans the proxy logs at this level.
func TestDevEnvoyLogLevelKeepsRequestDataOut(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "dev", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`"--log-level",\s*"([a-z]+)"`).FindAllSubmatch(b, -1)
	if len(m) != 1 {
		t.Fatalf("deploy/dev/compose.yaml sets the Envoy --log-level %d times, want exactly once", len(m))
	}
	switch level := string(m[0][1]); level {
	case "info", "warning", "error", "critical", "off":
	default:
		t.Fatalf("Envoy log level %q would log request headers", level)
	}
	if regexp.MustCompile(`--component-log-level|-l\s|--log-level\s+(trace|debug)`).Match(b) {
		t.Fatal("deploy/dev/compose.yaml raises an Envoy log level in another way")
	}
}
