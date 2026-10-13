package envoyconfig

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	"google.golang.org/protobuf/encoding/protojson"
)

// TestExtProcFragmentMatchesPinnedAPI loads the documented ext_proc filter
// fragment into the pinned ExternalProcessor type. protojson rejects unknown
// fields, so a renamed or removed field in the pinned API fails here, and the
// assertions pin the fail-closed settings that INV01 depends on.
func TestExtProcFragmentMatchesPinnedAPI(t *testing.T) {
	typed := loadTypedConfig(t, filepath.Join("..", "..", "examples", "envoy-ext-proc.fragment.yaml"))
	delete(typed, "@type")

	raw, err := json.Marshal(typed)
	if err != nil {
		t.Fatalf("marshal fragment: %v", err)
	}
	var cfg extprocv3.ExternalProcessor
	if err := protojson.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("fragment does not match pinned ExternalProcessor API: %v", err)
	}

	if cfg.GetFailureModeAllow() {
		t.Error("failure_mode_allow must be false (fail closed)")
	}
	if cfg.GetObservabilityMode() {
		t.Error("observability_mode must be false: detect-only still waits for the verdict")
	}
	if cfg.GetAllowModeOverride() {
		t.Error("allow_mode_override must be false")
	}
	if cfg.GetDisableImmediateResponse() {
		t.Error("disable_immediate_response must be false so block responses take effect")
	}

	pm := cfg.GetProcessingMode()
	if got := pm.GetRequestHeaderMode(); got != extprocv3.ProcessingMode_SEND {
		t.Errorf("request_header_mode = %v, want SEND", got)
	}
	if got := pm.GetRequestBodyMode(); got != extprocv3.ProcessingMode_BUFFERED {
		t.Errorf("request_body_mode = %v, want BUFFERED (never BUFFERED_PARTIAL or streamed)", got)
	}
	if got := pm.GetRequestTrailerMode(); got != extprocv3.ProcessingMode_SEND {
		t.Errorf("request_trailer_mode = %v, want SEND so trailers can be rejected", got)
	}
	if got := pm.GetResponseHeaderMode(); got != extprocv3.ProcessingMode_SKIP {
		t.Errorf("response_header_mode = %v, want SKIP", got)
	}
	if got := pm.GetResponseBodyMode(); got != extprocv3.ProcessingMode_NONE {
		t.Errorf("response_body_mode = %v, want NONE", got)
	}
	if cfg.GetMessageTimeout().AsDuration() <= 0 {
		t.Error("message_timeout must be set")
	}
}

// loadTypedConfig parses the typed_config block of the fragment. The fragment
// only uses nested maps of scalars, so a small indentation parser is enough
// and avoids adding a YAML dependency for one test.
func loadTypedConfig(t *testing.T, path string) map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open fragment: %v", err)
	}
	defer f.Close()

	root := map[string]any{}
	type frame struct {
		indent int
		node   map[string]any
	}
	stack := []frame{{indent: -1, node: root}}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			t.Fatalf("unsupported fragment line: %q", line)
		}
		key = strings.Trim(strings.TrimSpace(key), `"`)
		value = strings.TrimSpace(value)

		for len(stack) > 1 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1].node
		if value == "" {
			child := map[string]any{}
			parent[key] = child
			stack = append(stack, frame{indent: indent, node: child})
			continue
		}
		switch value {
		case "true":
			parent[key] = true
		case "false":
			parent[key] = false
		default:
			parent[key] = strings.Trim(value, `"`)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read fragment: %v", err)
	}

	typed, ok := root["typed_config"].(map[string]any)
	if !ok {
		t.Fatal("fragment has no typed_config block")
	}
	return typed
}
