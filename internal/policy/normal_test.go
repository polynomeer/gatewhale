package policy

import (
	"context"
	"strings"
	"testing"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// markerEngine flags any request whose path or body contains "attack".
type markerEngine struct{}

func (markerEngine) NewRequest() inspection.Inspector { return &markerInspector{} }

type markerInspector struct{}

func (*markerInspector) InspectHeaders(_ context.Context, r *inspection.Request) (inspection.PhaseResult, error) {
	if p, _ := r.Get(":path"); strings.Contains(string(p), "attack") {
		return inspection.PhaseResult{Outcome: inspection.OutcomeSignature, Matches: []inspection.RuleMatch{{RuleID: 942100, Category: "sqli", TargetName: "ARGS:q"}}}, nil
	}
	return inspection.PhaseResult{Outcome: inspection.OutcomePass}, nil
}

func (*markerInspector) InspectBody(_ context.Context, _ *inspection.Request, body []byte) (inspection.PhaseResult, error) {
	if strings.Contains(string(body), "attack") {
		return inspection.PhaseResult{Outcome: inspection.OutcomeSignature, Matches: []inspection.RuleMatch{{RuleID: 942100, Category: "sqli", TargetName: "ARGS:q"}}}, nil
	}
	return inspection.PhaseResult{Outcome: inspection.OutcomePass}, nil
}

func (*markerInspector) Close() error { return nil }

func withNormal(mode string, rs ...map[string]any) []byte {
	return validDoc(func(d map[string]any) {
		d["mode"] = mode
		list := make([]any, len(rs))
		for i, r := range rs {
			list[i] = r
		}
		d["normal_requests"] = list
	})
}

func TestNormalRequestSemantics(t *testing.T) {
	ok := map[string]any{"name": "search", "method": "GET", "path": "/search?q=whale"}
	if _, err := Validate(withNormal("block", ok), now); err != nil {
		t.Fatalf("valid normal request refused: %v", err)
	}
	bad := map[string]map[string]any{
		"method not allowed":   {"name": "a", "method": "PUT", "path": "/"},
		"fragment":             {"name": "a", "method": "GET", "path": "/x#y"},
		"body without type":    {"name": "a", "method": "POST", "path": "/", "body": "{}"},
		"type not allowed":     {"name": "a", "method": "POST", "path": "/", "content_type": "text/plain", "body": "x"},
		"not a path":           {"name": "a", "method": "GET", "path": "search"},
		"space in path":        {"name": "a", "method": "GET", "path": "/a b"},
		"unknown field":        {"name": "a", "method": "GET", "path": "/", "headers": map[string]any{"x": "y"}},
		"control char in name": {"name": "a\nb", "method": "GET", "path": "/"},
	}
	for name, r := range bad {
		if _, err := Validate(withNormal("block", r), now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Validate(withNormal("block", ok, ok), now); err == nil {
		t.Error("repeated name accepted")
	}
}

func TestJudgeNormal(t *testing.T) {
	factory := func(EngineConfig) (inspection.Engine, error) { return markerEngine{}, nil }
	clean := map[string]any{"name": "create", "method": "POST", "path": "/api", "content_type": "application/json", "body": `{"q":"whale"}`}
	flagged := map[string]any{"name": "flagged", "method": "POST", "path": "/api", "content_type": "application/json", "body": `{"q":"attack"}`}
	malformed := map[string]any{"name": "malformed", "method": "POST", "path": "/api", "content_type": "application/json", "body": `{"q":`}
	judge := func(doc []byte) error {
		snap, err := Build([][]byte{doc}, factory)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Policies()[0].JudgeNormal(context.Background(), 1)
	}
	if err := judge(withNormal("block", clean)); err != nil {
		t.Fatalf("clean request: %v", err)
	}
	if err := judge(withNormal("block", clean, flagged)); err == nil || !strings.Contains(err.Error(), `"flagged"`) {
		t.Fatalf("blocked request: %v", err)
	}
	// Detect-only observes signatures, so they pass; rejections never do.
	if err := judge(withNormal("detect_only", flagged)); err != nil {
		t.Fatalf("detect-only signature: %v", err)
	}
	if err := judge(withNormal("detect_only", malformed)); err == nil {
		t.Fatal("a rejected request passed in detect-only mode")
	}
}
