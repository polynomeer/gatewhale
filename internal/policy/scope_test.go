package policy

import (
	"strings"
	"testing"
)

// ADR022: only PL1 is inside the v0.1 support scope; level 2 stays a valid
// document for development experiments but every operational path refuses it.
func TestCheckSupportedAllowsOnlyPL1(t *testing.T) {
	inScope := func(d map[string]any) {
		d["limits"].(map[string]any)["body_bytes"] = 2048
		d["limits"].(map[string]any)["field_value_bytes"] = 1024
	}
	p, err := Validate(validDoc(inScope), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckSupported(); err != nil {
		t.Fatalf("PL1 refused: %v", err)
	}
	pl2, err := Validate(validDoc(func(d map[string]any) {
		inScope(d)
		d["crs"] = map[string]any{"paranoia_level": 2, "inbound_threshold": 5}
	}), now)
	if err != nil {
		t.Fatalf("PL2 is no longer a valid document: %v", err)
	}
	if err := pl2.CheckSupported(); err == nil || !strings.Contains(err.Error(), "support scope") {
		t.Fatalf("PL2 err = %v, want a support scope refusal", err)
	}
	if err := CheckSupportedConfig(EngineConfig{ParanoiaLevel: 2, InboundThreshold: 5}); err == nil {
		t.Fatal("engine config at PL2 accepted")
	}
	// The body limit: 2 KiB is the largest supported value (S6-03).
	for body, ok := range map[int]bool{2048: true, 2049: false, 256 << 10: false} {
		p, err := Validate(validDoc(func(d map[string]any) {
			d["limits"].(map[string]any)["body_bytes"] = body
			d["limits"].(map[string]any)["field_value_bytes"] = 1024
		}), now)
		if err != nil {
			t.Fatalf("body_bytes %d is no longer a valid document: %v", body, err)
		}
		if err := p.CheckSupported(); (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "limits.body_bytes")) {
			t.Errorf("body_bytes %d: err %v, want supported=%v", body, err, ok)
		}
	}
}
