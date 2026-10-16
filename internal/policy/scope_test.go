package policy

import (
	"strings"
	"testing"
)

// ADR022: only PL1 is inside the v0.1 support scope; level 2 stays a valid
// document for development experiments but every operational path refuses it.
func TestCheckSupportedAllowsOnlyPL1(t *testing.T) {
	p, err := Validate(validDoc(nil), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckSupported(); err != nil {
		t.Fatalf("PL1 refused: %v", err)
	}
	pl2, err := Validate(validDoc(func(d map[string]any) {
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
}
