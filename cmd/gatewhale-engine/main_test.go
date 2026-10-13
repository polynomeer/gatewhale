package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelectInspector(t *testing.T) {
	cases := []struct {
		profile, name string
		crash         bool
		ok            bool
	}{
		{"development", "s0-marker", false, true},
		{"development", "s0-marker", true, true},
		{"production", "s0-marker", true, false},
		{"production", "s0-marker", false, false},
		{"development", "", false, false},
		{"production", "", false, false},
		{"", "s0-marker", false, false},
		{"development", "allow-all", false, false},
		{"development", "coraza-crs", false, true},
		{"production", "coraza-crs", false, true},
		{"development", "coraza-crs", true, false},
	}
	for _, c := range cases {
		_, err := selectInspector(c.profile, c.name, c.crash)
		if (err == nil) != c.ok {
			t.Errorf("selectInspector(%q, %q) err=%v, want ok=%v", c.profile, c.name, err, c.ok)
		}
	}
}

func TestLoadPolicies(t *testing.T) {
	factory, err := selectInspector("development", "coraza-crs", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicies("", factory); err == nil {
		t.Error("empty -policy-dir accepted")
	}
	if _, err := loadPolicies(t.TempDir(), factory); err == nil {
		t.Error("directory without policies accepted")
	}
	if _, err := loadPolicies(filepath.Join("..", "..", "deploy", "dev", "policies"), factory); err != nil {
		t.Errorf("dev policies do not load with real CRS: %v", err)
	}
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "a.json"), []byte(`{"mode":"block"}`), 0o600)
	if _, err := loadPolicies(bad, factory); err == nil {
		t.Error("invalid policy accepted")
	}
}

func TestDebugListenRefusedInProduction(t *testing.T) {
	err := run([]string{"-profile", "production", "-inspector", "coraza-crs", "-proxy-generation", "1",
		"-node-id", "00000000-0000-4000-8000-0000000000d1", "-policy-dir", filepath.Join("..", "..", "deploy", "dev", "policies"),
		"-debug-listen", "127.0.0.1:0", "-listen", "127.0.0.1:0"})
	if err == nil || !strings.Contains(err.Error(), "debug-listen") {
		t.Fatalf("err = %v, want debug-listen refusal", err)
	}
}
