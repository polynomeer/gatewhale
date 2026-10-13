package main

import "testing"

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
