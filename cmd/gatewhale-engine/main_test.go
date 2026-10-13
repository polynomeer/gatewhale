package main

import "testing"

func TestSelectInspector(t *testing.T) {
	cases := []struct {
		profile, name string
		ok            bool
	}{
		{"development", "s0-marker", true},
		{"production", "s0-marker", false},
		{"development", "", false},
		{"production", "", false},
		{"", "s0-marker", false},
		{"development", "allow-all", false},
	}
	for _, c := range cases {
		_, err := selectInspector(c.profile, c.name)
		if (err == nil) != c.ok {
			t.Errorf("selectInspector(%q, %q) err=%v, want ok=%v", c.profile, c.name, err, c.ok)
		}
	}
}
