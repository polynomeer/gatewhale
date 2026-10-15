package routing

import (
	"strings"
	"testing"
)

func site(routes ...Route) Site {
	return Site{ID: "s1", Hostname: "app.gatewhale.test", Routes: routes}
}

func TestSelectFollowsDocs05(t *testing.T) {
	tbl, err := NewTable([]Site{site(
		Route{"root", SegmentPrefix, "/"},
		Route{"api", SegmentPrefix, "/api"},
		Route{"orders", SegmentPrefix, "/api/orders"},
		Route{"login", Exact, "/api/login"},
		Route{"apix-exact", Exact, "/apix"},
		Route{"slash", Exact, "/api/"},
	)})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/":             "root",
		"/api":          "api",
		"/api/":         "slash",
		"/api/items":    "api",
		"/apix":         "apix-exact",
		"/apiy":         "root",
		"/api/orders":   "orders",
		"/api/orders/7": "orders",
		"/api/ordersx":  "api",
		"/api/login":    "login",
		"/api/login/x":  "api",
		"/API":          "root",
	} {
		_, r, ok := tbl.Select("APP.gatewhale.test", path)
		if !ok || r.ID != want {
			t.Errorf("Select(%q) = %q, %v; want %q", path, r.ID, ok, want)
		}
	}
	if _, _, ok := tbl.Select("other.test", "/api"); ok {
		t.Error("unknown host selected a route")
	}
	noRoot, _ := NewTable([]Site{site(Route{"api", SegmentPrefix, "/api"})})
	if _, _, ok := noRoot.Select("app.gatewhale.test", "/apix"); ok {
		t.Error("/apix matched segment_prefix /api")
	}
}

func TestNewTableRejects(t *testing.T) {
	good := Route{"r", SegmentPrefix, "/api"}
	cases := map[string][]Site{
		"duplicate route":    {site(good, Route{"r2", SegmentPrefix, "/api"})},
		"duplicate hostname": {site(good), site(good)},
		"uppercase hostname": {{ID: "s", Hostname: "App.test", Routes: []Route{good}}},
		"hostname with port": {{ID: "s", Hostname: "app.test:8080", Routes: []Route{good}}},
		"empty label":        {{ID: "s", Hostname: "app..test", Routes: []Route{good}}},
		"no routes":          {{ID: "s", Hostname: "app.test"}},
		"unknown type":       {site(Route{"r", "regex", "/api"})},
		"relative path":      {site(Route{"r", Exact, "api"})},
		"query in path":      {site(Route{"r", Exact, "/api?x=1"})},
		"percent in path":    {site(Route{"r", Exact, "/a%2Fb"})},
		"double slash":       {site(Route{"r", Exact, "/a//b"})},
		"dot segment":        {site(Route{"r", SegmentPrefix, "/a/../b"})},
		"prefix with slash":  {site(Route{"r", SegmentPrefix, "/api/"})},
		"quote in path":      {site(Route{"r", Exact, "/a'b"})},
		"too long":           {site(Route{"r", Exact, "/" + strings.Repeat("a", 8192)})},
	}
	for name, sites := range cases {
		if _, err := NewTable(sites); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Exact and prefix on the same value are different priorities.
	if _, err := NewTable([]Site{site(Route{"e", Exact, "/api"}, good)}); err != nil {
		t.Fatalf("exact and prefix on one path: %v", err)
	}
}

// reference is a direct reading of docs/05 section 1, kept separate from
// Select to check it.
func reference(routes []Route, path string) (string, bool) {
	for _, r := range routes {
		if r.Type == Exact && r.Value == path {
			return r.ID, true
		}
	}
	best, bestLen := "", -1
	for _, r := range routes {
		if r.Type != SegmentPrefix {
			continue
		}
		p := r.Value
		match := (p == "/" && strings.HasPrefix(path, "/")) || path == p || strings.HasPrefix(path, strings.TrimSuffix(p, "/")+"/")
		if match && len(p) > bestLen {
			best, bestLen = r.ID, len(p)
		}
	}
	return best, bestLen >= 0
}

// firstMatch is how a proxy route table evaluates routes: in order, first
// match wins.
func firstMatch(routes []Route, path string) (string, bool) {
	for _, r := range Ordered(routes) {
		if (r.Type == Exact && r.Value == path) || (r.Type == SegmentPrefix && segmentMatch(r.Value, path)) {
			return r.ID, true
		}
	}
	return "", false
}

// FuzzSelect builds a route table from the fuzzed spec and checks that
// Select, the docs reference, and first match over Ordered agree on the
// fuzzed path.
func FuzzSelect(f *testing.F) {
	f.Add("p/;p/api;e/api/login;p/api/orders", "/api/orders/7")
	f.Add("p/api;e/apix", "/apix")
	f.Add("p/a/b;p/a;e/a/b", "/a/b/c")
	f.Fuzz(func(t *testing.T, spec, path string) {
		var routes []Route
		for i, part := range strings.Split(spec, ";") {
			if len(part) < 2 {
				continue
			}
			typ := SegmentPrefix
			if part[0] == 'e' {
				typ = Exact
			}
			routes = append(routes, Route{ID: string(rune('A'+i%26)) + part, Type: typ, Value: part[1:]})
		}
		tbl, err := NewTable([]Site{site(routes...)})
		if err != nil {
			return
		}
		_, got, ok := tbl.Select("app.gatewhale.test", path)
		want, wantOK := reference(routes, path)
		if ok != wantOK || (ok && got.ID != want) {
			t.Fatalf("Select(%q) = %q %v, reference %q %v", path, got.ID, ok, want, wantOK)
		}
		fm, fmOK := firstMatch(routes, path)
		if fmOK != ok || (ok && fm != got.ID) {
			t.Fatalf("first match over Ordered = %q %v, Select %q %v", fm, fmOK, got.ID, ok)
		}
	})
}
