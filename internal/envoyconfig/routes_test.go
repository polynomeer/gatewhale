package envoyconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/polynomeer/gatewhale/internal/routing"
)

type envoyRoute struct {
	Name  string         `yaml:"name"`
	Match map[string]any `yaml:"match"`
}

type devConfig struct {
	StaticResources struct {
		Listeners []struct {
			FilterChains []struct {
				Filters []struct {
					TypedConfig struct {
						RouteConfig struct {
							VirtualHosts []struct {
								Name   string       `yaml:"name"`
								Routes []envoyRoute `yaml:"routes"`
							} `yaml:"virtual_hosts"`
						} `yaml:"route_config"`
					} `yaml:"typed_config"`
				} `yaml:"filters"`
			} `yaml:"filter_chains"`
		} `yaml:"listeners"`
	} `yaml:"static_resources"`
}

// The dev site's Envoy routes must be a valid route table listed in the
// first-match order routing.Ordered defines (docs/05 section 1, S3-03), so
// the proxy selects the same route as the control plane's definition. Every
// route must use exactly one supported matcher: path (exact),
// path_separated_prefix (segment_prefix), or prefix "/" (the root
// segment_prefix). Plain prefixes, case-insensitive matching, and header or
// query matchers would select differently and are refused.
func TestDevSiteRoutesFollowSelectionOrder(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "dev", "envoy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg devConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	var site []envoyRoute
	found := 0
	for _, l := range cfg.StaticResources.Listeners {
		for _, fc := range l.FilterChains {
			for _, f := range fc.Filters {
				for _, vh := range f.TypedConfig.RouteConfig.VirtualHosts {
					if vh.Name == "site_dev_app" {
						site = vh.Routes
						found++
					}
				}
			}
		}
	}
	if found != 1 || len(site) < 2 {
		t.Fatalf("found %d site_dev_app virtual hosts with %d routes", found, len(site))
	}
	var routes []routing.Route
	for _, er := range site {
		if len(er.Match) != 1 {
			t.Fatalf("route %s: match has %d keys; only one path matcher is allowed: %v", er.Name, len(er.Match), er.Match)
		}
		r := routing.Route{ID: er.Name}
		for k, v := range er.Match {
			value, ok := v.(string)
			if !ok {
				t.Fatalf("route %s: %s is not a string", er.Name, k)
			}
			r.Value = value
			switch {
			case k == "path":
				r.Type = routing.Exact
			case k == "path_separated_prefix", k == "prefix" && value == "/":
				r.Type = routing.SegmentPrefix
			default:
				t.Fatalf("route %s: matcher %s %q is not exact or segment_prefix", er.Name, k, value)
			}
		}
		routes = append(routes, r)
	}
	if _, err := routing.NewTable([]routing.Site{{ID: "dev", Hostname: "app.gatewhale.test", Routes: routes}}); err != nil {
		t.Fatal(err)
	}
	if got := routing.Ordered(routes); !reflect.DeepEqual(got, routes) {
		t.Fatalf("envoy.yaml lists routes in an order other than routing.Ordered:\n file    %v\n ordered %v", routes, got)
	}
}
