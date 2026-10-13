//go:build integration

package integration

import (
	"net/http"
	"testing"
)

const (
	devSiteID  = "00000000-0000-4000-8000-000000000001"
	devRouteID = "00000000-0000-4000-8000-000000000101"
)

// S0-08 (OQ03): the engine learns the site, route, and proxy generation from
// the proxy's route configuration, never from client headers, and refuses
// streams without a trusted identity or from another generation (INV03).
func TestTrustedRouteIdentity(t *testing.T) {
	spoof := "11111111-1111-4111-8111-111111111111"
	for _, p := range protocols {
		t.Run(string(p)+" client headers cannot set identity", func(t *testing.T) {
			o := runOnBudget(t, "OQ03", "spoofed identity headers "+string(p), p, sendOpts{
				method: http.MethodGet, path: "/oq03",
				headers: map[string]string{
					"X-Gatewhale-Site-Id":          spoof,
					"X-Gatewhale-Route-Id":         spoof,
					"X-Gatewhale-Proxy-Generation": "2",
				},
			})
			assertDelivered(t, o, nil)
			if o.engine.SiteID != devSiteID || o.engine.RouteID != devRouteID || o.engine.Generation != 1 {
				t.Fatalf("engine identity = %s %s %d, want the route-configured identity", o.engine.SiteID, o.engine.RouteID, o.engine.Generation)
			}
		})
	}

	fixtures := map[string]string{
		"route from another proxy generation": "/__s0/generation-mismatch",
		"route without identity":              "/__s0/no-identity",
	}
	for name, path := range fixtures {
		t.Run(name, func(t *testing.T) {
			o := run(t, "OQ03", name, http1, sendOpts{method: http.MethodPost, path: path, body: []byte(`{"a":1}`)})
			assertNotDelivered(t, o, http.StatusServiceUnavailable)
			if o.engine == nil || o.engine.Decision != "error" || o.engine.ReasonCode != "policy_unavailable" {
				t.Fatalf("engine verdict = %+v, want error policy_unavailable", o.engine)
			}
		})
	}
}
