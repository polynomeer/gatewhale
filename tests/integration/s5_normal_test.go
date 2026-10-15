//go:build integration

package integration

import (
	"net/http"
	"testing"

	"github.com/polynomeer/gatewhale/internal/normalset"
)

// S5-04b: every request of the approved normal regression set is
// delivered unchanged through the real proxy and engine under the dev root
// policy (CRS paranoia level 1, block mode), over HTTP/1.1 and h2c.
func TestS5NormalRegressionSetIsDelivered(t *testing.T) {
	requireInspector(t, "coraza-crs")
	reqs, err := normalset.All()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reqs {
		for _, p := range []protocol{http1, h2c} {
			headers := map[string]string{}
			for k, v := range r.Headers {
				headers[k] = v
			}
			if r.ContentType != "" {
				headers["Content-Type"] = r.ContentType
			}
			o := runOnBudget(t, "S5-04b", r.Name+" "+string(p), p, sendOpts{method: r.Method, path: r.Path, body: []byte(r.Body), headers: headers})
			if o.status != http.StatusOK || o.rec == nil {
				t.Errorf("%s over %s: status %d, delivered %v", r.Name, p, o.status, o.rec != nil)
				continue
			}
			assertDelivered(t, o, []byte(r.Body))
		}
	}
}
