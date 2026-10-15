//go:build integration

package integration

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var engineMetricsURL = envOr("GW_ENGINE_METRICS_URL", "http://127.0.0.1:19903")

func scrapeMetrics(t *testing.T) string {
	t.Helper()
	resp, err := http.Get(engineMetricsURL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("metrics: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	return string(b)
}

func sample(t *testing.T, body, series string) float64 {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(series) + ` (\S+)$`).FindStringSubmatch(body)
	if m == nil {
		return 0
	}
	v, _ := strconv.ParseFloat(m[1], 64)
	return v
}

// S5-01: the engine counts real requests by site, route, and decision,
// times them, and reports its policy, without ever exposing request data
// such as paths, query values, or test IDs (docs/12 section 2).
func TestS5MetricsCountRequestsWithoutRequestData(t *testing.T) {
	requireInspector(t, "coraza-crs")
	const allowSeries = `gatewhale_requests_total{site_id="00000000-0000-4000-8000-000000000001",route_id="00000000-0000-4000-8000-000000000101",decision="allow"}`
	const blockSeries = `gatewhale_requests_total{site_id="00000000-0000-4000-8000-000000000001",route_id="00000000-0000-4000-8000-000000000101",decision="block"}`
	before := scrapeMetrics(t)
	marker := "metricsmarker7Q2"
	ok := run(t, "S5-01", "allowed", http1, sendOpts{method: http.MethodGet, path: "/search?q=" + marker})
	assertDelivered(t, ok, nil)
	bad := run(t, "S5-01", "blocked", http1, sendOpts{method: http.MethodGet, path: "/search?q=" + url.QueryEscape(sqliValue) + "&m=" + marker})
	assertNotDelivered(t, bad, http.StatusForbidden)
	after := scrapeMetrics(t)

	if d := sample(t, after, allowSeries) - sample(t, before, allowSeries); d < 1 {
		t.Fatalf("allow counter moved by %v", d)
	}
	if d := sample(t, after, blockSeries) - sample(t, before, blockSeries); d < 1 {
		t.Fatalf("block counter moved by %v", d)
	}
	if !strings.Contains(after, `gatewhale_inspection_seconds_count{site_id="00000000-0000-4000-8000-000000000001",mode="block"}`) {
		t.Fatal("no inspection latency histogram for the site")
	}
	if !regexp.MustCompile(`(?m)^gatewhale_policies_active\{node_id="[0-9a-f-]+"\} [1-9]`).MatchString(after) {
		t.Fatal("no active policy reported")
	}
	for _, leak := range []string{marker, ok.access.TestID, bad.access.TestID, "/search", "OR"} {
		if strings.Contains(after, leak) {
			t.Fatalf("metrics expose request data %q", leak)
		}
	}
}
