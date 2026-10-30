package telemetry

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

const (
	mSite  = "00000000-0000-4000-8000-000000000001"
	mRoute = "00000000-0000-4000-8000-000000000101"
)

func scrape(m *Metrics) string {
	var b strings.Builder
	m.WriteTo(&b)
	return b.String()
}

func TestMetricsExposition(t *testing.T) {
	m := NewMetrics("00000000-0000-4000-8000-0000000000d1")
	allow := inspection.Verdict{Decision: inspection.DecisionAllow, Inspection: inspection.CoverageComplete, Reason: inspection.ReasonPassed, Mode: inspection.ModeBlock}
	m.ObserveRequest(mSite, mRoute, allow, 3*time.Millisecond)
	m.ObserveRequest(mSite, mRoute, allow, 300*time.Millisecond)
	m.ObserveRequest(mSite, mRoute, inspection.Verdict{Decision: inspection.DecisionError, Inspection: inspection.CoverageIncomplete,
		Reason: inspection.ReasonEngineError, Mode: inspection.ModeBlock}, time.Millisecond)
	m.ObserveRequest("", "", inspection.Verdict{Decision: inspection.DecisionError, Inspection: inspection.CoverageNotStarted,
		Reason: inspection.ReasonUnknownSite}, time.Millisecond)
	m.BeginSwitch()("success")
	m.SetSources(Sources{ActiveJobs: func() int { return 2 }, QueueDepth: func() int { return 1 }, QueueCapacity: func() int { return 64 },
		EventsDropped: func() map[string]uint64 { return map[string]uint64{"queue_full": 3} },
		Policies:      func() []PolicyInfo { return []PolicyInfo{{PolicyID: "p", VersionID: "v"}} }})
	out := scrape(m)
	for _, want := range []string{
		`gatewhale_requests_total{site_id="` + mSite + `",route_id="` + mRoute + `",decision="allow"} 2`,
		`gatewhale_requests_total{site_id="unknown",route_id="unknown",decision="error"} 1`,
		`gatewhale_inspection_seconds_bucket{site_id="` + mSite + `",mode="block",le="0.005"} 2`,
		`gatewhale_inspection_seconds_bucket{site_id="` + mSite + `",mode="block",le="0.2"} 2`,
		`gatewhale_inspection_seconds_bucket{site_id="` + mSite + `",mode="block",le="0.5"} 3`,
		`gatewhale_inspection_seconds_bucket{site_id="` + mSite + `",mode="block",le="+Inf"} 3`,
		`gatewhale_inspection_seconds_count{site_id="` + mSite + `",mode="block"} 3`,
		`gatewhale_inspection_incomplete_total{reason_code="engine_error"} 1`,
		`gatewhale_inspection_incomplete_total{reason_code="unknown_site"} 1`,
		`gatewhale_engine_errors_total{reason_code="engine_error"} 1`,
		`gatewhale_policy_switch_seconds_bucket{result="success",le="0.01"} 1`,
		`gatewhale_policy_switch_seconds_count{result="failure"} 0`,
		`gatewhale_engine_errors_total{reason_code="timeout"} 0`,
		`gatewhale_event_dropped_total{reason_code="build_error"} 0`,
		`gatewhale_policy_switch_started_timestamp_seconds{node_id="00000000-0000-4000-8000-0000000000d1"} 0`,
		`gatewhale_active_jobs{node_id="00000000-0000-4000-8000-0000000000d1"} 2`,
		`gatewhale_queue_depth{node_id="00000000-0000-4000-8000-0000000000d1"} 1`,
		`gatewhale_queue_capacity{node_id="00000000-0000-4000-8000-0000000000d1"} 64`,
		`gatewhale_event_dropped_total{reason_code="queue_full"} 3`,
		`gatewhale_policies_active{node_id="00000000-0000-4000-8000-0000000000d1"} 1`,
		`gatewhale_policy_info{node_id="00000000-0000-4000-8000-0000000000d1",policy_id="p",version_id="v"} 1`,
		"# TYPE gatewhale_inspection_seconds histogram",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
	// unknown_site is not an engine error.
	if strings.Contains(out, `gatewhale_engine_errors_total{reason_code="unknown_site"}`) {
		t.Error("an input problem was counted as an engine error")
	}
}

func TestLabelEscaping(t *testing.T) {
	e := &Exposition{}
	e.Sample("x", Labels{"a", "q\"b\\c\nd"}, 1)
	if got := e.String(); got != `x{a="q\"b\\c\nd"} 1`+"\n" {
		t.Fatalf("escaped %q", got)
	}
}

// An activation that has not finished is visible by its start time, and
// series alerts read with increase() exist before their first event.
func TestSwitchInProgressAndZeroSeries(t *testing.T) {
	m := NewMetrics("n")
	out := scrape(m)
	for _, want := range []string{`gatewhale_policy_switch_seconds_count{result="failure"} 0`, `gatewhale_engine_errors_total{reason_code="engine_error"} 0`} {
		if !strings.Contains(out, want+"\n") {
			t.Fatalf("missing %s before any event", want)
		}
	}
	before := float64(time.Now().Add(-time.Second).Unix())
	done := m.BeginSwitch()
	if v := sample(scrape(m), `gatewhale_policy_switch_started_timestamp_seconds{node_id="n"}`); v < before {
		t.Fatalf("in-progress start %v", v)
	}
	done("failure")
	done("success") // a second call does nothing
	out = scrape(m)
	if sample(out, `gatewhale_policy_switch_started_timestamp_seconds{node_id="n"}`) != 0 ||
		sample(out, `gatewhale_policy_switch_seconds_count{result="failure"}`) != 1 || sample(out, `gatewhale_policy_switch_seconds_count{result="success"}`) != 0 {
		t.Fatalf("after finishing:\n%s", out)
	}
}

func sample(out, series string) float64 {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, series+" "); ok {
			f, _ := strconv.ParseFloat(v, 64)
			return f
		}
	}
	return -1
}

// Traffic counts requests per route into latency buckets that add up to
// the request count, with errors from the same classes as the metrics.
func TestTrafficCounters(t *testing.T) {
	tr := NewTraffic()
	ok := inspection.Verdict{Decision: inspection.DecisionAllow, Inspection: inspection.CoverageComplete, Reason: inspection.ReasonPassed, Mode: inspection.ModeBlock}
	bad := inspection.Verdict{Decision: inspection.DecisionError, Inspection: inspection.CoverageIncomplete, Reason: inspection.ReasonTimeout, HTTPStatus: 504}
	blocked := inspection.Verdict{Decision: inspection.DecisionBlock, Inspection: inspection.CoverageComplete, Reason: inspection.ReasonSignatureMatch,
		Mode: inspection.ModeBlock, WouldBlock: true, HTTPStatus: 403}
	detected := inspection.Verdict{Decision: inspection.DecisionAllow, Inspection: inspection.CoverageComplete, Reason: inspection.ReasonSignatureMatch,
		Mode: inspection.ModeDetectOnly, WouldBlock: true}
	// Detect-only still refuses input over its limits (INV07): a block
	// without would_block.
	limit := inspection.Verdict{Decision: inspection.DecisionBlock, Inspection: inspection.CoverageIncomplete, Reason: inspection.ReasonBodyTooLarge,
		Mode: inspection.ModeDetectOnly, HTTPStatus: 413}
	cancelled := inspection.Verdict{Decision: inspection.DecisionCancelled, Inspection: inspection.CoverageIncomplete, Reason: inspection.ReasonClientCancelled}
	for _, v := range []inspection.Verdict{ok, bad, blocked, detected, limit, cancelled} {
		if err := v.Validate(); err != nil {
			t.Fatalf("test verdict %+v: %v", v, err)
		}
	}
	const ver = "00000000-0000-4000-8000-0000000000a3"
	tr.Observe(mRoute, ver, ok, 3*time.Millisecond)
	tr.Observe(mRoute, ver, ok, 20*time.Second)
	tr.Observe(mRoute, ver, bad, 300*time.Millisecond)
	tr.Observe(mRoute, ver, blocked, time.Millisecond)
	tr.Observe(mRoute, ver, detected, time.Millisecond)
	tr.Observe(mRoute, ver, limit, time.Millisecond)
	tr.Observe(mRoute, ver, cancelled, time.Millisecond)
	tr.Observe(mRoute, "", ok, time.Millisecond) // a local development policy
	tr.Observe(mRoute, "00000000-0000-4000-8000-0000000000b3", ok, time.Millisecond)
	active := map[[2]string]bool{{mRoute, ver}: true}
	boot, routes := tr.Snapshot(active)
	if len(boot) != 36 || len(routes) != 1 {
		t.Fatalf("boot %q routes %v", boot, routes)
	}
	r := routes[0]
	var sum int64
	for _, b := range r.LatencyBuckets {
		sum += b
	}
	if r.Requests != 7 || r.EngineErrors != 1 || sum != 7 || r.LatencyBuckets[2] != 1 || r.LatencyBuckets[len(r.LatencyBuckets)-1] != 1 {
		t.Fatalf("counters %+v", r)
	}
	// Outcomes do not overlap: a blocked request with would_block set is
	// counted once, as blocked.
	if r.Blocked != 2 || r.WouldBlock != 1 || r.Refused != 1 || r.Incomplete != 3 {
		t.Fatalf("counters %+v", r)
	}
	if _, again := tr.Snapshot(active); len(again) != 1 {
		t.Fatal("a version the engine no longer runs was kept")
	}
	if b2, _ := NewTraffic().Snapshot(nil); b2 == boot {
		t.Fatal("two engines share a boot ID")
	}
}
