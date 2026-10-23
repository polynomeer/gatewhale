package telemetry

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// Metrics are the engine's operational metrics (docs/12 section 2),
// written in the Prometheus text exposition format 0.0.4. Labels come only
// from bounded sets: site and route IDs from trusted proxy configuration,
// decisions, modes, reason codes, the node ID, and policy and version IDs.
// No request ID, URL, address, or rule message ever becomes a label.
type Metrics struct {
	nodeID string

	mu           sync.Mutex
	requests     map[[3]string]uint64 // site_id, route_id, decision
	incomplete   map[string]uint64    // reason_code
	engineErrors map[string]uint64    // reason_code
	inspection   map[[2]string]*histogram
	switches     map[string]*histogram // result
	// switching holds the start times of activations in progress.
	switching map[uint64]time.Time
	nextID    uint64

	sources Sources
}

// Switch results. A retry is an attempt that will run again (the control
// plane was unreachable, a drain wait was cancelled); a failure leaves the
// previous policy active for good.
const (
	SwitchSuccess = "success"
	SwitchFailure = "failure"
	SwitchRetry   = "retry"
)

// dropReasons are the event loss reasons, exported at zero before the
// first loss so the first one counts as an increase.
var dropReasons = []string{DropQueueFullPass, DropQueueFullPriority, DropEvictedPass, DropEncode, DropBuild, DropWrite, DropOutputStalled}

// Sources are read at scrape time for gauges and counters other parts of
// the engine own.
type Sources struct {
	ActiveJobs    func() int
	QueueDepth    func() int
	QueueCapacity func() int
	EventsDropped func() map[string]uint64
	Policies      func() []PolicyInfo
	// Memory is the engine's memory admission gate (NF03); nil when the
	// engine runs without a known memory limit.
	Memory MemorySource
}

// MemorySource reports the engine's memory admission state.
type MemorySource interface {
	Used() uint64
	Limit() uint64
	Threshold() uint64
	Refused() int64
}

// PolicyInfo names one active policy.
type PolicyInfo struct {
	PolicyID, VersionID string
}

// Inspection latency buckets in seconds, around the 200 ms message budget.
var inspectionBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10}

// Policy activation buckets in seconds; docs/12 alerts above 60 s.
var switchBuckets = []float64{0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30, 60, 120, 300}

// engineErrorReasons are the internal failures counted as engine errors;
// overload and client or input problems are counted elsewhere.
var engineErrorReasons = map[inspection.ReasonCode]bool{
	inspection.ReasonEngineError: true, inspection.ReasonTimeout: true,
	inspection.ReasonPolicyUnavailable: true, inspection.ReasonProtocolError: true,
}

// NewMetrics returns empty metrics for a node.
func NewMetrics(nodeID string) *Metrics {
	m := &Metrics{nodeID: nodeID, requests: map[[3]string]uint64{}, incomplete: map[string]uint64{},
		engineErrors: map[string]uint64{}, inspection: map[[2]string]*histogram{}, switches: map[string]*histogram{},
		switching: map[uint64]time.Time{}}
	// Counters alerts read with increase() start at zero, so their first
	// event after a restart is an increase (Prometheus does not count a
	// series that appears at 1).
	for r := range engineErrorReasons {
		m.engineErrors[string(r)] = 0
	}
	for _, r := range []string{SwitchSuccess, SwitchFailure, SwitchRetry} {
		m.switches[r] = newHistogram(switchBuckets)
	}
	return m
}

// SetSources sets the scrape-time sources.
func (m *Metrics) SetSources(s Sources) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sources = s
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// ObserveRequest records one finalized request.
func (m *Metrics) ObserveRequest(siteID, routeID string, v inspection.Verdict, took time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	site := orUnknown(siteID)
	m.requests[[3]string{site, orUnknown(routeID), string(v.Decision)}]++
	if v.Inspection != inspection.CoverageComplete {
		m.incomplete[string(v.Reason)]++
	}
	if engineErrorReasons[v.Reason] {
		m.engineErrors[string(v.Reason)]++
	}
	key := [2]string{site, orUnknown(string(v.Mode))}
	h := m.inspection[key]
	if h == nil {
		h = newHistogram(inspectionBuckets)
		m.inspection[key] = h
	}
	h.observe(took.Seconds())
}

// BeginSwitch marks a policy activation as started; the returned function
// records its result and duration and must be called exactly once. While it
// runs, gatewhale_policy_switch_started_timestamp_seconds shows its start,
// so an activation that never finishes is visible (docs/12 section 3).
func (m *Metrics) BeginSwitch() func(result string) {
	m.mu.Lock()
	m.nextID++
	id, start := m.nextID, time.Now()
	m.switching[id] = start
	m.mu.Unlock()
	var once sync.Once
	return func(result string) {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.switching, id)
			h := m.switches[result]
			if h == nil {
				return // results are a fixed set; anything else is a bug, not a new series
			}
			h.observe(time.Since(start).Seconds())
		})
	}
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		m.WriteTo(w)
	})
}

// WriteTo writes every metric in the text exposition format.
func (m *Metrics) WriteTo(w io.Writer) (int64, error) {
	m.mu.Lock()
	src := m.sources
	e := &Exposition{}
	e.Header("gatewhale_requests_total", "counter", "Finalized requests by decision.")
	for _, k := range sortedKeys3(m.requests) {
		e.Sample("gatewhale_requests_total", Labels{"site_id", k[0], "route_id", k[1], "decision", k[2]}, float64(m.requests[k]))
	}
	e.Header("gatewhale_inspection_seconds", "histogram", "Inspection latency from stream start to verdict.")
	for _, k := range sortedKeys2(m.inspection) {
		m.inspection[k].write(e, "gatewhale_inspection_seconds", Labels{"site_id", k[0], "mode", k[1]})
	}
	e.Header("gatewhale_inspection_incomplete_total", "counter", "Requests whose inspection did not complete, by reason.")
	for _, k := range sortedKeys(m.incomplete) {
		e.Sample("gatewhale_inspection_incomplete_total", Labels{"reason_code", k}, float64(m.incomplete[k]))
	}
	e.Header("gatewhale_engine_errors_total", "counter", "Internal inspection failures, by reason.")
	for _, k := range sortedKeys(m.engineErrors) {
		e.Sample("gatewhale_engine_errors_total", Labels{"reason_code", k}, float64(m.engineErrors[k]))
	}
	e.Header("gatewhale_policy_switch_seconds", "histogram", "Time to activate a policy snapshot, by result.")
	for _, k := range sortedKeys(m.switches) {
		m.switches[k].write(e, "gatewhale_policy_switch_seconds", Labels{"result", k})
	}
	var oldest float64
	for _, t := range m.switching {
		if ts := float64(t.UnixNano()) / 1e9; oldest == 0 || ts < oldest {
			oldest = ts
		}
	}
	e.Header("gatewhale_policy_switch_started_timestamp_seconds", "gauge", "Start time of the oldest policy activation in progress; 0 when none runs.")
	e.Sample("gatewhale_policy_switch_started_timestamp_seconds", Labels{"node_id", m.nodeID}, oldest)
	m.mu.Unlock()

	node := Labels{"node_id", m.nodeID}
	if src.ActiveJobs != nil {
		e.Header("gatewhale_active_jobs", "gauge", "Inspections holding an execution slot.")
		e.Sample("gatewhale_active_jobs", node, float64(src.ActiveJobs()))
	}
	if src.QueueDepth != nil {
		e.Header("gatewhale_queue_depth", "gauge", "Inspections waiting for an execution slot.")
		e.Sample("gatewhale_queue_depth", node, float64(src.QueueDepth()))
	}
	if src.QueueCapacity != nil {
		e.Header("gatewhale_queue_capacity", "gauge", "Inspections that may wait for a slot before 503 overloaded.")
		e.Sample("gatewhale_queue_capacity", node, float64(src.QueueCapacity()))
	}
	if src.Memory != nil {
		e.Header("gatewhale_memory_bytes", "gauge", "Memory the engine's Go runtime holds from the operating system.")
		e.Sample("gatewhale_memory_bytes", node, float64(src.Memory.Used()))
		e.Header("gatewhale_memory_limit_bytes", "gauge", "The node memory limit the engine admits work against.")
		e.Sample("gatewhale_memory_limit_bytes", node, float64(src.Memory.Limit()))
		e.Header("gatewhale_memory_admission_threshold_bytes", "gauge", "Memory at which new inspections are refused with 503 overloaded.")
		e.Sample("gatewhale_memory_admission_threshold_bytes", node, float64(src.Memory.Threshold()))
		e.Header("gatewhale_memory_refused_total", "counter", "Inspections refused because engine memory was above the admission threshold.")
		e.Sample("gatewhale_memory_refused_total", node, float64(src.Memory.Refused()))
	}
	if src.EventsDropped != nil {
		e.Header("gatewhale_event_dropped_total", "counter", "Security events lost, by reason.")
		d := src.EventsDropped()
		for _, r := range dropReasons {
			if _, ok := d[r]; !ok {
				d[r] = 0
			}
		}
		for _, k := range sortedKeys(d) {
			e.Sample("gatewhale_event_dropped_total", Labels{"reason_code", k}, float64(d[k]))
		}
	}
	if src.Policies != nil {
		ps := src.Policies()
		e.Header("gatewhale_policies_active", "gauge", "Policies in the active snapshot; 0 means no valid policy.")
		e.Sample("gatewhale_policies_active", node, float64(len(ps)))
		e.Header("gatewhale_policy_info", "gauge", "Active policy versions; the value is always 1.")
		sort.Slice(ps, func(i, j int) bool { return ps[i].PolicyID < ps[j].PolicyID })
		for _, p := range ps {
			e.Sample("gatewhale_policy_info", Labels{"node_id", m.nodeID, "policy_id", p.PolicyID, "version_id", p.VersionID}, 1)
		}
	}
	n, err := io.WriteString(w, e.String())
	return int64(n), err
}

// Labels are alternating label names and values.
type Labels []string

// Exposition builds a text exposition body.
type Exposition struct{ b strings.Builder }

// Header writes the HELP and TYPE lines of a metric family.
func (e *Exposition) Header(name, kind, help string) {
	fmt.Fprintf(&e.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

// Sample writes one sample line.
func (e *Exposition) Sample(name string, l Labels, v float64) {
	e.b.WriteString(name)
	if len(l) > 0 {
		e.b.WriteByte('{')
		for i := 0; i+1 < len(l); i += 2 {
			if i > 0 {
				e.b.WriteByte(',')
			}
			e.b.WriteString(l[i])
			e.b.WriteString(`="`)
			e.b.WriteString(escapeLabel(l[i+1]))
			e.b.WriteByte('"')
		}
		e.b.WriteByte('}')
	}
	e.b.WriteByte(' ')
	e.b.WriteString(formatFloat(v))
	e.b.WriteByte('\n')
}

func (e *Exposition) String() string { return e.b.String() }

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

type histogram struct {
	bounds []float64
	counts []uint64 // cumulative is computed at write time
	sum    float64
	count  uint64
}

func newHistogram(bounds []float64) *histogram {
	return &histogram{bounds: bounds, counts: make([]uint64, len(bounds))}
}

func (h *histogram) observe(v float64) {
	for i, b := range h.bounds {
		if v <= b {
			h.counts[i]++
			break
		}
	}
	h.sum += v
	h.count++
}

func (h *histogram) write(e *Exposition, name string, l Labels) {
	var cum uint64
	for i, b := range h.bounds {
		cum += h.counts[i]
		e.Sample(name+"_bucket", append(append(Labels{}, l...), "le", formatFloat(b)), float64(cum))
	}
	e.Sample(name+"_bucket", append(append(Labels{}, l...), "le", "+Inf"), float64(h.count))
	e.Sample(name+"_sum", l, h.sum)
	e.Sample(name+"_count", l, float64(h.count))
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeys2[V any](m map[[2]string]V) [][2]string {
	out := make([][2]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0]+"\x00"+out[i][1] < out[j][0]+"\x00"+out[j][1] })
	return out
}

func sortedKeys3[V any](m map[[3]string]V) [][3]string {
	out := make([][3]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i][0]+"\x00"+out[i][1]+"\x00"+out[i][2] < out[j][0]+"\x00"+out[j][1]+"\x00"+out[j][2]
	})
	return out
}
