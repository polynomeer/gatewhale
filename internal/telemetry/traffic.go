package telemetry

import (
	"crypto/rand"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
)

// Traffic keeps inspection counters per route and policy version for the
// node's heartbeat, from which the control plane judges a canary (docs/05
// section 7). Only requests judged with a signed policy version are
// counted, and Snapshot drops versions the engine no longer runs, so the
// set stays bounded by the active policies (requests still finishing on an
// older snapshot are dropped with it).
type Traffic struct {
	bootID string
	mu     sync.Mutex
	routes map[[2]string]*nodeproto.RouteTraffic
}

// NewTraffic returns counters with a fresh boot ID.
func NewTraffic() *Traffic {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	return &Traffic{bootID: id, routes: map[[2]string]*nodeproto.RouteTraffic{}}
}

// Observe counts one finalized request judged with the route's policy
// version; requests judged with local development files (no version) are
// not counted.
func (t *Traffic) Observe(routeID, versionID string, v inspection.Verdict, took time.Duration) {
	if versionID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := [2]string{routeID, versionID}
	r := t.routes[key]
	if r == nil {
		r = &nodeproto.RouteTraffic{RouteID: routeID, VersionID: versionID, LatencyBuckets: make([]int64, len(nodeproto.LatencyBounds)+1)}
		t.routes[key] = r
	}
	r.Requests++
	if engineErrorReasons[v.Reason] {
		r.EngineErrors++
	}
	switch {
	case v.Decision == inspection.DecisionBlock:
		r.Blocked++
	case v.Decision == inspection.DecisionError:
		r.Refused++
	case v.Decision == inspection.DecisionAllow && v.WouldBlock:
		r.WouldBlock++
	}
	if v.Inspection != inspection.CoverageComplete {
		r.Incomplete++
	}
	i := sort.SearchFloat64s(nodeproto.LatencyBounds, took.Seconds())
	r.LatencyBuckets[i]++
}

// Snapshot returns the boot ID and a copy of the counters of the active
// route and version pairs, forgetting all others.
func (t *Traffic) Snapshot(active map[[2]string]bool) (string, []nodeproto.RouteTraffic) {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]nodeproto.RouteTraffic, 0, len(t.routes))
	for key, r := range t.routes {
		if !active[key] {
			delete(t.routes, key)
			continue
		}
		c := *r
		c.LatencyBuckets = append([]int64(nil), r.LatencyBuckets...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RouteID < out[j].RouteID || out[i].RouteID == out[j].RouteID && out[i].VersionID < out[j].VersionID
	})
	return t.bootID, out
}
