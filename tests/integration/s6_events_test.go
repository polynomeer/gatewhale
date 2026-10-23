//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"
)

// T26 (S6-05): with the security event output broken, the engine keeps
// deciding requests, counts queue and write losses by reason, and keeps
// block events ahead of plain allow events. Events a stalled writer has
// already taken are counted as output_stalled only when the engine gives
// up on the writer at shutdown (unit tested). make test-events runs this twice:
// GW_EVENT_FAULT=write_error writes to /dev/full, and GW_EVENT_FAULT=stall
// blocks the writer with a 50-event queue. v0.1's collector is whatever
// reads the engine's event output (docs/06 section 5).
func TestS6EventOutputFailure(t *testing.T) {
	fault := os.Getenv("GW_EVENT_FAULT")
	if fault == "" {
		t.Skip("needs a broken event output (make test-events)")
	}
	requireInspector(t, "s0-marker")
	before := engineDebugState(t).EventsDropped
	started := engineStartedAt(t)

	const allows, blocks = 200, 20
	type sent struct {
		id     string
		block  bool
		status int
	}
	var mu sync.Mutex
	var results []sent
	fire := func(n int, block bool) {
		var wg sync.WaitGroup
		for w := 0; w < 10; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := w; i < n; i += 10 {
					id := fmt.Sprintf("T26-%s-%v-%d-%d", fault, block, time.Now().UnixNano(), i)
					o := sendOpts{method: http.MethodGet, path: "/t26"}
					if block {
						o.headers = map[string]string{"X-T26": "GW-S0-BLOCK-HEADER"}
					}
					status, _ := send(t, http1, id, o)
					mu.Lock()
					results = append(results, sent{id, block, status})
					mu.Unlock()
				}
			}(w)
		}
		wg.Wait()
	}
	// Allow events first, so in the stall case the queue is full of them
	// when the block events arrive.
	fire(allows, false)
	fire(blocks, true)

	for _, r := range results {
		rec := record(t, r.id)
		switch {
		case r.block && (r.status != http.StatusForbidden || rec != nil):
			t.Fatalf("%s: block request status %d, delivered %v", r.id, r.status, rec != nil)
		case !r.block && (r.status != http.StatusOK || rec == nil):
			t.Fatalf("%s: normal request status %d, delivered %v; decisions must continue without the event output", r.id, r.status, rec != nil)
		}
	}

	delta := func(st engineState, reason string) int64 {
		return int64(st.EventsDropped[reason]) - int64(before[reason])
	}
	// Every request is finalized, so every event was offered to the queue.
	waitIdle(t)
	deadline := time.Now().Add(15 * time.Second)
	for {
		st := engineDebugState(t)
		var done bool
		switch fault {
		case "write_error":
			// The writer fails every line, so each event is lost as written.
			done = delta(st, "write_error") >= allows+blocks
		case "stall":
			// The stalled writer holds the first batch it took; the queue is
			// then full, later allow events are refused, and each block
			// event evicts the oldest allow event.
			done = st.EventsQueued == 50 && delta(st, "queue_full_pass") > 0 && delta(st, "evicted_pass") == blocks
		default:
			t.Fatalf("unknown GW_EVENT_FAULT %q", fault)
		}
		if done {
			t.Logf("%s: queued %d, losses %v (before %v)", fault, st.EventsQueued, st.EventsDropped, before)
			if delta(st, "queue_full_priority") != 0 {
				t.Fatalf("block events were dropped: %v", st.EventsDropped)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: losses not counted as expected: queued %d, dropped %v (before %v)", fault, st.EventsQueued, st.EventsDropped, before)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// The metrics, which the GatewhaleEventLoss alert reads, carry the same
	// losses by reason.
	st := engineDebugState(t)
	m := scrapeMetrics(t)
	reason := map[string]string{"write_error": "write_error", "stall": "evicted_pass"}[fault]
	if got := metricValue(m, `gatewhale_event_dropped_total{reason_code="`+reason+`"}`); got < float64(st.EventsDropped[reason]) {
		t.Fatalf("metric %s = %v, debug state %d", reason, got, st.EventsDropped[reason])
	}
	if got := metricValue(m, `gatewhale_event_dropped_total{reason_code="queue_full_priority"}`); got != 0 {
		t.Fatalf("metrics report %v dropped block events", got)
	}
	if got := engineStartedAt(t); got != started {
		t.Fatal("the engine restarted while its event output was broken")
	}
}
