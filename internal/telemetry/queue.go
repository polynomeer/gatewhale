package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"github.com/polynomeer/gatewhale/internal/nodeproto"
)

// Queue limits from docs/06 section 5: per node, whichever is reached first.
const (
	DefaultQueueEvents = 10000
	DefaultQueueBytes  = 32 << 20
)

// Drop reasons counted when an event cannot be queued or written.
const (
	DropQueueFullPass     = "queue_full_pass"
	DropQueueFullPriority = "queue_full_priority"
	DropEvictedPass       = "evicted_pass"
	DropEncode            = "encode_error"
	DropBuild             = "build_error"
	DropWrite             = "write_error"
	// DropOutputStalled counts events the writer had taken but not written
	// when the final flush gave up, such as a collector that stopped
	// reading (T26).
	DropOutputStalled = "output_stalled"
)

// Queue is a bounded, never-blocking event queue. Events are encoded before
// they are queued, so nothing after this point sees typed request data.
// When full, plain allow events (reason passed) are dropped first; block,
// error, cancelled, and would_block events are kept ahead of them, but the
// queue does not promise zero loss (docs/06 section 5). Every loss is
// counted by reason.
type Queue struct {
	maxEvents int
	maxBytes  int

	mu       sync.Mutex
	priority [][]byte
	pass     [][]byte
	bytes    int
	dropped  map[string]uint64
	notify   chan struct{}
	inFlight atomic.Int64 // taken by Drain, not yet written or failed
}

// NewQueue returns a queue with the given limits; non-positive values use
// the defaults.
func NewQueue(maxEvents, maxBytes int) *Queue {
	if maxEvents <= 0 {
		maxEvents = DefaultQueueEvents
	}
	if maxBytes <= 0 {
		maxBytes = DefaultQueueBytes
	}
	return &Queue{maxEvents: maxEvents, maxBytes: maxBytes, dropped: map[string]uint64{}, notify: make(chan struct{}, 1)}
}

// Enqueue adds an event without blocking. It reports whether the event was
// queued.
func (q *Queue) Enqueue(ev Event) bool {
	line, err := json.Marshal(ev)
	if err != nil {
		q.drop(DropEncode)
		return false
	}
	line = append(line, '\n')
	isPass := ev.ReasonCode == "passed" && !ev.WouldBlock

	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.fits(len(line)) {
		if isPass {
			q.dropped[DropQueueFullPass]++
			return false
		}
		if len(q.pass) == 0 {
			q.dropped[DropQueueFullPriority]++
			return false
		}
		// Make room for a priority event by evicting the oldest pass event.
		q.bytes -= len(q.pass[0])
		q.pass = popFront(q.pass)
		q.dropped[DropEvictedPass]++
	}
	if isPass {
		q.pass = append(q.pass, line)
	} else {
		q.priority = append(q.priority, line)
	}
	q.bytes += len(line)
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

func (q *Queue) fits(n int) bool {
	return len(q.priority)+len(q.pass) < q.maxEvents && q.bytes+n <= q.maxBytes
}

func (q *Queue) drop(reason string) {
	q.mu.Lock()
	q.dropped[reason]++
	q.mu.Unlock()
}

// Count records a loss that happened before an event reached the queue,
// such as an event that could not be built.
func (q *Queue) Count(reason string) { q.drop(reason) }

// Dropped returns a copy of the loss counters by reason.
func (q *Queue) Dropped() map[string]uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make(map[string]uint64, len(q.dropped))
	for k, v := range q.dropped {
		out[k] = v
	}
	return out
}

// Output is the queue state a heartbeat carries (ADR028). Queued counts
// the events waiting and those the writer has taken but not written.
func (q *Queue) Output() *nodeproto.EventOutput {
	q.mu.Lock()
	defer q.mu.Unlock()
	d := make(map[string]int64, len(q.dropped))
	for k, v := range q.dropped {
		d[k] = int64(min(v, math.MaxInt64))
	}
	return &nodeproto.EventOutput{Queued: int64(len(q.priority)+len(q.pass)) + q.inFlight.Load(), Dropped: d}
}

// InFlight returns the number of events Drain has taken but not yet
// written or failed.
func (q *Queue) InFlight() int { return int(q.inFlight.Load()) }

// AbandonInFlight counts the events a stuck writer still holds as lost
// (output_stalled) and returns how many. Call it once, after giving up on
// Drain.
func (q *Queue) AbandonInFlight() int {
	n := q.inFlight.Swap(0)
	if n > 0 {
		q.mu.Lock()
		q.dropped[DropOutputStalled] += uint64(n)
		q.mu.Unlock()
	}
	return int(n)
}

// Len returns the number of queued events.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.priority) + len(q.pass)
}

// take removes up to n queued events, priority events first.
func (q *Queue) take(n int) [][]byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out [][]byte
	for len(out) < n && len(q.priority) > 0 {
		out = append(out, q.priority[0])
		q.priority = popFront(q.priority)
	}
	for len(out) < n && len(q.pass) > 0 {
		out = append(out, q.pass[0])
		q.pass = popFront(q.pass)
	}
	for _, l := range out {
		q.bytes -= len(l)
	}
	return out
}

// Drain writes queued events to w as JSON lines until ctx is done, then
// writes what is still queued. A failed write drops that event and is
// counted; it never blocks producers.
func (q *Queue) Drain(ctx context.Context, w io.Writer) {
	const batch = 256
	for {
		for {
			lines := q.take(batch)
			q.inFlight.Add(int64(len(lines)))
			for _, line := range lines {
				if _, err := w.Write(line); err != nil {
					q.drop(DropWrite)
				}
				q.inFlight.Add(-1)
			}
			if len(lines) < batch {
				break
			}
		}
		select {
		case <-ctx.Done():
			lines := q.take(q.maxEvents)
			q.inFlight.Add(int64(len(lines)))
			for _, line := range lines {
				if _, err := w.Write(line); err != nil {
					q.drop(DropWrite)
				}
				q.inFlight.Add(-1)
			}
			return
		case <-q.notify:
		}
	}
}

// popFront removes the first line without keeping it reachable from the
// backing array, and drops the array once empty, so memory held by the
// queue stays within its byte limit after drains and evictions.
func popFront(lines [][]byte) [][]byte {
	lines[0] = nil
	lines = lines[1:]
	if len(lines) == 0 {
		return nil
	}
	return lines
}
