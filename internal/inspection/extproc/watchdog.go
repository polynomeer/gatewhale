package extproc

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Watchdog notices inspector calls that run past a recovery deadline
// (docs/04 section 6, OQ05). Go cannot stop a running rule evaluation, so a
// stalled call keeps its CPU and slot until the process ends. When the
// oldest call exceeds the deadline, the watchdog calls OnStall once; the
// engine then withdraws readiness and exits so it is restarted, while the
// proxy keeps failing closed.
type Watchdog struct {
	deadline time.Duration
	onStall  func(age time.Duration)
	now      func() time.Time

	mu       sync.Mutex
	next     uint64
	inflight map[uint64]time.Time
	fired    bool
}

// NewWatchdog returns a watchdog that calls onStall once when an inspector
// call has run longer than deadline.
func NewWatchdog(deadline time.Duration, onStall func(age time.Duration)) (*Watchdog, error) {
	if deadline <= 0 || onStall == nil {
		return nil, errors.New("extproc: watchdog needs a positive deadline and a stall handler")
	}
	return &Watchdog{deadline: deadline, onStall: onStall, now: time.Now, inflight: map[uint64]time.Time{}}, nil
}

// Begin records the start of an inspector call and returns the function that
// records its end. A nil watchdog tracks nothing.
func (w *Watchdog) Begin() (end func()) {
	if w == nil {
		return func() {}
	}
	w.mu.Lock()
	id := w.next
	w.next++
	w.inflight[id] = w.now()
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		delete(w.inflight, id)
		w.mu.Unlock()
	}
}

// Run checks the in-flight calls until ctx ends, four times per deadline.
func (w *Watchdog) Run(ctx context.Context) {
	t := time.NewTicker(w.deadline / 4)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.check()
		}
	}
}

// check fires the stall handler once if the oldest call is past the deadline.
func (w *Watchdog) check() {
	w.mu.Lock()
	if w.fired {
		w.mu.Unlock()
		return
	}
	now := w.now()
	var oldest time.Duration
	for _, started := range w.inflight {
		oldest = max(oldest, now.Sub(started))
	}
	stalled := oldest > w.deadline
	if stalled {
		w.fired = true
	}
	w.mu.Unlock()
	if stalled {
		w.onStall(oldest)
	}
}

// Oldest reports how long the oldest in-flight call has been running.
func (w *Watchdog) Oldest() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	var oldest time.Duration
	for _, started := range w.inflight {
		oldest = max(oldest, now.Sub(started))
	}
	return oldest
}
