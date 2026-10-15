package extproc

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// errOverloaded means no execution slot became free within the wait bound.
var errOverloaded = errors.New("extproc: no inspection slot available")

// Slots bounds concurrent inspection work (ADR012). Rule evaluation is CPU
// bound and cannot be interrupted, so a slot is held until the inspector
// call returns, even when the proxy has already given up on the request.
// At most MaxWaiting callers wait, each for at most MaxWait; anyone else is
// refused at once so overload ends in a fast 503 instead of a queue that
// pushes every request past its message timeout.
type Slots struct {
	sem        chan struct{}
	waiting    atomic.Int64
	maxWaiting int64
	maxWait    time.Duration
	refused    atomic.Int64
}

// NewSlots returns a limiter with n execution slots and a wait queue of at
// most maxWaiting callers, each waiting at most maxWait. All must be
// positive.
func NewSlots(n, maxWaiting int, maxWait time.Duration) (*Slots, error) {
	if n <= 0 || maxWaiting <= 0 || maxWait <= 0 {
		return nil, errors.New("extproc: slot settings must be positive")
	}
	return &Slots{sem: make(chan struct{}, n), maxWaiting: int64(maxWaiting), maxWait: maxWait}, nil
}

// Acquire takes a slot. On success the caller must call the returned
// release exactly once.
func (s *Slots) Acquire(ctx context.Context) (release func(), err error) {
	select {
	case s.sem <- struct{}{}:
		return s.releaser(), nil
	default:
	}
	if s.waiting.Add(1) > s.maxWaiting {
		s.waiting.Add(-1)
		s.refused.Add(1)
		return nil, errOverloaded
	}
	defer s.waiting.Add(-1)
	t := time.NewTimer(s.maxWait)
	defer t.Stop()
	select {
	case s.sem <- struct{}{}:
		return s.releaser(), nil
	case <-t.C:
		s.refused.Add(1)
		return nil, errOverloaded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// releaser returns a release function that frees the slot once, so a
// repeated call can never free a slot another request holds.
func (s *Slots) releaser() func() {
	var done atomic.Bool
	return func() {
		if done.CompareAndSwap(false, true) {
			<-s.sem
		}
	}
}

// InUse reports the slots currently held.
func (s *Slots) InUse() int { return len(s.sem) }

// Waiting reports the callers waiting for a slot.
func (s *Slots) Waiting() int { return int(min(max(s.waiting.Load(), 0), s.maxWaiting)) }

// Capacity reports how many callers may wait.
func (s *Slots) Capacity() int { return int(s.maxWaiting) }

// Refused reports how many acquisitions were refused for overload.
func (s *Slots) Refused() int64 { return s.refused.Load() }
