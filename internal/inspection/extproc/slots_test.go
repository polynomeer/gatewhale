package extproc

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestSlotsBoundWorkAndWaiters(t *testing.T) {
	s, err := NewSlots(2, 1, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r1, err1 := s.Acquire(ctx)
	r2, err2 := s.Acquire(ctx)
	if err1 != nil || err2 != nil || s.InUse() != 2 {
		t.Fatalf("acquire: %v %v in use %d", err1, err2, s.InUse())
	}
	// One caller may wait; it gets the slot released while it waits.
	var wg sync.WaitGroup
	wg.Add(1)
	var waitErr error
	go func() {
		defer wg.Done()
		r, err := s.Acquire(ctx)
		waitErr = err
		if err == nil {
			r()
		}
	}()
	time.Sleep(10 * time.Millisecond)
	// A second waiter exceeds the queue and is refused at once.
	start := time.Now()
	if _, err := s.Acquire(ctx); err != errOverloaded || time.Since(start) > 10*time.Millisecond {
		t.Fatalf("second waiter: %v after %v", err, time.Since(start))
	}
	r1()
	r1() // a repeated release must not free another holder's slot
	wg.Wait()
	if waitErr != nil {
		t.Fatalf("waiter: %v", waitErr)
	}
	if s.InUse() != 1 {
		t.Fatalf("in use = %d, want 1 (r2 still held)", s.InUse())
	}
	r2()
	if s.InUse() != 0 || s.Refused() != 1 {
		t.Fatalf("in use %d refused %d", s.InUse(), s.Refused())
	}
}

func TestSlotsWaitIsBounded(t *testing.T) {
	s, _ := NewSlots(1, 4, 20*time.Millisecond)
	r, _ := s.Acquire(context.Background())
	defer r()
	start := time.Now()
	if _, err := s.Acquire(context.Background()); err != errOverloaded {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d < 20*time.Millisecond || d > time.Second {
		t.Fatalf("waited %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Acquire(ctx); err != context.Canceled {
		t.Fatalf("cancelled ctx: %v", err)
	}
	if _, err := NewSlots(0, 1, time.Millisecond); err == nil {
		t.Fatal("zero slots accepted")
	}
}
