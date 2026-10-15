package extproc

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestWatchdogFiresOnceForAStalledCall(t *testing.T) {
	now := time.Unix(0, 0)
	var mu sync.Mutex
	var fired []time.Duration
	w, err := NewWatchdog(10*time.Second, func(age time.Duration) {
		mu.Lock()
		fired = append(fired, age)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return now }

	done := w.Begin()
	now = now.Add(9 * time.Second)
	w.check()
	slow := w.Begin()
	done() // the first call finished in time
	now = now.Add(9 * time.Second)
	w.check()
	if len(fired) != 0 {
		t.Fatalf("fired for calls within the deadline: %v", fired)
	}
	now = now.Add(2 * time.Second)
	w.check()
	w.check()
	if len(fired) != 1 || fired[0] != 11*time.Second {
		t.Fatalf("fired = %v, want once at 11s", fired)
	}
	slow()
	if w.Oldest() != 0 {
		t.Fatalf("oldest = %v after all calls ended", w.Oldest())
	}
	var nilW *Watchdog
	nilW.Begin()() // a nil watchdog tracks nothing
	if _, err := NewWatchdog(0, func(time.Duration) {}); err == nil {
		t.Fatal("zero deadline accepted")
	}
}

// The server times inspector calls with the configured watchdog, and a call
// that never returns is reported while the request is still unanswered.
func TestServerReportsStalledInspection(t *testing.T) {
	stalled := make(chan time.Duration, 1)
	w, _ := NewWatchdog(40*time.Millisecond, func(age time.Duration) { stalled <- age })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)

	cfg := testConfig(t)
	cfg.Watchdog = w
	c, cl, _ := startServerCfg(t, storeWith(t, testPolicy("block", testSiteID)), cfg)
	s := open(t, c)
	exchange(t, s, headersMsg("/api", false))
	if w.Oldest() != 0 {
		t.Fatal("header call still tracked after it returned")
	}
	if resp := exchange(t, s, bodyMsg("a=1", true)); resp.GetRequestBody() == nil {
		t.Fatalf("response = %v", resp)
	}
	s.CloseSend()
	cl.waitClosed(t)
	select {
	case age := <-stalled:
		t.Fatalf("watchdog fired for fast calls (%v)", age)
	case <-time.After(150 * time.Millisecond):
	}

	end := w.Begin() // stands in for an evaluation that does not return
	defer end()
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not report the stalled call")
	}
}
