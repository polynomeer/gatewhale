package storage

import (
	"math"
	"testing"
)

// A heartbeat adds the difference within one engine boot and everything
// reported after a restart, a new version, or a counter that went down.
func TestTrafficDelta(t *testing.T) {
	prev := &Outcomes{Requests: 10, Blocked: 2, Incomplete: 1}
	cur := Outcomes{Requests: 15, Blocked: 3, Incomplete: 1}
	if d := TrafficDelta(prev, "a", "a", cur); d != (Outcomes{Requests: 5, Blocked: 1}) {
		t.Fatalf("same boot: %+v", d)
	}
	if d := TrafficDelta(prev, "a", "b", cur); d != cur {
		t.Fatalf("restart: %+v", d)
	}
	if d := TrafficDelta(nil, "", "a", cur); d != cur {
		t.Fatalf("first report: %+v", d)
	}
	lower := Outcomes{Requests: 4}
	if d := TrafficDelta(prev, "a", "a", lower); d != lower {
		t.Fatalf("counter went down: %+v", d)
	}
	// Blocked grew by 5 while requests stayed: the difference would break
	// blocked <= requests, so the valid report is used.
	skew := Outcomes{Requests: 10, Blocked: 7, Incomplete: 1}
	if d := TrafficDelta(prev, "a", "a", skew); d != skew {
		t.Fatalf("skewed difference: %+v", d)
	}
	if _, ok := (Outcomes{Requests: math.MaxInt64}).add(Outcomes{Requests: 1}); ok {
		t.Fatal("an overflowing sum was accepted")
	}
	if s := (Outcomes{Requests: math.MaxInt64}).SaturatingAdd(Outcomes{Requests: 5}); s.Requests != math.MaxInt64 {
		t.Fatalf("saturating add: %+v", s)
	}
}
