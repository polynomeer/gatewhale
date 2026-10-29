package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBodyIsExactAndValid(t *testing.T) {
	for _, n := range []int{64, 1024, 16384, 262144} {
		b := body(n)
		var v struct {
			Items []struct{ Text string } `json:"items"`
		}
		if len(b) != n || json.Unmarshal(b, &v) != nil {
			t.Fatalf("size %d: got %d bytes, valid %v", n, len(b), json.Unmarshal(b, &v) == nil)
		}
		for _, it := range v.Items {
			if len(it.Text) > 1000 {
				t.Fatalf("size %d: field of %d bytes", n, len(it.Text))
			}
		}
		if len(v.Items) > 400 {
			t.Fatalf("size %d: %d items", n, len(v.Items))
		}
	}
}

// S6-10: the series groups requests by scheduled time; attacks are kept
// apart and errors stay out of the latency percentiles.
func TestSeries(t *testing.T) {
	s := []sample{
		{at: 0, ms: 5, ok: true},
		{at: 30 * time.Second, ms: 15, ok: true},
		{at: 59 * time.Second, ms: 1000, ok: false, status: "503"},
		{at: 61 * time.Second, ms: 7, ok: true},
		{at: 62 * time.Second, ms: 2, ok: false, attack: true, status: "403"},
		{at: 125 * time.Second, ms: 1, ok: true}, // outside the window
	}
	got := series(s, time.Minute, 2*time.Minute)
	if len(got) != 2 {
		t.Fatalf("slots %d", len(got))
	}
	if got[0].Completed != 3 || got[0].Errors != 1 || got[0].P95ms != 15 || got[0].Attacks != nil {
		t.Fatalf("first slot %+v", got[0])
	}
	if got[1].Completed != 1 || got[1].P50ms != 7 || got[1].Attacks["403"] != 1 || got[1].StartSeconds != 60 {
		t.Fatalf("second slot %+v", got[1])
	}
}
