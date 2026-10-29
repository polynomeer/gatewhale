package main

import (
	"fmt"
	"testing"
)

func goodRun() Inputs {
	r := result{Completed: 100000, Errors: 10, Statuses: map[string]int{"200": 99990, "503": 10},
		AttackStatuses: map[string]int{"403": 5000}, ActualRPS: 140}
	for i := 0; i < 60; i++ {
		r.Series = append(r.Series, interval{Completed: 8400, P95ms: 20})
	}
	var samples []sampleLine
	for t := 0; t < 3660; t += 30 {
		samples = append(samples, sampleLine{T: t, Metrics: fmt.Sprintf("gatewhale_memory_bytes{node_id=\"x\"} %d;gatewhale_memory_refused_total{node_id=\"x\"} 0;", 100<<20)})
	}
	return Inputs{Result: r, Samples: samples, WarmupSeconds: 60,
		Baseline: debugState{Goroutines: 40},
		Final:    debugState{Goroutines: 45},
		Checks:   checks{StartedBefore: "t0", StartedAfter: "t0", AttackOrigin: 404, Reloads: 1}}
}

func failing(cs []Check) []string {
	var out []string
	for _, c := range cs {
		if !c.Pass {
			out = append(out, c.Name)
		}
	}
	return out
}

func TestGoodRunPasses(t *testing.T) {
	if f := failing(judge(goodRun())); len(f) != 0 {
		t.Fatalf("failed: %v", f)
	}
}

// Each broken property fails exactly its own criterion.
func TestEachCriterionCanFail(t *testing.T) {
	cases := map[string]func(*Inputs){
		"errors": func(in *Inputs) { in.Result.Errors = 200 },
		"attack": func(in *Inputs) { in.Result.AttackStatuses["200"] = 1 },
		"origin": func(in *Inputs) { in.Checks.AttackOrigin = 200 },
		"latency": func(in *Inputs) {
			for i := 50; i < 60; i++ {
				in.Result.Series[i].P95ms = 40
			}
		},
		"memory": func(in *Inputs) {
			for i := len(in.Samples) - 10; i < len(in.Samples); i++ {
				in.Samples[i].Metrics = fmt.Sprintf("gatewhale_memory_bytes %d", 200<<20)
			}
		},
		"gate": func(in *Inputs) {
			in.Samples[5].Metrics = fmt.Sprintf("gatewhale_memory_bytes %d;gatewhale_memory_refused_total 3;", 100<<20)
		},
		"idle":       func(in *Inputs) { in.Final.PolicyRefsActive = 1 },
		"goroutines": func(in *Inputs) { in.Final.Goroutines = 60 },
		"restart":    func(in *Inputs) { in.Checks.StartedAfter = "t1" },
		"reload":     func(in *Inputs) { in.Checks.Reloads = 0 },
	}
	for name, mutate := range cases {
		in := goodRun()
		mutate(&in)
		if f := failing(judge(in)); len(f) != 1 {
			t.Errorf("%s: failing criteria %v, want exactly one", name, f)
		}
	}
}
