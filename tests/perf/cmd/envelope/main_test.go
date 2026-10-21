package main

import (
	"strings"
	"testing"
)

func run(cfg string, rep, size int, rate, actual float64, completed, errors int, p95 float64) line {
	return line{Config: cfg, Rep: rep, Result: &result{TargetRPS: rate, BodyBytes: size, ActualRPS: actual, Completed: completed, Errors: errors, P95ms: p95}}
}

// both adds A and D runs for every repetition of a cell.
func both(size int, rate float64, dP95, aP95 float64, dErrors int) []line {
	var out []line
	for rep := 1; rep <= 3; rep++ {
		out = append(out, run("D", rep, size, rate, rate, 6000, dErrors, dP95), run("A", rep, size, rate, rate, 6000, 0, aP95))
	}
	return out
}

func TestRuleAndEnvelope(t *testing.T) {
	var lines []line
	lines = append(lines, both(0, 50, 6, 3, 0)...)    // +3 ms: supported
	lines = append(lines, both(0, 100, 12, 3, 0)...)  // +9 ms: supported
	lines = append(lines, both(0, 200, 15, 4, 0)...)  // +11 ms: not supported
	lines = append(lines, both(0, 400, 8, 4, 0)...)   // supported but above a gap
	lines = append(lines, both(1024, 50, 9, 3, 6)...) // 0.1% errors: not supported
	lines = append(lines, both(2048, 50, 5, 3, 0)...) // supported, but above an unsupported size
	cells := judge(lines)
	want := map[cellKey]bool{{0, 50}: true, {0, 100}: true, {0, 200}: false, {0, 400}: true, {1024, 50}: false, {2048, 50}: true}
	for _, c := range cells {
		if c.Supported != want[cellKey{c.Size, c.Rate}] {
			t.Errorf("cell %d/%v supported=%v (%s)", c.Size, c.Rate, c.Supported, c.Explanation)
		}
	}
	env := envelope(cells)
	if len(env) != 3 || env[0].SupportedRate != 100 || env[0].Capacity != 70 || !env[0].Inside {
		t.Fatalf("0 B envelope %+v", env)
	}
	if env[1].Inside || env[2].Inside || env[2].Capacity != 0 {
		t.Fatalf("sizes from the first unsupported one must be outside: %+v", env)
	}
	var b strings.Builder
	render(&b, cells, env)
	if !strings.Contains(b.String(), "| 0 | 100 | 70 | 안 |") {
		t.Fatalf("render:\n%s", b.String())
	}
}

func TestCellNeedsEveryRepetitionAndTheRate(t *testing.T) {
	lines := both(0, 50, 5, 3, 0)
	lines = append(lines, run("D", 1, 0, 100, 100, 6000, 0, 5), run("A", 1, 0, 100, 100, 6000, 0, 3),
		run("D", 2, 0, 100, 100, 6000, 0, 5)) // A missing in rep 2, rep 3 missing
	lines = append(lines, both(0, 800, 5, 3, 0)...)
	for i := range lines {
		if lines[i].Result.TargetRPS == 800 && lines[i].Config == "D" && lines[i].Rep == 2 {
			lines[i].Result.ActualRPS = 700
		}
	}
	for _, c := range judge(lines) {
		switch c.Rate {
		case 50:
			if !c.Supported {
				t.Errorf("full cell refused: %s", c.Explanation)
			}
		case 100, 800:
			if c.Supported {
				t.Errorf("rate %v accepted: %s", c.Rate, c.Explanation)
			}
		}
	}
}
