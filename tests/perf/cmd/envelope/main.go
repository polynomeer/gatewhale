// Command envelope applies the ADR022 support-cell rule to the results of
// tests/perf/reference.sh (S6-02, S6-03) and prints the cell table and the
// resulting envelope as Markdown.
//
// A cell is one JSON body size and arrival rate. It is supported when every
// repetition measured both configurations A and D there, the load generator
// kept the target rate in each run (at least 95 percent; otherwise the run
// says nothing about the proxy), the median D error rate is below 0.1
// percent, and the median of the per-repetition increase of D's p95 over
// A's p95 (successful responses) is at most 10 ms. For each body size the
// supported rate is the highest rate whose cell and every lower measured
// cell are supported, and the published capacity is 70 percent of it. Body
// sizes from the first one without a supported cell upward are outside the
// envelope.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
)

const (
	maxErrorRate   = 0.001
	maxP95Increase = 10.0
	minRateKept    = 0.95
	capacityShare  = 0.7
)

type result struct {
	TargetRPS float64 `json:"target_rps"`
	BodyBytes int     `json:"body_bytes"`
	ActualRPS float64 `json:"actual_rps"`
	Completed int     `json:"completed"`
	Errors    int     `json:"errors"`
	P95ms     float64 `json:"p95_ms"`
}

type line struct {
	Config string  `json:"config"`
	Rep    int     `json:"rep"`
	Result *result `json:"result"`
}

type cellKey struct {
	Size int
	Rate float64
}

// Cell is the verdict for one body size and rate.
type Cell struct {
	Size        int
	Rate        float64
	Reps        int
	DP95, AP95  float64 // medians
	Increase    float64 // median of per-repetition increases
	ErrorRate   float64 // median D error rate
	RateKept    bool
	Supported   bool
	Explanation string
}

// Envelope is the supported rate and published capacity per body size.
type Envelope struct {
	Size          int
	SupportedRate float64 // 0 when no cell is supported
	Capacity      float64
	Inside        bool
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: envelope results.jsonl")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	lines, err := read(f)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cells := judge(lines)
	render(os.Stdout, cells, envelope(cells))
}

func read(r io.Reader) ([]line, error) {
	var out []line
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return nil, fmt.Errorf("results: %w", err)
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	n := len(s)
	if n == 0 {
		return -1
	}
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// judge groups the runs into cells and applies the rule.
func judge(lines []line) []Cell {
	reps := 0
	runs := map[cellKey]map[int]map[string]*result{}
	for _, l := range lines {
		if l.Rep > reps {
			reps = l.Rep
		}
		if l.Result == nil {
			continue
		}
		k := cellKey{l.Result.BodyBytes, l.Result.TargetRPS}
		if runs[k] == nil {
			runs[k] = map[int]map[string]*result{}
		}
		if runs[k][l.Rep] == nil {
			runs[k][l.Rep] = map[string]*result{}
		}
		runs[k][l.Rep][l.Config] = l.Result
	}
	var cells []Cell
	for k, byRep := range runs {
		c := Cell{Size: k.Size, Rate: k.Rate, RateKept: true}
		var d, a, inc, errs []float64
		for _, byCfg := range byRep {
			rd, ra := byCfg["D"], byCfg["A"]
			if rd == nil || ra == nil {
				continue
			}
			c.Reps++
			for _, r := range []*result{rd, ra} {
				if r.ActualRPS < minRateKept*r.TargetRPS {
					c.RateKept = false
				}
			}
			d = append(d, rd.P95ms)
			a = append(a, ra.P95ms)
			inc = append(inc, rd.P95ms-ra.P95ms)
			er := 1.0
			if rd.Completed > 0 {
				er = float64(rd.Errors) / float64(rd.Completed)
			}
			errs = append(errs, er)
		}
		c.DP95, c.AP95, c.Increase, c.ErrorRate = median(d), median(a), median(inc), median(errs)
		switch {
		case c.Reps < reps || reps == 0:
			c.Explanation = fmt.Sprintf("measured in %d of %d repetitions", c.Reps, reps)
		case !c.RateKept:
			c.Explanation = "load generator below 95% of the target rate"
		case c.ErrorRate >= maxErrorRate:
			c.Explanation = "D error rate at or above 0.1%"
		case c.DP95 < 0 || c.AP95 < 0:
			c.Explanation = "no successful responses"
		case c.Increase > maxP95Increase:
			c.Explanation = "p95 increase above 10 ms"
		default:
			c.Supported = true
			c.Explanation = "supported"
		}
		cells = append(cells, c)
	}
	sort.Slice(cells, func(i, j int) bool {
		if cells[i].Size != cells[j].Size {
			return cells[i].Size < cells[j].Size
		}
		return cells[i].Rate < cells[j].Rate
	})
	return cells
}

// envelope derives the supported rate per body size from sorted cells.
func envelope(cells []Cell) []Envelope {
	var out []Envelope
	inside := true
	for i := 0; i < len(cells); {
		e := Envelope{Size: cells[i].Size}
		contiguous := true
		for ; i < len(cells) && cells[i].Size == e.Size; i++ {
			if contiguous && cells[i].Supported {
				e.SupportedRate = cells[i].Rate
			} else {
				contiguous = false
			}
		}
		if e.SupportedRate == 0 {
			inside = false
		}
		e.Inside = inside
		if e.Inside {
			e.Capacity = capacityShare * e.SupportedRate
		}
		out = append(out, e)
	}
	return out
}

func render(w io.Writer, cells []Cell, env []Envelope) {
	fmt.Fprintln(w, "| 본문 바이트 | 목표 RPS | 반복 | D p95 ms | A p95 ms | p95 증가 ms | D 오류율 % | 판정 |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|")
	for _, c := range cells {
		fmt.Fprintf(w, "| %d | %.0f | %d | %.1f | %.1f | %.1f | %.3f | %s |\n", c.Size, c.Rate, c.Reps, c.DP95, c.AP95, c.Increase, 100*c.ErrorRate, c.Explanation)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| 본문 바이트 | 지원 처리율 RPS | 공개 용량 RPS | 지원 범위 |")
	fmt.Fprintln(w, "|---|---|---|---|")
	for _, e := range env {
		in := "밖"
		if e.Inside {
			in = "안"
		}
		fmt.Fprintf(w, "| %d | %.0f | %.0f | %s |\n", e.Size, e.SupportedRate, e.Capacity, in)
	}
}
