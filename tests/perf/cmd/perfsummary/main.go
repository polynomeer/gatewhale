// Command perfsummary turns the performance run (tests/perf/run.sh) into
// the tables of the S5-05 report: per configuration, body size, and rate,
// the median and range over repetitions of p50, p95, and p99, the error
// rate, the rate achieved, the engine and Envoy CPU during the measurement
// window, CPU milliseconds per completed request, and peak memory.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type containerUse struct {
	CPUSeconds  float64 `json:"cpu_seconds"`
	MaxMemBytes uint64  `json:"max_mem_bytes"`
}

type result struct {
	TargetRPS         float64                 `json:"target_rps"`
	BodyBytes         int                     `json:"body_bytes"`
	MeasureSeconds    float64                 `json:"measure_seconds"`
	Completed         int                     `json:"completed"`
	ActualRPS         float64                 `json:"actual_rps"`
	LateStarts        int                     `json:"late_starts"`
	LagP99ms          float64                 `json:"dispatch_lag_p99_ms"`
	Errors            int                     `json:"errors"`
	P50ms             float64                 `json:"p50_ms"`
	P95ms             float64                 `json:"p95_ms"`
	P99ms             float64                 `json:"p99_ms"`
	P95Allms          float64                 `json:"p95_all_ms"`
	LoadgenCPUSeconds float64                 `json:"loadgen_cpu_seconds"`
	Containers        map[string]containerUse `json:"containers"`
}

type line struct {
	Config         string  `json:"config"`
	Rep            int     `json:"rep"`
	Inspector      string  `json:"inspector"`
	MessageTimeout string  `json:"message_timeout"`
	Result         *result `json:"result"`
}

func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	if len(s) == 0 {
		return 0
	}
	return s[len(s)/2]
}

// span prints the median and range; -1 marks a repetition with no
// successful response, shown as n/a.
func span(xs []float64) string {
	var s []float64
	for _, x := range xs {
		if x >= 0 {
			s = append(s, x)
		}
	}
	sort.Float64s(s)
	if len(s) == 0 {
		return "n/a"
	}
	out := fmt.Sprintf("%.1f (%.1f–%.1f)", s[len(s)/2], s[0], s[len(s)-1])
	if len(s) < len(xs) {
		out += fmt.Sprintf(" [%d/%d]", len(s), len(xs))
	}
	return out
}

type row struct {
	Config, Inspector, MessageTimeout                     string
	Body                                                  int
	Rate                                                  float64
	Reps                                                  int
	P50, P95, P99, P95All, ErrPct, Actual, EngCPU, EnvCPU []float64
	CPUmsPerReq, EngMem, GenCPU, LagP99                   []float64
	Late                                                  int
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: perfsummary <out dir>")
		os.Exit(2)
	}
	dir := os.Args[1]
	f, err := os.Open(filepath.Join(dir, "results.jsonl"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	rows := map[string]*row{}
	var keys []string
	var ramp []*result
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l line
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Result == nil {
			continue
		}
		r := l.Result
		if l.Config == "D-ramp" {
			ramp = append(ramp, r)
			continue
		}
		k := fmt.Sprintf("%s|%d|%.0f", l.Config, r.BodyBytes, r.TargetRPS)
		rw := rows[k]
		if rw == nil {
			rw = &row{Config: l.Config, Inspector: l.Inspector, MessageTimeout: l.MessageTimeout, Body: r.BodyBytes, Rate: r.TargetRPS}
			rows[k] = rw
			keys = append(keys, k)
		}
		eng, env := r.Containers["gatewhale-dev-engine-1"], r.Containers["gatewhale-dev-envoy-1"]
		rw.Reps++
		rw.P50 = append(rw.P50, r.P50ms)
		rw.P95 = append(rw.P95, r.P95ms)
		rw.P99 = append(rw.P99, r.P99ms)
		rw.P95All = append(rw.P95All, r.P95Allms)
		rw.ErrPct = append(rw.ErrPct, 100*float64(r.Errors)/float64(max(r.Completed, 1)))
		rw.Actual = append(rw.Actual, r.ActualRPS)
		rw.EngCPU = append(rw.EngCPU, 100*eng.CPUSeconds/r.MeasureSeconds)
		rw.EnvCPU = append(rw.EnvCPU, 100*env.CPUSeconds/r.MeasureSeconds)
		rw.CPUmsPerReq = append(rw.CPUmsPerReq, 1000*(eng.CPUSeconds+env.CPUSeconds)/float64(max(r.Completed, 1)))
		rw.EngMem = append(rw.EngMem, float64(eng.MaxMemBytes)/(1<<20))
		rw.GenCPU = append(rw.GenCPU, 100*r.LoadgenCPUSeconds/r.MeasureSeconds)
		rw.LagP99 = append(rw.LagP99, r.LagP99ms)
		rw.Late += r.LateStarts
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := rows[keys[i]], rows[keys[j]]
		if a.Body != b.Body {
			return a.Body < b.Body
		}
		if a.Rate != b.Rate {
			return a.Rate < b.Rate
		}
		return a.Config < b.Config
	})
	fmt.Println("| 구성 | 검사기 | 본문 | 목표 RPS | 반복 | 실제 송신 RPS | p50 ms(200) | p95 ms(200) | p99 ms(200) | p95 ms(전체) | 오류 % | 엔진 CPU % | Envoy CPU % | 요청당 CPU ms | 엔진 최대 MiB | 부하기 CPU % | 송신 지연 p99 ms |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
	for _, k := range keys {
		r := rows[k]
		fmt.Printf("| %s | %s | %d | %.0f | %d | %.1f | %s | %s | %s | %s | %s | %.0f | %.0f | %.2f | %.0f | %.0f | %.1f |\n",
			r.Config, r.Inspector, r.Body, r.Rate, r.Reps, median(r.Actual), span(r.P50), span(r.P95), span(r.P99), span(r.P95All), span(r.ErrPct),
			median(r.EngCPU), median(r.EnvCPU), median(r.CPUmsPerReq), median(r.EngMem), median(r.GenCPU), median(r.LagP99))
	}
	fmt.Println()
	fmt.Println("| 램프 목표 RPS | 실제 송신 RPS | p50 ms(200) | p95 ms(200) | p99 ms(200) | p95 ms(전체) | 오류 % | 엔진 CPU % | 부하기 CPU % |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|")
	for _, r := range ramp {
		eng := r.Containers["gatewhale-dev-engine-1"]
		fmt.Printf("| %.0f | %.1f | %.1f | %.1f | %.1f | %.1f | %.1f | %.0f | %.0f |\n", r.TargetRPS, r.ActualRPS, r.P50ms, r.P95ms, r.P99ms, r.P95Allms,
			100*float64(r.Errors)/float64(max(r.Completed, 1)), 100*eng.CPUSeconds/r.MeasureSeconds, 100*r.LoadgenCPUSeconds/r.MeasureSeconds)
	}
}
