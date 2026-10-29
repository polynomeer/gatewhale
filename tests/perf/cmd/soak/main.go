// Command soak judges the sustained-load run of tests/perf/soak.sh (S6-10)
// against criteria fixed before the run, prints them as a Markdown table,
// and exits 1 if any fails:
//
//   - normal requests err below 0.1 percent (NF02) and every attack is
//     refused with 403;
//   - the origin never received an attack;
//   - the median p95 of the last ten minutes is at most 1.25 times, plus
//     5 ms, the median of the first ten (no latency drift);
//   - the median engine memory of the last ten samples is at most 1.2
//     times, plus 16 MiB, that of the first ten after warm-up, and the
//     memory gate refused nothing;
//   - back at idle the engine holds no stream, slot, or policy lease
//     (active or draining), and at most ten goroutines more than at idle
//     before the run, after the proxy's connections were opened;
//   - the engine never restarted and the mid-run policy reload happened.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
)

type interval struct {
	Completed int     `json:"completed"`
	Errors    int     `json:"errors"`
	P95ms     float64 `json:"p95_ms"`
}

type result struct {
	Completed      int            `json:"completed"`
	Errors         int            `json:"errors"`
	Statuses       map[string]int `json:"statuses"`
	AttackStatuses map[string]int `json:"attack_statuses"`
	ActualRPS      float64        `json:"actual_rps"`
	P95ms          float64        `json:"p95_ms"`
	Series         []interval     `json:"series"`
}

type debugState struct {
	ActiveStreams      int64 `json:"active_streams"`
	PolicyRefsActive   int   `json:"policy_refs_active"`
	PolicyRefsDraining int   `json:"policy_refs_draining"`
	SlotsInUse         int   `json:"slots_in_use"`
	Goroutines         int   `json:"goroutines"`
}

type sampleLine struct {
	T       int         `json:"t"`
	Debug   *debugState `json:"debug"`
	Metrics string      `json:"metrics"`
}

type checks struct {
	StartedBefore string `json:"engine_started_before"`
	StartedAfter  string `json:"engine_started_after"`
	AttackOrigin  int    `json:"attack_origin_status"`
	Reloads       int    `json:"policy_reloads"`
}

// Check is one criterion and its outcome.
type Check struct {
	Name, Observed string
	Pass           bool
}

// Inputs are the run's files.
type Inputs struct {
	Result          result
	Samples         []sampleLine
	Baseline, Final debugState
	Checks          checks
	WarmupSeconds   int
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return -1
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// The sampler joins metric lines with ';', so values match numbers only.
var memRe = regexp.MustCompile(`gatewhale_memory_bytes(?:\{[^}]*\})? ([0-9.eE+-]+)`)
var refusedRe = regexp.MustCompile(`gatewhale_memory_refused_total(?:\{[^}]*\})? ([0-9.eE+-]+)`)

func metric(re *regexp.Regexp, s string) (float64, bool) {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	return v, err == nil
}

// judge applies the criteria.
func judge(in Inputs) []Check {
	r := in.Result
	var out []Check
	add := func(name, observed string, pass bool) { out = append(out, Check{name, observed, pass}) }

	rate := 1.0
	if r.Completed > 0 {
		rate = float64(r.Errors) / float64(r.Completed)
	}
	add("정상 요청 오류율 0.1% 미만(NF02)", fmt.Sprintf("%d/%d = %.4f%%, 상태 %v", r.Errors, r.Completed, 100*rate, r.Statuses), r.Completed > 0 && rate < 0.001)
	attacks, refused := 0, 0
	for k, v := range r.AttackStatuses {
		attacks += v
		if k == "403" {
			refused += v
		}
	}
	add("공격 요청 모두 403", fmt.Sprintf("%d/%d", refused, attacks), attacks > 0 && refused == attacks)
	add("원본이 공격을 받지 않음", fmt.Sprintf("원본 기록 조회 %d", in.Checks.AttackOrigin), in.Checks.AttackOrigin == 404)

	var first, last []float64
	n := len(r.Series)
	for i, s := range r.Series {
		if s.P95ms < 0 {
			continue
		}
		if i < 10 {
			first = append(first, s.P95ms)
		}
		if i >= n-10 {
			last = append(last, s.P95ms)
		}
	}
	f, l := median(first), median(last)
	add("p95 추이(마지막 10분 ≤ 처음 10분 × 1.25 + 5 ms)", fmt.Sprintf("처음 %.1f ms, 마지막 %.1f ms", f, l), f > 0 && l > 0 && l <= 1.25*f+5)

	var mems []float64
	var maxRefused float64
	for _, s := range in.Samples {
		if v, ok := metric(refusedRe, s.Metrics); ok && v > maxRefused {
			maxRefused = v
		}
		if s.T < in.WarmupSeconds {
			continue
		}
		if v, ok := metric(memRe, s.Metrics); ok {
			mems = append(mems, v)
		}
	}
	var mf, ml float64 = -1, -1
	if len(mems) >= 20 {
		mf, ml = median(mems[:10]), median(mems[len(mems)-10:])
	}
	add("엔진 메모리 추이(마지막 ≤ 처음 × 1.2 + 16 MiB)", fmt.Sprintf("처음 %.0f MiB, 마지막 %.0f MiB, 표본 %d", mf/(1<<20), ml/(1<<20), len(mems)), mf > 0 && ml <= 1.2*mf+16*(1<<20))
	add("메모리 게이트 거절 없음", fmt.Sprintf("%.0f", maxRefused), maxRefused == 0)

	fi, b := in.Final, in.Baseline
	add("유휴 복귀: 스트림, 슬롯, 정책 참조(활성, 드레인 중) 0",
		fmt.Sprintf("스트림 %d, 슬롯 %d, 활성 참조 %d, 드레인 %d", fi.ActiveStreams, fi.SlotsInUse, fi.PolicyRefsActive, fi.PolicyRefsDraining),
		fi.ActiveStreams == 0 && fi.SlotsInUse == 0 && fi.PolicyRefsDraining == 0 && fi.PolicyRefsActive == 0)
	add("고루틴 복귀(최종 ≤ 기준 + 10)", fmt.Sprintf("기준 %d, 최종 %d", b.Goroutines, fi.Goroutines), b.Goroutines > 0 && fi.Goroutines <= b.Goroutines+10)
	add("엔진 재기동 없음", in.Checks.StartedBefore+" → "+in.Checks.StartedAfter, in.Checks.StartedBefore != "" && in.Checks.StartedBefore == in.Checks.StartedAfter)
	add("중간 정책 교체 적용", fmt.Sprintf("성공한 활성화 %d회", in.Checks.Reloads), in.Checks.Reloads == 1)
	return out
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func load(dir string, warmup int) (Inputs, error) {
	in := Inputs{WarmupSeconds: warmup}
	for name, v := range map[string]any{"result.json": &in.Result, "baseline.json": &in.Baseline, "final.json": &in.Final, "checks.json": &in.Checks} {
		if err := readJSON(filepath.Join(dir, name), v); err != nil {
			return in, fmt.Errorf("%s: %w", name, err)
		}
	}
	f, err := os.Open(filepath.Join(dir, "samples.jsonl"))
	if err != nil {
		return in, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var s sampleLine
		if json.Unmarshal(sc.Bytes(), &s) == nil {
			in.Samples = append(in.Samples, s)
		}
	}
	return in, sc.Err()
}

func render(w io.Writer, in Inputs, cs []Check) bool {
	ok := true
	fmt.Fprintf(w, "실제 송신 %.1f RPS, 정상 요청 %d건, 전체 p95 %.1f ms, 구간 %d개\n\n", in.Result.ActualRPS, in.Result.Completed, in.Result.P95ms, len(in.Result.Series))
	fmt.Fprintln(w, "| 기준 | 관측 | 판정 |")
	fmt.Fprintln(w, "|---|---|---|")
	for _, c := range cs {
		v := "통과"
		if !c.Pass {
			v, ok = "실패", false
		}
		fmt.Fprintf(w, "| %s | %s | %s |\n", c.Name, c.Observed, v)
	}
	return ok
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: soak OUTDIR")
		os.Exit(2)
	}
	in, err := load(os.Args[1], 60)
	if err != nil {
		fmt.Fprintln(os.Stderr, "soak:", err)
		os.Exit(1)
	}
	if !render(os.Stdout, in, judge(in)) {
		os.Exit(1)
	}
}
