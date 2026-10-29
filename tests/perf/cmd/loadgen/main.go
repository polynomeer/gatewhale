// Command loadgen is the open-loop load generator of the performance
// experiments (docs/11, S5-05). It sends requests at a fixed arrival rate
// whatever the server does, and measures each latency from the request's
// scheduled send time, so a slow server cannot hide its delay by slowing
// the generator down (coordinated omission). For the measurement window
// only it reports the send rate actually achieved (from real dispatch
// times), how late dispatches were, latency percentiles of successful
// responses (and of all responses), its own CPU time, and the CPU time and
// peak memory of the named containers read from the Docker Engine API at
// the window's edges.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type result struct {
	Label          string         `json:"label"`
	TargetRPS      float64        `json:"target_rps"`
	BodyBytes      int            `json:"body_bytes"`
	WarmupSeconds  float64        `json:"warmup_seconds"`
	MeasureSeconds float64        `json:"measure_seconds"`
	Sent           int            `json:"sent"`
	Completed      int            `json:"completed"`
	ActualRPS      float64        `json:"actual_rps"`
	LateStarts     int            `json:"late_starts"`
	LagP99ms       float64        `json:"dispatch_lag_p99_ms"`
	LagMaxMs       float64        `json:"dispatch_lag_max_ms"`
	Errors         int            `json:"errors"`
	Statuses       map[string]int `json:"statuses"`
	// Percentiles of 200 responses; P95Allms includes errors, which can
	// be fast (503 overload) or slow (504 timeout).
	P50ms    float64   `json:"p50_ms"`
	P95ms    float64   `json:"p95_ms"`
	P99ms    float64   `json:"p99_ms"`
	MaxMs    float64   `json:"max_ms"`
	P95Allms float64   `json:"p95_all_ms"`
	Start    time.Time `json:"start"`
	// LoadgenCPUSeconds is this process's CPU time in the window.
	LoadgenCPUSeconds float64                  `json:"loadgen_cpu_seconds"`
	Containers        map[string]*containerUse `json:"containers"`
	// AttackStatuses counts the attack requests of -attack-every, kept out
	// of every other figure (S6-10).
	AttackStatuses map[string]int `json:"attack_statuses,omitempty"`
	// Series has one entry per -series interval of the window (S6-10).
	Series []interval `json:"series,omitempty"`
}

// interval summarizes the normal requests scheduled in one series slot.
type interval struct {
	StartSeconds float64        `json:"start_seconds"`
	Completed    int            `json:"completed"`
	Errors       int            `json:"errors"`
	P50ms        float64        `json:"p50_ms"`
	P95ms        float64        `json:"p95_ms"`
	P99ms        float64        `json:"p99_ms"`
	Attacks      map[string]int `json:"attack_statuses,omitempty"`
}

// sample is one completed request of the window, for the series.
type sample struct {
	at     time.Duration // scheduled time after the window began
	ms     float64
	ok     bool
	attack bool
	status string
}

type containerUse struct {
	CPUSeconds  float64 `json:"cpu_seconds"`
	MaxMemBytes uint64  `json:"max_mem_bytes"`
	startNs     uint64
}

// dockerStats reads one container's cumulative CPU nanoseconds and current
// memory from the Docker Engine API.
func dockerStats(c *http.Client, name string) (cpuNs, mem uint64, err error) {
	resp, err := c.Get("http://docker/v1.48/containers/" + name + "/stats?stream=false&one-shot=true")
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	var v struct {
		CPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
		} `json:"cpu_stats"`
		Memory struct {
			Usage uint64 `json:"usage"`
		} `json:"memory_stats"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return 0, 0, err
	}
	return v.CPU.Usage.Total, v.Memory.Usage, nil
}

func selfCPU() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e9
}

// body returns a benign JSON document of exactly n bytes: an array of
// objects with text fields of at most about 1 KiB, so every size stays
// within the policy's per-field and key-count limits (a single huge string
// would be rejected as over-limit input, not inspected).
func body(n int) []byte {
	if n == 0 {
		return nil
	}
	const head, tail, open, close = `{"items":[`, `]}`, `{"text":"`, `"}`
	words := strings.Repeat("whales migrate along the coast ", 40)
	var b strings.Builder
	b.WriteString(head)
	for {
		left := n - b.Len() - len(tail)
		if b.Len() > len(head) {
			left-- // the comma before the next item
		}
		if left < len(open)+len(close)+1 {
			break
		}
		if b.Len() > len(head) {
			b.WriteByte(',')
		}
		fill := min(left-len(open)-len(close), 1000)
		b.WriteString(open + words[:fill] + close)
	}
	b.WriteString(tail)
	// Pad with spaces (valid JSON whitespace) to the exact size.
	out := b.String()
	if len(out) < n {
		out = out[:len(out)-len(tail)] + strings.Repeat(" ", n-len(out)) + tail
	}
	return []byte(out)
}

func percentile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return -1 // no sample; JSON has no NaN
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	return sorted[i]
}

func main() {
	url := flag.String("url", "http://127.0.0.1:10000", "proxy base URL")
	host := flag.String("host", "app.gatewhale.test", "Host header")
	rps := flag.Float64("rps", 100, "arrival rate in requests per second")
	size := flag.Int("body", 0, "JSON body bytes; 0 sends GET /search")
	warmup := flag.Duration("warmup", 15*time.Second, "warm-up, not measured")
	measure := flag.Duration("measure", 60*time.Second, "measurement window")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request timeout")
	label := flag.String("label", "", "label recorded with the result")
	containers := flag.String("containers", "", "comma-separated container names whose CPU and memory to measure")
	socket := flag.String("docker-socket", "/var/run/docker.sock", "Docker Engine API socket")
	attackEvery := flag.Int("attack-every", 0, "send every Nth request as an attack the policy must block (0: none)")
	attackID := flag.String("attack-test-id", "soak-attack", "X-Gatewhale-Test-Id of attack requests, so the origin can prove none arrived")
	seriesEvery := flag.Duration("series", 0, "also report the window in slots of this length (0: off)")
	flag.Parse()
	docker := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
		}}}

	payload := body(*size)
	client := &http.Client{Timeout: *timeout, Transport: &http.Transport{MaxIdleConnsPerHost: 512, MaxConnsPerHost: 512, DisableCompression: true}}
	interval := time.Duration(float64(time.Second) / *rps)
	start := time.Now()
	measureFrom := start.Add(*warmup)
	end := measureFrom.Add(*measure)

	var mu sync.Mutex
	var lat, latAll, lags []float64
	var firstSend, lastSend time.Time
	res := result{Label: *label, TargetRPS: *rps, BodyBytes: *size, WarmupSeconds: warmup.Seconds(), MeasureSeconds: measure.Seconds(),
		Statuses: map[string]int{}, Start: start.UTC(), Containers: map[string]*containerUse{}}
	if *attackEvery > 0 {
		res.AttackStatuses = map[string]int{}
	}
	var samples []sample
	var names []string
	if *containers != "" {
		names = strings.Split(*containers, ",")
	}
	// Container CPU is read exactly at the window's edges; memory is
	// sampled every second inside it.
	var cpuStart float64
	windowStarted := false
	stopSampling := make(chan struct{})
	samplingDone := make(chan struct{})
	beginWindow := func() {
		windowStarted = true
		cpuStart = selfCPU()
		for _, n := range names {
			ns, mem, err := dockerStats(docker, n)
			if err != nil {
				fmt.Fprintln(os.Stderr, "loadgen: docker stats:", err)
				os.Exit(1)
			}
			res.Containers[n] = &containerUse{startNs: ns, MaxMemBytes: mem}
		}
		go func() {
			defer close(samplingDone)
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-stopSampling:
					return
				case <-t.C:
					for _, n := range names {
						if _, mem, err := dockerStats(docker, n); err == nil {
							mu.Lock()
							res.Containers[n].MaxMemBytes = max(res.Containers[n].MaxMemBytes, mem)
							mu.Unlock()
						}
					}
				}
			}
		}()
	}
	var wg sync.WaitGroup
	for i := 0; ; i++ {
		at := start.Add(time.Duration(i) * interval)
		if !at.Before(end) {
			break
		}
		if d := time.Until(at); d > 0 {
			time.Sleep(d)
		}
		measured := !at.Before(measureFrom)
		attack := *attackEvery > 0 && i%*attackEvery == *attackEvery-1
		if measured && !windowStarted {
			beginWindow()
		}
		now := time.Now()
		lag := now.Sub(at)
		if measured && !attack {
			mu.Lock()
			res.Sent++
			if lag > interval {
				res.LateStarts++
			}
			lags = append(lags, float64(lag.Microseconds())/1000)
			if firstSend.IsZero() {
				firstSend = now
			}
			lastSend = now
			mu.Unlock()
		}
		wg.Add(1)
		go func(at time.Time, measured, attack bool) {
			defer wg.Done()
			var req *http.Request
			switch {
			case attack:
				// A classic SQL injection in the query: PL1 blocks it.
				req, _ = http.NewRequest(http.MethodGet, *url+"/search?q=1%27%20OR%20%271%27%3D%271", nil)
				req.Header.Set("X-Gatewhale-Test-Id", *attackID)
			case payload == nil:
				req, _ = http.NewRequest(http.MethodGet, *url+"/search?q=whale+watching", nil)
			default:
				req, _ = http.NewRequest(http.MethodPost, *url+"/api/perf", bytes.NewReader(payload))
				req.Header.Set("Content-Type", "application/json")
			}
			req.Host = *host
			resp, err := client.Do(req)
			status := "error"
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				status = fmt.Sprint(resp.StatusCode)
			}
			// Latency counts from the scheduled send time.
			ms := float64(time.Since(at).Microseconds()) / 1000
			if !measured {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if *seriesEvery > 0 {
				samples = append(samples, sample{at: at.Sub(measureFrom), ms: ms, ok: status == "200", attack: attack, status: status})
			}
			if attack {
				res.AttackStatuses[status]++
				return
			}
			res.Statuses[status]++
			res.Completed++
			latAll = append(latAll, ms)
			if status != "200" {
				res.Errors++
				return
			}
			lat = append(lat, ms)
		}(at, measured, attack)
	}
	// The window ends at its scheduled end: container CPU is read now, so
	// requests still finishing afterwards are not counted twice in a row.
	if windowStarted {
		res.LoadgenCPUSeconds = selfCPU() - cpuStart
		close(stopSampling)
		<-samplingDone
		for _, n := range names {
			if ns, mem, err := dockerStats(docker, n); err == nil {
				c := res.Containers[n]
				c.CPUSeconds = float64(ns-c.startNs) / 1e9
				c.MaxMemBytes = max(c.MaxMemBytes, mem)
			}
		}
	}
	wg.Wait()
	sort.Float64s(lat)
	sort.Float64s(latAll)
	sort.Float64s(lags)
	if d := lastSend.Sub(firstSend).Seconds(); d > 0 && res.Sent > 1 {
		res.ActualRPS = float64(res.Sent-1) / d
	}
	res.LagP99ms = percentile(lags, 0.99)
	if len(lags) > 0 {
		res.LagMaxMs = lags[len(lags)-1]
	}
	res.P50ms, res.P95ms, res.P99ms = percentile(lat, 0.50), percentile(lat, 0.95), percentile(lat, 0.99)
	res.P95Allms = percentile(latAll, 0.95)
	if len(lat) > 0 {
		res.MaxMs = lat[len(lat)-1]
	}
	if *seriesEvery > 0 {
		res.Series = series(samples, *seriesEvery, *measure)
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
	if res.Completed == 0 {
		os.Exit(1)
	}
}

// series groups the window's samples into slots of length every by their
// scheduled time; percentiles are of successful normal requests.
func series(samples []sample, every, window time.Duration) []interval {
	n := int((window + every - 1) / every)
	out := make([]interval, n)
	lat := make([][]float64, n)
	for i := range out {
		out[i].StartSeconds = (time.Duration(i) * every).Seconds()
	}
	for _, s := range samples {
		i := int(s.at / every)
		if i < 0 || i >= n {
			continue
		}
		if s.attack {
			if out[i].Attacks == nil {
				out[i].Attacks = map[string]int{}
			}
			out[i].Attacks[s.status]++
			continue
		}
		out[i].Completed++
		if !s.ok {
			out[i].Errors++
			continue
		}
		lat[i] = append(lat[i], s.ms)
	}
	for i := range out {
		sort.Float64s(lat[i])
		out[i].P50ms, out[i].P95ms, out[i].P99ms = percentile(lat[i], 0.50), percentile(lat[i], 0.95), percentile(lat[i], 0.99)
	}
	return out
}
