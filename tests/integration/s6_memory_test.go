//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// metricValue returns the value of the first series of a metric family,
// whatever its labels.
func metricValue(body, name string) float64 {
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `(?:\{[^}]*\})? (\S+)$`).FindStringSubmatch(body)
	if m == nil {
		return -1
	}
	v, _ := strconv.ParseFloat(m[1], 64)
	return v
}

// engineStartedAt identifies the running engine process: a kill and
// restart changes it, whatever Docker's restart counters say.
func engineStartedAt(t *testing.T) string {
	t.Helper()
	id, err := exec.Command("docker", "compose", "-f", composeFile, "ps", "-a", "-q", "engine").Output()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.StartedAt}}", strings.TrimSpace(string(id))).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// largeJSON builds a benign JSON body of about n bytes with values under
// the field value limit.
func largeJSON(n int) []byte {
	var b strings.Builder
	b.WriteString(`{"items":[`)
	value := strings.Repeat("plain words for a long article ", 29)
	for i := 0; b.Len() < n-len(value)-16; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"t":%q}`, value)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

// S6-04, NF03 (ADR023): under a memory flood the engine refuses new
// inspections with 503 overloaded before its memory reaches the container
// limit, nothing refused reaches the origin, the same engine process
// survives, and requests pass again once memory falls. Run with make
// test-memory, which starts the engine with a small container memory limit,
// the reference node's 4 slots, and garbage collection loose enough for
// memory to reach the threshold.
func TestS6MemoryAdmission(t *testing.T) {
	requireInspector(t, "coraza-crs")
	m := scrapeMetrics(t)
	limit := metricValue(m, "gatewhale_memory_limit_bytes")
	threshold := metricValue(m, "gatewhale_memory_admission_threshold_bytes")
	if limit <= 0 || limit > 1<<30 {
		t.Skipf("needs a small engine memory limit (make test-memory); limit %v", limit)
	}
	refusedBefore := metricValue(m, "gatewhale_memory_refused_total")
	started := engineStartedAt(t)
	sameProcess := func(when string) {
		t.Helper()
		if got := engineStartedAt(t); got != started {
			t.Fatalf("%s: the engine was restarted (started %s, now %s)", when, started, got)
		}
	}

	// Watch the engine's own memory reading during the flood.
	var peak float64
	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			resp, err := http.Get(engineMetricsURL + "/metrics")
			if err != nil {
				continue
			}
			var b strings.Builder
			buf := make([]byte, 32<<10)
			for {
				n, err := resp.Body.Read(buf)
				b.Write(buf[:n])
				if err != nil {
					break
				}
			}
			resp.Body.Close()
			if v := metricValue(b.String(), "gatewhale_memory_bytes"); v > peak {
				peak = v
			}
		}
	}()

	body := largeJSON(200 << 10)
	const workers, each = 16, 15
	type sent struct {
		id     string
		status int
	}
	var mu sync.Mutex
	var results []sent
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				id := fmt.Sprintf("S6MEM-%d-%d-%d", time.Now().UnixNano(), w, i)
				status, _ := send(t, http1, id, sendOpts{method: http.MethodPost, path: "/detect/memory", body: body,
					headers: map[string]string{"Content-Type": "application/json"}})
				mu.Lock()
				results = append(results, sent{id, status})
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	// Clients may have their answer (a 504) while admitted inspections
	// still run; the engine must survive those too.
	waitIdle(t)
	close(stop)
	<-watched
	sameProcess("after the flood")

	refused := metricValue(scrapeMetrics(t), "gatewhale_memory_refused_total") - refusedBefore
	counts := map[int]int{}
	for _, r := range results {
		counts[r.status]++
	}
	t.Logf("limit %.0f MiB, threshold %.0f MiB, peak memory %.0f MiB, memory refusals %.0f, statuses %v",
		limit/(1<<20), threshold/(1<<20), peak/(1<<20), refused, counts)
	if refused <= 0 {
		t.Fatalf("the flood never crossed the admission threshold (peak %.0f MiB); raise the load or lower the limit", peak/(1<<20))
	}
	if peak >= limit {
		t.Fatalf("engine memory %.0f reached the limit %.0f", peak, limit)
	}
	for _, r := range results {
		rec := record(t, r.id)
		switch {
		case r.status == http.StatusOK && rec == nil:
			t.Fatalf("%s: 200 without an origin record", r.id)
		case r.status != http.StatusOK && rec != nil:
			t.Fatalf("%s: status %d but the origin received the request", r.id, r.status)
		}
	}

	// Memory falls once the flood ends and requests pass again.
	deadline := time.Now().Add(30 * time.Second)
	for metricValue(scrapeMetrics(t), "gatewhale_memory_bytes") >= threshold {
		if time.Now().After(deadline) {
			t.Fatal("engine memory stayed above the threshold after the flood")
		}
		time.Sleep(200 * time.Millisecond)
	}
	waitIdle(t)
	after := run(t, "S6MEM", "after flood", http1, sendOpts{method: http.MethodPost, path: "/detect/memory", body: []byte(`{"a":"b"}`),
		headers: map[string]string{"Content-Type": "application/json"}})
	assertDelivered(t, after, []byte(`{"a":"b"}`))
	sameProcess("after recovery")
}
