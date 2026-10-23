package extproc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// MemoryGate refuses new inspector calls once the engine's memory passes a
// threshold below the node's memory limit (NF03, ADR023), so overload ends
// in a fast 503 overloaded instead of the kernel killing the engine with
// every request in flight. A background sampler keeps the last reading;
// the request path only loads it.
//
// Above the threshold the sampler also returns freed memory to the
// operating system (at most once a second), so the gate recovers as soon as
// the admitted work ends instead of waiting for the next GC cycle.
type MemoryGate struct {
	limit, threshold uint64
	sample           func() uint64
	reclaim          func()
	lastReclaim      time.Time
	used             atomic.Uint64
	refused          atomic.Int64
}

// NewMemoryGate refuses new work while sample() is at or above share of
// limit. share must be in (0, 1).
func NewMemoryGate(limit uint64, share float64, sample func() uint64) (*MemoryGate, error) {
	if limit == 0 || share <= 0 || share >= 1 || sample == nil {
		return nil, errors.New("extproc: memory gate needs a limit, a share in (0, 1), and a sampler")
	}
	g := &MemoryGate{limit: limit, threshold: uint64(float64(limit) * share), sample: sample, reclaim: debug.FreeOSMemory}
	g.Update()
	return g, nil
}

// Update takes one reading. It is called from one goroutine only.
func (g *MemoryGate) Update() {
	v := g.sample()
	if v >= g.threshold && time.Since(g.lastReclaim) >= time.Second {
		g.lastReclaim = time.Now()
		g.reclaim()
		v = g.sample()
	}
	g.used.Store(v)
}

// Run samples every interval until ctx ends.
func (g *MemoryGate) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.Update()
		}
	}
}

// admit reports whether new work may start, counting a refusal.
func (g *MemoryGate) admit() bool {
	if g.used.Load() < g.threshold {
		return true
	}
	g.refused.Add(1)
	return false
}

// Used reports the last reading in bytes.
func (g *MemoryGate) Used() uint64 { return g.used.Load() }

// Limit reports the memory limit in bytes.
func (g *MemoryGate) Limit() uint64 { return g.limit }

// Threshold reports the reading at which new work is refused.
func (g *MemoryGate) Threshold() uint64 { return g.threshold }

// Refused reports how many inspector calls were refused for memory.
func (g *MemoryGate) Refused() int64 { return g.refused.Load() }

// GoMemory is the memory the Go runtime has mapped and not returned to the
// operating system: the part of the process's resident memory the engine
// controls. It reads runtime/metrics, which does not stop the world.
func GoMemory() uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 || s[1].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return s[0].Value.Uint64() - s[1].Value.Uint64()
}

// NodeMemory returns a sampler of the larger of GoMemory and the cgroup's
// usage without its inactive file cache, the figure the kernel's memory
// limit acts on; outside a cgroup v2 it reads GoMemory alone.
func NodeMemory(cgroupDir string) func() uint64 {
	return func() uint64 {
		v := GoMemory()
		if c, ok := CgroupUsage(cgroupDir); ok && c > v {
			v = c
		}
		return v
	}
}

// CgroupUsage reads memory.current minus memory.stat inactive_file of a
// cgroup v2 directory.
func CgroupUsage(dir string) (uint64, bool) {
	cur, err := os.ReadFile(filepath.Join(dir, "memory.current"))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(cur)), 10, 64)
	if err != nil {
		return 0, false
	}
	if stat, err := os.ReadFile(filepath.Join(dir, "memory.stat")); err == nil {
		for _, l := range strings.Split(string(stat), "\n") {
			if v, ok := strings.CutPrefix(l, "inactive_file "); ok {
				if f, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil && f <= n {
					n -= f
				}
				break
			}
		}
	}
	return n, true
}

// CgroupMemoryLimit reads a cgroup v2 memory.max file. ok is false when the
// file is missing or says "max" (no limit).
func CgroupMemoryLimit(path string) (limit uint64, ok bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	v := strings.TrimSpace(string(b))
	if v == "max" {
		return 0, false, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 {
		return 0, false, fmt.Errorf("cgroup memory.max %q is not a byte count", v)
	}
	return n, true, nil
}
