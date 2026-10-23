package extproc

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

func TestMemoryGateRefusesAtTheThreshold(t *testing.T) {
	var used atomic.Uint64
	g, err := NewMemoryGate(1000, 0.75, used.Load)
	if err != nil {
		t.Fatal(err)
	}
	if g.Threshold() != 750 || g.Limit() != 1000 {
		t.Fatalf("threshold %d limit %d", g.Threshold(), g.Limit())
	}
	used.Store(749)
	g.Update()
	if !g.admit() {
		t.Fatal("refused below the threshold")
	}
	used.Store(750)
	g.Update()
	if g.admit() || g.Refused() != 1 || g.Used() != 750 {
		t.Fatalf("at the threshold: refused=%d used=%d", g.Refused(), g.Used())
	}
	for _, c := range []struct {
		limit uint64
		share float64
	}{{0, 0.75}, {1000, 0}, {1000, 1}} {
		if _, err := NewMemoryGate(c.limit, c.share, used.Load); err == nil {
			t.Errorf("limit %d share %v accepted", c.limit, c.share)
		}
	}
	if GoMemory() == 0 {
		t.Fatal("GoMemory read nothing")
	}
}

// Above the threshold the gate returns freed memory at most once a second
// and admits again as soon as the reading falls.
func TestMemoryGateReclaims(t *testing.T) {
	var used atomic.Uint64
	used.Store(900)
	reclaims := 0
	g, _ := NewMemoryGate(1000, 0.75, used.Load)
	g.reclaim = func() { reclaims++; used.Store(100) }
	g.lastReclaim = time.Time{}
	used.Store(900)
	g.Update()
	if reclaims != 1 || !g.admit() {
		t.Fatalf("reclaims %d, used %d", reclaims, g.Used())
	}
	used.Store(900)
	g.reclaim = func() { reclaims++ }
	g.Update()
	if reclaims != 1 || g.admit() {
		t.Fatalf("a second reclaim within a second: reclaims %d", reclaims)
	}
}

func TestCgroupUsageExcludesInactiveFiles(t *testing.T) {
	dir := t.TempDir()
	if _, ok := CgroupUsage(dir); ok {
		t.Fatal("usage read outside a cgroup")
	}
	os.WriteFile(filepath.Join(dir, "memory.current"), []byte("1000\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "memory.stat"), []byte("anon 600\nfile 400\ninactive_file 300\n"), 0o600)
	if v, ok := CgroupUsage(dir); !ok || v != 700 {
		t.Fatalf("usage %d %v, want 700", v, ok)
	}
	if v := NodeMemory(dir)(); v < 700 {
		t.Fatalf("node memory %d below the cgroup usage", v)
	}
}

func TestCgroupMemoryLimit(t *testing.T) {
	dir := t.TempDir()
	write := func(v string) string {
		p := filepath.Join(dir, "memory.max")
		os.WriteFile(p, []byte(v), 0o600)
		return p
	}
	if l, ok, err := CgroupMemoryLimit(write("4294967296\n")); err != nil || !ok || l != 4<<30 {
		t.Fatalf("number: %d %v %v", l, ok, err)
	}
	if _, ok, err := CgroupMemoryLimit(write("max\n")); err != nil || ok {
		t.Fatalf("max: %v %v", ok, err)
	}
	if _, ok, err := CgroupMemoryLimit(filepath.Join(dir, "missing")); err != nil || ok {
		t.Fatalf("missing: %v %v", ok, err)
	}
	if _, _, err := CgroupMemoryLimit(write("lots")); err == nil {
		t.Fatal("garbage accepted")
	}
}

// NF03: above the threshold a new request is refused with 503 overloaded
// and never forwarded; below it the same request is inspected.
func TestMemoryGateRefusesWithoutForwarding(t *testing.T) {
	var used atomic.Uint64
	gate, _ := NewMemoryGate(1000, 0.75, used.Load)
	cfg := testConfig(t)
	cfg.Memory = gate
	c, cl, logs := startServerCfg(t, storeWith(t, testPolicy("block", testSiteID)), cfg)

	used.Store(800)
	gate.Update()
	s := open(t, c)
	assertImmediate(t, exchange(t, s, headersMsg("/api", true)), 503)
	s.CloseSend()
	if v := cl.waitClosed(t); v[0].Forwarded() || v[0].Reason != inspection.ReasonOverloaded {
		t.Fatalf("verdict = %+v", v[0])
	}
	if !strings.Contains(logs.String(), "memory above the admission threshold") || gate.Refused() != 1 {
		t.Fatalf("refusal not recorded: refused=%d", gate.Refused())
	}
	if cfg.Slots.InUse() != 0 {
		t.Fatal("a refused request holds a slot")
	}

	used.Store(100)
	gate.Update()
	s = open(t, c)
	exchange(t, s, headersMsg("/api", false))
	if resp := exchange(t, s, bodyMsg("a=1", true)); resp.GetRequestBody() == nil {
		t.Fatalf("response = %v", resp)
	}
	s.CloseSend()
	cl.waitClosed(t)
}
