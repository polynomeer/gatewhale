package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

func validDoc(mutate func(map[string]any)) []byte {
	doc := map[string]any{
		"schema_version": 1,
		"site_id":        "00000000-0000-4000-8000-000000000001",
		"route_id":       "00000000-0000-4000-8000-000000000101",
		"mode":           "block",
		"failure_mode":   "fail_closed",
		"crs":            map[string]any{"paranoia_level": 1, "inbound_threshold": 5},
		"limits": map[string]any{
			"body_bytes": 1048576, "json_depth": 32, "json_keys": 1000, "field_count": 1000,
			"field_name_bytes": 256, "field_value_bytes": 65536, "multipart_parts": 32, "multipart_header_bytes": 8192,
		},
		"allowed_methods": []string{"GET", "POST"},
		"content_types":   []string{"application/json"},
		"exceptions":      []any{},
	}
	if mutate != nil {
		mutate(doc)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return b
}

func TestParseValid(t *testing.T) {
	p, err := Parse(validDoc(nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != "block" || p.CRS.ParanoiaLevel != 1 || p.Limits.BodyBytes != 1<<20 {
		t.Fatalf("parsed %+v", p)
	}
}

func TestParseRejects(t *testing.T) {
	limits := func(k string, v any) func(map[string]any) {
		return func(d map[string]any) { d["limits"].(map[string]any)[k] = v }
	}
	cases := map[string][]byte{
		"unknown field":       validDoc(func(d map[string]any) { d["seclang"] = "SecRule ARGS ..." }),
		"fail open":           validDoc(func(d map[string]any) { d["failure_mode"] = "fail_open" }),
		"unknown mode":        validDoc(func(d map[string]any) { d["mode"] = "monitor" }),
		"PL3":                 validDoc(func(d map[string]any) { d["crs"] = map[string]any{"paranoia_level": 3, "inbound_threshold": 5} }),
		"threshold 10":        validDoc(func(d map[string]any) { d["crs"] = map[string]any{"paranoia_level": 1, "inbound_threshold": 10} }),
		"body over 1 MiB":     validDoc(limits("body_bytes", 1<<20+1)),
		"zero json depth":     validDoc(limits("json_depth", 0)),
		"missing limit":       validDoc(func(d map[string]any) { delete(d["limits"].(map[string]any), "json_keys") }),
		"uppercase uuid":      validDoc(func(d map[string]any) { d["site_id"] = "0000000A-0000-4000-8000-000000000001" }),
		"duplicate method":    validDoc(func(d map[string]any) { d["allowed_methods"] = []string{"GET", "GET"} }),
		"unsupported method":  validDoc(func(d map[string]any) { d["allowed_methods"] = []string{"TRACE"} }),
		"no content types":    validDoc(func(d map[string]any) { d["content_types"] = []string{} }),
		"multipart not yet":   validDoc(func(d map[string]any) { d["content_types"] = []string{"multipart/form-data"} }),
		"exceptions not yet":  validDoc(func(d map[string]any) { d["exceptions"] = []any{map[string]any{"id": "x"}} }),
		"schema version 2":    validDoc(func(d map[string]any) { d["schema_version"] = 2 }),
		"trailing data":       append(validDoc(nil), []byte(` {}`)...),
		"not an object":       []byte(`[]`),
		"duplicate key":       []byte(strings.Replace(string(validDoc(nil)), `"mode":"block"`, `"mode":"block","mode":"detect_only"`, 1)),
		"case variant key":    []byte(strings.Replace(string(validDoc(nil)), `"mode":"block"`, `"mode":"block","MODE":"detect_only"`, 1)),
		"case only key":       []byte(strings.Replace(string(validDoc(nil)), `"site_id"`, `"Site_ID"`, 1)),
		"nested duplicate":    []byte(strings.Replace(string(validDoc(nil)), `"paranoia_level":1`, `"paranoia_level":1,"paranoia_level":2`, 1)),
		"nested case variant": []byte(strings.Replace(string(validDoc(nil)), `"body_bytes":1048576`, `"Body_Bytes":1048576`, 1)),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(b); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The documented example uses multipart, which the engine refuses until
// S2-03; with that one change it must load.
func TestDocumentedExampleLoads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "policy.detect-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "multipart") {
		t.Fatalf("example err = %v, want the multipart refusal", err)
	}
	var doc map[string]any
	json.Unmarshal(b, &doc)
	doc["content_types"] = []string{"application/json", "application/x-www-form-urlencoded"}
	b, _ = json.Marshal(doc)
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

type nopEngine struct{ cfg EngineConfig }

func (nopEngine) NewRequest() inspection.Inspector { return nil }

func factory(calls *int) EngineFactory {
	return func(cfg EngineConfig) (inspection.Engine, error) {
		*calls++
		return nopEngine{cfg}, nil
	}
}

func TestBuildCompilesAndSharesEngines(t *testing.T) {
	calls := 0
	other := validDoc(func(d map[string]any) {
		d["route_id"] = "00000000-0000-4000-8000-000000000102"
		d["mode"] = "detect_only"
	})
	pl2 := validDoc(func(d map[string]any) {
		d["route_id"] = "00000000-0000-4000-8000-000000000103"
		d["crs"] = map[string]any{"paranoia_level": 2, "inbound_threshold": 5}
	})
	snap, err := Build([][]byte{validDoc(nil), other, pl2}, factory(&calls))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("factory called %d times, want 2 (PL1 shared, PL2 separate)", calls)
	}
	st := &Store{}
	st.Activate(snap)
	l, _ := st.Acquire()
	defer l.Release()
	c, ok := l.Policy("00000000-0000-4000-8000-000000000102")
	if !ok || c.Settings.Mode != inspection.ModeDetectOnly || c.Settings.Limits.MaxBodyBytes != 1<<20 || len(c.Hash) != 64 {
		t.Fatalf("compiled = %+v", c)
	}
	if _, ok := l.Policy("00000000-0000-4000-8000-000000000999"); ok {
		t.Fatal("unknown route resolved")
	}
}

func TestBuildRejects(t *testing.T) {
	calls := 0
	if _, err := Build(nil, factory(&calls)); err == nil {
		t.Error("empty set accepted")
	}
	if _, err := Build([][]byte{validDoc(nil), validDoc(nil)}, factory(&calls)); err == nil {
		t.Error("two policies for one route accepted")
	}
	failing := func(EngineConfig) (inspection.Engine, error) { return nil, errors.New("compile failed") }
	if _, err := Build([][]byte{validDoc(nil)}, failing); err == nil {
		t.Error("engine compile failure ignored")
	}
}

func mustSnap(t *testing.T) *Snapshot {
	t.Helper()
	calls := 0
	s, err := Build([][]byte{validDoc(nil)}, factory(&calls))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAcquireWithoutSnapshot(t *testing.T) {
	if _, err := (&Store{}).Acquire(); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("err = %v", err)
	}
}

// A request keeps the snapshot it started with across an activation; the
// old snapshot drains when its last lease is released, and a third
// activation waits for that (docs/03 section 5, INV03, INV06).
func TestLeasePinsSnapshotAcrossActivation(t *testing.T) {
	st := &Store{}
	a, b, c := mustSnap(t), mustSnap(t), mustSnap(t)
	st.Activate(a)

	long, _ := st.Acquire()
	if err := st.Activate(b); err != nil {
		t.Fatal(err)
	}
	if long.snap != a {
		t.Fatal("lease moved to the new snapshot")
	}
	fresh, _ := st.Acquire()
	if fresh.snap != b {
		t.Fatal("new request did not get the new snapshot")
	}
	if err := st.Activate(c); !errors.Is(err, ErrDraining) {
		t.Fatalf("third activation while draining: err = %v", err)
	}
	select {
	case <-a.Drained():
		t.Fatal("drained while a lease is held")
	default:
	}
	if !long.Release() || long.Release() {
		t.Fatal("Release must succeed once and then report false")
	}
	select {
	case <-a.Drained():
	case <-time.After(time.Second):
		t.Fatal("not drained after the last release")
	}
	if err := st.Activate(c); err != nil {
		t.Fatalf("activation after drain: %v", err)
	}
	fresh.Release()
	if active, draining := st.Refs(); active != 0 || draining != 0 {
		t.Fatalf("refs = %d, %d", active, draining)
	}
}

func TestRetiredWithoutLeasesDrainsImmediately(t *testing.T) {
	st := &Store{}
	a, b := mustSnap(t), mustSnap(t)
	st.Activate(a)
	st.Activate(b)
	select {
	case <-a.Drained():
	default:
		t.Fatal("idle snapshot not drained on retirement")
	}
}

func TestConcurrentLeasesBalance(t *testing.T) {
	st := &Store{}
	st.Activate(mustSnap(t))
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				l, err := st.Acquire()
				if err != nil {
					t.Error(err)
					return
				}
				l.Release()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		snap := mustSnap(t)
		for st.Activate(snap) != nil {
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	wg.Wait()
	if active, draining := st.Refs(); active != 0 || draining != 0 {
		t.Fatalf("refs = %d, %d after all releases", active, draining)
	}
}

func TestActivateRefusesReuse(t *testing.T) {
	st := &Store{}
	a, b := mustSnap(t), mustSnap(t)
	if err := st.Activate(nil); err == nil {
		t.Fatal("nil snapshot activated")
	}
	if err := st.Activate(a); err != nil {
		t.Fatal(err)
	}
	if err := st.Activate(a); !errors.Is(err, ErrReused) {
		t.Fatalf("re-activating the current snapshot: err = %v", err)
	}
	st.Activate(b)
	if err := st.Activate(a); !errors.Is(err, ErrReused) {
		t.Fatalf("re-activating a retired snapshot: err = %v", err)
	}
	// Normal traffic keeps working and nothing double-closes.
	for i := 0; i < 3; i++ {
		l, err := st.Acquire()
		if err != nil {
			t.Fatal(err)
		}
		l.Release()
	}
}
