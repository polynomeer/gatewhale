package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/policy"
)

func TestSelectInspector(t *testing.T) {
	cases := []struct {
		profile, name string
		crash         bool
		ok            bool
	}{
		{"development", "s0-marker", false, true},
		{"development", "s0-marker", true, true},
		{"production", "s0-marker", true, false},
		{"production", "s0-marker", false, false},
		{"development", "", false, false},
		{"production", "", false, false},
		{"", "s0-marker", false, false},
		{"development", "allow-all", false, false},
		{"development", "coraza-crs", false, true},
		{"production", "coraza-crs", false, true},
		{"production", "coraza-nocrs", false, false},
		{"development", "coraza-nocrs", false, true},
		{"development", "coraza-crs", true, false},
	}
	for _, c := range cases {
		_, err := selectInspector(c.profile, c.name, c.crash, nil, "")
		if (err == nil) != c.ok {
			t.Errorf("selectInspector(%q, %q) err=%v, want ok=%v", c.profile, c.name, err, c.ok)
		}
	}
}

func TestLoadPolicies(t *testing.T) {
	factory, err := selectInspector("development", "coraza-crs", false, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadPolicies("", factory); err == nil {
		t.Error("empty -policy-dir accepted")
	}
	if _, err := loadPolicies(t.TempDir(), factory); err == nil {
		t.Error("directory without policies accepted")
	}
	if _, err := loadPolicies(filepath.Join("..", "..", "deploy", "dev", "policies"), factory); err != nil {
		t.Errorf("dev policies do not load with real CRS: %v", err)
	}
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "a.json"), []byte(`{"mode":"block"}`), 0o600)
	if _, err := loadPolicies(bad, factory); err == nil {
		t.Error("invalid policy accepted")
	}
}

// ADR022: the production engine compiles only PL1; the development profile
// keeps PL2 for the CRS regression and performance experiments.
func TestProductionCompilesOnlySupportedParanoiaLevel(t *testing.T) {
	prod, err := selectInspector("production", "coraza-crs", false, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	pl2 := policy.EngineConfig{ParanoiaLevel: 2, InboundThreshold: 5, MaxBodyBytes: 2048}
	if _, err := prod(pl2); err == nil || !strings.Contains(err.Error(), "support scope") {
		t.Fatalf("production PL2 err = %v, want a support scope refusal", err)
	}
	pl1 := pl2
	pl1.ParanoiaLevel = 1
	if _, err := prod(pl1); err != nil {
		t.Fatalf("production PL1: %v", err)
	}
	big := pl1
	big.MaxBodyBytes = 64 << 10
	if _, err := prod(big); err == nil || !strings.Contains(err.Error(), "body_bytes") {
		t.Fatalf("production 64 KiB body limit err = %v, want a support scope refusal", err)
	}
	dev, err := selectInspector("development", "coraza-crs", false, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dev(pl2); err != nil {
		t.Fatalf("development PL2: %v", err)
	}
	if _, err := dev(big); err != nil {
		t.Fatalf("development 64 KiB body limit: %v", err)
	}
}

// T26: the stalled-writer fault is development only and the event queue
// limits must be positive.
func TestEventOutputFlags(t *testing.T) {
	base := []string{"-inspector", "coraza-crs", "-proxy-generation", "1",
		"-node-id", "00000000-0000-4000-8000-0000000000d1", "-policy-dir", filepath.Join("..", "..", "deploy", "dev", "policies"),
		"-listen", "127.0.0.1:0"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{append([]string{"-profile", "production", "-event-output-stall"}, base...), "event-output-stall"},
		{append([]string{"-profile", "development", "-event-queue-events", "0"}, base...), "event-queue"},
		{append([]string{"-profile", "development", "-event-queue-bytes", "-1"}, base...), "event-queue"},
	} {
		if err := run(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("run(%v) err = %v, want %q", c.args, err, c.want)
		}
	}
}

// The event output file is owner-only and never followed through a
// symbolic link.
func TestOpenEventOutput(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "events.jsonl")
	os.WriteFile(p, nil, 0o644)
	f, err := openEventOutput(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	link := filepath.Join(dir, "link")
	os.Symlink(p, link)
	if f, err := openEventOutput(link); err == nil {
		f.Close()
		t.Fatal("a symbolic link was followed")
	}
}

func TestDebugListenRefusedInProduction(t *testing.T) {
	err := run([]string{"-profile", "production", "-inspector", "coraza-crs", "-proxy-generation", "1",
		"-node-id", "00000000-0000-4000-8000-0000000000d1", "-policy-dir", filepath.Join("..", "..", "deploy", "dev", "policies"),
		"-debug-listen", "127.0.0.1:0", "-listen", "127.0.0.1:0"})
	if err == nil || !strings.Contains(err.Error(), "debug-listen") {
		t.Fatalf("err = %v, want debug-listen refusal", err)
	}
}

// A reload swaps the snapshot only when every policy loads and the previous
// snapshot has drained; otherwise the active one stays (T17 precondition).
func TestReloadPolicies(t *testing.T) {
	factory, err := selectInspector("development", "s0-marker", false, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src, _ := os.ReadFile(filepath.Join("..", "..", "deploy", "dev", "policies", "dev-app-root.json"))
	os.WriteFile(filepath.Join(dir, "root.json"), src, 0o600)
	snap, err := loadPolicies(dir, factory)
	if err != nil {
		t.Fatal(err)
	}
	store := &policy.Store{}
	store.Activate(snap)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	lease, _ := store.Acquire()
	before, _ := lease.Policy("00000000-0000-4000-8000-000000000101")

	// An invalid file is refused; the active snapshot is untouched.
	os.WriteFile(filepath.Join(dir, "root.json"), []byte(`{"failure_mode":"fail_open"}`), 0o600)
	if reloadPolicies(dir, factory, store, log) {
		t.Fatal("an invalid policy was activated")
	}
	// A valid change activates; the request holding the old lease keeps it.
	changed := strings.Replace(string(src), `"q",`, `"q", "json.note",`, 1)
	os.WriteFile(filepath.Join(dir, "root.json"), []byte(changed), 0o600)
	if !reloadPolicies(dir, factory, store, log) {
		t.Fatal("a valid change was refused")
	}
	if still, _ := lease.Policy("00000000-0000-4000-8000-000000000101"); still.Hash != before.Hash {
		t.Fatal("an in-flight lease changed policy")
	}
	// While the old snapshot still drains, another reload waits for it
	// and then applies.
	done := make(chan bool)
	go func() { done <- reloadPolicies(dir, factory, store, log) }()
	select {
	case <-done:
		t.Fatal("a reload during draining did not wait")
	case <-time.After(200 * time.Millisecond):
	}
	lease.Release()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("the deferred reload failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the deferred reload did not run after draining")
	}
	l2, _ := store.Acquire()
	defer l2.Release()
	if now, _ := l2.Policy("00000000-0000-4000-8000-000000000101"); now.Hash == before.Hash {
		t.Fatal("new requests still see the old policy")
	}
}

// Production loads only signed bundles; local policy files are a
// development convenience (docs/09 section 4).
func TestPolicySourceFlags(t *testing.T) {
	base := []string{"-inspector", "coraza-crs", "-proxy-generation", "1", "-node-id", "00000000-0000-4000-8000-0000000000d1", "-listen", "127.0.0.1:0"}
	devPolicies := filepath.Join("..", "..", "deploy", "dev", "policies")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"-profile", "production", "-policy-dir", devPolicies}, "development profile"},
		{[]string{"-profile", "development"}, "exactly one"},
		{[]string{"-profile", "development", "-policy-dir", devPolicies, "-bundle-dir", t.TempDir()}, "exactly one"},
		{[]string{"-profile", "production", "-bundle-dir", t.TempDir()}, "-trust-dir"},
		{[]string{"-profile", "production", "-bundle-dir", t.TempDir(), "-trust-dir", t.TempDir(), "-control-url", "http://control:8444",
			"-node-cert", "c", "-node-key", "k", "-control-ca", "ca"}, "https"},
		{[]string{"-profile", "production", "-bundle-dir", t.TempDir(), "-trust-dir", t.TempDir(), "-control-url", "https://control:8444/x",
			"-node-cert", "c", "-node-key", "k", "-control-ca", "ca"}, "https"},
		{[]string{"-profile", "production", "-bundle-dir", t.TempDir(), "-trust-dir", t.TempDir(), "-control-url", "https://control:8444",
			"-node-cert", "c", "-node-key", "k", "-control-ca", "ca"}, "no trusted keys"},
	}
	for _, tc := range cases {
		err := run(append(append([]string{}, base...), tc.args...))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err %v, want %q", tc.args, err, tc.want)
		}
	}
}

// The go-ftw log carries markers and rule IDs only, and the flag is
// refused outside the development profile (S5-04a).
func TestFTWLog(t *testing.T) {
	var b strings.Builder
	l := &ftwLog{w: &b, header: "X-CRS-Test"}
	l.trace("", []int{920350, 949110})
	l.trace("abc-start\n[id \"1\"]", []int{913100})
	want := "gatewhale-ftw [id \"920350\"]\ngatewhale-ftw [id \"949110\"]\ngatewhale-ftw marker X-CRS-Test: abc-start__id__1__\n"
	if b.String() != want {
		t.Fatalf("log %q, want %q", b.String(), want)
	}
	err := run([]string{"-profile", "production", "-inspector", "coraza-crs", "-proxy-generation", "1",
		"-node-id", "00000000-0000-4000-8000-0000000000d1", "-ftw-log", t.TempDir() + "/ftw.log", "-listen", "127.0.0.1:0"})
	if err == nil || !strings.Contains(err.Error(), "-ftw-log") {
		t.Fatalf("err %v, want -ftw-log refusal", err)
	}
}

// NF03 (ADR023): production needs a known memory limit; development runs
// without the gate when none is known; the smaller of the flag and the
// cgroup limit wins; shares must leave room below 80%.
func TestMemoryGateSetup(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	none := t.TempDir()
	if _, err := memoryGate("production", 0, 0.75, 0.70, none, true, log); err == nil {
		t.Fatal("production without a memory limit started")
	}
	if g, err := memoryGate("development", 0, 0.75, 0.70, none, true, log); err != nil || g != nil {
		t.Fatalf("development without a limit: %v %v", g, err)
	}
	cg := t.TempDir()
	os.WriteFile(filepath.Join(cg, "memory.max"), []byte("4294967296\n"), 0o600)
	g, err := memoryGate("production", 0, 0.75, 0.70, cg, true, log)
	if err != nil || g.Limit() != 4<<30 || g.Threshold() != 3<<30 {
		t.Fatalf("cgroup limit: %v %+v", err, g)
	}
	if g, err := memoryGate("production", 8<<30, 0.75, 0.70, cg, true, log); err != nil || g.Limit() != 4<<30 {
		t.Fatalf("a flag above the cgroup limit must not raise it: %v %v", g, err)
	}
	if g, err := memoryGate("production", 1<<30, 0.75, 0.70, cg, true, log); err != nil || g.Limit() != 1<<30 {
		t.Fatalf("a smaller flag wins: %v %v", g, err)
	}
	if g, err := memoryGate("production", 1<<30, 0.75, 0.70, none, true, log); err != nil || g.Limit() != 1<<30 {
		t.Fatalf("explicit limit without a cgroup: %v %v", g, err)
	}
	for _, s := range [][2]float64{{0.75, 0.75}, {0.8, 0.7}, {0.75, 0}} {
		if _, err := memoryGate("production", 1<<30, s[0], s[1], none, true, log); err == nil {
			t.Errorf("shares admission=%v soft=%v accepted", s[0], s[1])
		}
	}
}
