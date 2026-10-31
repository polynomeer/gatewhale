package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/policy"
)

const (
	nodeID   = "00000000-0000-4000-8000-0000000000e1"
	siteID   = "00000000-0000-4000-8000-000000000001"
	routeID  = "00000000-0000-4000-8000-000000000101"
	policyID = "00000000-0000-4000-8000-0000000000a2"
	ver1     = "00000000-0000-4000-8000-0000000000a3"
	ver2     = "00000000-0000-4000-8000-0000000000b3"
	depID    = "00000000-0000-4000-8000-0000000000d1"
)

var ctx = context.Background()

var deliveries atomic.Int64

// nextDelivery returns a fresh delivery ID.
func nextDelivery() string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", 0xf00000+deliveries.Add(1))
}

func factory(c policy.EngineConfig) (inspection.Engine, error) {
	return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold})
}

func devPolicy(t *testing.T, mode string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../deploy/dev/policies/dev-app-root.json")
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"mode": "block"`, `"mode": "`+mode+`"`, 1))
	canon, _, err := policy.Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	return canon
}

type keys struct {
	signer  bundle.Signer
	trusted map[string]ed25519.PublicKey
}

func newKeys(t *testing.T, id string) keys {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return keys{signer: bundle.Signer{KeyID: id, Key: priv}, trusted: map[string]ed25519.PublicKey{id: pub}}
}

func manifest(version string) bundle.Manifest {
	return bundle.Manifest{SiteID: siteID, PolicyID: policyID, PolicyVersionID: version,
		EngineVersion: buildinfo.EngineVersion, CRSCommit: buildinfo.CRSCommit, ProxyGeneration: 1}
}

func build(t *testing.T, k keys, m bundle.Manifest, doc []byte) ([]byte, string) {
	t.Helper()
	b, d, err := bundle.Build(k.signer, m, doc)
	if err != nil {
		t.Fatal(err)
	}
	return b, d
}

// control is an in-process stand-in for the control plane's node API; the
// real API is exercised in internal/nodeapi.
type control struct {
	mu         sync.Mutex
	desired    nodeproto.Desired
	bundles    map[string][]byte
	acks       []nodeproto.AckRequest
	ackStatus  int
	heartbeats []nodeproto.Heartbeat
}

func (c *control) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case r.Method == "GET" && r.URL.Path == nodeproto.NodesPath+nodeID+"/desired":
		json.NewEncoder(w).Encode(c.desired)
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, nodeproto.BundlesPath):
		b, ok := c.bundles[strings.TrimPrefix(r.URL.Path, nodeproto.BundlesPath)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	case r.Method == "POST" && r.URL.Path == nodeproto.NodesPath+nodeID+"/acks":
		if c.ackStatus != 0 {
			w.WriteHeader(c.ackStatus)
			return
		}
		var a nodeproto.AckRequest
		json.NewDecoder(r.Body).Decode(&a)
		c.acks = append(c.acks, a)
		// Acknowledged commands leave the desired state.
		kept := c.desired.Commands[:0]
		for _, cmd := range c.desired.Commands {
			if cmd.DeliveryID != a.DeliveryID {
				kept = append(kept, cmd)
			}
		}
		c.desired.Commands = kept
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "POST" && r.URL.Path == nodeproto.NodesPath+nodeID+"/heartbeat":
		var h nodeproto.Heartbeat
		json.NewDecoder(r.Body).Decode(&h)
		c.heartbeats = append(c.heartbeats, h)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (c *control) command(delivery, phase, version, digest string, gen int64, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b != nil {
		c.bundles[digest] = b
	}
	c.desired.Generation = gen
	c.desired.Commands = append(c.desired.Commands, nodeproto.Command{DeliveryID: delivery, DeploymentID: depID, SiteID: siteID,
		PolicyID: policyID, VersionID: version, Phase: phase, BundleDigest: digest, BundlePath: nodeproto.BundlesPath + digest,
		ProxyGeneration: 1, Generation: gen, DeadlineAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
}

func (c *control) lastAck(t *testing.T) nodeproto.AckRequest {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.acks) == 0 {
		t.Fatal("no acknowledgement")
	}
	return c.acks[len(c.acks)-1]
}

type harness struct {
	ctl   *control
	srv   *httptest.Server
	dir   string
	keys  keys
	store *policy.Store
	ready bool
}

func newHarness(t *testing.T) *harness {
	h := &harness{ctl: &control{bundles: map[string][]byte{}}, dir: filepath.Join(t.TempDir(), "cache"), keys: newKeys(t, "release-1")}
	h.srv = httptest.NewServer(h.ctl)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) agent(t *testing.T, mutate ...func(*Config)) *Agent {
	t.Helper()
	cache, err := OpenCache(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(h.srv.URL)
	h.store = &policy.Store{}
	h.ready = false
	cfg := Config{NodeID: nodeID, ControlURL: u, Client: h.srv.Client(), Cache: cache, Trusted: h.keys.trusted,
		ProxyGeneration: 1, Factory: factory, Store: h.store, SetReady: func(r bool) { h.ready = r },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, m := range mutate {
		m(&cfg)
	}
	return New(cfg)
}

// activeVersion is the version ID new requests would be judged with.
func (h *harness) activeVersion(t *testing.T) string {
	t.Helper()
	l, err := h.store.Acquire()
	if err != nil {
		return ""
	}
	defer l.Release()
	c, ok := l.Policy(routeID)
	if !ok {
		return ""
	}
	return c.VersionID
}

// deploy prepares and activates a version through the agent.
func (h *harness) deploy(t *testing.T, a *Agent, version string, b []byte, digest string, gen int64) {
	t.Helper()
	h.ctl.command(nextDelivery(), "prepare", version, digest, gen, b)
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if ack := h.ctl.lastAck(t); ack.Phase != "prepared" {
		reason := ""
		if ack.ReasonCode != nil {
			reason = *ack.ReasonCode
		}
		t.Fatalf("prepare ack %+v reason %s", ack, reason)
	}
	if h.activeVersion(t) == version {
		t.Fatal("prepare activated the policy")
	}
	h.ctl.command(nextDelivery(), "activate", version, digest, gen+1, nil)
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if ack := h.ctl.lastAck(t); ack.Phase != "active" || ack.ReasonCode != nil {
		t.Fatalf("activate ack %+v", ack)
	}
}

func TestPrepareActivateRestore(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	if err := a.Restore(); err != nil || h.ready {
		t.Fatalf("empty cache: err %v ready %v", err, h.ready)
	}
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 1)
	if !h.ready || h.activeVersion(t) != ver1 {
		t.Fatalf("after activation: ready %v version %q", h.ready, h.activeVersion(t))
	}
	if err := a.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	hb := h.ctl.heartbeats[len(h.ctl.heartbeats)-1]
	if !hb.Ready || len(hb.ActiveVersions) != 1 || hb.ActiveVersions[0].VersionID != ver1 || hb.ActiveVersions[0].BundleDigest != d1 {
		t.Fatalf("heartbeat %+v", hb)
	}

	// A restart restores the last known good policy without the control
	// plane, verifying it again.
	h.srv.Close()
	a = h.agent(t)
	if err := a.Restore(); err != nil || !h.ready || h.activeVersion(t) != ver1 {
		t.Fatalf("restore: err %v ready %v version %q", err, h.ready, h.activeVersion(t))
	}
}

// The heartbeat carries the engine's resources and event queue state when
// they are supplied.
func TestHeartbeatCarriesResourcesAndEvents(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t, func(c *Config) {
		c.Resources = func() (int64, int64, int64) { return 2, 5, 48 << 20 }
		c.Traffic = func() (string, []nodeproto.RouteTraffic) { return "00000000-0000-4000-8000-0000000b0073", nil }
		c.Events = func() *nodeproto.EventOutput {
			return &nodeproto.EventOutput{Queued: 1, Dropped: map[string]int64{"write_error": 3}}
		}
	})
	if err := a.Restore(); err != nil {
		t.Fatal(err)
	}
	if err := a.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	hb := h.ctl.heartbeats[len(h.ctl.heartbeats)-1]
	if hb.ActiveJobs != 2 || hb.QueueDepth != 5 || hb.RSSBytes != 48<<20 || hb.BootID == "" || hb.Events == nil || hb.Events.Dropped["write_error"] != 3 {
		t.Fatalf("heartbeat %+v events %+v", hb, hb.Events)
	}
}

// T18: a bundle with a bad signature, hash, version, engine, or proxy
// generation is refused with its reason, and the active version stays.
func TestT18BadBundlesKeepTheActiveVersion(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 1)

	doc2 := devPolicy(t, "detect_only")
	otherKeys := newKeys(t, "release-1")
	wrongEngine := manifest(ver2)
	wrongEngine.EngineVersion = "github.com/corazawaf/coraza/v3@v3.0.0"
	wrongProxy := manifest(ver2)
	wrongProxy.ProxyGeneration = 2
	wrongVersion := manifest(ver1)
	otherSite := manifest(ver2)
	otherSite.SiteID = "00000000-0000-4000-8000-000000000002"
	cases := []struct {
		name   string
		bundle func() ([]byte, string)
		reason string
	}{
		{"untrusted signer", func() ([]byte, string) { return build(t, otherKeys, manifest(ver2), doc2) }, nodeproto.ReasonInvalidSignature},
		{"digest differs", func() ([]byte, string) {
			b, _ := build(t, h.keys, manifest(ver2), doc2)
			_, d := build(t, h.keys, manifest(ver2), devPolicy(t, "block"))
			return b, d
		}, nodeproto.ReasonInvalidSignature},
		{"signed for another version", func() ([]byte, string) { return build(t, h.keys, wrongVersion, doc2) }, nodeproto.ReasonInvalidSignature},
		{"signed for another site", func() ([]byte, string) { return build(t, h.keys, otherSite, doc2) }, nodeproto.ReasonInvalidSignature},
		{"another engine", func() ([]byte, string) { return build(t, h.keys, wrongEngine, doc2) }, nodeproto.ReasonIncompatibleGeneration},
		{"another proxy generation", func() ([]byte, string) { return build(t, h.keys, wrongProxy, doc2) }, nodeproto.ReasonIncompatibleGeneration},
	}
	gen := int64(10)
	for _, tc := range cases {
		b, d := tc.bundle()
		for _, phase := range []string{"prepare", "activate"} {
			gen++
			delivery := nextDelivery()
			h.ctl.command(delivery, phase, ver2, d, gen, nil)
			h.ctl.mu.Lock()
			h.ctl.bundles[d] = b
			h.ctl.mu.Unlock()
			if err := a.Sync(ctx); err != nil {
				t.Fatalf("%s %s: %v", tc.name, phase, err)
			}
			ack := h.ctl.lastAck(t)
			if ack.DeliveryID != delivery || ack.Phase != "rejected" || ack.ReasonCode == nil || *ack.ReasonCode != tc.reason {
				t.Fatalf("%s %s: ack %+v", tc.name, phase, ack)
			}
			if h.activeVersion(t) != ver1 || !h.ready {
				t.Fatalf("%s %s: active version %q ready %v", tc.name, phase, h.activeVersion(t), h.ready)
			}
		}
	}
	// None of the refused bundles reached the cache: a restart restores v1.
	a = h.agent(t)
	if err := a.Restore(); err != nil || h.activeVersion(t) != ver1 {
		t.Fatalf("restore after refusals: %v %q", err, h.activeVersion(t))
	}
	entries, _ := os.ReadDir(filepath.Join(h.dir, "bundles"))
	if len(entries) != 1 {
		t.Fatalf("cache holds %d bundles, want only the active one", len(entries))
	}
}

func TestCommandRejections(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 1)

	// Past its deadline.
	h.ctl.command("00000000-0000-4000-8000-0000000000c1", "activate", ver2, d1, 20, nil)
	h.ctl.mu.Lock()
	h.ctl.desired.Commands[0].DeadlineAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	h.ctl.mu.Unlock()
	a.Sync(ctx)
	if ack := h.ctl.lastAck(t); *ack.ReasonCode != nodeproto.ReasonDeadlineExceeded {
		t.Fatalf("expired command: %+v", ack)
	}
	// A policy that does not compile: valid canonical JSON, invalid policy.
	bad, dBad := build(t, h.keys, manifest(ver2), []byte(`{"site_id":"`+siteID+`"}`))
	h.ctl.command("00000000-0000-4000-8000-0000000000c2", "prepare", ver2, dBad, 21, bad)
	a.Sync(ctx)
	if ack := h.ctl.lastAck(t); *ack.ReasonCode != nodeproto.ReasonCompileFailed {
		t.Fatalf("invalid policy: %+v", ack)
	}
	// A rollback is a new activation at a higher generation and applies.
	b2, d2 := build(t, h.keys, manifest(ver2), devPolicy(t, "detect_only"))
	h.deploy(t, a, ver2, b2, d2, 30)
	h.deploy(t, a, ver1, b1, d1, 40)
	if h.activeVersion(t) != ver1 {
		t.Fatal("rollback to v1 at a higher generation not active")
	}
}

// A desired state below the handled generation is refused after a restart
// (specs/node-protocol.md section 1).
func TestLowerGenerationRefused(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 5)
	a = h.agent(t)
	a.Restore()
	b2, d2 := build(t, h.keys, manifest(ver2), devPolicy(t, "detect_only"))
	h.ctl.command("00000000-0000-4000-8000-0000000000c4", "activate", ver2, d2, 3, b2)
	if err := a.Sync(ctx); err == nil || !strings.Contains(err.Error(), "below") {
		t.Fatalf("lower generation: %v", err)
	}
	if h.activeVersion(t) != ver1 {
		t.Fatal("a lower generation changed the active version")
	}
}

// An acknowledgement that could not be sent survives a restart and is
// sent first.
func TestPendingAckSurvivesRestart(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.ctl.command("00000000-0000-4000-8000-0000000000c5", "prepare", ver1, d1, 1, b1)
	h.ctl.ackStatus = http.StatusServiceUnavailable
	if err := a.Sync(ctx); err == nil {
		t.Fatal("a failed ACK was reported as success")
	}
	h.ctl.ackStatus = 0
	a = h.agent(t)
	a.Restore()
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.ctl.acks) != 1 || h.ctl.acks[0].DeliveryID != "00000000-0000-4000-8000-0000000000c5" || h.ctl.acks[0].Phase != "prepared" {
		t.Fatalf("acks %+v", h.ctl.acks)
	}
}

// T20: without a valid local policy a restarted node does not become
// ready, and it does not serve a policy that failed verification.
func TestT20NoValidLocalPolicy(t *testing.T) {
	setup := func(t *testing.T) (*harness, string) {
		h := newHarness(t)
		a := h.agent(t)
		a.Restore()
		b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
		h.deploy(t, a, ver1, b1, d1, 1)
		return h, d1
	}
	t.Run("tampered cached bundle", func(t *testing.T) {
		h, d1 := setup(t)
		p := filepath.Join(h.dir, "bundles", d1+".bundle")
		b, _ := os.ReadFile(p)
		b[len(b)/2] ^= 1
		os.WriteFile(p, b, 0o600)
		a := h.agent(t)
		if err := a.Restore(); err == nil || h.ready || h.activeVersion(t) != "" {
			t.Fatalf("err %v ready %v version %q", err, h.ready, h.activeVersion(t))
		}
	})
	t.Run("trust key removed", func(t *testing.T) {
		h, _ := setup(t)
		a := h.agent(t, func(c *Config) { c.Trusted = newKeys(t, "release-2").trusted })
		if err := a.Restore(); err == nil || h.ready || h.activeVersion(t) != "" {
			t.Fatalf("err %v ready %v", err, h.ready)
		}
	})
	t.Run("new proxy generation", func(t *testing.T) {
		h, _ := setup(t)
		a := h.agent(t, func(c *Config) { c.ProxyGeneration = 2 })
		if err := a.Restore(); err == nil || h.ready {
			t.Fatalf("err %v ready %v", err, h.ready)
		}
	})
	t.Run("record names another version", func(t *testing.T) {
		h, _ := setup(t)
		p := filepath.Join(h.dir, "active", policyID+".json")
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), ver1, ver2, 1)), 0o600)
		a := h.agent(t)
		if err := a.Restore(); err == nil || h.ready {
			t.Fatalf("err %v ready %v", err, h.ready)
		}
	})
	t.Run("unreadable record", func(t *testing.T) {
		h, _ := setup(t)
		os.WriteFile(filepath.Join(h.dir, "active", policyID+".json"), []byte("{"), 0o600)
		a := h.agent(t)
		if err := a.Restore(); err == nil || h.ready {
			t.Fatalf("err %v ready %v", err, h.ready)
		}
	})
	t.Run("a new activation recovers", func(t *testing.T) {
		h, d1 := setup(t)
		os.Remove(filepath.Join(h.dir, "bundles", d1+".bundle"))
		a := h.agent(t)
		if a.Restore() == nil || h.ready {
			t.Fatal("missing bundle restored")
		}
		b2, d2 := build(t, h.keys, manifest(ver2), devPolicy(t, "detect_only"))
		h.deploy(t, a, ver2, b2, d2, 10)
		if !h.ready || h.activeVersion(t) != ver2 {
			t.Fatalf("ready %v version %q", h.ready, h.activeVersion(t))
		}
	})
}

func TestCacheRefusesSharedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache")
	os.Mkdir(dir, 0o777)
	os.Chmod(dir, 0o777)
	if _, err := OpenCache(dir); err == nil {
		t.Fatal("world-writable cache accepted")
	}
}

func TestOversizedDownloadRejected(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t, func(c *Config) { c.Limits = bundle.Limits{MaxBundleBytes: 64, MaxExpandedBytes: 1 << 20, MaxFiles: 10} })
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.ctl.command("00000000-0000-4000-8000-0000000000c6", "prepare", ver1, d1, 1, b1)
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if ack := h.ctl.lastAck(t); ack.Phase != "rejected" || *ack.ReasonCode != nodeproto.ReasonInvalidSignature {
		t.Fatalf("oversized bundle: %+v", ack)
	}
}

// An activation older than the policy's active version is refused even
// when it is still listed in a newer desired state.
func TestOlderActivationRefused(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 1)
	b2, d2 := build(t, h.keys, manifest(ver2), devPolicy(t, "detect_only"))
	h.deploy(t, a, ver2, b2, d2, 10)
	h.ctl.command(nextDelivery(), "activate", ver1, d1, 2, b1)
	h.ctl.mu.Lock()
	h.ctl.desired.Generation = 20
	h.ctl.mu.Unlock()
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if ack := h.ctl.lastAck(t); ack.Phase != "rejected" || *ack.ReasonCode != nodeproto.ReasonIncompatibleGeneration || h.activeVersion(t) != ver2 {
		t.Fatalf("older activation: %+v, active %q", ack, h.activeVersion(t))
	}
}

// An unreadable state file does not lower the generation floor below the
// cached activations.
func TestCorruptStateKeepsGenerationFloor(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 5)
	os.WriteFile(filepath.Join(h.dir, "state.json"), []byte("{"), 0o600)
	a = h.agent(t)
	if err := a.Restore(); err != nil || !h.ready {
		t.Fatalf("restore: %v ready %v", err, h.ready)
	}
	h.ctl.mu.Lock()
	h.ctl.desired = nodeproto.Desired{Generation: 3}
	h.ctl.mu.Unlock()
	if err := a.Sync(ctx); err == nil || !strings.Contains(err.Error(), "below") {
		t.Fatalf("desired below the cached activation: %v", err)
	}
}

// Commands wait until the cache was read, and bundles of records that
// failed verification survive other activations.
func TestCacheFailuresDoNotLoseBundles(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	os.MkdirAll(filepath.Join(h.dir, "active"), 0o700)
	os.Chmod(filepath.Join(h.dir, "active"), 0)
	t.Cleanup(func() { os.Chmod(filepath.Join(h.dir, "active"), 0o700) })
	if _, err := os.ReadDir(filepath.Join(h.dir, "active")); err == nil {
		t.Skip("running with permission to read a mode 000 directory")
	}
	if a.Restore() == nil {
		t.Fatal("unreadable cache restored")
	}
	if err := a.Sync(ctx); err == nil || !strings.Contains(err.Error(), "not restored") {
		t.Fatalf("sync over an unread cache: %v", err)
	}
	os.Chmod(filepath.Join(h.dir, "active"), 0o700)

	const other = "00000000-0000-4000-8000-0000000000c2"
	junk := []byte("not a bundle")
	junkDigest := fmt.Sprintf("%x", sha256.Sum256(junk))
	os.WriteFile(filepath.Join(h.dir, "bundles", junkDigest+".bundle"), junk, 0o600)
	rec, _ := json.Marshal(record{SiteID: siteID, PolicyID: other, VersionID: ver2, Digest: junkDigest, Generation: 1})
	os.WriteFile(filepath.Join(h.dir, "active", other+".json"), rec, 0o600)
	a = h.agent(t)
	if a.Restore() == nil || h.ready {
		t.Fatal("broken record restored")
	}
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 2)
	if h.ready {
		t.Fatal("ready while a cached policy is broken")
	}
	if _, err := os.Stat(filepath.Join(h.dir, "bundles", junkDigest+".bundle")); err != nil {
		t.Fatal("the bundle of a broken record was pruned")
	}
}

// policyWith returns the dev policy in canonical form after mutate.
func policyWith(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(devPolicy(t, "block"), &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	b, _ := json.Marshal(doc)
	canon, _, err := policy.Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	return canon
}

// S5-04c: a policy that blocks a request its operator approved as
// known-good is never prepared or activated; the active version stays, and
// the same requests in detect-only mode are accepted (docs/05 section 7).
func TestApprovedNormalRequestsGateActivation(t *testing.T) {
	h := newHarness(t)
	a := h.agent(t)
	a.Restore()
	b1, d1 := build(t, h.keys, manifest(ver1), devPolicy(t, "block"))
	h.deploy(t, a, ver1, b1, d1, 1)

	// At paranoia level 2 CRS blocks this markdown body (931130, 942430).
	markdown := map[string]any{"name": "article with a link", "method": "POST", "path": "/api/articles", "content_type": "application/json",
		"body": `{"title":"Packing list","body":"See [the guide](https://example.com/guide) for more."}`}
	pl2 := func(mode string) []byte {
		return policyWith(t, func(d map[string]any) {
			d["mode"] = mode
			d["crs"].(map[string]any)["paranoia_level"] = 2
			d["exceptions"] = []any{}
			d["normal_requests"] = []any{markdown}
		})
	}
	b2, d2 := build(t, h.keys, manifest(ver2), pl2("block"))
	h.ctl.command(nextDelivery(), "prepare", ver2, d2, 10, b2)
	if err := a.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if ack := h.ctl.lastAck(t); ack.Phase != "rejected" || *ack.ReasonCode != nodeproto.ReasonSelfTestFailed {
		t.Fatalf("policy blocking an approved request: %+v", ack)
	}
	if h.activeVersion(t) != ver1 {
		t.Fatal("the active version changed")
	}
	// Observing in detect-only mode is allowed.
	b3, d3 := build(t, h.keys, manifest(ver2), pl2("detect_only"))
	h.deploy(t, a, ver2, b3, d3, 20)
	if h.activeVersion(t) != ver2 {
		t.Fatal("a detect-only policy was refused")
	}
	// A restart restores it without judging again.
	a = h.agent(t)
	if err := a.Restore(); err != nil || h.activeVersion(t) != ver2 {
		t.Fatalf("restore: %v %q", err, h.activeVersion(t))
	}
}

// ADR022: with the production engine's factory, which refuses paranoia
// level 2 and bodies above 2 KiB, a signed bundle outside the scope is rejected as compile_failed while the
// active version stays, and a PL2 bundle cached before the scope narrowed
// is not restored: the node stays unready until a new deployment.
func TestUnsupportedParanoiaLevelFailsClosed(t *testing.T) {
	scoped := func(c *Config) {
		c.Factory = func(e policy.EngineConfig) (inspection.Engine, error) {
			if err := policy.CheckSupportedConfig(e); err != nil {
				return nil, err
			}
			return factory(e)
		}
	}
	scope := func(pl, body int) []byte {
		return policyWith(t, func(d map[string]any) {
			d["crs"].(map[string]any)["paranoia_level"] = pl
			d["limits"].(map[string]any)["body_bytes"] = body
			d["exceptions"] = []any{}
		})
	}
	inside, pl2 := scope(1, 2048), scope(2, 2048)

	t.Run("activation", func(t *testing.T) {
		h := newHarness(t)
		a := h.agent(t, scoped)
		a.Restore()
		b1, d1 := build(t, h.keys, manifest(ver1), inside)
		h.deploy(t, a, ver1, b1, d1, 1)
		for i, out := range [][]byte{pl2, scope(1, 4096)} {
			b2, d2 := build(t, h.keys, manifest(ver2), out)
			h.ctl.command(nextDelivery(), "prepare", ver2, d2, int64(10+i), b2)
			if err := a.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			if ack := h.ctl.lastAck(t); ack.Phase != "rejected" || *ack.ReasonCode != nodeproto.ReasonCompileFailed {
				t.Fatalf("bundle %d outside the scope: %+v", i, ack)
			}
		}
		if !h.ready || h.activeVersion(t) != ver1 {
			t.Fatalf("ready %v version %q, want the PL1 version still active", h.ready, h.activeVersion(t))
		}
	})
	t.Run("restore", func(t *testing.T) {
		h := newHarness(t)
		a := h.agent(t)
		a.Restore()
		b2, d2 := build(t, h.keys, manifest(ver2), pl2)
		h.deploy(t, a, ver2, b2, d2, 1)
		if h.activeVersion(t) != ver2 {
			t.Fatal("the unscoped factory did not activate the PL2 bundle")
		}
		a = h.agent(t, scoped)
		if err := a.Restore(); err == nil || h.ready || h.activeVersion(t) != "" {
			t.Fatalf("restore: err %v ready %v version %q", err, h.ready, h.activeVersion(t))
		}
	})
}
