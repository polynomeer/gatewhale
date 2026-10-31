// Package agent is the node agent of docs/03 section 1: it receives
// delivery commands from the control plane over mTLS, verifies signed
// bundles, prepares and activates policies, acknowledges them, and keeps
// the last known good policies on local disk (specs/node-protocol.md).
//
// The agent runs in the engine process on its own goroutines so it can
// acknowledge an activation only after the in-memory snapshot was actually
// swapped. The request path never calls it: requests read only the policy
// store, and a slow or absent control plane changes nothing for them
// (AGENTS.md, INV04).
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/policy"
)

// Config is what the agent needs. Client must present the node's client
// certificate and trust only the control plane's CA.
type Config struct {
	NodeID          string
	ControlURL      *url.URL
	Client          *http.Client
	Cache           *Cache
	Trusted         map[string]ed25519.PublicKey
	ProxyGeneration uint64
	Factory         policy.EngineFactory
	Store           *policy.Store
	// SetReady reports whether the node may receive traffic.
	SetReady func(bool)
	Log      *slog.Logger
	Limits   bundle.Limits
	// PollInterval and HeartbeatInterval default to 2 s and 5 s.
	PollInterval      time.Duration
	HeartbeatInterval time.Duration
	Now               func() time.Time
	// BeginSwitch, when set, is called when an activation starts; the
	// function it returns records the result ("success", "failure", or
	// "retry") once the attempt ends.
	BeginSwitch func() func(result string)
	// Traffic, when set, supplies the per-route counters heartbeats carry.
	Traffic func() (bootID string, routes []nodeproto.RouteTraffic)
	// Events, when set with Traffic, supplies the security event queue
	// state heartbeats carry (ADR028).
	Events func() *nodeproto.EventOutput
	// Resources, when set, supplies the inspections running and waiting
	// and the engine's memory in bytes for the heartbeat.
	Resources func() (activeJobs, queueDepth, memoryBytes int64)
}

// Agent applies delivery commands to one node.
type Agent struct {
	cfg Config

	// mu serializes command handling and guards the fields below.
	mu     sync.Mutex
	state  state
	active map[string]activePolicy // by policy ID
	broken map[string]bool         // cached records that failed to load
	loaded bool

	// status is the latest heartbeat content, so heartbeats never wait for
	// a command that holds mu (an activation can wait for a drain).
	status atomic.Pointer[nodeproto.Heartbeat]
}

// activePolicy is a verified policy in the active snapshot.
type activePolicy struct {
	rec         record
	policyBytes []byte
	contentHash string
}

// New returns an agent; call Restore before Run.
func New(cfg Config) *Agent {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Limits == (bundle.Limits{}) {
		cfg.Limits = bundle.DefaultLimits
	}
	if cfg.SetReady == nil {
		cfg.SetReady = func(bool) {}
	}
	if cfg.BeginSwitch == nil {
		cfg.BeginSwitch = func() func(string) { return func(string) {} }
	}
	a := &Agent{cfg: cfg, active: map[string]activePolicy{}, broken: map[string]bool{}}
	a.status.Store(&nodeproto.Heartbeat{ProxyGeneration: int64(cfg.ProxyGeneration), ActiveVersions: []nodeproto.ActiveVersion{}})
	return a
}

func (a *Agent) expect(rec record) bundle.Expect {
	return bundle.Expect{SiteID: rec.SiteID, PolicyID: rec.PolicyID, VersionID: rec.VersionID, Digest: rec.Digest,
		EngineVersion: buildinfo.EngineVersion, CRSCommit: buildinfo.CRSCommit, ProxyGeneration: a.cfg.ProxyGeneration}
}

// Restore loads the last known good policies from the cache, verifying
// each signature and hash again (docs/09 section 4), and activates them.
// The node becomes ready only when every cached policy verified and at
// least one is active; with no valid local policy it stays unready until
// the control plane delivers one (docs/03 section 5, T20).
func (a *Agent) Restore() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	recs, broken, err := a.cfg.Cache.records()
	if err != nil {
		// Commands stay refused (loaded is false), so nothing is pruned
		// or activated over a cache that could not be read.
		a.cfg.SetReady(false)
		return err
	}
	st, err := a.cfg.Cache.loadState()
	if err != nil {
		// Unsent ACKs are lost; the heartbeat reports the real state.
		a.cfg.Log.Error("agent state unreadable; using the cached records' generation", slog.String("error", err.Error()))
		st = state{}
	}
	// The generation floor never falls below an activation on disk.
	for _, rec := range recs {
		st.Generation = max(st.Generation, rec.Generation)
	}
	a.state = st
	for _, name := range broken {
		a.broken[name[:len(name)-len(".json")]] = true
		a.cfg.Log.Error("cached policy record unreadable; node stays unready", slog.String("file", name))
	}
	for _, rec := range recs {
		ap, err := a.verifyCached(rec)
		if err != nil {
			a.broken[rec.PolicyID] = true
			a.cfg.Log.Error("cached policy failed verification; node stays unready",
				slog.String("policy_id", rec.PolicyID), slog.String("error", err.Error()))
			continue
		}
		a.active[rec.PolicyID] = ap
	}
	a.loaded = true
	if len(a.active) == 0 {
		a.updateReady()
		if len(a.broken) > 0 {
			return errors.New("agent: no cached policy verified")
		}
		return nil
	}
	snap, err := a.build(a.active)
	if err == nil {
		err = selfTest(snap, a.cfg.ProxyGeneration)
	}
	if err == nil {
		err = a.cfg.Store.Activate(snap)
	}
	if err != nil {
		a.active = map[string]activePolicy{}
		for _, rec := range recs {
			a.broken[rec.PolicyID] = true
		}
		a.updateReady()
		return fmt.Errorf("agent: cached policies: %w", err)
	}
	a.updateReady()
	a.cfg.Log.Info("cached policies restored", slog.Int("policies", len(a.active)))
	return nil
}

func (a *Agent) verifyCached(rec record) (activePolicy, error) {
	b, err := a.cfg.Cache.Bundle(rec.Digest, a.cfg.Limits.MaxBundleBytes)
	if err != nil {
		return activePolicy{}, err
	}
	v, err := bundle.Verify(b, a.cfg.Trusted, a.expect(rec), a.cfg.Limits)
	if err != nil {
		return activePolicy{}, err
	}
	if err := samePolicySite(v, rec); err != nil {
		return activePolicy{}, err
	}
	return activePolicy{rec: rec, policyBytes: v.Files[bundle.PolicyName], contentHash: v.Manifest.ContentHash}, nil
}

// samePolicySite checks that the signed policy document belongs to the
// site the command names; the route it protects comes from the document.
func samePolicySite(v *bundle.Verified, rec record) error {
	p, err := policy.Parse(v.Files[bundle.PolicyName])
	if err != nil {
		return fmt.Errorf("policy.json: %w", err)
	}
	if p.SiteID != rec.SiteID {
		return errors.New("policy.json names another site than the command")
	}
	return nil
}

// updateReady reports readiness, at least one active policy and no cached
// policy that failed to load (docs/12 section 2), and refreshes the
// heartbeat status. The caller holds mu.
func (a *Agent) updateReady() {
	ready := a.loaded && len(a.active) > 0 && len(a.broken) == 0
	hb := &nodeproto.Heartbeat{Ready: ready, ProxyGeneration: int64(a.cfg.ProxyGeneration), ActiveVersions: []nodeproto.ActiveVersion{}}
	for _, ap := range a.active {
		hb.ActiveVersions = append(hb.ActiveVersions, nodeproto.ActiveVersion{PolicyID: ap.rec.PolicyID,
			VersionID: ap.rec.VersionID, BundleDigest: ap.rec.Digest, ContentHash: ap.contentHash})
	}
	sort.Slice(hb.ActiveVersions, func(i, j int) bool { return hb.ActiveVersions[i].PolicyID < hb.ActiveVersions[j].PolicyID })
	a.status.Store(hb)
	a.cfg.SetReady(ready)
}

// Ready reports what updateReady last reported.
func (a *Agent) Ready() bool { return a.status.Load().Ready }

func (a *Agent) build(set map[string]activePolicy) (*policy.Snapshot, error) {
	entries := make([]policy.Entry, 0, len(set))
	for _, ap := range set {
		entries = append(entries, policy.Entry{Doc: ap.policyBytes, PolicyID: ap.rec.PolicyID, VersionID: ap.rec.VersionID})
	}
	return policy.BuildEntries(entries, a.cfg.Factory)
}

// selfTest runs a benign request through every compiled policy's engine.
// An engine that errors or does not pass it is not activated (docs/05
// section 5: compile, then a minimal self-test).
func selfTest(snap *policy.Snapshot, proxyGeneration uint64) error {
	for _, c := range snap.Policies() {
		insp := c.Engine.NewRequest()
		req := &inspection.Request{
			Route:    inspection.RouteIdentity{SiteID: c.Policy.SiteID, RouteID: c.Policy.RouteID, ProxyGeneration: proxyGeneration},
			Protocol: "HTTP/1.1",
			Headers: []inspection.Header{
				{Name: ":method", Value: []byte("GET")}, {Name: ":path", Value: []byte("/")},
				{Name: ":authority", Value: []byte("self-test.gatewhale.invalid")}, {Name: "host", Value: []byte("self-test.gatewhale.invalid")},
				{Name: "user-agent", Value: []byte("gatewhale-agent-self-test")}, {Name: "accept", Value: []byte("*/*")},
			},
		}
		res, err := insp.InspectHeaders(context.Background(), req)
		if err == nil && res.Outcome == inspection.OutcomePass {
			res, err = insp.InspectBody(context.Background(), req, nil)
		}
		closeErr := insp.Close()
		if err != nil || closeErr != nil || res.Outcome != inspection.OutcomePass {
			return fmt.Errorf("self-test of route %s did not pass", c.Policy.RouteID)
		}
	}
	return nil
}

// Run polls the desired state and sends heartbeats until ctx ends.
// Failures back off from 1 s to 30 s with jitter (specs/node-protocol.md
// section 1); they never touch the active policies.
func (a *Agent) Run(ctx context.Context) {
	go func() {
		t := time.NewTicker(a.cfg.HeartbeatInterval)
		defer t.Stop()
		for {
			if err := a.Heartbeat(ctx); err != nil && ctx.Err() == nil {
				a.cfg.Log.Warn("heartbeat failed", slog.String("error", err.Error()))
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	backoff := time.Duration(0)
	for {
		wait := a.cfg.PollInterval
		if err := a.Sync(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			backoff = min(max(2*backoff, time.Second), 30*time.Second)
			wait = backoff/2 + rand.N(backoff/2+1)
			a.cfg.Log.Warn("desired state sync failed", slog.String("error", err.Error()), slog.Duration("retry_in", wait))
		} else {
			backoff = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// errTransient marks failures worth retrying later without an ACK.
type errTransient struct{ err error }

func (e errTransient) Error() string { return e.err.Error() }
func (e errTransient) Unwrap() error { return e.err }

// Sync fetches the desired state once and handles its commands in order.
func (a *Agent) Sync(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.loaded {
		return errors.New("agent: local cache not restored")
	}
	if err := a.flushAcks(ctx); err != nil {
		return err
	}
	var d nodeproto.Desired
	if err := a.getJSON(ctx, nodeproto.NodesPath+a.cfg.NodeID+"/desired", 1<<20, &d); err != nil {
		return err
	}
	if d.Generation < a.state.Generation {
		// A lower generation than one already handled is an old or
		// replayed desired state; nothing in it is applied.
		return fmt.Errorf("desired state generation %d is below the handled generation %d", d.Generation, a.state.Generation)
	}
	if len(d.Commands) > 100 {
		return errors.New("desired state has more than 100 commands")
	}
	for _, c := range d.Commands {
		if a.pending(c.DeliveryID) {
			continue
		}
		ack, err := a.handle(ctx, c, d.Generation)
		if err != nil {
			return err
		}
		if ack == nil {
			continue
		}
		a.state.Pending = append(a.state.Pending, *ack)
		if err := a.cfg.Cache.saveState(a.state); err != nil {
			return err
		}
	}
	if d.Generation > a.state.Generation {
		a.state.Generation = d.Generation
		if err := a.cfg.Cache.saveState(a.state); err != nil {
			return err
		}
	}
	return a.flushAcks(ctx)
}

func (a *Agent) pending(deliveryID string) bool {
	for _, p := range a.state.Pending {
		if p.DeliveryID == deliveryID {
			return true
		}
	}
	return false
}

func reject(c nodeproto.Command, reason string) *nodeproto.AckRequest {
	return &nodeproto.AckRequest{DeliveryID: c.DeliveryID, DeploymentID: c.DeploymentID, Phase: "rejected",
		VersionID: c.VersionID, BundleDigest: c.BundleDigest, ProxyGeneration: c.ProxyGeneration, ReasonCode: &reason}
}

// handle runs one command and returns its acknowledgement, or nil and an
// error to retry later. A malformed command is skipped without an ACK: its
// fields cannot be echoed back safely.
func (a *Agent) handle(ctx context.Context, c nodeproto.Command, desiredGeneration int64) (*nodeproto.AckRequest, error) {
	if c.Phase != "activate" {
		return a.handleCommand(ctx, c, desiredGeneration)
	}
	// An activation is timed from its start, download included, to the
	// swap; while it runs it is visible as in progress (docs/12 section 3).
	finish := a.cfg.BeginSwitch()
	ack, err := a.handleCommand(ctx, c, desiredGeneration)
	switch {
	case err != nil:
		finish("retry")
	case ack != nil && ack.Phase == "active":
		finish("success")
	default:
		finish("failure")
	}
	return ack, err
}

func (a *Agent) handleCommand(ctx context.Context, c nodeproto.Command, desiredGeneration int64) (*nodeproto.AckRequest, error) {
	if !uuidPattern.MatchString(c.DeliveryID) || !uuidPattern.MatchString(c.DeploymentID) || !uuidPattern.MatchString(c.SiteID) ||
		!uuidPattern.MatchString(c.PolicyID) || !uuidPattern.MatchString(c.VersionID) || !digestPattern.MatchString(c.BundleDigest) ||
		c.BundlePath != nodeproto.BundlesPath+c.BundleDigest || c.ProxyGeneration <= 0 || (c.Phase != "prepare" && c.Phase != "activate") ||
		c.Generation <= 0 || c.Generation > desiredGeneration {
		a.cfg.Log.Error("malformed command skipped", slog.String("delivery_id", c.DeliveryID))
		return nil, nil
	}
	log := a.cfg.Log.With(slog.String("delivery_id", c.DeliveryID), slog.String("phase", c.Phase),
		slog.String("policy_id", c.PolicyID), slog.String("version_id", c.VersionID))
	deadline, err := time.Parse(time.RFC3339, c.DeadlineAt)
	if err != nil || !a.cfg.Now().Before(deadline) {
		log.Warn("command past its deadline")
		return reject(c, nodeproto.ReasonDeadlineExceeded), nil
	}
	if uint64(c.ProxyGeneration) != a.cfg.ProxyGeneration {
		log.Warn("command for another proxy generation")
		return reject(c, nodeproto.ReasonIncompatibleGeneration), nil
	}
	rec := record{SiteID: c.SiteID, PolicyID: c.PolicyID, VersionID: c.VersionID, Digest: c.BundleDigest, Generation: c.Generation}

	// Signature, hashes, and compatibility first; nothing reaches the cache
	// or the store before they pass (T18). A prepared bundle is already in
	// the cache; one that no longer verifies there is downloaded again.
	raw, err := a.cfg.Cache.Bundle(c.BundleDigest, a.cfg.Limits.MaxBundleBytes)
	var v *bundle.Verified
	if err == nil {
		v, err = bundle.Verify(raw, a.cfg.Trusted, a.expect(rec), a.cfg.Limits)
	}
	if err != nil {
		raw, err = a.download(ctx, c.BundlePath)
		if errors.Is(err, errTooLarge) {
			log.Warn("bundle refused", slog.String("reason_code", nodeproto.ReasonInvalidSignature), slog.String("error", err.Error()))
			return reject(c, nodeproto.ReasonInvalidSignature), nil
		}
		if err != nil {
			return nil, errTransient{err}
		}
		v, err = bundle.Verify(raw, a.cfg.Trusted, a.expect(rec), a.cfg.Limits)
	}
	if err != nil {
		reason := nodeproto.ReasonInvalidSignature
		var be *bundle.Error
		if errors.As(err, &be) && be.Reason != "" {
			reason = be.Reason
		}
		log.Warn("bundle refused", slog.String("reason_code", reason), slog.String("error", err.Error()))
		return reject(c, reason), nil
	}
	if err := samePolicySite(v, rec); err != nil {
		log.Warn("policy refused", slog.String("error", err.Error()))
		return reject(c, nodeproto.ReasonCompileFailed), nil
	}
	if cur, ok := a.active[c.PolicyID]; ok && c.Phase == "activate" && cur.rec.Generation > c.Generation {
		log.Warn("activation older than the active version refused")
		return reject(c, nodeproto.ReasonIncompatibleGeneration), nil
	}
	candidate := map[string]activePolicy{}
	for id, ap := range a.active {
		candidate[id] = ap
	}
	candidate[c.PolicyID] = activePolicy{rec: rec, policyBytes: v.Files[bundle.PolicyName], contentHash: v.Manifest.ContentHash}
	snap, err := a.build(candidate)
	if err != nil {
		log.Warn("policy compile failed", slog.String("error", err.Error()))
		return reject(c, nodeproto.ReasonCompileFailed), nil
	}
	if err := selfTest(snap, a.cfg.ProxyGeneration); err != nil {
		log.Warn("policy self-test failed", slog.String("error", err.Error()))
		return reject(c, nodeproto.ReasonSelfTestFailed), nil
	}
	// The commanded policy must let every request its operator approved as
	// known-good through (docs/05 section 7). Only this policy is judged:
	// the others were judged when they were activated.
	if cp, ok := snap.ByPolicyID(c.PolicyID); ok {
		if err := cp.JudgeNormal(ctx, a.cfg.ProxyGeneration); err != nil {
			log.Warn("policy blocks an approved normal request", slog.String("error", err.Error()))
			return reject(c, nodeproto.ReasonSelfTestFailed), nil
		}
	}
	if err := a.cfg.Cache.PutBundle(c.BundleDigest, raw); err != nil {
		return nil, errTransient{err}
	}
	ack := &nodeproto.AckRequest{DeliveryID: c.DeliveryID, DeploymentID: c.DeploymentID, VersionID: c.VersionID,
		BundleDigest: c.BundleDigest, ProxyGeneration: c.ProxyGeneration}
	if c.Phase == "prepare" {
		ack.Phase = "prepared"
		log.Info("policy prepared")
		return ack, nil
	}

	// Activation: wait until the previous snapshot drained (at most two
	// live snapshots, docs/03 section 5), swap, persist, then acknowledge.
	select {
	case <-a.cfg.Store.DrainDone():
	case <-ctx.Done():
		return nil, errTransient{ctx.Err()}
	}
	if err := a.cfg.Store.Activate(snap); err != nil {
		return nil, errTransient{err}
	}
	a.active = candidate
	delete(a.broken, c.PolicyID)
	if err := a.cfg.Cache.putRecord(rec); err != nil {
		// The policy runs but would not survive a restart; report unready
		// so the operator notices, and retry the ACK only after a fix.
		a.broken[c.PolicyID] = true
		a.updateReady()
		return nil, errTransient{err}
	}
	a.cfg.Cache.pruneBundles()
	a.updateReady()
	ack.Phase = "active"
	log.Info("policy activated")
	return ack, nil
}

// flushAcks sends pending acknowledgements in order. 204 and the protocol's
// final answers (404 unknown delivery, 409 conflict) remove one; anything
// else stops and retries later.
func (a *Agent) flushAcks(ctx context.Context) error {
	for len(a.state.Pending) > 0 {
		ack := a.state.Pending[0]
		code, err := a.postJSON(ctx, nodeproto.NodesPath+a.cfg.NodeID+"/acks", ack)
		if err != nil {
			return err
		}
		switch code {
		case http.StatusNoContent:
		case http.StatusNotFound, http.StatusConflict:
			a.cfg.Log.Error("acknowledgement refused by the control plane",
				slog.String("delivery_id", ack.DeliveryID), slog.Int("status", code))
		default:
			return fmt.Errorf("acknowledgement: status %d", code)
		}
		a.state.Pending = a.state.Pending[1:]
		if err := a.cfg.Cache.saveState(a.state); err != nil {
			return err
		}
	}
	return nil
}

// Heartbeat reports readiness and the active versions.
func (a *Agent) Heartbeat(ctx context.Context) error {
	hb := *a.status.Load()
	if a.cfg.Resources != nil {
		hb.ActiveJobs, hb.QueueDepth, hb.RSSBytes = a.cfg.Resources()
	}
	if a.cfg.Traffic != nil {
		hb.BootID, hb.Traffic = a.cfg.Traffic()
		if a.cfg.Events != nil {
			hb.Events = a.cfg.Events()
		}
	}
	code, err := a.postJSON(ctx, nodeproto.NodesPath+a.cfg.NodeID+"/heartbeat", hb)
	if err != nil {
		return err
	}
	if code != http.StatusNoContent {
		return fmt.Errorf("heartbeat: status %d", code)
	}
	return nil
}

func (a *Agent) url(path string) string {
	u := *a.cfg.ControlURL
	u.Path = path
	u.RawQuery = ""
	return u.String()
}

func (a *Agent) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.url(path), rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return a.cfg.Client.Do(req)
}

func (a *Agent) getJSON(ctx context.Context, path string, max int64, v any) error {
	resp, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > max {
		return fmt.Errorf("GET %s: response larger than %d bytes", path, max)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (a *Agent) postJSON(ctx context.Context, path string, v any) (int, error) {
	b, _ := json.Marshal(v)
	resp, err := a.do(ctx, http.MethodPost, path, b)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}

var errTooLarge = errors.New("bundle download: larger than the bundle limit")

// download fetches a bundle, enforcing the size limit while streaming
// (specs/node-protocol.md section 2).
func (a *Agent) download(ctx context.Context, path string) ([]byte, error) {
	resp, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bundle download: status %d", resp.StatusCode)
	}
	max := a.cfg.Limits.MaxBundleBytes
	if n, err := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64); err == nil && n > max {
		return nil, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errTooLarge
	}
	return b, nil
}
