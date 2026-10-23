package control

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/storage"
)

// RolloutConfig sets the deployment worker's deadlines and canary gate.
type RolloutConfig struct {
	// PrepareTimeout and ActivateTimeout bound how long a node may take to
	// acknowledge a command; a node that misses it fails the deployment.
	PrepareTimeout  time.Duration
	ActivateTimeout time.Duration
	// CanaryWindow is how long the canary node must run the new version,
	// ready and heartbeating within HeartbeatFresh, before the rest of the
	// nodes activate it (docs/05 section 7).
	CanaryWindow   time.Duration
	HeartbeatFresh time.Duration
	// CanaryMinRequests is how many requests the canary must judge with
	// the new version during the window; without them by CanaryDeadline
	// after the observation started, the deployment fails.
	CanaryMinRequests int64
	CanaryDeadline    time.Duration
}

// Canary traffic thresholds of docs/05 section 7.
const (
	canaryMaxErrorRate   = 0.001 // inspection errors per request
	canaryMinErrorEvents = 5     // absolute errors before the rate stops a canary early
	canaryLatencyFactor  = 1.2   // canary p95 over the other nodes' p95
	// canaryLatencySlack is the smallest p95 difference that can fail a
	// canary: at millisecond latencies a 20 percent gap is bucket noise
	// (S6-07 failed healthy rollbacks at 3.7 ms against 2.4 ms). It is half
	// of NF01's 10 ms added-latency target.
	canaryLatencySlack = 0.005 // seconds
)

// DefaultRollout are the initial values: two minutes per phase, and the
// five minute window and 1000 requests of docs/05 section 7.
var DefaultRollout = RolloutConfig{PrepareTimeout: 2 * time.Minute, ActivateTimeout: 2 * time.Minute,
	CanaryWindow: 5 * time.Minute, HeartbeatFresh: 15 * time.Second, CanaryMinRequests: 1000, CanaryDeadline: 30 * time.Minute}

// workerActor records the worker's transitions in the audit log.
var workerActor = Actor{Subject: "system:deployment-worker"}

// Failure reasons of a FAILED deployment.
const (
	FailNodeRejected     = "node_rejected"
	FailDeadlineExceeded = "deadline_exceeded"
	FailInternalError    = "internal_error"
	// FailCanary ends a deployment whose canary broke the traffic criteria
	// or did not see enough traffic in time.
	FailCanary = "canary_failed"
	// FailRollbackRequested ends a running deployment that is rolled back.
	FailRollbackRequested = "rollback_requested"
)

// SetBundleSigner sets the key deployments sign bundles with. Without one
// the service does not start rollouts.
func (s *Service) SetBundleSigner(sg bundle.Signer) { s.signer = &sg }

// SetRollout replaces the rollout deadlines and canary gate.
func (s *Service) SetRollout(c RolloutConfig) { s.rollout = c }

// startDeployment handles deployment.created: it signs the bundle of the
// version for the site's proxy generation and sends prepare commands to
// every target node, then moves the deployment to PREPARING, all in the
// outbox message's transaction. A deployment that already left CREATED is
// left as is, so a repeated message changes nothing.
func (s *Service) startDeployment(ctx context.Context, tx *storage.Tx, id string) error {
	d, err := tx.LockDeployment(ctx, id)
	if err != nil {
		return err
	}
	if d.State != "CREATED" {
		return nil
	}
	if s.signer == nil {
		return errors.New("control: no bundle signing key configured")
	}
	canonical, err := tx.VersionCanonical(ctx, d.VersionID)
	if err != nil {
		return err
	}
	proxyGen, err := tx.SiteProxyGeneration(ctx, d.SiteID)
	if err != nil {
		return err
	}
	b, digest, err := bundle.Build(*s.signer, bundle.Manifest{SiteID: d.SiteID, PolicyID: d.PolicyID, PolicyVersionID: d.VersionID,
		EngineVersion: buildinfo.EngineVersion, CRSCommit: buildinfo.CRSCommit, ProxyGeneration: uint64(proxyGen)}, canonical)
	if err != nil {
		return err
	}
	if err := tx.InsertBundle(ctx, digest, d.SiteID, d.PolicyID, d.VersionID, b); err != nil {
		return err
	}
	now, err := tx.Now(ctx)
	if err != nil {
		return err
	}
	for _, n := range d.Nodes {
		if _, err := tx.IssueDelivery(ctx, storage.NewDelivery{DeliveryID: storage.NewID(), NodeID: n.NodeID, DeploymentID: d.ID,
			SiteID: d.SiteID, PolicyID: d.PolicyID, VersionID: d.VersionID, Phase: "prepare", BundleDigest: digest,
			ProxyGeneration: proxyGen, Deadline: now.Add(s.rollout.PrepareTimeout)}); err != nil {
			return err
		}
	}
	if err := tx.SetDeploymentState(ctx, d.ID, "PREPARING", nil); err != nil {
		return err
	}
	return s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.prepare", d.ID,
		map[string]any{"bundle_digest": digest, "proxy_generation": proxyGen, "nodes": len(d.Nodes)})
}

// giveUpDeployment fails a deployment whose start could not be processed.
func (s *Service) giveUpDeployment(ctx context.Context, tx *storage.Tx, id string) error {
	d, err := tx.GetDeployment(ctx, id)
	if err != nil || d.State != "CREATED" {
		return err
	}
	return s.fail(ctx, tx, d, FailInternalError)
}

func (s *Service) fail(ctx context.Context, tx *storage.Tx, d storage.DeploymentRow, reason string) error {
	if err := tx.SetDeploymentState(ctx, d.ID, "FAILED", &reason); err != nil {
		return err
	}
	return s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.fail", d.ID, map[string]any{"from": d.State, "failure_reason": reason})
}

// AdvanceDeployments moves every running deployment as far as the node
// acknowledgements allow and returns how many changed state. It keeps no
// state of its own: everything comes from the database, so a restarted
// worker resumes where the last one stopped (docs/05 section 6). Each
// deployment is advanced in its own transaction under a row lock that
// other workers skip.
func (s *Service) AdvanceDeployments(ctx context.Context) (int, error) {
	var ids []string
	after := "00000000-0000-0000-0000-000000000000"
	for {
		var page []string
		if err := s.store.InTx(ctx, func(tx *storage.Tx) error {
			var err error
			page, err = tx.RunningDeployments(ctx, after, 100)
			return err
		}); err != nil {
			return 0, err
		}
		ids = append(ids, page...)
		if len(page) < 100 {
			break
		}
		after = page[len(page)-1]
	}
	changed := 0
	var errs []error
	for _, id := range ids {
		err := s.store.InTx(ctx, func(tx *storage.Tx) error {
			d, err := tx.LockDeployment(ctx, id)
			if errors.Is(err, storage.ErrLocked) {
				return nil
			}
			if err != nil {
				return err
			}
			moved, err := s.advance(ctx, tx, d)
			if moved {
				changed++
			}
			return err
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return changed, errors.Join(errs...)
}

// advance applies the transitions of docs/05 section 6 that the current
// acknowledgements allow. The first node in ID order is the canary.
func (s *Service) advance(ctx context.Context, tx *storage.Tx, d storage.DeploymentRow) (bool, error) {
	if d.State == "CREATED" || len(d.Nodes) == 0 {
		// CREATED is started by its outbox message.
		return false, nil
	}
	now, err := tx.Now(ctx)
	if err != nil {
		return false, err
	}
	issued, err := tx.DeploymentDeliveries(ctx, d.ID)
	if err != nil {
		return false, err
	}
	latest := map[[2]string]storage.IssuedDelivery{}
	for _, i := range issued {
		latest[[2]string{i.NodeID, i.Phase}] = i
	}
	for _, n := range d.Nodes {
		if n.Phase == "rejected" {
			return true, s.fail(ctx, tx, d, FailNodeRejected)
		}
	}
	// overdue reports a node whose command for phase passed its deadline
	// without the acknowledgement the deployment waits for.
	overdue := func(n storage.DeploymentNodeRow, phase, want string) bool {
		i, ok := latest[[2]string{n.NodeID, phase}]
		return ok && n.Phase != want && !now.Before(i.Deadline)
	}
	activate := func(n storage.DeploymentNodeRow) error {
		prep, ok := latest[[2]string{n.NodeID, "prepare"}]
		if !ok {
			return errors.New("control: node has no prepare command")
		}
		if _, issued := latest[[2]string{n.NodeID, "activate"}]; issued {
			return nil
		}
		_, err := tx.IssueDelivery(ctx, storage.NewDelivery{DeliveryID: storage.NewID(), NodeID: n.NodeID, DeploymentID: d.ID,
			SiteID: d.SiteID, PolicyID: d.PolicyID, VersionID: d.VersionID, Phase: "activate", BundleDigest: prep.BundleDigest,
			ProxyGeneration: proxyGenerationOf(issued, n.NodeID), Deadline: now.Add(s.rollout.ActivateTimeout)})
		return err
	}
	canary := d.Nodes[0]
	moved := false
	// status reports whether a node's heartbeat arrived recently, whether
	// it is ready, and whether it runs no policy at all; a node without any
	// valid policy is unready until a deployment gives it one (T20).
	status := func(n storage.DeploymentNodeRow) (fresh, ready, empty bool, err error) {
		st, err := tx.NodeSeen(ctx, n.NodeID)
		fresh = err == nil && st.LastSeen != nil && now.Sub(*st.LastSeen) <= s.rollout.HeartbeatFresh
		return fresh, fresh && st.Ready, st.ActivePolicies == 0, err
	}

	switch d.State {
	case "PREPARING":
		all := true
		for _, n := range d.Nodes {
			if n.Phase != "prepared" {
				all = false
				if overdue(n, "prepare", "prepared") {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
			}
		}
		if !all {
			return false, nil
		}
		// Every target must be heartbeating and ready before the canary
		// activates (docs/05 section 6, minimum healthy nodes); the prepare
		// deadline still bounds the wait. A node that runs no policy at all
		// is exempt from readiness, because it cannot be ready until it
		// receives one (T20).
		for _, n := range d.Nodes {
			fresh, ready, empty, err := status(n)
			if err != nil {
				return false, err
			}
			if !fresh || (!ready && !empty) {
				if i := latest[[2]string{n.NodeID, "prepare"}]; !now.Before(i.Deadline) {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
				return false, nil
			}
		}
		if err := activate(canary); err != nil {
			return false, err
		}
		if err := tx.SetDeploymentState(ctx, d.ID, "CANARY", nil); err != nil {
			return false, err
		}
		// With one node the canary is the whole deployment; it has no
		// canary effect and is recorded as such (docs/05 section 7).
		return true, s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.canary", d.ID,
			map[string]any{"canary_node_id": canary.NodeID, "single_node": len(d.Nodes) == 1})

	case "CANARY":
		if canary.Phase != "active" {
			if overdue(canary, "activate", "active") {
				return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
			}
			return false, nil
		}
		_, ok, _, err := status(canary)
		if err != nil {
			return false, err
		}
		if !ok {
			// A canary that is not healthy ends the deployment instead of
			// holding the policy forever (docs/05 section 7): by the end of
			// the window plus the activate timeout before its observation
			// started, and by the observation deadline after.
			base, err := tx.CanaryBaselines(ctx, d.ID)
			if err != nil {
				return false, err
			}
			if b, started := base[canary.NodeID]; started {
				if !now.Before(b.ObservationStarted.Add(s.rollout.CanaryDeadline)) {
					if err := s.fail(ctx, tx, d, FailCanary); err != nil {
						return false, err
					}
					return true, s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.canary_result", d.ID,
						map[string]any{"canary_node_id": canary.NodeID, "result": "unhealthy"})
				}
				return false, nil
			}
			if !now.Before(canary.UpdatedAt.Add(s.rollout.CanaryWindow + s.rollout.ActivateTimeout)) {
				return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
			}
			return false, nil
		}
		verdict, detail, err := s.judgeCanary(ctx, tx, d, now)
		if err != nil {
			return false, err
		}
		switch verdict {
		case canaryWait:
			return false, nil
		case canaryFail:
			if err := s.fail(ctx, tx, d, FailCanary); err != nil {
				return false, err
			}
			return true, s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.canary_result", d.ID, detail)
		}
		if err := s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.canary_result", d.ID, detail); err != nil {
			return false, err
		}
		for _, n := range d.Nodes[1:] {
			if err := activate(n); err != nil {
				return false, err
			}
		}
		if err := tx.SetDeploymentState(ctx, d.ID, "ROLLING_OUT", nil); err != nil {
			return false, err
		}
		if err := s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.roll_out", d.ID, map[string]any{"nodes": len(d.Nodes) - 1}); err != nil {
			return false, err
		}
		moved = true
		fallthrough

	case "ROLLING_OUT":
		// Success needs every node's real active acknowledgement and every
		// node ready again; a node that is not ready by its activate
		// deadline fails the deployment.
		for _, n := range d.Nodes {
			if n.Phase != "active" {
				if overdue(n, "activate", "active") {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
				return moved, nil
			}
			_, ready, _, err := status(n)
			if err != nil {
				return false, err
			}
			if !ready {
				if i := latest[[2]string{n.NodeID, "activate"}]; !now.Before(i.Deadline) {
					return true, s.fail(ctx, tx, d, FailDeadlineExceeded)
				}
				return moved, nil
			}
		}
		if err := tx.SetDeploymentState(ctx, d.ID, "SUCCEEDED", nil); err != nil {
			return false, err
		}
		return true, s.audit(ctx, tx, workerActor, &d.SiteID, "deployment.succeed", d.ID, map[string]any{"nodes": len(d.Nodes)})
	}
	return false, nil
}

// proxyGenerationOf returns the proxy generation of the node's prepare
// command, which the activate command repeats.
func proxyGenerationOf(issued []storage.IssuedDelivery, nodeID string) int64 {
	for _, i := range issued {
		if i.NodeID == nodeID && i.Phase == "prepare" {
			return i.ProxyGeneration
		}
	}
	return 0
}

type canaryVerdict int

const (
	canaryWait canaryVerdict = iota
	canaryPass
	canaryFail
)

// canaryMaxRestarts is how often the canary's engine may restart during
// its observation before the canary fails.
const canaryMaxRestarts = 3

// judgeCanary applies the traffic criteria of docs/05 section 7 to the
// canary's counters for the deployed version since the observation
// started. The first call captures the baselines of every target node and
// starts the observation; a restart of the canary's engine recaptures the
// counters and starts the window over but never moves the observation
// deadline, and more than three restarts fail the canary. The canary
// passes once the window has passed and it judged at least
// CanaryMinRequests requests with the deployed version, at most 0.1
// percent of them inspection errors, and its p95 latency is within 20
// percent or 5 ms of the other nodes' p95 (all versions they run on the
// route) when they judged as many requests. Too many errors fail it at once; too
// little traffic by the observation deadline fails it. Known-good
// regression requests are not part of this judgement yet (S5-04).
func (s *Service) judgeCanary(ctx context.Context, tx *storage.Tx, d storage.DeploymentRow, now time.Time) (canaryVerdict, map[string]any, error) {
	route, err := tx.PolicyRoute(ctx, d.PolicyID)
	if err != nil {
		return canaryWait, nil, err
	}
	nodes := make([]string, 0, len(d.Nodes))
	for _, n := range d.Nodes {
		nodes = append(nodes, n.NodeID)
	}
	canary := d.Nodes[0].NodeID
	rows, err := tx.NodeTraffic(ctx, route, nodes)
	if err != nil {
		return canaryWait, nil, err
	}
	cur := map[string]storage.TrafficSample{}
	for _, n := range nodes {
		version := "" // other nodes: every version they run on the route
		if n == canary {
			version = d.VersionID
		}
		if sample, ok := pick(rows[n], version); ok {
			cur[n] = sample
		}
	}
	base, err := tx.CanaryBaselines(ctx, d.ID)
	if err != nil {
		return canaryWait, nil, err
	}
	b, ok := base[canary]
	if restarted := ok && !sameBoot(b, cur[canary]); !ok || restarted {
		if err := tx.CaptureCanaryBaselines(ctx, d.ID, route, nodes, cur, len(nodeproto.LatencyBounds)+1, restarted); err != nil {
			return canaryWait, nil, err
		}
		if base, err = tx.CanaryBaselines(ctx, d.ID); err != nil {
			return canaryWait, nil, err
		}
		b = base[canary]
	}
	delta := diff(cur[canary], b)
	detail := map[string]any{"canary_node_id": canary, "requests": delta.Requests, "engine_errors": delta.EngineErrors,
		"observed_seconds": int64(now.Sub(b.ObservationStarted).Seconds()), "canary_restarts": b.CanaryRestarts}

	if b.CanaryRestarts > canaryMaxRestarts {
		detail["result"] = "restarts"
		return canaryFail, detail, nil
	}
	errorRateHigh := float64(delta.EngineErrors) > canaryMaxErrorRate*float64(delta.Requests)
	if errorRateHigh && delta.EngineErrors >= canaryMinErrorEvents {
		detail["result"] = "error_rate"
		return canaryFail, detail, nil
	}
	if now.Sub(b.At) < s.rollout.CanaryWindow {
		return canaryWait, detail, nil
	}
	if s.rollout.CanaryMinRequests <= 0 {
		// Configured off: recorded as such, never as a traffic-verified pass.
		detail["result"] = "criteria_disabled"
		return canaryPass, detail, nil
	}
	if delta.Requests < s.rollout.CanaryMinRequests {
		if !now.Before(b.ObservationStarted.Add(s.rollout.CanaryDeadline)) {
			detail["result"] = "insufficient_traffic"
			return canaryFail, detail, nil
		}
		return canaryWait, detail, nil
	}
	if errorRateHigh {
		detail["result"] = "error_rate"
		return canaryFail, detail, nil
	}
	others := storage.TrafficSample{LatencyBuckets: make([]int64, len(nodeproto.LatencyBounds)+1)}
	for _, n := range nodes[1:] {
		if bn, ok := base[n]; ok && sameBoot(bn, cur[n]) {
			others = sum(others, diff(cur[n], bn))
		}
	}
	p95 := quantile(delta.LatencyBuckets, 0.95)
	detail["p95_seconds"] = seconds(p95)
	if others.Requests >= s.rollout.CanaryMinRequests {
		baseline := quantile(others.LatencyBuckets, 0.95)
		detail["baseline_p95_seconds"] = seconds(baseline)
		if p95 > canaryLatencyFactor*baseline && p95-baseline > canaryLatencySlack {
			detail["result"] = "latency"
			return canaryFail, detail, nil
		}
	} else {
		// One node, or too little traffic elsewhere: no latency baseline.
		detail["baseline_p95_seconds"] = nil
	}
	detail["result"] = "passed"
	return canaryPass, detail, nil
}

// pick returns a node's counters for one version, or summed over every
// version when version is empty. All rows of a node share its boot ID.
func pick(rows []storage.VersionSample, version string) (storage.TrafficSample, bool) {
	out := storage.TrafficSample{LatencyBuckets: make([]int64, len(nodeproto.LatencyBounds)+1)}
	found := false
	for _, r := range rows {
		if version != "" && r.VersionID != version {
			continue
		}
		found = true
		out.BootID, out.At = r.BootID, r.At
		out = sum(out, r.TrafficSample)
	}
	return out, found
}

// seconds encodes a latency for the audit record; JSON has no infinity.
func seconds(v float64) any {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	return v
}

// sameBoot reports whether a sample continues the baseline's counters.
func sameBoot(base, cur storage.TrafficSample) bool {
	if cur.BootID == nil {
		return base.BootID == nil
	}
	return base.BootID == nil && base.Requests == 0 || base.BootID != nil && *base.BootID == *cur.BootID
}

func diff(cur, base storage.TrafficSample) storage.TrafficSample {
	out := storage.TrafficSample{Requests: cur.Requests - base.Requests, EngineErrors: cur.EngineErrors - base.EngineErrors,
		LatencyBuckets: make([]int64, len(nodeproto.LatencyBounds)+1)}
	for i := range out.LatencyBuckets {
		var c, b int64
		if i < len(cur.LatencyBuckets) {
			c = cur.LatencyBuckets[i]
		}
		if i < len(base.LatencyBuckets) {
			b = base.LatencyBuckets[i]
		}
		out.LatencyBuckets[i] = max(c-b, 0)
	}
	out.Requests, out.EngineErrors = max(out.Requests, 0), max(out.EngineErrors, 0)
	return out
}

func sum(a, b storage.TrafficSample) storage.TrafficSample {
	a.Requests += b.Requests
	a.EngineErrors += b.EngineErrors
	for i := range a.LatencyBuckets {
		if i < len(b.LatencyBuckets) {
			a.LatencyBuckets[i] += b.LatencyBuckets[i]
		}
	}
	return a
}

// quantile estimates a quantile from non-cumulative bucket counts with
// linear interpolation inside the bucket, as Prometheus does; the last
// bucket has no upper bound and reports +Inf.
func quantile(buckets []int64, q float64) float64 {
	var total int64
	for _, c := range buckets {
		total += c
	}
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	var cum int64
	lower := 0.0
	for i, c := range buckets {
		if i == len(nodeproto.LatencyBounds) {
			return math.Inf(1)
		}
		upper := nodeproto.LatencyBounds[i]
		if float64(cum+c) >= rank && c > 0 {
			return lower + (upper-lower)*(rank-float64(cum))/float64(c)
		}
		cum += c
		lower = upper
	}
	return math.Inf(1)
}
