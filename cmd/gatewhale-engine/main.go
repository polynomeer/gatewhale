// Command gatewhale-engine runs the ext_proc inspection service.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	grpchealth "google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/polynomeer/gatewhale/internal/agent"
	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/inspection/extproc"
	"github.com/polynomeer/gatewhale/internal/inspection/s0marker"
	"github.com/polynomeer/gatewhale/internal/nodeproto"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

// stallExitCode is the exit status after a stalled inspection (EX_TEMPFAIL),
// so a supervisor restarts the engine.
const stallExitCode = 75

// maxRecvMsgSize is the gRPC receive cap from docs/04 section 6. It must stay
// above the proxy body limit so a full buffered body is never truncated.
const maxRecvMsgSize = 2 << 20

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gatewhale-engine:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("gatewhale-engine", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:9000", "gRPC listen address for the proxy")
	profile := fs.String("profile", "", "runtime profile: development or production (required)")
	inspectorName := fs.String("inspector", "", "inspector implementation (required): coraza-crs, or s0-marker and coraza-nocrs for development tests and experiments")
	logLevel := fs.String("log-level", "info", "debug, info, warn, or error")
	proxyGeneration := fs.Uint64("proxy-generation", 0, "proxy configuration generation this engine serves (required)")
	nodeID := fs.String("node-id", "", "UUID of this data node, recorded in security events (required)")
	metricsListen := fs.String("metrics-listen", "", "address for the unauthenticated Prometheus /metrics endpoint (counters and gauges only, no request data); bind to loopback or an internal network only; empty disables it")
	debugListen := fs.String("debug-listen", "", "development only: address for the /debug/state endpoint used by integration tests")
	policyDir := fs.String("policy-dir", "", "development only: directory of policy JSON files loaded at start and on SIGHUP")
	bundleDir := fs.String("bundle-dir", "", "node agent cache of verified signed bundles (last known good policies)")
	trustDir := fs.String("trust-dir", "", "directory of trusted bundle signing keys (<key_id>.pub)")
	controlURL := fs.String("control-url", "", "https base URL of the control plane node API")
	nodeCert := fs.String("node-cert", "", "node client certificate file for the node API")
	nodeKey := fs.String("node-key", "", "node client private key file")
	controlCA := fs.String("control-ca", "", "PEM bundle of CAs that issue the node API server certificate")
	ftwLogPath := fs.String("ftw-log", "", "development only: file to which every request's matched CRS rule IDs and go-ftw marker are appended, for the CRS regression runner (make test-crs)")
	ftwMarker := fs.String("ftw-marker-header", "X-CRS-Test", "development only: request header go-ftw marks its log markers with")
	allowCrash := fs.Bool("s0-allow-crash", false, "development only: let s0-marker crash markers terminate the process (T14)")
	// Inspection limits from ADR012. Rule evaluation is CPU bound, so slots
	// default to the usable CPUs.
	slotCount := fs.Int("inspect-slots", 0, "concurrent inspector calls; 0 uses GOMAXPROCS")
	slotQueue := fs.Int("inspect-queue", 64, "callers that may wait for a slot")
	slotWait := fs.Duration("inspect-queue-wait", 20*time.Millisecond, "longest wait for a slot before 503 overloaded")
	bodyBase := fs.Duration("body-timeout-base", 200*time.Millisecond, "the proxy ext_proc message_timeout")
	bodyPerKiB := fs.Duration("body-timeout-per-kib", 8*time.Millisecond, "message timeout added per KiB of buffered body")
	bodyMax := fs.Duration("body-timeout-max", 2*time.Second, "the proxy ext_proc max_message_timeout; 0 never extends")
	// OQ05: the largest policy body (256 KiB) took up to about 7 s of CRS
	// time on a loaded dev host in S2-05, so a call past this deadline is
	// treated as stuck rather than slow.
	stallDeadline := fs.Duration("stall-deadline", 10*time.Second, "inspector call age after which the engine withdraws readiness and exits")
	stallExitDelay := fs.Duration("stall-exit-delay", time.Second, "time between withdrawing readiness and exiting after a stall")
	// NF03 and docs/11 section 4: alert at 70 percent of the node memory
	// limit and refuse new inspections before 80 percent (ADR023).
	// docs/06 section 5 and T26: the bounded security event queue and where
	// it is written. v0.1 has no collector of its own; whatever reads this
	// output (stdout by default) is the collector.
	eventOutput := fs.String("event-output", "-", "security event output: - for stdout, or a file path")
	eventQueueEvents := fs.Int("event-queue-events", telemetry.DefaultQueueEvents, "most security events queued for output")
	eventQueueBytes := fs.Int("event-queue-bytes", telemetry.DefaultQueueBytes, "most bytes of security events queued for output")
	eventStall := fs.Bool("event-output-stall", false, "development only: block the event writer to simulate a stalled collector (T26)")
	memLimit := fs.Uint64("memory-limit", 0, "node memory limit in bytes; 0 reads the cgroup v2 memory.max")
	memAdmission := fs.Float64("memory-admission-share", 0.75, "share of the memory limit at which new inspections are refused")
	memSoft := fs.Float64("memory-soft-share", 0.70, "share of the memory limit set as the Go runtime soft limit unless GOMEMLIMIT is set")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(buildinfo.String("gatewhale-engine"))
		return nil
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	var trace func(string, []int)
	if *ftwLogPath != "" {
		if *profile != "development" || *inspectorName != "coraza-crs" {
			return errors.New("-ftw-log is only allowed with -profile development and -inspector coraza-crs")
		}
		f, err := os.OpenFile(*ftwLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		trace = (&ftwLog{w: f, header: ftwMarkerChars.ReplaceAllString(*ftwMarker, "_")}).trace
	}
	factory, err := selectInspector(*profile, *inspectorName, *allowCrash, trace, *ftwMarker)
	if err != nil {
		return err
	}
	if *proxyGeneration == 0 {
		return errors.New("-proxy-generation is required")
	}
	if !uuidPattern.MatchString(*nodeID) {
		return errors.New("-node-id must be a lowercase UUID")
	}
	if *slotCount == 0 {
		*slotCount = runtime.GOMAXPROCS(0)
	}
	slots, err := extproc.NewSlots(*slotCount, *slotQueue, *slotWait)
	if err != nil {
		return err
	}
	if *bodyBase <= 0 || *bodyPerKiB < 0 || *bodyMax < 0 || (*bodyMax > 0 && *bodyMax < *bodyBase) {
		return errors.New("body timeouts: base must be positive and max 0 or at least base")
	}
	if *eventStall && *profile != "development" {
		return errors.New("-event-output-stall is only allowed in the development profile")
	}
	if *eventQueueEvents <= 0 || *eventQueueBytes <= 0 {
		return errors.New("-event-queue-events and -event-queue-bytes must be positive")
	}
	if *debugListen != "" && *profile != "development" {
		return errors.New("-debug-listen is only allowed in the development profile")
	}
	// Policies come either from signed bundles through the node agent or,
	// in development only, from a local directory (docs/09 section 4).
	if (*policyDir == "") == (*bundleDir == "") {
		return errors.New("exactly one of -policy-dir and -bundle-dir is required")
	}
	if *policyDir != "" && *profile != "development" {
		return errors.New("-policy-dir is only allowed in the development profile; production loads signed bundles (-bundle-dir)")
	}
	policies := &policy.Store{}
	metrics := telemetry.NewMetrics(*nodeID)
	traffic := telemetry.NewTraffic()
	// Security events go to stdout (or -event-output) as JSON lines,
	// separate from the diagnostic log on stderr. The queue never blocks
	// inspection; a failing or stalled output only loses events, counted
	// by reason (T26).
	events := telemetry.NewQueue(*eventQueueEvents, *eventQueueBytes)
	var nodeAgent *agent.Agent
	// The proxy health-checks this service and stops sending requests when
	// it reports NOT_SERVING (readiness, docs/04 section 6).
	health := grpchealth.NewServer()
	if *policyDir != "" {
		// Without a valid local policy the engine does not start, so the
		// proxy never sees a ready engine without one (docs/03 section 5).
		snap, err := loadPolicies(*policyDir, factory)
		if err != nil {
			return err
		}
		if err := policies.Activate(snap); err != nil {
			return err
		}
	} else {
		cfg, err := agentConfig(*bundleDir, *trustDir, *controlURL, *nodeCert, *nodeKey, *controlCA)
		if err != nil {
			return err
		}
		cfg.NodeID, cfg.ProxyGeneration, cfg.Factory, cfg.Store, cfg.Log = *nodeID, *proxyGeneration, factory, policies, log.With(slog.String("component", "agent"))
		// The engine serves only once the agent has activated verified
		// policies; until then every request fails closed (T20).
		cfg.SetReady = func(ready bool) {
			st := healthpb.HealthCheckResponse_NOT_SERVING
			if ready {
				st = healthpb.HealthCheckResponse_SERVING
			}
			health.SetServingStatus("", st)
		}
		cfg.BeginSwitch = metrics.BeginSwitch
		cfg.Traffic = func() (string, []nodeproto.RouteTraffic) {
			active := map[[2]string]bool{}
			for _, c := range policies.Active() {
				active[[2]string{c.Policy.RouteID, c.VersionID}] = true
			}
			return traffic.Snapshot(active)
		}
		cfg.Events = events.Output
		memoryNow := extproc.NodeMemory(cgroupDir)
		cfg.Resources = func() (int64, int64, int64) {
			return int64(slots.InUse()), int64(slots.Waiting()), int64(min(memoryNow(), math.MaxInt64))
		}
		cfg.SetReady(false)
		nodeAgent = agent.New(cfg)
		if err := nodeAgent.Restore(); err != nil {
			log.Error("no valid local policy; not ready until the control plane delivers one", slog.String("error", err.Error()))
		}
	}

	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxRecvMsgSize))
	healthpb.RegisterHealthServer(srv, health)
	var out io.Writer = os.Stdout
	if *eventOutput != "-" {
		f, err := openEventOutput(*eventOutput)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	if *eventStall {
		out = stalledWriter{}
	}
	drainCtx, stopDrain := context.WithCancel(context.Background())
	drained := make(chan struct{})
	go func() {
		events.Drain(drainCtx, out)
		close(drained)
	}()
	defer func() {
		stopDrain()
		// Bound the final flush so a blocked stdout cannot hold the process.
		select {
		case <-drained:
		case <-time.After(drainTimeout):
			stalled := events.AbandonInFlight()
			log.Error("security event flush timed out", slog.Int("events_left", events.Len()+stalled), slog.Int("events_stalled", stalled))
		}
		logDrops(log, events.Dropped())
	}()
	// Until metrics exist (S5-01), losses are reported on the diagnostic log.
	go reportDrops(drainCtx, log, events)

	if *stallExitDelay < 0 {
		return errors.New("-stall-exit-delay must not be negative")
	}
	watchdog, err := extproc.NewWatchdog(*stallDeadline, func(age time.Duration) {
		// A stuck evaluation cannot be stopped inside the process. Withdraw
		// readiness and exit so the supervisor restarts the engine. The
		// proxy may see the health change or only the closed connection;
		// either way it fails closed until the engine is back.
		// Queued security events are flushed within the delay, as at a
		// normal shutdown, and any loss is counted in the log (docs/06).
		health.Shutdown()
		log.Error("inspection stalled; withdrawing readiness and exiting",
			slog.Duration("age", age), slog.Duration("deadline", *stallDeadline))
		exitAt := time.After(*stallExitDelay)
		stopDrain()
		select {
		case <-drained:
		case <-time.After(drainTimeout):
			stalled := events.AbandonInFlight()
			log.Error("security event flush timed out", slog.Int("events_left", events.Len()+stalled), slog.Int("events_stalled", stalled))
		}
		logDrops(log, events.Dropped())
		<-exitAt
		os.Exit(stallExitCode)
	})
	if err != nil {
		return err
	}
	watchdogCtx, stopWatchdog := context.WithCancel(context.Background())
	defer stopWatchdog()
	go watchdog.Run(watchdogCtx)
	memory, err := memoryGate(*profile, *memLimit, *memAdmission, *memSoft, cgroupDir, os.Getenv("GOMEMLIMIT") != "", log)
	if err != nil {
		return err
	}
	if memory != nil {
		go memory.Run(watchdogCtx, 100*time.Millisecond)
	}

	server := extproc.NewServer(policies, events, extproc.Config{
		ProxyGeneration: *proxyGeneration,
		NodeID:          *nodeID,
		Slots:           slots,
		Memory:          memory,
		BodyTimeout:     extproc.BodyTimeout{Base: *bodyBase, PerKiB: *bodyPerKiB, Max: *bodyMax},
		Watchdog:        watchdog,
		Metrics:         metrics,
		Traffic:         traffic,
	}, log)
	extprocv3.RegisterExternalProcessorServer(srv, server)

	metrics.SetSources(telemetry.Sources{
		ActiveJobs: slots.InUse, QueueDepth: slots.Waiting, QueueCapacity: slots.Capacity,
		EventsDropped: events.Dropped, Policies: func() []telemetry.PolicyInfo { return policyInfo(policies) },
		Memory: memorySource(memory),
	})
	if *metricsListen != "" {
		go serveMetrics(*metricsListen, metrics, log)
	}
	if *debugListen != "" {
		go serveDebug(*debugListen, server, slots, policies, events, log)
	}

	if *policyDir != "" {
		// SIGHUP reloads the policy directory and swaps the snapshot
		// atomically; requests in flight keep the snapshot they started
		// with (T17).
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		go func() {
			for range hup {
				finish := metrics.BeginSwitch()
				result := telemetry.SwitchFailure
				if reloadPolicies(*policyDir, factory, policies, log) {
					result = telemetry.SwitchSuccess
				}
				finish(result)
			}
		}()
	}
	if nodeAgent != nil {
		agentCtx, stopAgent := context.WithCancel(context.Background())
		defer stopAgent()
		go nodeAgent.Run(agentCtx)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		health.Shutdown()
		srv.GracefulStop()
	}()

	log.Info("engine listening", slog.String("addr", l.Addr().String()),
		slog.String("profile", *profile), slog.String("inspector", *inspectorName),
		slog.Int("inspect_slots", *slotCount), slog.Duration("body_timeout_base", *bodyBase),
		slog.Duration("body_timeout_max", *bodyMax))
	return srv.Serve(l)
}

// debugState is the development-only view of engine resources. It carries
// counters only, never request data.
type debugState struct {
	StreamsStarted     int64             `json:"streams_started"`
	ActiveStreams      int64             `json:"active_streams"`
	PolicyRefsActive   int               `json:"policy_refs_active"`
	PolicyRefsDraining int               `json:"policy_refs_draining"`
	EventsQueued       int               `json:"events_queued"`
	EventsDropped      map[string]uint64 `json:"events_dropped"`
	SlotsInUse         int               `json:"slots_in_use"`
	SlotsRefused       int64             `json:"slots_refused"`
	// Goroutines lets a sustained-load run see leaks (S6-10).
	Goroutines int `json:"goroutines"`
}

func serveDebug(addr string, server *extproc.Server, slots *extproc.Slots, policies *policy.Store, events *telemetry.Queue, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /debug/state", func(w http.ResponseWriter, _ *http.Request) {
		active, draining := policies.Refs()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(debugState{
			StreamsStarted: server.StreamsStarted(), ActiveStreams: server.ActiveStreams(),
			PolicyRefsActive: active, PolicyRefsDraining: draining,
			EventsQueued: events.Len(), EventsDropped: events.Dropped(),
			SlotsInUse: slots.InUse(), SlotsRefused: slots.Refused(), Goroutines: runtime.NumGoroutine(),
		})
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Info("debug endpoint listening", slog.String("addr", addr))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("debug endpoint stopped", slog.String("error", err.Error()))
	}
}

// serveMetrics serves the Prometheus endpoint on its own listener. It
// exposes bounded counters and gauges only, never request data
// (docs/12 section 2).
func serveMetrics(addr string, m *telemetry.Metrics, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	log.Info("metrics endpoint listening", slog.String("addr", addr))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("metrics endpoint stopped", slog.String("error", err.Error()))
	}
}

// policyInfo lists the active policies for gatewhale_policy_info. Local
// development files have no policy ID and report "local" with their
// derived version ID (docs/06 section 3).
func policyInfo(store *policy.Store) []telemetry.PolicyInfo {
	var out []telemetry.PolicyInfo
	for _, c := range store.Active() {
		p := telemetry.PolicyInfo{PolicyID: c.PolicyID, VersionID: c.VersionID}
		if p.PolicyID == "" {
			p.PolicyID, p.VersionID = "local", telemetry.LocalPolicyVersionID(c.Hash)
		}
		out = append(out, p)
	}
	return out
}

// drainTimeout bounds the final security event flush at shutdown.
const drainTimeout = 5 * time.Second

// dropReportInterval is how often changed event loss counters are logged.
const dropReportInterval = time.Minute

func reportDrops(ctx context.Context, log *slog.Logger, q *telemetry.Queue) {
	t := time.NewTicker(dropReportInterval)
	defer t.Stop()
	var last uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d := q.Dropped()
			var total uint64
			for _, n := range d {
				total += n
			}
			if total != last {
				logDrops(log, d)
				last = total
			}
		}
	}
}

func logDrops(log *slog.Logger, d map[string]uint64) {
	if len(d) == 0 {
		return
	}
	attrs := make([]any, 0, len(d))
	for reason, n := range d {
		attrs = append(attrs, slog.Uint64(reason, n))
	}
	log.Warn("security events dropped", slog.Group("dropped", attrs...))
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// reloadPolicies waits until no retired snapshot is still draining, then
// builds a snapshot from dir and activates it, so at most two snapshots are
// ever live and a reload is deferred, not lost, while a slow request holds
// the previous one (docs/03). The directory is read after the wait, so the
// latest file contents apply. Any failure keeps the active snapshot: a bad
// policy file never removes protection. It reports whether the new
// snapshot is active.
func reloadPolicies(dir string, factory policy.EngineFactory, store *policy.Store, log *slog.Logger) bool {
	select {
	case <-store.DrainDone():
	default:
		log.Info("policy reload waits for requests on the previous snapshot")
		<-store.DrainDone()
	}
	snap, err := loadPolicies(dir, factory)
	if err == nil {
		err = store.Activate(snap)
	}
	if err != nil {
		log.Error("policy reload refused; keeping the active snapshot", slog.String("error", err.Error()))
		return false
	}
	log.Info("policies reloaded", slog.Int("routes", snap.Len()))
	return true
}

// loadPolicies reads every *.json file in dir, in name order, into one
// snapshot. Any invalid file fails the whole load.
func loadPolicies(dir string, factory policy.EngineFactory) (*policy.Snapshot, error) {
	if dir == "" {
		return nil, errors.New("-policy-dir is required")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	docs := make([][]byte, 0, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		docs = append(docs, b)
	}
	snap, err := policy.Build(docs, factory)
	if err != nil {
		return nil, fmt.Errorf("load policies from %s: %w", dir, err)
	}
	return snap, nil
}

// selectInspector refuses to start without an explicit inspector, so the
// engine can never run as an allow-everything service, and refuses
// test-only inspectors in the production profile. It returns the factory
// that compiles an engine for each policy's settings.
func selectInspector(profile, name string, allowCrash bool, trace func(string, []int), marker string) (policy.EngineFactory, error) {
	switch profile {
	case "development", "production":
	default:
		return nil, fmt.Errorf("-profile must be development or production, got %q", profile)
	}
	if allowCrash && (profile != "development" || name != "s0-marker") {
		return nil, errors.New("-s0-allow-crash is only valid with -profile development and -inspector s0-marker")
	}
	switch name {
	case "":
		return nil, errors.New("-inspector is required")
	case "coraza-crs":
		return func(c policy.EngineConfig) (inspection.Engine, error) {
			// Production runs only the v0.1 support scope (ADR022); the
			// development profile keeps PL2 for the CRS regression and
			// performance experiments.
			if profile == "production" {
				if err := policy.CheckSupportedConfig(c); err != nil {
					return nil, err
				}
			}
			return corazaadapter.NewEngine(corazaadapter.Config{
				MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold,
				Trace: trace, MarkerHeader: marker,
			})
		}, nil
	case "coraza-nocrs":
		// Performance experiment C (docs/11): parsing and transactions
		// without any detection rule. Never a production inspector.
		if profile == "production" {
			return nil, errors.New("coraza-nocrs is an experiment-only inspector and is refused in the production profile")
		}
		return func(c policy.EngineConfig) (inspection.Engine, error) {
			return corazaadapter.NewEngine(corazaadapter.Config{
				MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold, WithoutCRS: true,
			})
		}, nil
	case "s0-marker":
		if profile == "production" {
			return nil, errors.New("s0-marker is a test-only inspector and is refused in the production profile")
		}
		return func(policy.EngineConfig) (inspection.Engine, error) {
			return s0marker.Inspector{AllowCrash: allowCrash}, nil
		}, nil
	default:
		return nil, fmt.Errorf("unknown inspector %q", name)
	}
}

// agentConfig checks the node agent flags and builds its mTLS client. The
// control plane must be reached over TLS 1.3 with the node certificate,
// and only CAs from -control-ca are trusted for its server certificate.
func agentConfig(bundleDir, trustDir, controlURL, certFile, keyFile, caFile string) (agent.Config, error) {
	if trustDir == "" || controlURL == "" || certFile == "" || keyFile == "" || caFile == "" {
		return agent.Config{}, errors.New("-bundle-dir needs -trust-dir, -control-url, -node-cert, -node-key, and -control-ca")
	}
	u, err := url.Parse(controlURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return agent.Config{}, errors.New("-control-url must be an https base URL without path, query, or credentials")
	}
	cache, err := agent.OpenCache(bundleDir)
	if err != nil {
		return agent.Config{}, err
	}
	trusted, err := bundle.LoadTrusted(trustDir)
	if err != nil {
		return agent.Config{}, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return agent.Config{}, fmt.Errorf("node certificate: %w", err)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return agent.Config{}, fmt.Errorf("control CA: %w", err)
	}
	cas := x509.NewCertPool()
	if !cas.AppendCertsFromPEM(pem) {
		return agent.Config{}, errors.New("control CA: no certificates")
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: cas},
			Proxy:               nil,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        2,
		},
		// Commands name paths on the same server; a redirect elsewhere is
		// never followed with the node certificate.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return agent.Config{ControlURL: u, Client: client, Cache: cache, Trusted: trusted}, nil
}

// ftwLog writes the go-ftw log (development only): a marker line for a
// request carrying the marker header, otherwise one ModSecurity-style
// [id "N"] line per matched rule, which go-ftw reads between its start and
// end markers. Only rule IDs and the sanitized marker are written, never
// request data (INV08).
type ftwLog struct {
	mu     sync.Mutex
	w      io.Writer
	header string // go-ftw finds a marker line by the header name and value
}

var ftwMarkerChars = regexp.MustCompile(`[^A-Za-z0-9._:-]`)

func (l *ftwLog) trace(marker string, ids []int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if marker != "" {
		if len(marker) > 128 {
			marker = marker[:128]
		}
		fmt.Fprintf(l.w, "gatewhale-ftw marker %s: %s\n", l.header, ftwMarkerChars.ReplaceAllString(marker, "_"))
		return
	}
	for _, id := range ids {
		fmt.Fprintf(l.w, "gatewhale-ftw [id \"%d\"]\n", id)
	}
}

// cgroupDir is the engine container's cgroup v2 directory.
const cgroupDir = "/sys/fs/cgroup"

// memoryGate builds the memory admission gate (NF03, ADR023) from the
// explicit limit or the cgroup's, whichever is smaller, and sets the Go
// runtime soft limit below it unless GOMEMLIMIT already set one. Production
// refuses to start without a known limit, because the engine could not
// refuse work before the kernel kills it; development runs without the gate
// and says so.
func memoryGate(profile string, limit uint64, admission, soft float64, cgroup string, goMemLimitSet bool, log *slog.Logger) (*extproc.MemoryGate, error) {
	if soft <= 0 || soft >= admission || admission >= 0.8 {
		return nil, errors.New("memory shares: want 0 < -memory-soft-share < -memory-admission-share < 0.8")
	}
	l, ok, err := extproc.CgroupMemoryLimit(filepath.Join(cgroup, "memory.max"))
	if err != nil {
		return nil, err
	}
	switch {
	case ok && (limit == 0 || l < limit):
		limit = l
	case limit == 0 && profile == "production":
		return nil, errors.New("no memory limit: set -memory-limit or run the engine with a cgroup memory limit")
	case limit == 0:
		log.Warn("no memory limit known; memory admission is off (development only)")
		return nil, nil
	}
	softBytes := int64(float64(limit) * soft)
	if !goMemLimitSet {
		debug.SetMemoryLimit(softBytes)
	}
	effective := debug.SetMemoryLimit(-1)
	if effective > softBytes {
		// An operator GOMEMLIMIT above the soft share leaves only the
		// admission gate between the engine and the kernel's limit.
		log.Warn("GOMEMLIMIT is above the memory soft share", slog.Int64("gomemlimit_bytes", effective), slog.Int64("soft_bytes", softBytes))
	}
	g, err := extproc.NewMemoryGate(limit, admission, extproc.NodeMemory(cgroup))
	if err != nil {
		return nil, err
	}
	log.Info("memory admission on", slog.Uint64("limit_bytes", limit), slog.Uint64("threshold_bytes", g.Threshold()),
		slog.Int64("gomemlimit_bytes", effective))
	return g, nil
}

// memorySource keeps a nil gate a nil interface for the metrics.
func memorySource(g *extproc.MemoryGate) telemetry.MemorySource {
	if g == nil {
		return nil
	}
	return g
}

// stalledWriter never returns, like an event collector that stopped
// reading; development only (T26).
type stalledWriter struct{}

func (stalledWriter) Write([]byte) (int, error) { select {} }

// openEventOutput opens the security event output file. Events carry field
// names, rule IDs, and request IDs, so a regular file is owner-only and a
// symbolic link is refused rather than followed. Devices such as /dev/full
// (T26) are used as they are; a FIFO blocks the start until it has a reader.
func openEventOutput(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("-event-output: %w", err)
	}
	st, err := f.Stat()
	if err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o077 != 0 {
		err = f.Chmod(0o600)
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("-event-output: %w", err)
	}
	return f, nil
}
