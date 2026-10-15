// Command gatewhale-engine runs the ext_proc inspection service.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	grpchealth "google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/inspection/extproc"
	"github.com/polynomeer/gatewhale/internal/inspection/s0marker"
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
	inspectorName := fs.String("inspector", "", "inspector implementation (required): coraza-crs, or s0-marker for development tests")
	logLevel := fs.String("log-level", "info", "debug, info, warn, or error")
	proxyGeneration := fs.Uint64("proxy-generation", 0, "proxy configuration generation this engine serves (required)")
	nodeID := fs.String("node-id", "", "UUID of this data node, recorded in security events (required)")
	debugListen := fs.String("debug-listen", "", "development only: address for the /debug/state endpoint used by integration tests")
	policyDir := fs.String("policy-dir", "", "directory of policy JSON files loaded at start (required)")
	allowCrash := fs.Bool("s0-allow-crash", false, "development only: let s0-marker crash markers terminate the process (T14)")
	// Inspection limits from ADR012. Rule evaluation is CPU bound, so slots
	// default to the usable CPUs.
	slotCount := fs.Int("inspect-slots", runtime.GOMAXPROCS(0), "concurrent inspector calls")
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
	if err := fs.Parse(args); err != nil {
		return err
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	factory, err := selectInspector(*profile, *inspectorName, *allowCrash)
	if err != nil {
		return err
	}
	if *proxyGeneration == 0 {
		return errors.New("-proxy-generation is required")
	}
	if !uuidPattern.MatchString(*nodeID) {
		return errors.New("-node-id must be a lowercase UUID")
	}
	slots, err := extproc.NewSlots(*slotCount, *slotQueue, *slotWait)
	if err != nil {
		return err
	}
	if *bodyBase <= 0 || *bodyPerKiB < 0 || *bodyMax < 0 || (*bodyMax > 0 && *bodyMax < *bodyBase) {
		return errors.New("body timeouts: base must be positive and max 0 or at least base")
	}
	if *debugListen != "" && *profile != "development" {
		return errors.New("-debug-listen is only allowed in the development profile")
	}
	// Without a valid local policy the engine does not start, so the proxy
	// never sees a ready engine without one (docs/03 section 5, T20).
	snap, err := loadPolicies(*policyDir, factory)
	if err != nil {
		return err
	}
	policies := &policy.Store{}
	if err := policies.Activate(snap); err != nil {
		return err
	}

	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxRecvMsgSize))
	// The proxy health-checks this service and stops sending requests when
	// it reports NOT_SERVING (readiness, docs/04 section 6).
	health := grpchealth.NewServer()
	healthpb.RegisterHealthServer(srv, health)
	// Security events go to stdout as JSON lines, separate from the
	// diagnostic log on stderr. The queue never blocks inspection.
	events := telemetry.NewQueue(telemetry.DefaultQueueEvents, telemetry.DefaultQueueBytes)
	drainCtx, stopDrain := context.WithCancel(context.Background())
	drained := make(chan struct{})
	go func() {
		events.Drain(drainCtx, os.Stdout)
		close(drained)
	}()
	defer func() {
		stopDrain()
		// Bound the final flush so a blocked stdout cannot hold the process.
		select {
		case <-drained:
		case <-time.After(drainTimeout):
			log.Error("security event flush timed out", slog.Int("events_left", events.Len()))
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
			log.Error("security event flush timed out", slog.Int("events_left", events.Len()))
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

	server := extproc.NewServer(policies, events, extproc.Config{
		ProxyGeneration: *proxyGeneration,
		NodeID:          *nodeID,
		Slots:           slots,
		BodyTimeout:     extproc.BodyTimeout{Base: *bodyBase, PerKiB: *bodyPerKiB, Max: *bodyMax},
		Watchdog:        watchdog,
	}, log)
	extprocv3.RegisterExternalProcessorServer(srv, server)

	if *debugListen != "" {
		go serveDebug(*debugListen, server, slots, policies, events, log)
	}

	// SIGHUP reloads the policy directory and swaps the snapshot atomically;
	// requests in flight keep the snapshot they started with (T17).
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			reloadPolicies(*policyDir, factory, policies, log)
		}
	}()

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
			SlotsInUse: slots.InUse(), SlotsRefused: slots.Refused(),
		})
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Info("debug endpoint listening", slog.String("addr", addr))
	if err := srv.ListenAndServe(); err != nil {
		log.Error("debug endpoint stopped", slog.String("error", err.Error()))
	}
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
func selectInspector(profile, name string, allowCrash bool) (policy.EngineFactory, error) {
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
			return corazaadapter.NewEngine(corazaadapter.Config{
				MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold,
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
