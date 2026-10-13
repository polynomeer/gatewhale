// Command gatewhale-engine runs the ext_proc inspection service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/inspection/extproc"
	"github.com/polynomeer/gatewhale/internal/inspection/s0marker"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/telemetry"
)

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
	policyDir := fs.String("policy-dir", "", "directory of policy JSON files loaded at start (required)")
	allowCrash := fs.Bool("s0-allow-crash", false, "development only: let s0-marker crash markers terminate the process (T14)")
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

	extprocv3.RegisterExternalProcessorServer(srv, extproc.NewServer(policies, events, extproc.Config{
		ProxyGeneration: *proxyGeneration,
		NodeID:          *nodeID,
	}, log))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		srv.GracefulStop()
	}()

	log.Info("engine listening", slog.String("addr", l.Addr().String()),
		slog.String("profile", *profile), slog.String("inspector", *inspectorName))
	return srv.Serve(l)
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
