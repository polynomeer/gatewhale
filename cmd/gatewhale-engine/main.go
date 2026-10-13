// Command gatewhale-engine runs the ext_proc inspection service.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/inspection/extproc"
	"github.com/polynomeer/gatewhale/internal/inspection/s0marker"
	"github.com/polynomeer/gatewhale/internal/policy"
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
	extprocv3.RegisterExternalProcessorServer(srv, extproc.NewServer(policies, extproc.Config{
		ProxyGeneration: *proxyGeneration,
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
