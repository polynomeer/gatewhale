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
	"syscall"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/inspection/extproc"
	"github.com/polynomeer/gatewhale/internal/inspection/s0marker"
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
	allowCrash := fs.Bool("s0-allow-crash", false, "development only: let s0-marker crash markers terminate the process (T14)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level: %w", err)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	insp, err := selectInspector(*profile, *inspectorName, *allowCrash)
	if err != nil {
		return err
	}
	if *proxyGeneration == 0 {
		return errors.New("-proxy-generation is required")
	}

	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(maxRecvMsgSize))
	extprocv3.RegisterExternalProcessorServer(srv, extproc.NewServer(insp, extproc.Config{
		// S0 and S1 run without policy snapshots; the s0-marker inspector is
		// exercised in block mode. S1-04 moves the mode into the policy.
		Mode:            inspection.ModeBlock,
		Limits:          inspection.Limits{MaxBodyBytes: inspection.DefaultMaxBodyBytes},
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

// selectInspector refuses to start without an explicit inspector, so the
// engine can never run as an allow-everything service, and refuses
// test-only inspectors in the production profile.
func selectInspector(profile, name string, allowCrash bool) (inspection.Engine, error) {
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
		return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: inspection.DefaultMaxBodyBytes})
	case "s0-marker":
		if profile == "production" {
			return nil, errors.New("s0-marker is a test-only inspector and is refused in the production profile")
		}
		return s0marker.Inspector{AllowCrash: allowCrash}, nil
	default:
		return nil, fmt.Errorf("unknown inspector %q", name)
	}
}
