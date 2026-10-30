// Command gatewhale-control runs the management API (docs/07): it applies
// pending database migrations, then serves /v1 with OIDC bearer
// authentication. It never runs on the data path.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/polynomeer/gatewhale/internal/api"
	"github.com/polynomeer/gatewhale/internal/buildinfo"
	"github.com/polynomeer/gatewhale/internal/bundle"
	"github.com/polynomeer/gatewhale/internal/control"
	"github.com/polynomeer/gatewhale/internal/inspection"
	"github.com/polynomeer/gatewhale/internal/inspection/corazaadapter"
	"github.com/polynomeer/gatewhale/internal/nodeapi"
	"github.com/polynomeer/gatewhale/internal/policy"
	"github.com/polynomeer/gatewhale/internal/storage"
	"github.com/polynomeer/gatewhale/internal/uiserve"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gatewhale-control:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("gatewhale-control", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8443", "management API listen address")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file; required unless listening on loopback")
	tlsKey := fs.String("tls-key", "", "TLS private key file")
	issuer := fs.String("oidc-issuer", "", "OIDC issuer URL (required)")
	audience := fs.String("oidc-audience", "", "expected token audience (required)")
	jwksURL := fs.String("oidc-jwks-url", "", "JWKS URL; when empty it is discovered from the issuer")
	oidcCA := fs.String("oidc-ca-file", "", "PEM bundle of CAs to trust for the OIDC issuer instead of the system roots (a private identity provider)")
	owners := fs.String("install-owners", "", "comma-separated subjects allowed to create sites")
	signingKey := fs.String("bundle-signing-key", "", "Ed25519 bundle signing key file (owner-only permissions; required)")
	canaryWindow := fs.Duration("canary-window", control.DefaultRollout.CanaryWindow, "time the canary node runs a new version before the rest activate it")
	canaryMin := fs.Int64("canary-min-requests", control.DefaultRollout.CanaryMinRequests, "requests the canary must judge with a new version before the rest activate it")
	canaryDeadline := fs.Duration("canary-deadline", control.DefaultRollout.CanaryDeadline, "time after the canary observation starts by which it must meet the traffic criteria")
	uiDir := fs.String("ui-dir", "", "directory of the built management UI (ui/dist), served under /ui/; empty disables it")
	uiClientID := fs.String("ui-client-id", "", "OIDC public client ID the UI signs in with (required with -ui-dir)")
	uiScope := fs.String("ui-scope", "openid", "OIDC scope the UI requests")
	metricsListen := fs.String("metrics-listen", "", "address for the unauthenticated Prometheus /metrics endpoint (node heartbeat gauges); bind to loopback or an internal network only; empty disables it")
	nodeListen := fs.String("node-listen", "", "mTLS node API listen address; empty disables it")
	nodeCert := fs.String("node-tls-cert", "", "node API server certificate file")
	nodeKey := fs.String("node-tls-key", "", "node API server private key file")
	nodeCA := fs.String("node-client-ca", "", "PEM bundle of CAs that issue node client certificates")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(buildinfo.String("gatewhale-control"))
		return nil
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if *issuer == "" || *audience == "" {
		return errors.New("-oidc-issuer and -oidc-audience are required")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("-tls-cert and -tls-key go together")
	}
	if *signingKey == "" {
		return errors.New("-bundle-signing-key is required")
	}
	if *canaryWindow < 0 || *canaryMin < 1 || *canaryDeadline <= 0 {
		return errors.New("-canary-window must not be negative, -canary-min-requests must be at least 1, and -canary-deadline must be positive")
	}
	signer, err := bundle.LoadSigner(*signingKey)
	if err != nil {
		return err
	}
	if *tlsCert == "" && !loopback(*listen) {
		// Bearer tokens are credentials; plain HTTP is for local use only.
		return errors.New("without TLS the API may only listen on a loopback address")
	}
	nodeFlags := 0
	for _, v := range []string{*nodeListen, *nodeCert, *nodeKey, *nodeCA} {
		if v != "" {
			nodeFlags++
		}
	}
	if nodeFlags != 0 && nodeFlags != 4 {
		return errors.New("-node-listen, -node-tls-cert, -node-tls-key, and -node-client-ca go together")
	}
	var nodeTLS *tls.Config
	if *nodeListen != "" {
		cert, err := tls.LoadX509KeyPair(*nodeCert, *nodeKey)
		if err != nil {
			return fmt.Errorf("node API certificate: %w", err)
		}
		pem, err := os.ReadFile(*nodeCA)
		if err != nil {
			return fmt.Errorf("node client CA: %w", err)
		}
		cas := x509.NewCertPool()
		if !cas.AppendCertsFromPEM(pem) {
			return errors.New("node client CA: no certificates")
		}
		nodeTLS = nodeapi.TLSConfig(cert, cas)
	}
	// The database URL can carry a password, so it never comes from flags.
	dbURL := os.Getenv("GW_DATABASE_URL")
	if dbURL == "" {
		return errors.New("GW_DATABASE_URL is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return errors.New("database: invalid GW_DATABASE_URL")
	}
	defer pool.Close()
	applied, err := storage.Migrate(ctx, pool)
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	log.Info("migrations applied", slog.Any("versions", applied))

	// Key and discovery fetches are throttled so forged tokens cannot make
	// the server download keys on every request (ADR016).
	oidcBase, err := oidcTransport(*oidcCA)
	if err != nil {
		return err
	}
	ctx = oidc.ClientContext(ctx, &http.Client{Timeout: 10 * time.Second,
		Transport: &api.KeyFetchLimiter{MinInterval: 10 * time.Second, Base: oidcBase}})
	var verifier *oidc.IDTokenVerifier
	cfg := &oidc.Config{ClientID: *audience, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}}
	if *jwksURL != "" {
		verifier = oidc.NewVerifier(*issuer, oidc.NewRemoteKeySet(ctx, *jwksURL), cfg)
	} else {
		provider, err := oidc.NewProvider(ctx, *issuer)
		if err != nil {
			return fmt.Errorf("oidc discovery: %w", err)
		}
		verifier = provider.VerifierContext(ctx, cfg)
	}

	svc := control.NewService(storage.NewStore(pool))
	// Validations compile policies with the same Coraza and CRS the engine
	// runs, so a passed validation means the engine will load it.
	factory := func(c policy.EngineConfig) (inspection.Engine, error) {
		return corazaadapter.NewEngine(corazaadapter.Config{MaxBodyBytes: c.MaxBodyBytes, ParanoiaLevel: c.ParanoiaLevel, InboundThreshold: c.InboundThreshold})
	}
	// A binary that cannot compile an engine (for example, built without
	// -tags no_fs_access) would record every validation as a policy
	// failure; refuse to start instead.
	if _, err := factory(policy.EngineConfig{ParanoiaLevel: 1, InboundThreshold: 5, MaxBodyBytes: 64 << 10}); err != nil {
		return fmt.Errorf("validation engine: %w", err)
	}
	svc.SetValidationEngine(factory)
	// Page cursors are signed with a key from the environment, so they
	// survive restarts and the key never appears in process arguments.
	cursorKey, err := hex.DecodeString(os.Getenv("GW_CURSOR_KEY"))
	if err != nil || svc.SetCursorKey(cursorKey) != nil {
		return errors.New("GW_CURSOR_KEY must be at least 32 bytes in hex")
	}
	svc.SetBundleSigner(signer)
	rollout := control.DefaultRollout
	rollout.CanaryWindow, rollout.CanaryMinRequests, rollout.CanaryDeadline = *canaryWindow, *canaryMin, *canaryDeadline
	svc.SetRollout(rollout)
	if *metricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", svc.MetricsHandler())
		msrv := &http.Server{Addr: *metricsListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
		go func() {
			log.Info("metrics endpoint listening", slog.String("addr", *metricsListen))
			if err := msrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics endpoint stopped", slog.String("error", err.Error()))
			}
		}()
		defer msrv.Close()
	}
	go runOutbox(ctx, svc, log)
	go runRollouts(ctx, svc, log)
	go runTrafficPrune(ctx, svc, log)
	handler := api.NewServer(svc, api.OIDC{Verifier: verifier}, strings.Split(*owners, ","), log).Handler()
	if *uiDir != "" {
		// The UI shares the API's origin, so it needs no CORS and its token
		// never goes to another origin (ADR019).
		ui, err := uiserve.Handler(os.DirFS(*uiDir), uiserve.Config{Issuer: *issuer, ClientID: *uiClientID, Scope: *uiScope})
		if err != nil {
			return err
		}
		mux := http.NewServeMux()
		mux.Handle("/ui/", ui)
		mux.Handle("/", handler)
		handler = mux
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	servers := []*http.Server{srv}
	if nodeTLS != nil {
		// Nodes use a separate listener: client certificates, not OIDC
		// tokens, identify them (specs/node-protocol.md).
		nodeSrv := &http.Server{
			Addr:              *nodeListen,
			Handler:           nodeapi.NewServer(storage.NewStore(pool), log).Handler(),
			TLSConfig:         nodeTLS,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    32 << 10,
		}
		servers = append(servers, nodeSrv)
		go func() {
			log.Info("node API listening", slog.String("addr", *nodeListen))
			if err := nodeSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("node API stopped", slog.String("error", err.Error()))
				stop()
			}
		}()
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, s := range servers {
			s.Shutdown(shutdown)
		}
	}()
	log.Info("management API listening", slog.String("addr", *listen), slog.Bool("tls", *tlsCert != ""))
	if *tlsCert != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// runTrafficPrune deletes traffic history past its retention at start and
// every ten minutes (ADR027).
func runTrafficPrune(ctx context.Context, svc *control.Service, log *slog.Logger) {
	t := time.NewTicker(control.TrafficPruneEvery)
	defer t.Stop()
	for {
		if _, err := svc.PruneTraffic(ctx); err != nil && ctx.Err() == nil {
			log.Error("traffic history prune failed; will retry", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// runOutbox processes outbox messages until ctx ends, polling once a
// second when there is nothing to do.
// runRollouts advances running deployments once a second.
func runRollouts(ctx context.Context, svc *control.Service, log *slog.Logger) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if _, err := svc.AdvanceDeployments(ctx); err != nil && ctx.Err() == nil {
			log.Error("deployment advance failed; will retry", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func runOutbox(ctx context.Context, svc *control.Service, log *slog.Logger) {
	for ctx.Err() == nil {
		found, err := svc.ProcessOutbox(ctx)
		if err != nil {
			log.Error("outbox message failed; will retry", slog.String("error", err.Error()))
		}
		if !found || err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

// oidcTransport returns the transport for OIDC discovery and key fetches:
// nil (the default, system roots) without caFile, or one that trusts only
// the CAs in caFile, for a private identity provider (S6-08).
func oidcTransport(caFile string) (http.RoundTripper, error) {
	if caFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("-oidc-ca-file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("-oidc-ca-file: no certificates")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return t, nil
}
