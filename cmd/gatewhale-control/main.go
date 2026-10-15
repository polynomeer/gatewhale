// Command gatewhale-control runs the management API (docs/07): it applies
// pending database migrations, then serves /v1 with OIDC bearer
// authentication. It never runs on the data path.
package main

import (
	"context"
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
	"github.com/polynomeer/gatewhale/internal/control"
	"github.com/polynomeer/gatewhale/internal/storage"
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
	owners := fs.String("install-owners", "", "comma-separated subjects allowed to create sites")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if *issuer == "" || *audience == "" {
		return errors.New("-oidc-issuer and -oidc-audience are required")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("-tls-cert and -tls-key go together")
	}
	if *tlsCert == "" && !loopback(*listen) {
		// Bearer tokens are credentials; plain HTTP is for local use only.
		return errors.New("without TLS the API may only listen on a loopback address")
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
	ctx = oidc.ClientContext(ctx, &http.Client{Timeout: 10 * time.Second,
		Transport: &api.KeyFetchLimiter{MinInterval: 10 * time.Second}})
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
	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.NewServer(svc, api.OIDC{Verifier: verifier}, strings.Split(*owners, ","), log).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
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
