// Command gatewhalectl is the GateWhale command line (docs/07 section 5).
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/polynomeer/gatewhale/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
