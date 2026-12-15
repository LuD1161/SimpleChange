// Command simple-change builds the entity change timeline from AWS
// CloudTrail. See docs/cli.md.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/LuD1161/SimpleChange/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// The first Ctrl-C or SIGTERM cancels ctx (ingest --checkpoint then saves
	// what it read; serve shuts down and writes its telemetry); unregistering then lets a second Ctrl-C end the process at once.
	go func() { <-ctx.Done(); stop() }()
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
