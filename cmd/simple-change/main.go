// Command simple-change builds the entity change timeline from AWS
// CloudTrail. See docs/cli.md.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/LuD1161/SimpleChange/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
