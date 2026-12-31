package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/tfstate"
	"github.com/LuD1161/SimpleChange/internal/unexplained"
)

// OnboardingFile is the onboarding log's name, beside the state file.
const OnboardingFile = "onboarding.jsonl"

func onboardingPath(state string) string { return filepath.Join(filepath.Dir(state), OnboardingFile) }

// shutdownGrace is how long serve waits for requests in flight when it stops.
var shutdownGrace = 2 * time.Second

// getenv reads the environment; tests swap it.
var getenv = os.Getenv

// serveReady is called with the listening address once serve accepts
// connections; tests use it to find the port of --addr 127.0.0.1:0.
var serveReady = func(string) {}

// noteConnected records the org's connect time on its first ingest. A
// problem with the log is a warning: it never fails the ingest.
func (e *env) noteConnected(org, state string) {
	ob, err := telemetry.OpenOnboarding(onboardingPath(state))
	if err == nil {
		err = ob.Connect(org, e.started, telemetry.NewRun(ids.New(), e.command, e.args, e.started))
	}
	if err != nil {
		e.log.Warn("onboarding log not written", "err", err)
	}
}

// loopback reports whether addr listens on the loopback interface only.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runServe(e *env, o any) (err error) {
	opts := o.(*serveOpts)
	if opts.minConfidence != unexplained.ConfidenceLow && opts.minConfidence != unexplained.ConfidenceMedium && opts.minConfidence != unexplained.ConfidenceHigh {
		return usageError{fmt.Sprintf("--min-confidence must be low, medium or high, not %q", opts.minConfidence)}
	}
	if opts.backfillDays < 1 || opts.reload <= 0 {
		return usageError{"--backfill-days and --reload must be positive"}
	}
	var auth server.Auth = server.SingleOrg(opts.org)
	if v := getenv(server.TokensEnv); v != "" {
		t, err := server.ParseTokens(v)
		if err != nil {
			return usageError{err.Error()}
		}
		auth = t
	} else if !loopback(opts.addr) {
		return usageError{fmt.Sprintf("--addr %s is not a loopback address: set %s so that every request must prove its org", opts.addr, server.TokensEnv)}
	}
	var tel *telemetry.Serve
	var ob *telemetry.Onboarding
	if opts.telemetry != "off" {
		tel = telemetry.NewServe(server.RouteNames())
		e.attribTel = &attrib.Telemetry{}
		e.readTel, e.manualTel = &attrib.ReadTelemetry{}, &attrib.ManualTelemetry{}
		e.tfTel = &tfstate.Telemetry{}
		e.rawReads = &telemetry.RawReads{}
		if ob, err = telemetry.OpenOnboarding(onboardingPath(opts.state)); err != nil {
			return err
		}
	}
	var srv *server.Server
	defer func() {
		if tel != nil {
			var orgs map[string]telemetry.OrgSummary
			if srv != nil {
				orgs = srv.OrgSummaries()
			}
			e.serve = tel.Summary(orgs)
		}
		e.writeTelemetry(&opts.common, "", nil, nil, err)
	}()
	e.newStoreTel(&opts.common)
	db, err := e.openDB(&opts.common, openWrite)
	if err != nil {
		return err
	}
	var src server.Source
	var fileSrc *server.FileSource
	if db != nil {
		defer db.Close()
		src = &dbSource{st: db, db: db}
	} else {
		if fileSrc, err = server.NewFileSource(opts.state); err != nil {
			return err
		}
		src = fileSrc
	}
	if e.storeTel != nil {
		src = instrumentedSource{Source: src, tel: e.storeTel}
	}
	attributor := func(_ context.Context, st store.Store, org string) (unexplained.Attributor, error) {
		eng, err := opts.engine(e, st, org, true, true)
		if err != nil {
			return nil, err
		}
		return unexplained.Engine{E: eng}, nil
	}
	if _, err := attributor(e.ctx, store.NewMemory(), opts.org); err != nil {
		// A bad --owners file, config or Terraform state is a problem to
		// report at start, not on the first request. The state index is
		// read here, once; it is not refreshed while serve runs.
		return err
	}
	full := e.rawReader(&opts.common)
	srv, err = server.New(server.Options{FullRecord: func(ctx context.Context, r store.RawRecord) (store.RawRecord, string) {
		return e.fullRecord(ctx, full, r)
	}, Source: src, Rules: e.rules, Auth: auth, MinConfidence: opts.minConfidence, AttributorFor: attributor,
		BackfillDays: opts.backfillDays, Now: e.now, Tel: tel, Onboarding: ob, Log: e.log,
		Command: e.command, Args: e.args, Started: e.started})
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(e.ctx, "tcp", opts.addr)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	if fileSrc != nil {
		go fileSrc.Watch(ctx, opts.reload, e.log)
	}
	// The default org's Unexplained index is built at start and again
	// whenever the store changes, not on the first request after.
	go srv.BuildAhead(ctx, opts.org, opts.reload)
	done := make(chan error, 1)
	go func() { done <- hs.Serve(ln) }()
	url := "http://" + ln.Addr().String() + "/"
	_, _ = fmt.Fprintf(e.stderr, "simple-change: serving %s (org %s); Ctrl-C stops\n", url, describeAuth(auth, opts.org))
	serveReady(ln.Addr().String())
	select {
	case err = <-done:
		return err
	case <-ctx.Done():
	}
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer scancel()
	if err := hs.Shutdown(sctx); err != nil {
		// Shutdown counts a connection that was opened but has not sent a
		// request yet (a browser's preconnect) as busy for its first five
		// seconds. Stopping must not wait on those or fail because of them.
		e.log.Warn("closing connections still open after the grace period", "grace", shutdownGrace, "err", err)
		_ = hs.Close()
	}
	if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func describeAuth(a server.Auth, org string) string {
	if _, ok := a.(server.SingleOrg); ok {
		return org
	}
	return "from each bearer token"
}
