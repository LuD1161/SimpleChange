package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// dbPruneOpts are the flags of `db prune`.
type dbPruneOpts struct {
	common
	months int
	yes    bool
}

func dbPruneCommand() *Command {
	return &Command{
		Name: "db prune",
		Summary: "Apply the retention window (`retention.months`, default 13; 0 turns it off): drop whole months of timeline rows older than the window, STS sessions one month later, and merge and trim coverage so dropped history reads as before the log, never as a wrong date (ADR-0005). " +
			"Prints what it would drop and changes nothing unless given --yes. On Postgres it drops monthly partitions (never the DEFAULT ones, never row by row) in one transaction, for every org in the database, and must run as the migrate role, since DROP TABLE is DDL. " +
			"Without a database URL it prunes the JSONL snapshot at --state the same way. Meant for a nightly schedule.",
		Example: pgstore.URLEnv + "=postgres://simplechange_migrate@db.example.com/simplechange simple-change db prune --yes",
		flags: func(fs *flag.FlagSet) any {
			o := &dbPruneOpts{}
			// The common flags but --org: a monthly partition holds every
			// org's rows, so retention covers the whole store.
			fs.StringVar(&o.state, "state", DefaultState, "timeline snapshot file (JSONL) pruned when no database URL is set; --yes locks <state>.lock while it rewrites it")
			fs.StringVar(&o.telemetry, "telemetry", DefaultTelemetry, "file the run's telemetry summary line is appended to; - for stderr, off to disable")
			fs.StringVar(&o.cpuprofile, "cpuprofile", "", "write a pprof CPU profile to this file")
			fs.StringVar(&o.db, "db", "", "Postgres URL; overrides "+pgstore.URLEnv+". With either set, the Postgres store is pruned and --state is not read. Prefer the variable: a password given here shows in the process list and the shell history. Never logged or written to telemetry")
			fs.StringVar(&o.config, "config", config.Default, "config file (docs/config.md): retention.months sets the window, and the database keys tune the connection. A missing default file means no config")
			fs.IntVar(&o.months, "months", -1, "retention window in whole months for this run, overriding retention.months; 0 prunes nothing")
			fs.BoolVar(&o.yes, "yes", false, "drop: without it the command only prints what it would drop")
			return o
		},
		run: runDBPrune,
	}
}

func runDBPrune(e *env, o any) (err error) {
	opts := o.(*dbPruneOpts)
	e.prune = map[string]uint64{}
	defer func() { e.writeTelemetry(&opts.common, "", nil, nil, err) }()
	cfg, err := loadConfig(opts.config)
	if err != nil {
		return err
	}
	months := cfg.Retention.Window()
	if opts.months >= 0 {
		months = opts.months
	}
	if months > config.MaxRetentionMonths {
		return usageError{fmt.Sprintf("--months %d: want 0 (off) to %d", months, config.MaxRetentionMonths)}
	}
	e.prune["retention_months"] = uint64(months)
	if months == 0 {
		_, _ = fmt.Fprintln(e.stdout, "retention is off (retention.months is 0): nothing to prune")
		return nil
	}
	start := store.WindowStart(e.now(), months)
	e.prune["window_start_unix"] = uint64(start.Unix())
	began := time.Now()
	var res store.PruneResult
	raw, err := pgstore.ResolveURL(opts.db, os.Getenv)
	switch {
	case errors.Is(err, pgstore.ErrNoURL):
		e.backend = "jsonl"
		res, err = pruneSnapshot(e, opts, start)
	default:
		e.backend = telemetryBackendPostgres
		if opts.telemetry != "off" {
			e.pgTel = &pgstore.Telemetry{}
		}
		connect, lockWait := cfg.Database.Timeouts()
		var d *pgstore.DB
		d, err = pgstore.Open(e.ctx, raw, pgstore.Options{MaxConns: cfg.Database.Conns(), ConnectTimeout: connect, Tel: e.pgTel})
		if err != nil {
			return err
		}
		defer d.Close()
		if _, err = d.CheckSchema(e.ctx); err != nil {
			return err
		}
		res, err = d.Prune(e.ctx, start, opts.yes, lockWait)
	}
	e.prune["duration_us"] = uint64(time.Since(began).Microseconds())
	if err != nil {
		return err
	}
	recordPrune(e.prune, &res)
	printPrune(e.stdout, months, &res)
	return nil
}

// pruneSnapshot prunes the JSONL snapshot: read it, and with --yes write it
// back under the state lock, as ingest does.
func pruneSnapshot(e *env, opts *dbPruneOpts, start time.Time) (store.PruneResult, error) {
	if !opts.yes {
		m, err := loadState(opts.state)
		if err != nil {
			return store.PruneResult{}, err
		}
		return m.Prune(e.ctx, start, false)
	}
	unlock, err := lockState(e.ctx, opts.state)
	if err != nil {
		return store.PruneResult{}, err
	}
	defer unlock()
	m, err := loadState(opts.state)
	if err != nil {
		return store.PruneResult{}, err
	}
	res, err := m.Prune(e.ctx, start, true)
	if err != nil {
		return res, err
	}
	if res.Rows+res.Sessions+res.DroppedWrites+res.RawRecords == 0 && !res.Coverage.Changed() {
		return res, nil
	}
	return res, saveState(opts.state, m, e.log)
}

func recordPrune(t map[string]uint64, r *store.PruneResult) {
	if r.Applied {
		t["applied"] = 1
	} else {
		t["applied"] = 0
	}
	t["row_partitions"] = uint64(len(r.RowMonths))
	t["session_partitions"] = uint64(len(r.SessionMonths))
	t["rows_removed"] = r.Rows
	t["sessions_removed"] = r.Sessions
	t["dropped_writes_removed"] = r.DroppedWrites
	t["raw_records_removed"] = r.RawRecords
	t["coverage_before"] = uint64(r.Coverage.Before)
	t["coverage_after"] = uint64(r.Coverage.After)
	t["coverage_merged"] = uint64(r.Coverage.Merged)
	t["coverage_cut"] = uint64(r.Coverage.Cut)
	t["coverage_dropped"] = uint64(r.Coverage.Dropped)
}

func printPrune(w io.Writer, months int, r *store.PruneResult) {
	verb := "would drop"
	if r.Applied {
		verb = "dropped"
	}
	_, _ = fmt.Fprintf(w, "retention: %d months; rows kept from %s, sessions from %s\n",
		months, r.Start.Format(time.DateOnly), store.SessionCutoff(r.Start).Format(time.DateOnly))
	for _, m := range r.RowMonths {
		_, _ = fmt.Fprintf(w, "%s timeline rows of %s (%d rows)\n", verb, m.Month, m.N)
	}
	for _, m := range r.SessionMonths {
		_, _ = fmt.Fprintf(w, "%s sessions of %s (%d sessions)\n", verb, m.Month, m.N)
	}
	if len(r.RowMonths)+len(r.SessionMonths) == 0 {
		_, _ = fmt.Fprintln(w, "no month is older than the window")
	}
	if r.DroppedWrites > 0 {
		_, _ = fmt.Fprintf(w, "%s %d dropped-write records older than the window\n", verb, r.DroppedWrites)
	}
	if r.RawRecords > 0 {
		_, _ = fmt.Fprintf(w, "%s %d raw CloudTrail records of those rows\n", verb, r.RawRecords)
	}
	c := r.Coverage
	_, _ = fmt.Fprintf(w, "coverage: %d intervals -> %d (merged %d, cut at the window start %d, dropped %d)\n", c.Before, c.After, c.Merged, c.Cut, c.Dropped)
	if !r.Applied {
		_, _ = fmt.Fprintln(w, "dry run: nothing changed; run again with --yes to drop")
	}
}
