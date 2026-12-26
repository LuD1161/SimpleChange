package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// dbImportOpts are the flags of `db import`. --state is the JSONL snapshot
// read (--from), and its directory holds the default store written.
type dbImportOpts struct {
	common
	batchSize int
}

// defaultImportBatch is the number of entries per write transaction.
const defaultImportBatch = 1000

func dbImportCommand() *Command {
	return &Command{
		Name: "db import",
		Summary: "Copy a JSONL timeline snapshot (timeline.jsonl, the store of earlier versions) into the timeline store: its rows, raw records, dropped writes, STS sessions and coverage, a batch per transaction, coverage last. " +
			"Run it once after upgrading. A re-run changes nothing: rows already stored with the same content are counted as unchanged, and sessions and coverage merge. The snapshot is only read; keep it as a backup or delete it once the import is checked. " +
			"Without a database URL it writes the default store, simplechange.db in the snapshot's directory, creating it; a database named by URL must be migrated first.",
		Example: "simple-change db import --from .simple-change/timeline.jsonl",
		flags: func(fs *flag.FlagSet) any {
			o := &dbImportOpts{}
			fs.StringVar(&o.state, "from", DefaultState, "the JSONL timeline snapshot to read; the default store written is "+DefaultDBFile+" in its directory")
			fs.StringVar(&o.db, "db", "", "store to write: postgres://... or sqlite:///path.db; overrides "+pgstore.URLEnv+". With neither set, the default SQLite store beside --from. Prefer the variable: a password given here shows in the process list and the shell history. Never logged or written to telemetry")
			fs.StringVar(&o.telemetry, "telemetry", DefaultTelemetry, "file the run's telemetry summary line is appended to; - for stderr, off to disable")
			fs.StringVar(&o.cpuprofile, "cpuprofile", "", "write a pprof CPU profile to this file")
			fs.StringVar(&o.config, "config", config.Default, "config file (docs/config.md): the database keys tune the connection. A missing default file means no config")
			fs.IntVar(&o.batchSize, "batch-size", defaultImportBatch, "entries written per transaction (an event with its rows, a dropped write, or up to this many sessions)")
			return o
		},
		run: runDBImport,
	}
}

func runDBImport(e *env, o any) (err error) {
	opts := o.(*dbImportOpts)
	tel := map[string]any{}
	e.importTel = tel
	defer func() { e.writeTelemetry(&opts.common, "", nil, nil, err) }()
	if opts.batchSize < 1 {
		return usageError{"--batch-size must be at least 1"}
	}
	t := resolveStore(&opts.common, getenv)
	if t.jsonl {
		return usageError{"db import: --db jsonl names the snapshot itself; give a database to write"}
	}
	if fi, serr := os.Stat(opts.state); serr != nil || !fi.Mode().IsRegular() {
		if serr == nil {
			serr = errors.New("not a regular file")
		}
		return fmt.Errorf("db import: %s: %w", opts.state, serr)
	}
	began := time.Now()
	mem, err := loadState(opts.state)
	if err != nil {
		return err
	}
	tel["load_us"] = time.Since(began).Microseconds()
	tel["snapshot_bytes"] = fileSize(opts.state)
	db, err := e.openDB(&opts.common, openImport)
	if err != nil {
		return err
	}
	defer db.Close()
	e.newStoreTel(&opts.common)
	st := store.Instrumented(db, e.storeTel)
	writeBegan := time.Now()
	var res store.Result
	var batches int
	n, err := mem.Export(e.ctx, opts.batchSize, func(b []store.EventBatch) error {
		rs, err := st.ReplaceEvents(e.ctx, b)
		if err != nil {
			return err
		}
		batches++
		for _, r := range rs {
			res.Written += r.Written
			res.Deduplicated += r.Deduplicated
			res.SkippedOlder += r.SkippedOlder
		}
		return nil
	}, func(org string, iv timeline.Interval) error {
		return db.AddCoverage(e.ctx, org, iv)
	})
	tel["events"] = n.Events
	tel["rows"] = n.Rows
	tel["rows_written"] = res.Written
	tel["rows_unchanged"] = res.Deduplicated
	tel["events_skipped_newer_stored"] = res.SkippedOlder
	tel["raw_records"] = n.Raw
	tel["dropped_writes"] = n.Dropped
	tel["dropped_skipped"] = n.DroppedSkipped
	tel["sessions"] = n.Sessions
	tel["coverage_intervals"] = n.Coverage
	tel["batches"] = batches
	tel["write_us"] = time.Since(writeBegan).Microseconds()
	tel["duration_us"] = time.Since(began).Microseconds()
	if err != nil {
		return fmt.Errorf("db import: stopped after %d batches (a re-run resumes, rows already stored count as unchanged): %w", batches, err)
	}
	where := "the database"
	if t.isDefault() {
		where = t.path
	}
	_, _ = fmt.Fprintf(e.stdout, "imported %s into %s in %s: %d events (%d rows: %d written, %d unchanged), %d raw records, %d dropped writes, %d sessions, %d coverage intervals\n",
		opts.state, where, time.Since(began).Round(time.Millisecond), n.Events, n.Rows, res.Written, res.Deduplicated, n.Raw, n.Dropped, n.Sessions, n.Coverage)
	if res.SkippedOlder > 0 {
		_, _ = fmt.Fprintf(e.stdout, "%d events kept as stored: the store already holds them from a newer rule set\n", res.SkippedOlder)
	}
	if n.DroppedSkipped > 0 {
		_, _ = fmt.Fprintf(e.stdout, "%d dropped writes left out: their events also have rows in the snapshot\n", n.DroppedSkipped)
	}
	if t.isDefault() {
		_, _ = fmt.Fprintf(e.stdout, "commands now read and write %s; %s is no longer read unless you pass --db jsonl\n", t.path, opts.state)
	}
	return nil
}

func fileSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return fi.Size()
}
