package cli

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
)

type dbMergeOpts struct {
	common
	from, fromState multi
	batchSize       int
	sessionGrace    time.Duration
	sqliteCacheMB   int
}

func dbMergeCommand() *Command {
	return &Command{
		Name:    "db merge",
		Summary: "Merge one or more migrated SQLite part stores into the destination SQLite store. Parts are read in bounded batches; only sessions reachable from stored changes, one web-identity session per role/provider, and sessions still recent at the part's newest event (--session-grace) are retained. Sources are not changed. Use the same fingerprint key for every part and destination.",
		Example: "simple-change db merge --db sqlite:///data/final.db --from sqlite:///data/part-1.db --from sqlite:///data/part-2.db",
		flags: func(fs *flag.FlagSet) any {
			o := &dbMergeOpts{}
			o.register(fs)
			fs.Var(&o.from, "from", "source SQLite database URL; repeat for each part (sqlite:///path.db)")
			fs.Var(&o.fromState, "from-state", "state file used by a source part, to locate its fingerprint.key; repeat once per --from, or omit to use --state for all parts")
			fs.IntVar(&o.batchSize, "batch-size", 1000, "rows and sessions read per page from each source, and dropped writes per write transaction; timeline rows, raw records and the chosen sessions are each written in one transaction per source")
			fs.DurationVar(&o.sessionGrace, "session-grace", 0, "also keep every source session that had not expired this long before that source's newest event, the same rule and window as session cleanup (docs/adr/0015-prune-unused-sessions.md), so a session whose first change is in a part merged later is not lost. 0 takes retention.session_grace from the config file (default 24h)")
			fs.IntVar(&o.sqliteCacheMB, "sqlite-cache-mb", defaultSQLiteCacheMB, "SQLite page cache for bulk writes, in MiB (SQLite store only); lower it on a small machine")
			return o
		},
		run: runDBMerge,
	}
}

func runDBMerge(e *env, raw any) (err error) {
	o := raw.(*dbMergeOpts)
	started := time.Now()
	e.mergeTel = map[string]any{"sources": len(o.from), "batch_size": o.batchSize}
	defer func() { e.writeTelemetry(&o.common, "", nil, nil, err) }()
	defer func() { e.mergeTel["duration_us"] = time.Since(started).Microseconds() }()
	if len(o.from) == 0 {
		return usageError{"db merge: give at least one --from SQLite database"}
	}
	if len(o.fromState) != 0 && len(o.fromState) != len(o.from) {
		return usageError{"db merge: repeat --from-state once per --from, or omit --from-state"}
	}
	if o.batchSize < 1 {
		return usageError{"db merge: --batch-size must be positive"}
	}
	if o.sessionGrace < 0 {
		return usageError{"db merge: --session-grace must not be negative"}
	}
	target := resolveStore(&o.common, getenv)
	if target.jsonl {
		return usageError{"db merge: destination must be a SQLite database"}
	}
	if target.raw != "" {
		if _, err := sqlitestore.ParseURL(target.raw); err != nil {
			return usageError{"db merge: destination must be SQLite"}
		}
	}
	if err := checkMergeKeys(o); err != nil {
		return err
	}
	grace := o.sessionGrace
	if grace == 0 {
		cfg, err := loadConfig(o.config)
		if err != nil {
			return err
		}
		grace = cfg.Retention.Grace()
	}
	e.mergeTel["grace_seconds"] = uint64(grace.Seconds())
	if o.sqliteCacheMB < 1 {
		return usageError{"--sqlite-cache-mb must be at least 1"}
	}
	// A merge writes a large, ordered batch just like ingest. Use the same
	// page cache and WAL checkpoint threshold instead of SQLite's small
	// defaults, which cause repeated checkpoints during the copy.
	e.sqliteIngest = &sqliteIngestTuning{
		CacheKiB:            o.sqliteCacheMB * 1024,
		AutoCheckpointPages: ingestWALAutoCheckpointPages,
	}
	e.sqlTel = &sqlitestore.Telemetry{}
	opened, err := e.openDB(&o.common, openMerge)
	if err != nil {
		return err
	}
	defer opened.Close()
	dst, ok := opened.(*sqlitestore.DB)
	if !ok {
		return usageError{"db merge: destination must be SQLite"}
	}
	sources := make([]*sqlitestore.DB, 0, len(o.from))
	defer func() {
		for _, src := range sources {
			src.Close()
		}
	}()
	for i, rawURL := range o.from {
		path, err := sqlitestore.ParseURL(rawURL)
		if err != nil {
			return usageError{"db merge: each --from must be a SQLite URL (sqlite:///path.db)"}
		}
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
			if err == nil {
				err = errors.New("not a regular file")
			}
			return fmt.Errorf("db merge: source %d: %w", i+1, err)
		}
		src, err := sqlitestore.Open(e.ctx, path, sqlitestore.Options{})
		if err != nil {
			return fmt.Errorf("db merge: source %d: %w", i+1, err)
		}
		sources = append(sources, src)
	}
	result, err := dst.MergeFrom(e.ctx, sources, o.batchSize, grace)
	if err != nil {
		return err
	}
	e.mergeTel["events"] = result.Events
	e.mergeTel["rows"] = result.Rows
	e.mergeTel["sessions"] = result.Sessions
	e.mergeTel["sessions_recent"] = result.RecentSessions
	e.mergeTel["dropped_writes"] = result.Dropped
	e.mergeTel["raw_records"] = result.Raw
	e.mergeTel["coverage_intervals"] = result.Coverage
	e.mergeTel["row_copy_us"] = result.RowCopy.Microseconds()
	e.mergeTel["session_select_us"] = result.SessionSelect.Microseconds()
	e.mergeTel["session_copy_us"] = result.SessionCopy.Microseconds()
	_, err = fmt.Fprintf(e.stdout, "merged %d SQLite part stores: %d events, %d rows, %d sessions (%d still recent), %d dropped writes, %d raw records, %d coverage intervals\n",
		len(sources), result.Events, result.Rows, result.Sessions, result.RecentSessions, result.Dropped, result.Raw, result.Coverage)
	return err
}

func checkMergeKeys(o *dbMergeOpts) error {
	target, found, err := secret.ReadKey(filepath.Dir(o.state), getenv)
	if err != nil {
		return fmt.Errorf("db merge: destination fingerprint key: %w", err)
	}
	for i := range o.from {
		state := o.state
		if len(o.fromState) != 0 {
			state = o.fromState[i]
		}
		key, sourceFound, err := secret.ReadKey(filepath.Dir(state), getenv)
		if err != nil {
			return fmt.Errorf("db merge: source %d fingerprint key: %w", i+1, err)
		}
		if found != sourceFound || (found && subtle.ConstantTimeCompare(target, key) != 1) {
			return usageError{fmt.Sprintf("db merge: refused: source %d and destination do not use the same fingerprint.key", i+1)}
		}
	}
	return nil
}
