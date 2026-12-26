package cli

import (
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
)

// dbMigrateOpts are the flags of `db migrate`. It reads no timeline state,
// so of the common flags it takes only --telemetry and --cpuprofile.
type dbMigrateOpts struct {
	common
	db string
}

func dbMigrateCommand() *Command {
	return &Command{
		Name: "db migrate",
		Summary: "Create or update SimpleChange's database tables (connected accounts, ingest cursors, store generation, timeline rows, STS sessions, coverage) with the migrations built into the binary, on Postgres or on a SQLite file (sqlite:///path.db, created when missing). With no database URL it migrates the default store, .simple-change/simplechange.db (ingest and serve also create and migrate that file on their own). " +
			"Applies only what is missing, so a re-run changes nothing. On Postgres, run it as the migrate role; no other command changes the schema, so the role they run as needs no DDL rights (docs/postgres.md, docs/sqlite.md).",
		Example: pgstore.URLEnv + "=postgres://simplechange_migrate@db.example.com/simplechange simple-change db migrate",
		flags: func(fs *flag.FlagSet) any {
			o := &dbMigrateOpts{}
			fs.StringVar(&o.telemetry, "telemetry", DefaultTelemetry, "file the run's telemetry summary line is appended to; - for stderr, off to disable")
			fs.StringVar(&o.cpuprofile, "cpuprofile", "", "write a pprof CPU profile to this file")
			fs.StringVar(&o.db, "db", "", "database URL (postgres://... or sqlite:///path.db); overrides "+pgstore.URLEnv+". With neither set, the default store .simple-change/simplechange.db. Prefer the variable: a password given here shows in the process list and the shell history. Never logged or written to telemetry")
			fs.StringVar(&o.config, "config", config.Default, "config file (docs/config.md): the database keys tune the connection and name the runtime role to grant. A missing default file means no config")
			return o
		},
		run: runDBMigrate,
	}
}

func runDBMigrate(e *env, o any) (err error) {
	opts := o.(*dbMigrateOpts)
	defer func() { e.writeTelemetry(&opts.common, "", nil, nil, err) }()
	cfg, err := loadConfig(opts.config)
	if err != nil {
		return err
	}
	raw, err := pgstore.ResolveURL(opts.db, getenv)
	switch {
	case errors.Is(err, pgstore.ErrNoURL):
		// The default store: the SQLite file beside the default state.
		e.defaultStore = true
		raw = sqlitestore.Scheme + ":" + defaultDBPath(DefaultState)
	case strings.EqualFold(strings.TrimSpace(raw), JSONLStore):
		e.backend = "none" // the JSONL snapshot has no schema: nothing was touched
		return usageError{"db migrate: the JSONL snapshot has no schema to migrate"}
	}
	// db migrate always records its counters: they are what it did.
	if strings.HasPrefix(strings.ToLower(raw), sqlitestore.Scheme+":") {
		e.sqlTel = &sqlitestore.Telemetry{}
	} else {
		e.pgTel = &pgstore.Telemetry{}
	}
	_, lockWait := cfg.Database.Timeouts()
	db, err := e.connect(cfg, opts.telemetry, raw, lockWait, true)
	if err != nil {
		return err
	}
	defer db.Close()
	var res pgstore.MigrateResult
	switch d := db.(type) {
	case *sqlitestore.DB:
		var r sqlitestore.MigrateResult
		r, err = d.Migrate(e.ctx)
		res.Version = r.Version
		for _, m := range r.Applied {
			res.Applied = append(res.Applied, pgstore.Migration(m))
		}
	case *pgstore.DB:
		res, err = d.Migrate(e.ctx, cfg.Database.RuntimeRole)
	}
	for _, m := range res.Applied {
		_, _ = fmt.Fprintf(e.stdout, "applied %s (%s)\n", m.File, m.Duration.Round(time.Millisecond))
	}
	if err != nil {
		return err
	}
	if len(res.Applied) == 0 {
		_, _ = fmt.Fprintf(e.stdout, "schema is up to date at version %d\n", res.Version)
	} else {
		_, _ = fmt.Fprintf(e.stdout, "schema is now at version %d\n", res.Version)
	}
	if len(res.Granted) > 0 {
		_, _ = fmt.Fprintf(e.stdout, "granted %s: SELECT, INSERT, UPDATE, DELETE on %s; SELECT on %s; %s\n",
			cfg.Database.RuntimeRole, strings.Join(res.Granted[:len(res.Granted)-1], ", "), res.Granted[len(res.Granted)-1], strings.Join(pgstore.RuntimeExtraGrants(), "; "))
	}
	return nil
}

// redactedArg stands in for a flag value that must never be recorded.
const redactedArg = "[redacted]"

// redactArgs returns the command line with the values of secret flags replaced,
// so a database URL (and its password) or a CloudTrail external ID never reaches
// telemetry, which records the arguments of every run.
func redactArgs(args []string) []string {
	secret := map[string]bool{"--db": true, "-db": true, "--external-id": true, "-external-id": true}
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		a := out[i]
		switch {
		case secret[a]:
			if i+1 < len(out) {
				out[i+1] = redactedArg
				i++
			}
		default:
			if eq := strings.IndexByte(a, '='); eq > 0 && secret[a[:eq]] {
				out[i] = a[:eq+1] + redactedArg
			}
		}
	}
	return out
}
