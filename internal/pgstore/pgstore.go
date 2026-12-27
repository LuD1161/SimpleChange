// Package pgstore is SimpleChange's Postgres store: connected AWS
// accounts, per-stream ingest cursors, the per-organisation store
// generation, and the timeline itself (rows, STS sessions and coverage,
// behind store.Store) (ADR-0005, docs/postgres.md). Commands use it when a
// database URL is configured; otherwise the JSONL snapshot stays the
// timeline store.
//
// Every table leads with org_id and every method takes the organisation,
// so no query can read across organisations by accident.
//
// The database URL holds a password. It is never logged, never written to
// telemetry, and is redacted from every error this package returns.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// URLEnv is the environment variable the database URL is read from. It is
// preferred over --db, which shows the password in the process list and
// the shell history.
const URLEnv = "SIMPLE_CHANGE_DATABASE_URL"

// ErrNoURL means no database URL was configured.
var ErrNoURL = errors.New("no database URL: set " + URLEnv + " (or pass --db)")

// ResolveURL picks the database URL: the --db flag when given, else the
// environment variable. The flag wins so that one run can point elsewhere
// without changing the environment.
func ResolveURL(flagValue string, getenv func(string) string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if v := getenv(URLEnv); v != "" {
		return v, nil
	}
	return "", ErrNoURL
}

// Options tune the connection. Zero values take pgx defaults.
type Options struct {
	// MaxConns caps the connection pool.
	MaxConns int32
	// ConnectTimeout bounds one connection attempt.
	ConnectTimeout time.Duration
	// MigrateLockTimeout bounds the wait for a concurrent migrate.
	MigrateLockTimeout time.Duration
	// Tel receives the store counters; nil turns them off.
	Tel *Telemetry
}

// DB is an open Postgres store.
type DB struct {
	pool *pgxpool.Pool
	opts Options
	tel  *Telemetry
	url  string // kept only to redact it from errors; never printed

	// months holds the months (YYYY-MM-01) whose partitions this process
	// has seen created, so sc_ensure_month runs once per month per process.
	monthsMu sync.Mutex
	months   map[string]bool

	// strings caches the ids of sc_session_strings (sessiondict.go).
	strings sessionStrings
}

// Open connects to the database at rawURL and checks that it answers. It
// does not migrate: only `simple-change db migrate` changes the schema, so
// the role a running command uses never needs DDL rights.
func Open(ctx context.Context, rawURL string, o Options) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(rawURL)
	if err != nil {
		return nil, redactErr(fmt.Errorf("pgstore: parse database URL: %w", err), rawURL)
	}
	if o.MaxConns > 0 {
		cfg.MaxConns = o.MaxConns
	}
	if o.ConnectTimeout > 0 {
		cfg.ConnConfig.ConnectTimeout = o.ConnectTimeout
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, redactErr(fmt.Errorf("pgstore: %w", err), rawURL)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, redactErr(fmt.Errorf("pgstore: connect: %w", err), rawURL)
	}
	return &DB{pool: pool, opts: o, tel: o.Tel, url: rawURL}, nil
}

// Close releases every connection.
func (d *DB) Close() { d.pool.Close() }

// wrap adds context to a query error and redacts the URL from it.
func (d *DB) wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return redactErr(fmt.Errorf("pgstore: %s: %w", what, err), d.url)
}
