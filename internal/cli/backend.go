package cli

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// dbStore is a database timeline store: Postgres or SQLite (ADR-0006).
// Both implement the six store interfaces and the database-only calls
// below with the same results; commands pick one by the URL's scheme.
type dbStore interface {
	store.Store
	store.Cursors
	store.Accounts
	store.Generation
	store.SessionPruner
	// TotalGeneration sums every organisation's generation (serve's cache key).
	TotalGeneration(ctx context.Context) (uint64, error)
	// CheckSchema fails when `db migrate` has not run on the database.
	CheckSchema(ctx context.Context) (int64, error)
	// Prune applies retention to the whole database (db prune).
	Prune(ctx context.Context, start time.Time, apply bool, lockWait time.Duration) (store.PruneResult, error)
	Close()
}

var (
	_ dbStore = (*pgstore.DB)(nil)
	_ dbStore = (*sqlitestore.DB)(nil)
)

const (
	telemetryBackendPostgres = "postgres"
	telemetryBackendSQLite   = "sqlite"
)

// openDB opens the database timeline store when a database URL is set
// (--db, else SIMPLE_CHANGE_DATABASE_URL), and returns nil when none is:
// the command then keeps its timeline in the JSONL snapshot, as before.
// The URL's scheme picks the backend: sqlite: is the SQLite file it names,
// anything else is Postgres (a postgres:// URL or a key=value string). The
// schema must be current: commands never migrate, so the role they run as
// needs no DDL rights. The URL is never logged; errors come redacted.
func (e *env) openDB(c *common) (dbStore, error) {
	raw, err := pgstore.ResolveURL(c.db, getenv)
	if errors.Is(err, pgstore.ErrNoURL) {
		return nil, nil
	}
	cfg, err := loadConfig(c.config)
	if err != nil {
		return nil, err
	}
	d, err := e.connect(cfg, c.telemetry, raw, 0, false)
	if err != nil {
		return nil, err
	}
	if _, err := d.CheckSchema(e.ctx); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// connect opens the store raw names, without checking its schema, and sets
// the run's backend and store counters. The database keys of the config
// file tune the pool (docs/postgres.md, docs/sqlite.md). migrateLock bounds
// the wait for a concurrent Postgres `db migrate` (0: the default); create
// lets a SQLite file be created (db migrate only).
func (e *env) connect(cfg config.Config, telemetryFlag, raw string, migrateLock time.Duration, create bool) (dbStore, error) {
	connect, _ := cfg.Database.Timeouts()
	path, err := sqlitestore.ParseURL(raw)
	switch {
	case err == nil:
		e.backend = telemetryBackendSQLite
		if telemetryFlag != "off" && e.sqlTel == nil {
			e.sqlTel = &sqlitestore.Telemetry{}
		}
		d, err := sqlitestore.Open(e.ctx, path, sqlitestore.Options{MaxConns: int(cfg.Database.Conns()), Tel: e.sqlTel, Create: create})
		if err != nil { // never a typed nil in the interface
			return nil, err
		}
		return d, nil
	case !errors.Is(err, sqlitestore.ErrNotSQLite):
		return nil, usageError{err.Error()}
	}
	e.backend = telemetryBackendPostgres
	if telemetryFlag != "off" && e.pgTel == nil {
		e.pgTel = &pgstore.Telemetry{}
	}
	d, err := pgstore.Open(e.ctx, raw, pgstore.Options{MaxConns: cfg.Database.Conns(), ConnectTimeout: connect, MigrateLockTimeout: migrateLock, Tel: e.pgTel})
	if err != nil {
		return nil, err
	}
	return d, nil
}

// openStore opens the timeline store a reading command uses: Postgres when
// a database URL is set, else the snapshot at --state. Entity reads are
// timed into the run's store counters either way.
func (e *env) openStore(c *common) (store.Store, func(), error) {
	e.newStoreTel(c)
	d, err := e.openDB(c)
	if err != nil {
		return nil, nil, err
	}
	if d != nil {
		return store.Instrumented(d, e.storeTel), d.Close, nil
	}
	m, err := loadState(c.state)
	if err != nil {
		return nil, nil, err
	}
	return store.Instrumented(m, e.storeTel), func() {}, nil
}

func (e *env) newStoreTel(c *common) {
	if c.telemetry != "off" && e.storeTel == nil {
		e.storeTel = &telemetry.Store{}
	}
}

// dbSource serves the database store to `serve`. Its generation is the sum
// of every organisation's store generation, which each committed write
// batch and each new coverage interval bumps, so a cached page is rebuilt
// once the data under it changed. It is read on every request: one indexed
// query, cheap next to a page.
type dbSource struct {
	st   store.Store
	db   dbStore
	last atomic.Uint64
}

// generationTimeout bounds the generation read of one request.
const generationTimeout = 2 * time.Second

func (s *dbSource) Current() (store.Store, uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), generationTimeout)
	defer cancel()
	// A failed read keeps the last generation: the cached page stays, and
	// the request that rebuilds it would fail on the same database anyway.
	if g, err := s.db.TotalGeneration(ctx); err == nil {
		// Generation 0 would read as "never built" to the server's cache,
		// so the counter starts at 1.
		s.last.Store(g + 1)
	}
	return s.st, max(s.last.Load(), 1)
}

// instrumentedSource times the entity reads of the stores a source hands
// out.
type instrumentedSource struct {
	server.Source
	tel *telemetry.Store
}

func (s instrumentedSource) Current() (store.Store, uint64) {
	st, gen := s.Source.Current()
	return store.Instrumented(st, s.tel), gen
}
