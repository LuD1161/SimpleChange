package cli

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// openDB opens the Postgres timeline store when a database URL is set
// (--db, else SIMPLE_CHANGE_DATABASE_URL), and returns nil when none is:
// the command then keeps its timeline in the JSONL snapshot, as before.
// The schema must be current: commands never migrate, so the role they run
// as needs no DDL rights. The URL is never logged; errors come redacted.
func (e *env) openDB(c *common) (*pgstore.DB, error) {
	raw, err := pgstore.ResolveURL(c.db, getenv)
	if errors.Is(err, pgstore.ErrNoURL) {
		return nil, nil
	}
	e.backend = telemetryBackendPostgres
	if c.telemetry != "off" && e.pgTel == nil {
		e.pgTel = &pgstore.Telemetry{}
	}
	// The database keys of the config file tune the pool here as they do
	// for db migrate (docs/postgres.md).
	cfg, err := loadConfig(c.config)
	if err != nil {
		return nil, err
	}
	connect, _ := cfg.Database.Timeouts()
	d, err := pgstore.Open(e.ctx, raw, pgstore.Options{MaxConns: cfg.Database.Conns(), ConnectTimeout: connect, Tel: e.pgTel})
	if err != nil {
		return nil, err
	}
	if _, err := d.CheckSchema(e.ctx); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

const telemetryBackendPostgres = "postgres"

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

// dbSource serves the Postgres store to `serve`. Its generation is the sum
// of every organisation's store generation, which each committed write
// batch and each new coverage interval bumps, so a cached page is rebuilt
// once the data under it changed. It is read on every request: one indexed
// query, cheap next to a page.
type dbSource struct {
	st   store.Store
	db   *pgstore.DB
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
