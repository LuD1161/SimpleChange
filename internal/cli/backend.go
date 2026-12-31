package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// JSONLStore is the --db value (or SIMPLE_CHANGE_DATABASE_URL) that keeps
// the timeline in the JSONL snapshot at --state, the store of earlier
// versions: kept for scripts that rely on the file and as the tests'
// reference store.
const JSONLStore = "jsonl"

// DefaultDBFile is the default store's file name: a SQLite file in the
// state directory (the directory of --state), beside the fingerprint key
// and the onboarding log (ADR-0006).
const DefaultDBFile = "simplechange.db"

// defaultDBPath is the default SQLite store for the state file at state.
func defaultDBPath(state string) string { return filepath.Join(filepath.Dir(state), DefaultDBFile) }

// storeTarget is the timeline store a command's flags name.
type storeTarget struct {
	raw   string // the database URL; empty for the default file and JSONL
	jsonl bool   // the JSONL snapshot at --state
	// path is the default SQLite file, when neither --db nor the variable
	// names a store.
	path string
}

func (t storeTarget) isDefault() bool { return t.path != "" }

// resolveStore picks the store: --db, else SIMPLE_CHANGE_DATABASE_URL, else
// the default SQLite file in the state directory. "jsonl" in either picks
// the JSONL snapshot.
func resolveStore(c *common, env func(string) string) storeTarget {
	raw, err := pgstore.ResolveURL(c.db, env)
	switch {
	case errors.Is(err, pgstore.ErrNoURL):
		return storeTarget{path: defaultDBPath(c.state)}
	case strings.EqualFold(strings.TrimSpace(raw), JSONLStore):
		return storeTarget{jsonl: true}
	}
	return storeTarget{raw: raw}
}

// openMode says what a command does with the default store.
type openMode int

const (
	// openRead needs the default file to exist: a reading command on no
	// data says how to get some, rather than showing an empty timeline.
	openRead openMode = iota
	// openWrite creates the default file when it is missing and brings its
	// schema up to date (ingest, serve).
	openWrite
	// openImport is openWrite without the check for an earlier JSONL
	// snapshot, which is what db import reads.
	openImport
	// openMerge opens an existing target without auto-merging staged sessions;
	// db merge must refuse those stores rather than change them first.
	openMerge
)

// errNoTimeline is a reading command on a default store that does not exist.
var errNoTimeline = errors.New("no timeline yet")

// legacySnapshotHint is the one-line hint for a state directory that holds
// an earlier version's JSONL snapshot and no SQLite store.
func legacySnapshotHint(state, db string) string {
	return fmt.Sprintf("%s holds a JSONL timeline from an earlier version and %s does not exist yet: run `simple-change db import --from %s` once to move it into the SQLite store, or pass --db jsonl to keep using the JSONL file", state, db, state)
}

// openDB opens the database timeline store the flags name: the URL in --db
// or SIMPLE_CHANGE_DATABASE_URL, else the default SQLite file. It returns
// nil for --db jsonl: the command then keeps its timeline in the JSONL
// snapshot, as earlier versions did. The URL's scheme picks the backend:
// sqlite: is the SQLite file it names, anything else is Postgres (a
// postgres:// URL or a key=value string). A store named by URL must have a
// current schema: commands never migrate it, so the role they run as needs
// no DDL rights. The default file is SimpleChange's own: a writing command
// creates it (mode 0600, directory 0700) and migrates it. The URL is never
// logged; errors come redacted.
func (e *env) openDB(c *common, mode openMode) (dbStore, error) {
	t := resolveStore(c, getenv)
	if t.jsonl {
		return nil, nil
	}
	cfg, err := loadConfig(c.config)
	if err != nil {
		return nil, err
	}
	var d dbStore
	if t.isDefault() {
		if d, err = e.openDefault(cfg, c, t.path, mode); err != nil {
			return nil, err
		}
	} else {
		if d, err = e.connect(cfg, c.telemetry, t.raw, 0, false); err != nil {
			return nil, err
		}
		if _, err := d.CheckSchema(e.ctx); err != nil {
			d.Close()
			return nil, err
		}
		if mode != openMerge {
			d = e.mergeStaged(d)
		}
	}
	// A writing command refuses a store a newer binary migrated (ADR-0022:
	// the writer schema version); reading one is safe.
	if mode != openRead {
		if err := checkWritable(e.ctx, d); err != nil {
			d.Close()
			return nil, err
		}
	}
	return d, nil
}

// checkWritable refuses a database store a newer binary migrated (ADR-0022
// section 2, the writer schema version). Commands that write through a
// store opened for reading (attribute, db prune --yes, actor set/revoke,
// backfill store mode) call it before their first write; reading a newer
// schema stays allowed.
func checkWritable(ctx context.Context, d dbStore) error {
	switch s := d.(type) {
	case *sqlitestore.DB:
		_, err := s.CheckWritable(ctx)
		return err
	case *pgstore.DB:
		_, err := s.CheckWritable(ctx)
		return err
	}
	return nil
}

// mergeStaged merges the sessions an ingest left staged in a SQLite store
// (ADR-0021): a run that was killed, or stopped on a store error, leaves the
// sessions of its committed batches staged, where lookups do not see them.
// Every command that opens the store merges them first, so serve, attribute
// and backfill see what ingest wrote. A merge with nothing staged is one
// read. A merge that fails (a write lock held past the busy timeout by a
// running ingest, whose own merges will move them) is logged and the command
// goes on, except timeline export, which would leave out links without a
// trace and so fails on stagedErr: ingest merges again and fails on error (runIngest), and db prune
// merges again, and fails on error, in a transaction of its own before it
// plans and deletes (DB.Prune).
func (e *env) mergeStaged(d dbStore) dbStore {
	if s, ok := d.(*sqlitestore.DB); ok {
		if err := s.MergeSessions(e.ctx); err != nil {
			e.stagedErr = err
			e.log.Warn("could not merge the sessions an earlier ingest left staged; going on without them", "err", err)
		}
	}
	return d
}

// openDefault opens the default SQLite store at path.
func (e *env) openDefault(cfg config.Config, c *common, path string, mode openMode) (dbStore, error) {
	e.defaultStore = true
	_, err := os.Stat(path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return nil, err
	}
	if missing && mode != openImport {
		if fi, err := os.Stat(c.state); err == nil && fi.Mode().IsRegular() {
			return nil, errors.New(legacySnapshotHint(c.state, path))
		}
	}
	if mode == openRead || mode == openMerge {
		if missing {
			return nil, fmt.Errorf("%w: %s does not exist. Ingest CloudTrail first: `simple-change timeline ingest --in <file or directory>`, or `simple-change backfill ... --out - | simple-change timeline ingest --in -`", errNoTimeline, path)
		}
		d, err := e.connectSQLite(cfg, c.telemetry, path, false)
		if err != nil {
			return nil, err
		}
		if _, err := d.CheckSchema(e.ctx); err != nil {
			d.Close()
			return nil, err
		}
		if mode == openMerge {
			return d, nil
		}
		return e.mergeStaged(d), nil
	}
	// Creating and migrating the file is serialized across processes by a
	// lock beside it: two first ingests at once would otherwise both apply
	// the first migration, and the second would fail on its CREATE TABLE.
	// The directory is made first, owner-only, before the lock would make it
	// with the lock's default mode.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	unlock, err := lockState(e.ctx, path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	_, err = os.Stat(path)
	missing = errors.Is(err, os.ErrNotExist)
	d, err := e.connectSQLite(cfg, c.telemetry, path, true)
	if err != nil {
		return nil, err
	}
	// A current schema needs no write; anything older is brought up to date.
	if _, err := d.CheckSchema(e.ctx); err != nil {
		if !errors.Is(err, sqlitestore.ErrSchemaBehind) {
			d.Close()
			return nil, err
		}
		if _, err := d.Migrate(e.ctx); err != nil {
			d.Close()
			return nil, err
		}
	}
	if missing {
		e.log.Info("created the timeline store", "path", path)
	}
	return e.mergeStaged(d), nil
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
		d, err := e.connectSQLite(cfg, telemetryFlag, path, create)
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

// SQLite ingest settings. A batch of 5,000 events with a 256 MiB page cache
// and a 256 MiB WAL auto-checkpoint (65,536 4 KiB pages) writes about half
// the bytes of SQLite's defaults at speed; --sqlite-cache-mb lowers the
// cache on a small machine.
const (
	defaultSQLiteCacheMB         = 256
	ingestWALAutoCheckpointPages = 65536
)

// defaultSQLiteSessionBatch is how many STS sessions SQLite ingest stages
// between merges into the session indexes (ADR-0021): about an hour of a
// busy account's sessions. Staged sessions wait on disk, not in memory.
const defaultSQLiteSessionBatch = 250_000

// sqliteIngestTuning is how timeline ingest sizes SQLite's page cache and WAL
// auto-checkpoint.
type sqliteIngestTuning struct {
	CacheKiB            int
	AutoCheckpointPages int
}

// connectSQLite opens the SQLite file at path, without checking its schema;
// create lets a missing file be created.
func (e *env) connectSQLite(cfg config.Config, telemetryFlag, path string, create bool) (*sqlitestore.DB, error) {
	e.backend = telemetryBackendSQLite
	if telemetryFlag != "off" && e.sqlTel == nil {
		e.sqlTel = &sqlitestore.Telemetry{}
	}
	o := sqlitestore.Options{MaxConns: int(cfg.Database.Conns()), Tel: e.sqlTel, Create: create}
	if e.sqliteIngest != nil {
		o.CacheSizeKiB = e.sqliteIngest.CacheKiB
		o.WalAutoCheckpointPages = e.sqliteIngest.AutoCheckpointPages
	}
	return sqlitestore.Open(e.ctx, path, o)
}

// openStore opens the timeline store a reading command uses: the database
// store (openDB), or the snapshot at --state with --db jsonl. Entity reads
// are timed into the run's store counters either way.
func (e *env) openStore(c *common) (store.Store, func(), error) {
	return e.openStoreFor(c, false)
}

// openStoreFor is openStore for a command that also writes the database
// store (writable true): it refuses a store a newer binary migrated before
// returning it.
func (e *env) openStoreFor(c *common, writable bool) (store.Store, func(), error) {
	e.newStoreTel(c)
	d, err := e.openDB(c, openRead)
	if err != nil {
		return nil, nil, err
	}
	if d != nil {
		if writable {
			if err := checkWritable(e.ctx, d); err != nil {
				d.Close()
				return nil, nil, err
			}
		}
		return store.Instrumented(d, e.storeTel), d.Close, nil
	}
	m, err := loadState(c.state)
	if err != nil {
		return nil, nil, err
	}
	return store.Instrumented(m, e.storeTel), func() {}, nil
}

// newSourceTel starts the per-source counters of a command that reads
// records, unless telemetry is off.
func (e *env) newSourceTel(c *common) {
	if c.telemetry != "off" && e.sourceTel == nil {
		e.sourceTel = &telemetry.Sources{}
	}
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
