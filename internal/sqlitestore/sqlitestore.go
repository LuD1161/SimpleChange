// Package sqlitestore is SimpleChange's SQLite store (ADR-0006): the same
// six store interfaces as the Postgres store (store.Timeline, Sessions,
// Coverage, Cursors, Accounts, Generation), in one local database file, with
// the same results for the same inputs (the shared storetest suites run
// against both). It is opt-in: a database URL of the form
// sqlite:///abs/path.db selects it (docs/sqlite.md).
//
// The driver is modernc.org/sqlite, a pure-Go build of SQLite, so the binary
// stays static and needs no C toolchain. Every connection runs in WAL mode
// with a busy timeout; every write transaction starts with BEGIN IMMEDIATE,
// so it takes the database's one write lock before it reads, and two
// writers queue instead of failing on a lock upgrade. Inside one process
// writers also queue on a mutex, so the lock is only contended across
// processes.
//
// The file must be on a local disk. SQLite's locking relies on the file
// system; network file systems (NFS, SMB) do not provide it reliably, and
// WAL mode needs shared memory between the processes that open the file.
//
// Every table leads with org_id and every method takes the organisation, so
// no query can read across organisations by accident.
package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Scheme is the URL scheme that selects this store.
const Scheme = "sqlite"

// ErrNotSQLite means a database URL names another backend.
var ErrNotSQLite = errors.New("not a sqlite: URL")

// ParseURL returns the file path a sqlite: URL names. It takes
//
//	sqlite:///abs/path.db   an absolute path (the URL's path)
//	sqlite:relative/path.db a path relative to the working directory
//	sqlite:./path.db        the same, spelled explicitly
//
// and refuses sqlite://host/..., whose host part would otherwise be dropped
// silently, and any query or fragment. A URL of another scheme returns
// ErrNotSQLite.
func ParseURL(raw string) (string, error) {
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !strings.EqualFold(scheme, Scheme) {
		return "", ErrNotSQLite
	}
	if strings.ContainsAny(rest, "?#") {
		return "", fmt.Errorf("sqlitestore: %q: no query or fragment allowed in a sqlite: URL", raw)
	}
	var p string
	switch {
	case strings.HasPrefix(rest, "///"):
		p = rest[2:]
	case strings.HasPrefix(rest, "//"):
		return "", fmt.Errorf("sqlitestore: %q: want sqlite:///absolute/path.db or sqlite:relative/path.db (a host part is not allowed)", raw)
	default:
		p = rest
	}
	p, err := url.PathUnescape(p)
	if err != nil {
		return "", fmt.Errorf("sqlitestore: %q: %w", raw, err)
	}
	if p == "" || strings.HasSuffix(p, "/") {
		return "", fmt.Errorf("sqlitestore: %q: no file name", raw)
	}
	// The path is handed to the driver ahead of "?" and its parameters, so
	// a decoded "?" or "#" would be read as part of them.
	if strings.ContainsAny(p, "?#") {
		return "", fmt.Errorf("sqlitestore: %q: a file name with ? or # is not supported", raw)
	}
	return filepath.Clean(p), nil
}

// Options tune the store. Zero values take the defaults.
type Options struct {
	// MaxConns caps the connection pool (default 4). Reads run in parallel
	// under WAL; writes are one at a time whatever the pool size.
	MaxConns int
	// BusyTimeout is how long SQLite waits for another process's write lock
	// before a statement fails with SQLITE_BUSY (default 5s). A write
	// transaction that still finds the lock taken is retried
	// (maxBusyRetries), and each retry is counted in Telemetry.BusyRetries.
	BusyTimeout time.Duration
	// Tel receives the store counters; nil turns them off.
	Tel *Telemetry
	// Create makes Open create a missing file (and its directory). Only
	// `db migrate` sets it: any other command on a missing file fails, so a
	// mistyped path leaves nothing behind.
	Create bool
	// CacheSizeKiB, when positive, sets SQLite's cache_size pragma to
	// -CacheSizeKiB (a KiB-sized page cache) on every connection. Zero keeps
	// SQLite's default (2 MiB). Ingest raises it for the bulk write.
	CacheSizeKiB int
	// WalAutoCheckpointPages, when positive, sets wal_autocheckpoint: a
	// checkpoint runs after this many pages are in the WAL. Zero keeps
	// SQLite's default (1,000 pages, about 4 MiB).
	WalAutoCheckpointPages int
}

// ErrNoFile means the database file does not exist and Open was not asked
// to create it.
var ErrNoFile = errors.New("no SQLite database at this path: run `simple-change db migrate` to create it")

// DB is an open SQLite store.
type DB struct {
	db   *sql.DB
	path string
	tel  *Telemetry
	// opts are the options Open was given (Reader opens with them).
	opts Options

	// writeMu queues this process's write transactions, so they never wait
	// on each other inside SQLite's busy handler.
	writeMu sync.Mutex

	closeOnce sync.Once

	// byKey and byARN are the session lookups attribution runs once per
	// call, prepared on first use (stmt.go).
	byKey, byARN lazyStmt
	// eventRowsOf and answersByLink serve the stored attribution answers
	// (answers.go), one call per reopened change and per link.
	eventRowsOf, answersByLink lazyStmt

	// strings caches the ids of sc_session_strings (sessiondict.go).
	stringsMu sync.Mutex
	strings   map[string]int64

	// staging sends session writes to sc_sessions_staged
	// (SetSessionStaging).
	staging atomic.Bool
}

// maxBusyRetries bounds how often a write transaction is run again after
// SQLITE_BUSY: another process held the write lock past the busy timeout.
const maxBusyRetries = 3

// Open opens the database file at path; with o.Create it creates a missing
// file, mode 0600, in a directory created 0700. It does not migrate:
// `simple-change db migrate` creates the schema, as for Postgres, and
// CheckSchema tells a command the file is not ready.
func Open(ctx context.Context, path string, o Options) (*DB, error) {
	if path == "" {
		return nil, errors.New("sqlitestore: empty database path")
	}
	if o.MaxConns <= 0 {
		o.MaxConns = 4
	}
	if o.BusyTimeout <= 0 {
		o.BusyTimeout = 5 * time.Second
	}
	if o.CacheSizeKiB < 0 || o.WalAutoCheckpointPages < 0 {
		return nil, errors.New("sqlitestore: negative connection tuning")
	}
	// The file is created here, owner-only, before SQLite opens it: SQLite
	// would create it with the umask's mode, and its -wal and -shm files
	// copy the database file's mode.
	fi, err := os.Stat(path)
	switch {
	case err == nil && fi.IsDir():
		return nil, fmt.Errorf("sqlitestore: %s is a directory", path)
	case errors.Is(err, os.ErrNotExist):
		if !o.Create {
			return nil, fmt.Errorf("sqlitestore: %s: %w", path, ErrNoFile)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("sqlitestore: %w", err)
		}
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("sqlitestore: %w", err)
		}
		_ = f.Close()
	case err != nil:
		return nil, fmt.Errorf("sqlitestore: %w", err)
	case o.Create:
		// db migrate on a file that exists: set it and its -wal and -shm
		// files, which SQLite keeps at the database file's mode, to 0600.
		for _, f := range []string{path, path + "-wal", path + "-shm"} {
			if fi, err := os.Stat(f); err == nil && fi.Mode().Perm() != 0o600 {
				if err := os.Chmod(f, 0o600); err != nil {
					return nil, fmt.Errorf("sqlitestore: %w", err)
				}
			}
		}
	}
	// auto_vacuum only takes effect on a new file, before the first table:
	// it is what lets db prune hand freed pages back (incremental_vacuum).
	q := url.Values{}
	q.Set("_busy_timeout", fmt.Sprint(o.BusyTimeout.Milliseconds()))
	q.Set("_auto_vacuum", "INCREMENTAL")
	q.Set("_journal_mode", "WAL")
	q.Set("_synchronous", "NORMAL")
	q.Set("_foreign_keys", "0")
	q.Set("_txlock", "immediate")
	if o.CacheSizeKiB > 0 {
		q.Add("_pragma", fmt.Sprintf("cache_size(-%d)", o.CacheSizeKiB))
	}
	if o.WalAutoCheckpointPages > 0 {
		q.Add("_pragma", fmt.Sprintf("wal_autocheckpoint(%d)", o.WalAutoCheckpointPages))
	}
	db, err := sql.Open("sqlite", path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: %w", err)
	}
	db.SetMaxOpenConns(o.MaxConns)
	db.SetMaxIdleConns(o.MaxConns)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlitestore: open %s: %w", path, err)
	}
	return &DB{db: db, path: path, tel: o.Tel, opts: o,
		byKey: lazyStmt{query: sessionsByKey}, byARN: lazyStmt{query: sessionsByARN},
		eventRowsOf: lazyStmt{query: eventRowsOf}, answersByLink: lazyStmt{query: answersByLink}}, nil
}

// Reader opens a second handle on the same file, with d's options except
// that its connections (at most two) keep at most cacheKiB KiB of page
// cache each and it keeps no telemetry. Ingest opens its store with a
// large cache for the bulk write; work that runs after the write and reads
// pages spread over the stored history (the stored-answer update) runs
// here instead, so its memory stays bounded whatever the history. The
// checkpoint setting is d's, so the handle's first write does not
// checkpoint a WAL that d lets grow.
func (d *DB) Reader(ctx context.Context, cacheKiB int) (*DB, error) {
	o := d.opts
	o.MaxConns, o.CacheSizeKiB, o.Tel, o.Create = 2, cacheKiB, nil, false
	return Open(ctx, d.path, o)
}

// Path is the database file.
func (d *DB) Path() string { return d.path }

// Close releases every connection, then records the size of the database
// file (and its WAL, if one is left) in the telemetry: once, at the end,
// never on the write path.
func (d *DB) Close() {
	d.closeOnce.Do(func() {
		d.byKey.close()
		d.byARN.close()
		d.eventRowsOf.close()
		d.answersByLink.close()
		_ = d.db.Close()
		if d.tel != nil {
			d.tel.DBBytes.Store(FileBytes(d.path))
		}
	})
}

// Checkpoint moves the WAL into the database file and truncates the -wal
// file to zero bytes, so a bulk ingest does not leave a large WAL beside the
// database. It runs outside any write transaction, under the writer lock.
func (d *DB) Checkpoint(ctx context.Context) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if _, err := d.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return d.wrap("checkpoint", err)
	}
	return nil
}

// FileBytes is the size on disk of the database at path: the main file
// plus its -wal file when present.
func FileBytes(path string) uint64 {
	var n uint64
	for _, p := range []string{path, path + "-wal"} {
		if fi, err := os.Stat(p); err == nil {
			n += uint64(fi.Size())
		}
	}
	return n
}

// wrap adds context to a query error.
func (d *DB) wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("sqlitestore: %s: %w", what, err)
}

// busy reports SQLITE_BUSY (or its extended codes): another connection
// holds the lock the statement needs.
func busy(err error) bool {
	var se *sqlite.Error
	return errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_BUSY
}

// write runs fn in one write transaction (BEGIN IMMEDIATE), committing when
// fn returns nil. It queues behind this process's other writes, and runs
// fn again, from the start, when the lock was busy past the timeout: fn
// must compute everything it returns inside the transaction.
func (d *DB) write(ctx context.Context, what string, fn func(tx *sql.Tx) error) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	for attempt := 0; ; attempt++ {
		err := d.writeOnce(ctx, fn)
		if err == nil {
			if d.tel != nil {
				d.tel.WriteTxs.Add(1)
			}
			return nil
		}
		if attempt < maxBusyRetries && busy(err) && ctx.Err() == nil {
			if d.tel != nil {
				d.tel.BusyRetries.Add(1)
			}
			time.Sleep(time.Duration(attempt+1) * 50 * time.Millisecond)
			continue
		}
		var keep *keepError
		if errors.As(err, &keep) {
			return keep.err
		}
		return d.wrap(what, err)
	}
}

func (d *DB) writeOnce(ctx context.Context, fn func(tx *sql.Tx) error) (err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// keepError carries an error from inside a write transaction that must
// reach the caller as it is (a validation error, a store.EventError), not
// wrapped again.
type keepError struct{ err error }

func (e *keepError) Error() string { return e.err.Error() }
func (e *keepError) Unwrap() error { return e.err }

// Times are stored as INTEGER Unix nanoseconds, UTC. That covers the years
// 1678 to 2262 exactly; the zero time.Time (an unset time) is stored as the
// smallest int64, so it still sorts first. Any other time outside the range
// is refused rather than stored wrong.
var (
	minTime = time.Unix(0, math.MinInt64+1).UTC()
	maxTime = time.Unix(0, math.MaxInt64).UTC()
)

func ts(t time.Time) (int64, error) {
	if t.IsZero() {
		return math.MinInt64, nil
	}
	if t.Before(minTime) || t.After(maxTime) {
		return 0, fmt.Errorf("sqlitestore: time %s outside the storable range (%d to %d)", t.Format(time.RFC3339Nano), minTime.Year(), maxTime.Year())
	}
	return t.UnixNano(), nil
}

// bound is a time used only to compare (a query window's end), clamped to
// the storable range: no stored time lies outside it.
func bound(t time.Time) int64 {
	switch {
	case t.IsZero():
		return math.MinInt64
	case t.Before(minTime):
		return math.MinInt64 + 1
	case t.After(maxTime):
		return math.MaxInt64
	}
	return t.UnixNano()
}

func fromTS(n int64) time.Time {
	if n == math.MinInt64 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}
