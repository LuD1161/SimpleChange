package sqlitestore

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"time"

	"github.com/pressly/goose/v3"
)

// migrationFiles are the SQLite schema migrations, goose's sqlite3
// dialect, in a directory of their own (ADR-0006: one per dialect).
//
//go:embed migrations/*.sql
var migrationFiles embed.FS

// MigrationsTable is goose's version table, named as in Postgres.
const MigrationsTable = "schema_migrations"

// ErrSchemaBehind means the database file has no schema yet, or an older
// one than this binary needs.
var ErrSchemaBehind = errors.New("the database schema is older than this binary: run `simple-change db migrate` on it first")

// ErrSchemaAhead means a newer binary migrated the file: this one may read
// it but must not write it, since it does not keep what the newer schema
// added (the writer schema version of ADR-0022).
var ErrSchemaAhead = errors.New("the database schema is newer than this binary: upgrade simple-change to write to it")

// Migration is one applied migration.
type Migration struct {
	Version  int64
	File     string
	Duration time.Duration
}

// MigrateResult is what Migrate did.
type MigrateResult struct {
	Applied []Migration
	Version int64
}

func migrationsFS() fs.FS {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil { // the embedded directory is fixed at build time
		panic(err)
	}
	return sub
}

func (d *DB) provider() (*goose.Provider, error) {
	return goose.NewProvider(goose.DialectSQLite3, d.db, migrationsFS(),
		goose.WithTableName(MigrationsTable), goose.WithDisableGlobalRegistry(true))
}

// Migrate applies every pending migration. Each runs in its own
// transaction, which starts with BEGIN IMMEDIATE (the connection setting),
// so a second `db migrate` on the same file waits for the first and then
// finds nothing to do, or fails without changing anything.
func (d *DB) Migrate(ctx context.Context) (MigrateResult, error) {
	var res MigrateResult
	p, err := d.provider()
	if err != nil {
		return res, d.wrap("migrate", err)
	}
	d.writeMu.Lock()
	applied, err := p.Up(ctx)
	d.writeMu.Unlock()
	for _, r := range applied {
		if r.Error == nil {
			res.Applied = append(res.Applied, Migration{Version: r.Source.Version, File: path.Base(r.Source.Path), Duration: r.Duration})
		}
	}
	if d.tel != nil {
		d.tel.MigrationsApplied.Add(uint64(len(res.Applied)))
	}
	if err != nil {
		return res, d.wrap("migrate", err)
	}
	if res.Version, err = p.GetDBVersion(ctx); err != nil {
		return res, d.wrap("migrate: read schema version", err)
	}
	if d.tel != nil {
		d.tel.SchemaVersion.Store(res.Version)
	}
	// A migration that rebuilds a table (20261227030000 and 20261227060000
	// move the sessions, 20261227060000 the raw records too)
	// leaves the old pages free; hand them back now, outside the
	// migration's transaction, where incremental_vacuum can run.
	if len(res.Applied) > 0 {
		if err := d.vacuum(ctx); err != nil {
			return res, err
		}
	}
	return res, nil
}

// CheckSchema returns the file's schema version, or ErrSchemaBehind when it
// has no schema or an older one than this binary's migrations.
func (d *DB) CheckSchema(ctx context.Context) (int64, error) {
	var n int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?`, MigrationsTable).Scan(&n); err != nil {
		return 0, d.wrap("check schema", err)
	}
	if n == 0 {
		return 0, fmt.Errorf("sqlitestore: %s has no schema yet: %w", d.path, ErrSchemaBehind)
	}
	p, err := d.provider()
	if err != nil {
		return 0, d.wrap("check schema", err)
	}
	current, target, err := p.GetVersions(ctx)
	if err != nil {
		return 0, d.wrap("check schema", err)
	}
	if current < target {
		return current, fmt.Errorf("sqlitestore: schema version %d, binary needs %d: %w", current, target, ErrSchemaBehind)
	}
	return current, nil
}

// CheckWritable is CheckSchema for a command that writes: it also refuses
// a file whose schema is newer than this binary's migrations
// (ErrSchemaAhead).
func (d *DB) CheckWritable(ctx context.Context) (int64, error) {
	current, err := d.CheckSchema(ctx)
	if err != nil {
		return current, err
	}
	p, err := d.provider()
	if err != nil {
		return current, d.wrap("check schema", err)
	}
	_, target, err := p.GetVersions(ctx)
	if err != nil {
		return current, d.wrap("check schema", err)
	}
	if current > target {
		return current, fmt.Errorf("sqlitestore: schema version %d, binary knows up to %d: %w", current, target, ErrSchemaAhead)
	}
	return current, nil
}
