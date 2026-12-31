package pgstore

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// MigrationsTable is the table goose records applied versions in. The
// runtime role may read it (to check the schema at start) but not write it.
const MigrationsTable = "schema_migrations"

// migrateLockID is the Postgres advisory lock two `db migrate` runs on one
// database serialise on. It is SimpleChange's own, so other tools that use
// goose on a shared database never wait on it.
const migrateLockID int64 = 0x53436d6967726174 // "SCmigrat"

// ErrSchemaBehind means the database lacks migrations this binary needs.
var ErrSchemaBehind = errors.New("the database schema is older than this binary: run `simple-change db migrate` with the migrate role")

// ErrSchemaAhead means a newer binary migrated the database: this one may
// read it but must not write it (the writer schema version of ADR-0022).
var ErrSchemaAhead = errors.New("the database schema is newer than this binary: upgrade simple-change to write to it")

// ErrNotMigrateRole means db migrate ran as a role that may not change the
// schema or the migrations table, such as the runtime role.
var ErrNotMigrateRole = errors.New("this role may not change the schema: run `simple-change db migrate` as the migrate role (the one with DDL rights, docs/postgres.md)")

// insufficientPrivilege is the SQLSTATE of "permission denied".
const insufficientPrivilege = "42501"

// migrateErr adds the ErrNotMigrateRole hint to a permission error, such
// as "permission denied for table schema_migrations", and keeps the cause.
func migrateErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == insufficientPrivilege {
		return fmt.Errorf("%w: %w", err, ErrNotMigrateRole)
	}
	return err
}

// Migration is one applied migration.
type Migration struct {
	Version  int64
	File     string
	Duration time.Duration
}

// MigrateResult is what Migrate did.
type MigrateResult struct {
	Applied []Migration
	// Version is the schema version after the run.
	Version int64
	// Granted lists the tables the runtime role was granted rights on.
	Granted []string
}

func migrationsFS() fs.FS {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil { // the embedded directory is fixed at build time
		panic(err)
	}
	return sub
}

// provider builds a goose provider over the pool. withLock serialises
// concurrent migrate runs; read-only checks do not take the lock.
func (d *DB) provider(withLock bool) (*goose.Provider, *sql.DB, error) {
	db := stdlib.OpenDBFromPool(d.pool)
	opts := []goose.ProviderOption{goose.WithTableName(MigrationsTable), goose.WithDisableGlobalRegistry(true)}
	if withLock {
		wait := d.opts.MigrateLockTimeout
		if wait <= 0 {
			wait = time.Minute
		}
		secs := uint64(math.Ceil(wait.Seconds()))
		l, err := lock.NewPostgresSessionLocker(lock.WithLockID(migrateLockID), lock.WithLockTimeout(1, secs))
		if err != nil {
			_ = db.Close()
			return nil, nil, err
		}
		opts = append(opts, goose.WithSessionLocker(l))
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrationsFS(), opts...)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return p, db, nil
}

// Migrate applies every pending migration, each in its own transaction,
// and is a no-op when the schema is current. When runtimeRole is set it
// then grants that role DML on every sc_* table (SELECT on sc_* views), SELECT on the
// migrations table and the rights in runtimeExtraGrants, so the runtime role never needs DDL. The connecting
// role needs DDL rights (the migrate role in docs/postgres.md).
func (d *DB) Migrate(ctx context.Context, runtimeRole string) (MigrateResult, error) {
	var res MigrateResult
	p, db, err := d.provider(true)
	if err != nil {
		return res, d.wrap("migrate", err)
	}
	defer func() { _ = db.Close() }()
	applied, err := p.Up(ctx)
	for _, r := range applied {
		if r.Error == nil {
			res.Applied = append(res.Applied, Migration{Version: r.Source.Version, File: baseName(r.Source.Path), Duration: r.Duration})
		}
	}
	if d.tel != nil {
		d.tel.MigrationsApplied.Add(uint64(len(res.Applied)))
	}
	if err != nil {
		return res, d.wrap("migrate", migrateErr(err))
	}
	if res.Version, err = p.GetDBVersion(ctx); err != nil {
		return res, d.wrap("migrate: read schema version", err)
	}
	if d.tel != nil {
		d.tel.SchemaVersion.Store(res.Version)
	}
	if runtimeRole != "" {
		if res.Granted, err = d.grantRuntime(ctx, runtimeRole); err != nil {
			return res, err
		}
	}
	return res, nil
}

// grantRuntime gives role DML on every sc_* table in the current schema
// (SELECT and INSERT only on those in runtimeRights), SELECT on every sc_*
// view and SELECT on the migrations table. GRANT is idempotent, so a re-run changes
// nothing.
func (d *DB) grantRuntime(ctx context.Context, role string) ([]string, error) {
	// Partitions are left out: the runtime role reads and writes them
	// through their parent table, and monthly partitions appear after
	// migrate runs anyway (sc_ensure_month).
	// Views (sc_sts_sessions, ADR-0020) are read-only: SELECT alone.
	rows, err := d.pool.Query(ctx, `SELECT c.relname::text, c.relkind = 'v' FROM pg_class c
 WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p', 'v') AND NOT c.relispartition AND c.relname LIKE 'sc\_%'
 ORDER BY c.relname`)
	if err != nil {
		return nil, d.wrap("grant: list tables", err)
	}
	var tables []string
	views := map[string]bool{}
	var name string
	var view bool
	if _, err := pgx.ForEachRow(rows, []any{&name, &view}, func() error {
		tables = append(tables, name)
		views[name] = view
		return nil
	}); err != nil {
		return nil, d.wrap("grant: list tables", err)
	}
	r := pgx.Identifier{role}.Sanitize()
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, d.wrap("grant", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, t := range tables {
		rights := "SELECT, INSERT, UPDATE, DELETE"
		if r, ok := runtimeRights[t]; ok {
			rights = r
		} else if views[t] {
			rights = "SELECT"
		}
		if _, err := tx.Exec(ctx, "GRANT "+rights+" ON "+pgx.Identifier{t}.Sanitize()+" TO "+r); err != nil {
			return nil, d.wrap("grant "+t, err)
		}
	}
	if _, err := tx.Exec(ctx, "GRANT SELECT ON "+pgx.Identifier{MigrationsTable}.Sanitize()+" TO "+r); err != nil {
		return nil, d.wrap("grant "+MigrationsTable, err)
	}
	// Ingest creates monthly partitions through sc_ensure_month, which runs
	// with the migrate role's rights, and reads the DEFAULT partitions
	// directly to count rows that should never land there.
	for _, g := range runtimeExtraGrants {
		if _, err := tx.Exec(ctx, "GRANT "+g+" TO "+r); err != nil {
			return nil, d.wrap("grant "+g, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, d.wrap("grant", err)
	}
	if d.tel != nil {
		d.tel.RuntimeGrants.Add(uint64(len(tables) + 1 + len(runtimeExtraGrants)))
	}
	return append(tables, MigrationsTable), nil
}

// runtimeRights are the runtime role's rights on the sc_* tables that do
// not take full DML. The session dictionary is only added to: ids never
// change once committed (they are cached), and nothing deletes strings.
var runtimeRights = map[string]string{
	"sc_session_strings": "SELECT, INSERT",
}

// runtimeExtraGrants are the runtime role's rights beyond DML on the sc_*
// tables and SELECT on the migrations table.
var runtimeExtraGrants = []string{
	"EXECUTE ON FUNCTION sc_ensure_month(date)",
	"SELECT ON sc_timeline_rows_default",
	"SELECT ON sc_sessions_default",
	// The ingest sequence and the identity sequences of the stored
	// answers' tables: nextval/last_value for the runtime role.
	"USAGE, SELECT ON SEQUENCE sc_ingest_seq",
	"USAGE, SELECT ON SEQUENCE sc_attr_answers_id_seq",
	"USAGE, SELECT ON SEQUENCE sc_attr_link_values_id_seq",
	"USAGE, SELECT ON SEQUENCE sc_attr_manual_id_seq",
}

// RuntimeExtraGrants lists the runtime role's rights beyond DML, for
// `db migrate` to print.
func RuntimeExtraGrants() []string { return slices.Clone(runtimeExtraGrants) }

// CheckSchema returns ErrSchemaBehind when the database lacks a migration
// this binary ships. It only reads, so the runtime role can run it at
// start-up; it never migrates.
func (d *DB) CheckSchema(ctx context.Context) (int64, error) {
	var exists bool
	if err := d.pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", MigrationsTable).Scan(&exists); err != nil {
		return 0, d.wrap("check schema", err)
	}
	if !exists {
		return 0, fmt.Errorf("pgstore: no schema yet: %w", ErrSchemaBehind)
	}
	p, db, err := d.provider(false)
	if err != nil {
		return 0, d.wrap("check schema", err)
	}
	defer func() { _ = db.Close() }()
	current, target, err := p.GetVersions(ctx)
	if err != nil {
		return 0, d.wrap("check schema", err)
	}
	if current < target {
		return current, fmt.Errorf("pgstore: schema version %d, binary needs %d: %w", current, target, ErrSchemaBehind)
	}
	return current, nil
}

// CheckWritable is CheckSchema for a command that writes: it also refuses a
// database whose schema is newer than this binary's migrations
// (ErrSchemaAhead). Reading a newer schema is safe.
func (d *DB) CheckWritable(ctx context.Context) (int64, error) {
	current, err := d.CheckSchema(ctx)
	if err != nil {
		return current, err
	}
	p, db, err := d.provider(false)
	if err != nil {
		return current, d.wrap("check schema", err)
	}
	defer func() { _ = db.Close() }()
	_, target, err := p.GetVersions(ctx)
	if err != nil {
		return current, d.wrap("check schema", err)
	}
	if current > target {
		return current, fmt.Errorf("pgstore: schema version %d, binary knows up to %d: %w", current, target, ErrSchemaAhead)
	}
	return current, nil
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}
