package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Cursor is where a reader of one stream stopped, so an interrupted read
// resumes there instead of starting over.
type Cursor struct {
	OrgID  string
	Source string // the rows' source id, such as aws.cloudtrail
	Scope  string // Scope(account, region, event class)
	// Cursor is opaque to the store: a page token, a time window, or both
	// encoded as the reader likes.
	Cursor    string
	UpdatedAt time.Time
	// LastError is why the last read stopped; empty when it did not fail.
	LastError string
}

func (c *Cursor) validate() error {
	if c.OrgID == "" || c.Source == "" {
		return errors.New("cursor: org id and source are required")
	}
	p := strings.Split(c.Scope, "/")
	if len(p) != 3 {
		return fmt.Errorf("cursor: scope %q: want <account>/<region>/<event class>", c.Scope)
	}
	_, err := Scope(p[0], p[1], p[2])
	return err
}

// Querier is what the store's statements run on. Both *pgxpool.Pool and
// pgx.Tx satisfy it, so the cursor and generation SQL lives in one place
// and runs either on its own or inside a caller's transaction: an ingest
// batch writes its rows, saves its cursor and bumps the generation in one
// commit, or none of it happens.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var (
	_ Querier = (*pgxpool.Pool)(nil)
	_ Querier = (pgx.Tx)(nil)
)

// Begin starts a transaction on the store's pool for the *Tx methods. The
// caller commits or rolls it back.
func (d *DB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, d.wrap("begin", err)
	}
	return tx, nil
}

// GetCursor returns a stream's cursor; ok is false when none was saved.
func (d *DB) GetCursor(ctx context.Context, org, source, scope string) (Cursor, bool, error) {
	return d.GetCursorTx(ctx, d.pool, org, source, scope)
}

// GetCursorTx is GetCursor on q, a pool or a transaction.
func (d *DB) GetCursorTx(ctx context.Context, q Querier, org, source, scope string) (c Cursor, ok bool, err error) {
	err = q.QueryRow(ctx, `
SELECT org_id, source, scope, "cursor", updated_at, last_error
  FROM sc_ingest_cursors WHERE org_id = $1 AND source = $2 AND scope = $3`, org, source, scope).
		Scan(&c.OrgID, &c.Source, &c.Scope, &c.Cursor, &c.UpdatedAt, &c.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return Cursor{}, false, nil
	}
	if err != nil {
		return Cursor{}, false, d.wrap("get cursor", err)
	}
	return c, true, nil
}

// SaveCursor stores a stream's cursor, replacing the one before. A zero
// UpdatedAt is the time of the call.
func (d *DB) SaveCursor(ctx context.Context, c Cursor) error {
	return d.SaveCursorTx(ctx, d.pool, c)
}

// SaveCursorTx is SaveCursor on q, a pool or a transaction. The telemetry
// counts the statement when it succeeds; a later rollback of the
// transaction does not take the count back.
func (d *DB) SaveCursorTx(ctx context.Context, q Querier, c Cursor) error {
	if err := c.validate(); err != nil {
		return err
	}
	at := c.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	_, err := q.Exec(ctx, `
INSERT INTO sc_ingest_cursors (org_id, source, scope, "cursor", updated_at, last_error)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (org_id, source, scope) DO UPDATE
   SET "cursor" = EXCLUDED."cursor", updated_at = EXCLUDED.updated_at, last_error = EXCLUDED.last_error`,
		c.OrgID, c.Source, c.Scope, c.Cursor, at.UTC(), c.LastError)
	if err != nil {
		d.tel.cursorSave(c.Scope, true)
		return d.wrap("save cursor "+c.Scope, err)
	}
	d.tel.cursorSave(c.Scope, false)
	return nil
}

// Cursors lists an organisation's cursors of one source by scope.
func (d *DB) Cursors(ctx context.Context, org, source string) ([]Cursor, error) {
	return d.CursorsTx(ctx, d.pool, org, source)
}

// CursorsTx is Cursors on q, a pool or a transaction.
func (d *DB) CursorsTx(ctx context.Context, q Querier, org, source string) ([]Cursor, error) {
	rows, err := q.Query(ctx, `
SELECT org_id, source, scope, "cursor", updated_at, last_error
  FROM sc_ingest_cursors WHERE org_id = $1 AND source = $2 ORDER BY scope`, org, source)
	if err != nil {
		return nil, d.wrap("list cursors", err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Cursor, error) {
		var c Cursor
		err := r.Scan(&c.OrgID, &c.Source, &c.Scope, &c.Cursor, &c.UpdatedAt, &c.LastError)
		return c, err
	})
	if err != nil {
		return nil, d.wrap("list cursors", err)
	}
	return out, nil
}

// BumpGeneration adds one to the organisation's store generation and
// returns the new value. Every committed write batch bumps it, so a reader
// that cached a view at generation g knows it is stale when it reads more.
func (d *DB) BumpGeneration(ctx context.Context, org string) (int64, error) {
	return d.BumpGenerationTx(ctx, d.pool, org)
}

// BumpGenerationTx is BumpGeneration on q, a pool or a transaction. Run it
// in the batch's transaction so the bump commits with the batch. The
// telemetry counts the statement when it succeeds; a later rollback does
// not take the count back.
func (d *DB) BumpGenerationTx(ctx context.Context, q Querier, org string) (int64, error) {
	if org == "" {
		return 0, errors.New("generation: org id is empty")
	}
	var g int64
	err := q.QueryRow(ctx, `
INSERT INTO sc_org_generation (org_id, generation) VALUES ($1, 1)
ON CONFLICT (org_id) DO UPDATE SET generation = sc_org_generation.generation + 1
RETURNING generation`, org).Scan(&g)
	if err != nil {
		return 0, d.wrap("bump generation", err)
	}
	if d.tel != nil {
		d.tel.GenerationBumps.Add(1)
	}
	return g, nil
}

// Generation is the organisation's store generation, 0 before any write.
func (d *DB) Generation(ctx context.Context, org string) (int64, error) {
	return d.GenerationTx(ctx, d.pool, org)
}

// GenerationTx is Generation on q, a pool or a transaction.
func (d *DB) GenerationTx(ctx context.Context, q Querier, org string) (int64, error) {
	var g int64
	err := q.QueryRow(ctx, `SELECT generation FROM sc_org_generation WHERE org_id = $1`, org).Scan(&g)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, d.wrap("read generation", err)
	}
	return g, nil
}
