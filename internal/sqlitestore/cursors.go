package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// GetCursor implements store.Cursors.
func (d *DB) GetCursor(ctx context.Context, org, source, scope string) (store.Cursor, bool, error) {
	var c store.Cursor
	var at int64
	err := d.db.QueryRowContext(ctx, `SELECT org_id, source, scope, "cursor", updated_at, last_error
FROM sc_ingest_cursors WHERE org_id = ? AND source = ? AND scope = ?`, org, source, scope).
		Scan(&c.OrgID, &c.Source, &c.Scope, &c.Cursor, &at, &c.LastError)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Cursor{}, false, nil
	}
	if err != nil {
		return store.Cursor{}, false, d.wrap("get cursor", err)
	}
	c.UpdatedAt = fromTS(at)
	return c, true, nil
}

// SaveCursor implements store.Cursors. A zero UpdatedAt is the time of the
// call.
func (d *DB) SaveCursor(ctx context.Context, c store.Cursor) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return d.write(ctx, "save cursor "+c.Scope, func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		return d.saveCursorTx(st, c)
	})
}

// saveCursorTx saves c inside a write transaction. The telemetry counts the
// statement when it succeeds; a later rollback does not take it back.
func (d *DB) saveCursorTx(st *stmts, c store.Cursor) error {
	if err := c.Validate(); err != nil {
		return &keepError{err}
	}
	at := c.UpdatedAt
	if at.IsZero() {
		at = time.Now()
	}
	n, err := ts(at.UTC())
	if err != nil {
		return &keepError{err}
	}
	_, err = st.exec(`INSERT INTO sc_ingest_cursors (org_id, source, scope, "cursor", updated_at, last_error)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (org_id, source, scope) DO UPDATE
   SET "cursor" = excluded."cursor", updated_at = excluded.updated_at, last_error = excluded.last_error`,
		c.OrgID, c.Source, c.Scope, c.Cursor, n, c.LastError)
	d.tel.cursorSave(c.Scope, err != nil)
	return err
}

// Cursors implements store.Cursors: an organisation's cursors of one
// source, by scope.
func (d *DB) Cursors(ctx context.Context, org, source string) ([]store.Cursor, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT org_id, source, scope, "cursor", updated_at, last_error
FROM sc_ingest_cursors WHERE org_id = ? AND source = ? ORDER BY scope`, org, source)
	if err != nil {
		return nil, d.wrap("list cursors", err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.Cursor
	for rows.Next() {
		var c store.Cursor
		var at int64
		if err := rows.Scan(&c.OrgID, &c.Source, &c.Scope, &c.Cursor, &at, &c.LastError); err != nil {
			return nil, d.wrap("list cursors", err)
		}
		c.UpdatedAt = fromTS(at)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("list cursors", err)
	}
	return out, nil
}

// BumpGeneration implements store.Generation.
func (d *DB) BumpGeneration(ctx context.Context, org string) (int64, error) {
	if org == "" {
		return 0, errors.New("generation: org id is empty")
	}
	var g int64
	err := d.write(ctx, "bump generation", func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		var err error
		g, err = d.bumpTx(st, org)
		return err
	})
	return g, err
}

// bumpTx adds one to org's generation inside a write transaction.
func (d *DB) bumpTx(st *stmts, org string) (int64, error) {
	if org == "" {
		return 0, &keepError{errors.New("generation: org id is empty")}
	}
	s, err := st.get(`INSERT INTO sc_org_generation (org_id, generation) VALUES (?, 1)
ON CONFLICT (org_id) DO UPDATE SET generation = sc_org_generation.generation + 1
RETURNING generation`)
	if err != nil {
		return 0, err
	}
	var g int64
	if err := s.QueryRowContext(st.ctx, org).Scan(&g); err != nil {
		return 0, err
	}
	if d.tel != nil {
		d.tel.GenerationBumps.Add(1)
	}
	return g, nil
}

// Generation implements store.Generation: 0 before any write.
func (d *DB) Generation(ctx context.Context, org string) (int64, error) {
	var g int64
	err := d.db.QueryRowContext(ctx, `SELECT generation FROM sc_org_generation WHERE org_id = ?`, org).Scan(&g)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, d.wrap("read generation", err)
	}
	return g, nil
}

// UpsertAccount implements store.Accounts: it stores an account, or updates
// the role, external ID and regions of one the organisation already
// connected, and reports whether it is new. A zero ConnectedAt is the time
// of the call.
func (d *DB) UpsertAccount(ctx context.Context, a store.Account) (bool, error) {
	if err := a.Validate(); err != nil {
		return false, err
	}
	regions := slices.Clone(a.Regions)
	slices.Sort(regions)
	regions = slices.Compact(regions)
	if regions == nil {
		regions = []string{}
	}
	enc, err := json.Marshal(regions)
	if err != nil {
		return false, err
	}
	at := a.ConnectedAt
	if at.IsZero() {
		at = time.Now()
	}
	n, err := ts(at.UTC())
	if err != nil {
		return false, err
	}
	var inserted bool
	err = d.write(ctx, "upsert account "+a.AccountID, func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		// Insert first; when the account is there already, nothing is
		// inserted and the update below changes it.
		added, err := st.exec(`INSERT INTO sc_aws_accounts (org_id, account_id, role_arn, external_id, regions, connected_at)
VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (org_id, account_id) DO NOTHING`, a.OrgID, a.AccountID, a.RoleARN, a.ExternalID, string(enc), n)
		if err != nil {
			return err
		}
		inserted = added > 0
		if inserted {
			return nil
		}
		_, err = st.exec(`UPDATE sc_aws_accounts SET role_arn = ?, external_id = ?, regions = ? WHERE org_id = ? AND account_id = ?`,
			a.RoleARN, a.ExternalID, string(enc), a.OrgID, a.AccountID)
		return err
	})
	if err != nil {
		return false, err
	}
	if d.tel != nil {
		d.tel.AccountUpserts.Add(1)
	}
	return inserted, nil
}

// Accounts implements store.Accounts: an organisation's connected accounts
// by account id.
func (d *DB) Accounts(ctx context.Context, org string) ([]store.Account, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT org_id, account_id, role_arn, external_id, regions, connected_at
FROM sc_aws_accounts WHERE org_id = ? ORDER BY account_id`, org)
	if err != nil {
		return nil, d.wrap("list accounts", err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.Account
	for rows.Next() {
		var a store.Account
		var regions string
		var at int64
		if err := rows.Scan(&a.OrgID, &a.AccountID, &a.RoleARN, &a.ExternalID, &regions, &at); err != nil {
			return nil, d.wrap("list accounts", err)
		}
		if err := json.Unmarshal([]byte(regions), &a.Regions); err != nil {
			return nil, d.wrap("list accounts", err)
		}
		if a.Regions == nil {
			a.Regions = []string{}
		}
		a.ConnectedAt = fromTS(at)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("list accounts", err)
	}
	return out, nil
}
