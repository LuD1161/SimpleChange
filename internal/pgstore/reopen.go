package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
)

var (
	_ store.Reopens      = (*DB)(nil)
	_ store.ManualActors = (*DB)(nil)
)

// PutReopens implements store.Reopens: one write transaction under the
// org's ingest lock, one ingest sequence number for every record.
func (d *DB) PutReopens(ctx context.Context, org string, links []store.Link) error {
	if len(links) == 0 {
		return nil
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return d.wrap("deletion records", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOrgTx(ctx, tx, org); err != nil {
		return d.wrap("deletion records lock", err)
	}
	var seq int64
	if err := tx.QueryRow(ctx, `SELECT nextval('sc_ingest_seq')`).Scan(&seq); err != nil {
		return d.wrap("deletion records sequence", err)
	}
	if err := putReopensTx(ctx, tx, org, seq, links); err != nil {
		return d.wrap("deletion records", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return d.wrap("deletion records commit", err)
	}
	return nil
}

// putReopensTx writes the records inside a transaction holding the org's
// ingest lock and a drawn sequence number, sharing it with whatever else
// the transaction writes (session cleanup's deletes, retention's deletes).
func putReopensTx(ctx context.Context, tx pgx.Tx, org string, seq int64, links []store.Link) error {
	for _, l := range links {
		if _, err := tx.Exec(ctx, `INSERT INTO sc_attr_reopens (org_id, ingest_seq, kind, value) VALUES ($1, $2, $3, $4)`,
			org, seq, string(l.Kind), l.Value); err != nil {
			return err
		}
	}
	return nil
}

// ChangedReopens implements store.Reopens, off the (org_id, ingest_seq)
// index. The records are read first and fn called after.
func (d *DB) ChangedReopens(ctx context.Context, org string, after, upTo int64, fn func(l store.Link) error) error {
	if upTo <= after {
		return nil
	}
	rows, err := d.pool.Query(ctx, `SELECT kind, value FROM sc_attr_reopens WHERE org_id = $1 AND ingest_seq > $2 AND ingest_seq <= $3`,
		org, after, upTo)
	if err != nil {
		return d.wrap("deletion records", err)
	}
	var out []store.Link
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return d.wrap("deletion records", err)
		}
		out = append(out, store.Link{Kind: store.LinkKind(k), Value: v})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d.wrap("deletion records", err)
	}
	rows.Close()
	for _, l := range out {
		if err := fn(l); err != nil {
			return err
		}
	}
	return nil
}

// PutManualActor implements store.ManualActors. Rows are append-only; the
// identity id only grows.
func (d *DB) PutManualActor(ctx context.Context, org string, m store.ManualActor) (int64, error) {
	from, err := nullAnswerTS(m.From)
	if err != nil {
		return 0, err
	}
	to, err := nullAnswerTS(m.To)
	if err != nil {
		return 0, err
	}
	setAt, err := answerTS(m.SetAt)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := d.pool.QueryRow(ctx, `INSERT INTO sc_attr_manual (org_id, principal, principal_kind, actor_kind, actor_id, from_at, to_at, reason, set_by, set_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
		org, m.Principal, m.PrincipalKind, m.ActorKind, m.ActorID, from, to, m.Reason, m.SetBy, setAt).Scan(&id); err != nil {
		return 0, d.wrap("manual actor", err)
	}
	return id, nil
}

// RevokeManualActor implements store.ManualActors.
func (d *DB) RevokeManualActor(ctx context.Context, org string, id int64, by string, at time.Time) error {
	atN, err := answerTS(at)
	if err != nil {
		return err
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return d.wrap("revoke manual actor", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var revoked sql.NullString
	err = tx.QueryRow(ctx, `SELECT revoked_by FROM sc_attr_manual WHERE org_id = $1 AND id = $2 FOR UPDATE`, org, id).Scan(&revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrManualActorNotFound
	}
	if err != nil {
		return d.wrap("revoke manual actor", err)
	}
	if revoked.Valid {
		return store.ErrManualActorRevoked
	}
	if _, err := tx.Exec(ctx, `UPDATE sc_attr_manual SET revoked_by = $1, revoked_at = $2 WHERE org_id = $3 AND id = $4`,
		by, atN, org, id); err != nil {
		return d.wrap("revoke manual actor", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return d.wrap("revoke manual actor commit", err)
	}
	return nil
}

// ManualActors implements store.ManualActors, in id order.
func (d *DB) ManualActors(ctx context.Context, org string, all bool) ([]store.ManualActor, error) {
	q := `SELECT id, principal, principal_kind, actor_kind, actor_id, from_at, to_at, reason, set_by, set_at, revoked_by, revoked_at
FROM sc_attr_manual WHERE org_id = $1`
	if !all {
		q += ` AND revoked_by IS NULL`
	}
	rows, err := d.pool.Query(ctx, q+` ORDER BY id`, org)
	if err != nil {
		return nil, d.wrap("manual actors", err)
	}
	defer rows.Close()
	var out []store.ManualActor
	for rows.Next() {
		var m store.ManualActor
		var from, to, revokedAt sql.NullInt64
		var revokedBy sql.NullString
		var setAt int64
		if err := rows.Scan(&m.ID, &m.Principal, &m.PrincipalKind, &m.ActorKind, &m.ActorID, &from, &to,
			&m.Reason, &m.SetBy, &setAt, &revokedBy, &revokedAt); err != nil {
			return nil, d.wrap("manual actors", err)
		}
		m.SetAt = answerFromTS(setAt)
		if from.Valid {
			m.From = answerFromTS(from.Int64)
		}
		if to.Valid {
			m.To = answerFromTS(to.Int64)
		}
		if revokedBy.Valid {
			m.RevokedBy = revokedBy.String
		}
		if revokedAt.Valid {
			m.RevokedAt = answerFromTS(revokedAt.Int64)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("manual actors", err)
	}
	return out, nil
}

// nullAnswerTS stores a range bound: NULL for none (the zero time), else
// Unix nanoseconds.
func nullAnswerTS(t time.Time) (any, error) {
	if t.IsZero() {
		return nil, nil
	}
	n, err := answerTS(t)
	if err != nil {
		return nil, err
	}
	return n, nil
}
