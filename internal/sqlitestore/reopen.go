package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
)

var (
	_ store.Reopens      = (*DB)(nil)
	_ store.ManualActors = (*DB)(nil)
)

// PutReopens implements store.Reopens: one write transaction, one ingest
// sequence number for every record (top + 1, moved last, as ingest does).
func (d *DB) PutReopens(ctx context.Context, org string, links []store.Link) error {
	if len(links) == 0 {
		return nil
	}
	return d.write(ctx, "deletion records", func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		if err := putReopensTx(st, org, links); err != nil {
			return err
		}
		return st.finishSeq()
	})
}

// putReopensTx writes the records inside a write transaction that will call
// st.finishSeq before it commits, sharing its sequence number with whatever
// else the transaction writes (session cleanup's deletes).
func putReopensTx(st *stmts, org string, links []store.Link) error {
	for _, l := range links {
		if _, err := st.exec(`INSERT INTO sc_attr_reopens (org_id, ingest_seq, kind, value) VALUES (?, ?, ?, ?)`,
			org, seqPlaceholder{}, string(l.Kind), l.Value); err != nil {
			return err
		}
	}
	return nil
}

// ChangedReopens implements store.Reopens, off the (org_id, ingest_seq)
// index. The records are read first and fn called after, so fn may query
// the file.
func (d *DB) ChangedReopens(ctx context.Context, org string, after, upTo int64, fn func(l store.Link) error) error {
	if upTo <= after {
		return nil
	}
	rows, err := d.db.QueryContext(ctx, `SELECT kind, value FROM sc_attr_reopens WHERE org_id = ? AND ingest_seq > ? AND ingest_seq <= ?`, org, after, upTo)
	if err != nil {
		return d.wrap("deletion records", err)
	}
	var out []store.Link
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			_ = rows.Close()
			return d.wrap("deletion records", err)
		}
		out = append(out, store.Link{Kind: store.LinkKind(k), Value: v})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return d.wrap("deletion records", err)
	}
	_ = rows.Close()
	for _, l := range out {
		if err := fn(l); err != nil {
			return err
		}
	}
	return nil
}

// PutManualActor implements store.ManualActors.
func (d *DB) PutManualActor(ctx context.Context, org string, m store.ManualActor) (int64, error) {
	from, to := nullTime(m.From), nullTime(m.To)
	setAt, err := ts(m.SetAt)
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.write(ctx, "manual actor", func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO sc_attr_manual (org_id, principal, principal_kind, actor_kind, actor_id, from_at, to_at, reason, set_by, set_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`, org, m.Principal, m.PrincipalKind, m.ActorKind, m.ActorID, from, to, m.Reason, m.SetBy, setAt).Scan(&id)
	})
	return id, err
}

// RevokeManualActor implements store.ManualActors.
func (d *DB) RevokeManualActor(ctx context.Context, org string, id int64, by string, at time.Time) error {
	atN, err := ts(at)
	if err != nil {
		return err
	}
	return d.write(ctx, "revoke manual actor", func(tx *sql.Tx) error {
		var revoked sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT revoked_by FROM sc_attr_manual WHERE org_id = ? AND id = ?`, org, id).Scan(&revoked)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return &keepError{store.ErrManualActorNotFound}
		case err != nil:
			return err
		case revoked.Valid:
			return &keepError{store.ErrManualActorRevoked}
		}
		_, err = tx.ExecContext(ctx, `UPDATE sc_attr_manual SET revoked_by = ?, revoked_at = ? WHERE org_id = ? AND id = ?`, by, atN, org, id)
		return err
	})
}

// ManualActors implements store.ManualActors.
func (d *DB) ManualActors(ctx context.Context, org string, all bool) ([]store.ManualActor, error) {
	q := `SELECT id, principal, principal_kind, actor_kind, actor_id, from_at, to_at, reason, set_by, set_at, revoked_by, revoked_at
FROM sc_attr_manual WHERE org_id = ?`
	if !all {
		q += ` AND revoked_by IS NULL`
	}
	rows, err := d.db.QueryContext(ctx, q+` ORDER BY id`, org)
	if err != nil {
		return nil, d.wrap("manual actors", err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.ManualActor
	for rows.Next() {
		var m store.ManualActor
		var from, to, revokedAt sql.NullInt64
		var revokedBy sql.NullString
		var setAt int64
		if err := rows.Scan(&m.ID, &m.Principal, &m.PrincipalKind, &m.ActorKind, &m.ActorID, &from, &to, &m.Reason, &m.SetBy, &setAt, &revokedBy, &revokedAt); err != nil {
			return nil, d.wrap("manual actors", err)
		}
		m.SetAt = fromTS(setAt)
		if from.Valid {
			m.From = fromTS(from.Int64)
		}
		if to.Valid {
			m.To = fromTS(to.Int64)
		}
		if revokedBy.Valid {
			m.RevokedBy = revokedBy.String
			m.RevokedAt = fromTS(revokedAt.Int64)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("manual actors", err)
	}
	return out, nil
}

// nullTime stores a range bound: NULL for none (the zero time), else the
// time clamped to the storable range.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return bound(t)
}
