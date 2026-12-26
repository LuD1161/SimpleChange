package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const sessionSelect = `SELECT source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject FROM sc_sts_sessions `

// sessionOrder sorts ties like Go's strings.Compare (store.CompareSessions):
// the C collation compares bytes.
const sessionOrder = ` ORDER BY issued_at, source_event_id COLLATE "C", source_tenant COLLATE "C"`

func scanSession(row pgx.CollectableRow) (timeline.Session, error) {
	var s timeline.Session
	var expires *time.Time
	var caller []byte
	if err := row.Scan(&s.Tenant, &s.EventID, &s.IssuedAt, &s.Kind, &s.AccessKeyID, &expires, &s.RoleARN,
		&s.SessionName, &s.SessionARN, &caller, &s.Provider, &s.Subject); err != nil {
		return s, err
	}
	s.SessionName = store.SessionNameFrom(s.SessionName, s.SessionARN)
	s.IssuedAt = s.IssuedAt.UTC()
	if expires != nil {
		s.Expires = expires.UTC()
	}
	if err := json.Unmarshal(caller, &s.Caller); err != nil {
		return s, fmt.Errorf("caller: %w", err)
	}
	store.InternSession(&s)
	return s, nil
}

// SessionsByKey returns the org's sessions that issued accessKeyID with
// issued_at in [from, to], both ends inclusive; a zero from means no lower
// bound. The order is that of store.SessionsByKey: issue time,
// event id, tenant. The (org_id, access_key_id,
// issued_at) index serves it, and the bound on issued_at prunes monthly
// partitions, which is why the unbounded case is a separate statement
// rather than a condition that is true when from is null.
func (d *DB) SessionsByKey(ctx context.Context, org, accessKeyID string, from, to time.Time) ([]timeline.Session, error) {
	var rows pgx.Rows
	var err error
	if from.IsZero() {
		rows, err = d.pool.Query(ctx, sessionSelect+`WHERE org_id = $1 AND access_key_id = $2 AND issued_at <= $3`+sessionOrder,
			org, accessKeyID, to)
	} else {
		rows, err = d.pool.Query(ctx, sessionSelect+`WHERE org_id = $1 AND access_key_id = $2 AND issued_at >= $3 AND issued_at <= $4`+sessionOrder,
			org, accessKeyID, from, to)
	}
	if err != nil {
		return nil, d.wrap("sessions by key", err)
	}
	out, err := pgx.CollectRows(rows, scanSession)
	if err != nil {
		return nil, d.wrap("sessions by key", err)
	}
	return out, nil
}

// SessionsByARN implements store.Store. The partial (org_id, session_arn,
// issued_at) index serves it; as in SessionsByKey the unbounded case is its
// own statement so a bounded one prunes monthly partitions.
func (d *DB) SessionsByARN(ctx context.Context, org, sessionARN string, from, to time.Time) ([]timeline.Session, error) {
	if sessionARN == "" {
		return nil, nil
	}
	var rows pgx.Rows
	var err error
	if from.IsZero() {
		rows, err = d.pool.Query(ctx, sessionSelect+`WHERE org_id = $1 AND session_arn = $2 AND issued_at <= $3`+sessionOrder,
			org, sessionARN, to)
	} else {
		rows, err = d.pool.Query(ctx, sessionSelect+`WHERE org_id = $1 AND session_arn = $2 AND issued_at >= $3 AND issued_at <= $4`+sessionOrder,
			org, sessionARN, from, to)
	}
	if err != nil {
		return nil, d.wrap("sessions by arn", err)
	}
	out, err := pgx.CollectRows(rows, scanSession)
	if err != nil {
		return nil, d.wrap("sessions by arn", err)
	}
	return out, nil
}

// SessionRoles implements store.Store. It lists the distinct roles (and
// providers) the org's sessions of one kind assumed, sorted bytewise, off
// the (org_id, role_arn, provider) index of web identity sessions.
func (d *DB) SessionRoles(ctx context.Context, org, kind string) ([]store.SessionRole, error) {
	kindSQL := `kind = $2`
	if kind == timeline.SessionWebIdentity {
		kindSQL += ` AND kind = 'web_identity'` // the partial index needs the literal
	}
	// ORDER BY a position takes no collation, and with DISTINCT the order
	// must name output columns, hence the subquery.
	rows, err := d.pool.Query(ctx, `SELECT role_arn, provider FROM (
  SELECT DISTINCT role_arn, coalesce(provider, '') AS provider FROM sc_sts_sessions
  WHERE org_id = $1 AND `+kindSQL+` AND role_arn <> '') r
ORDER BY role_arn COLLATE "C", provider COLLATE "C"`, org, kind)
	if err != nil {
		return nil, d.wrap("session roles", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.SessionRole, error) {
		var r store.SessionRole
		err := row.Scan(&r.RoleARN, &r.Provider)
		return r, err
	})
	if err != nil {
		return nil, d.wrap("session roles", err)
	}
	return out, nil
}
