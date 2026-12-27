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

// arnPrefixID is the SQL for the id sc_sessions keeps for an ARN prefix:
// 0 for none, and NULL, which matches no row, for a prefix the
// organisation's dictionary does not hold.
func arnPrefixID(org, prefix string) string {
	return `CASE WHEN ` + prefix + ` = '' THEN 0 ELSE (SELECT id FROM sc_session_strings WHERE org_id = ` + org +
		` AND value = ` + prefix + `) END`
}

// SessionsByARN implements store.Store. The ARN is looked up as stored,
// split into its prefix's id and its tail, so the partial (org_id,
// arn_prefix, arn_tail, issued_at) index serves it; as in SessionsByKey the
// unbounded case is its own statement so a bounded one prunes monthly
// partitions.
func (d *DB) SessionsByARN(ctx context.Context, org, sessionARN string, from, to time.Time) ([]timeline.Session, error) {
	if sessionARN == "" {
		return nil, nil
	}
	prefix, tail := splitARN(sessionARN)
	match := `WHERE org_id = $1 AND arn_prefix_ref = ` + arnPrefixID("$1", "$2::text") + ` AND arn_tail = $3 AND `
	var rows pgx.Rows
	var err error
	if from.IsZero() {
		rows, err = d.pool.Query(ctx, sessionSelect+match+`issued_at <= $4`+sessionOrder, org, prefix, tail, to)
	} else {
		rows, err = d.pool.Query(ctx, sessionSelect+match+`issued_at >= $4 AND issued_at <= $5`+sessionOrder,
			org, prefix, tail, from, to)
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
// the (org_id, role, provider) index of web identity sessions.
func (d *DB) SessionRoles(ctx context.Context, org, kind string) ([]store.SessionRole, error) {
	// Distinct on the stored ids, decoded once per role. A kind of the
	// fixed set is matched by its id, as a literal so the partial index of
	// web identity sessions serves it; any other kind by its string's id.
	match, args := `kind = (SELECT id FROM sc_session_strings WHERE org_id = $1 AND value = $2)`, []any{org, kind}
	if id, ok := kindIDs[kind]; ok {
		match, args = fmt.Sprintf(`kind = %d`, id), []any{org}
	} else if kind == "" {
		match, args = `kind = 0`, []any{org}
	}
	// ORDER BY a position takes no collation, and with DISTINCT the order
	// must name output columns, hence the subquery.
	rows, err := d.pool.Query(ctx, `SELECT role_arn, provider FROM (
  SELECT `+stringSQL("g.role")+` AS role_arn, `+stringSQL("g.provider")+` AS provider
  FROM (SELECT DISTINCT role, provider FROM sc_sessions WHERE org_id = $1 AND `+match+` AND role <> 0) g) r
ORDER BY role_arn COLLATE "C", provider COLLATE "C"`, args...)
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
