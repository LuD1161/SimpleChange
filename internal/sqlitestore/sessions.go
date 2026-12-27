package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const sessionSelect = `SELECT source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject FROM sc_sts_sessions `

// sessionOrder sorts ties like Go's strings.Compare (store.CompareSessions):
// the BINARY collation, SQLite's default, compares bytes.
const sessionOrder = ` ORDER BY issued_at, source_event_id COLLATE BINARY, source_tenant COLLATE BINARY`

func scanSessions(rows *sql.Rows) ([]timeline.Session, error) {
	defer func() { _ = rows.Close() }()
	var out []timeline.Session
	for rows.Next() {
		var s timeline.Session
		var issued int64
		var expires sql.NullInt64
		var caller string
		if err := rows.Scan(&s.Tenant, &s.EventID, &issued, &s.Kind, &s.AccessKeyID, &expires, &s.RoleARN,
			&s.SessionName, &s.SessionARN, &caller, &s.Provider, &s.Subject); err != nil {
			return nil, err
		}
		s.SessionName = store.SessionNameFrom(s.SessionName, s.SessionARN)
		s.IssuedAt = fromTS(issued)
		if expires.Valid {
			s.Expires = fromTS(expires.Int64)
		}
		if err := json.Unmarshal([]byte(caller), &s.Caller); err != nil {
			return nil, fmt.Errorf("caller: %w", err)
		}
		store.InternSession(&s)
		out = append(out, s)
	}
	return out, rows.Err()
}

// SessionsByKey returns the org's sessions that issued accessKeyID with
// issued_at in [from, to], both ends inclusive; a zero from means no lower
// bound. The order is that of store.SessionsByKey: issue time, event id,
// tenant. The (org_id, access_key_id, issued_at) index serves it.
func (d *DB) SessionsByKey(ctx context.Context, org, accessKeyID string, from, to time.Time) ([]timeline.Session, error) {
	rows, err := d.db.QueryContext(ctx, sessionSelect+`WHERE org_id = ? AND access_key_id = ? AND issued_at >= ? AND issued_at <= ?`+sessionOrder,
		org, accessKeyID, bound(from), bound(to))
	if err != nil {
		return nil, d.wrap("sessions by key", err)
	}
	out, err := scanSessions(rows)
	if err != nil {
		return nil, d.wrap("sessions by key", err)
	}
	return out, nil
}

// SessionsByARN implements store.Store, off the partial session ARN index.
func (d *DB) SessionsByARN(ctx context.Context, org, sessionARN string, from, to time.Time) ([]timeline.Session, error) {
	if sessionARN == "" {
		return nil, nil
	}
	// The (org, arn_prefix, arn_tail, issued_at) index serves the ARN's
	// two parts; a prefix not in sc_session_strings matches nothing.
	prefix, tail := splitARN(sessionARN)
	rows, err := d.db.QueryContext(ctx, sessionSelect+`WHERE org_id = ? AND arn_tail = ? AND arn_tail <> ''
AND arn_prefix_ref = (SELECT id FROM sc_session_strings WHERE value = ?) AND issued_at >= ? AND issued_at <= ?`+sessionOrder,
		org, tail, prefix, bound(from), bound(to))
	if err != nil {
		return nil, d.wrap("sessions by arn", err)
	}
	out, err := scanSessions(rows)
	if err != nil {
		return nil, d.wrap("sessions by arn", err)
	}
	return out, nil
}

// SessionRoles implements store.Store. It lists the distinct roles (and
// providers) the org's sessions of one kind assumed, sorted bytewise. The
// (org, role, provider) index serves web identity sessions, the only kind
// attribution asks for.
func (d *DB) SessionRoles(ctx context.Context, org, kind string) ([]store.SessionRole, error) {
	kindSQL := `kind = ?`
	if kind == timeline.SessionWebIdentity {
		kindSQL += ` AND kind_ref = ` + strconv.Itoa(kindWebIdentity) // the partial index needs the literal
	}
	rows, err := d.db.QueryContext(ctx, `SELECT DISTINCT role_arn, coalesce(provider, '') AS p FROM sc_sts_sessions
WHERE org_id = ? AND `+kindSQL+` AND role_arn <> '' ORDER BY role_arn COLLATE BINARY, p COLLATE BINARY`, org, kind)
	if err != nil {
		return nil, d.wrap("session roles", err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.SessionRole
	for rows.Next() {
		var r store.SessionRole
		if err := rows.Scan(&r.RoleARN, &r.Provider); err != nil {
			return nil, d.wrap("session roles", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("session roles", err)
	}
	return out, nil
}
