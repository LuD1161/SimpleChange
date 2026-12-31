package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

// keySessionOrder is sessionOrder for SessionsByKey: the same order, with
// the issue time written +issued_at so that sorting by it does not draw
// SQLite to the time index.
const keySessionOrder = ` ORDER BY +issued_at, source_event_id COLLATE BINARY, source_tenant COLLATE BINARY`

// sessionsByKey takes the org, the access key and the issue window. The
// unary plus keeps the other terms off the index planning: with a plain
// issued_at, SQLite prefers the time index for the window and the order
// (and reads every session of the org); with a plain access_key_id = ?,
// older SQLite builds (3.40 does) put the key's value into substr()
// (constant propagation) and can no longer use the index.
// TestSessionLookupPlans holds the plan.
const sessionsByKey = sessionSelect + `WHERE org_id = ? AND substr(access_key_id, -8) = substr(?2, -8) AND +access_key_id = ?2
AND +issued_at >= ? AND +issued_at <= ?` + keySessionOrder

// sessionsByARN takes the org, the ARN's tail and prefix (splitARN) and
// the issue window; the full tail is compared as +arn_tail for the same
// reason as the key in sessionsByKey.
const sessionsByARN = sessionSelect + `WHERE org_id = ? AND substr(arn_tail, -8) = substr(?2, -8) AND +arn_tail = ?2 AND arn_tail <> ''
AND arn_prefix_ref = (SELECT id FROM sc_session_strings WHERE value = ?) AND issued_at >= ? AND issued_at <= ?` + sessionOrder

func scanSessions(rows *sql.Rows) ([]timeline.Session, error) {
	defer func() { _ = rows.Close() }()
	var out []timeline.Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func scanSession(rows *sql.Rows) (timeline.Session, error) {
	var s timeline.Session
	var issued int64
	var expires sql.NullInt64
	var caller string
	if err := rows.Scan(&s.Tenant, &s.EventID, &issued, &s.Kind, &s.AccessKeyID, &expires, &s.RoleARN,
		&s.SessionName, &s.SessionARN, &caller, &s.Provider, &s.Subject); err != nil {
		return s, err
	}
	s.SessionName = store.SessionNameFrom(s.SessionName, s.SessionARN)
	s.IssuedAt = fromTS(issued)
	if expires.Valid {
		s.Expires = fromTS(expires.Int64)
	}
	if err := json.Unmarshal([]byte(caller), &s.Caller); err != nil {
		return s, fmt.Errorf("caller: %w", err)
	}
	store.InternSession(&s)
	return s, nil
}

// sessionByIdentity reads one session by the key shared with the timeline
// store's upsert. ok is false when the destination does not have that row.
func (d *DB) sessionByIdentity(ctx context.Context, org string, want timeline.Session) (got timeline.Session, ok bool, err error) {
	issued, err := ts(want.IssuedAt)
	if err != nil {
		return got, false, err
	}
	rows, err := d.db.QueryContext(ctx, sessionSelect+`WHERE org_id = ? AND source_tenant = ? AND source_event_id = ? AND issued_at = ?`, org, want.Tenant, want.EventID, issued)
	if err != nil {
		return got, false, d.wrap("session by identity", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return got, false, d.wrap("session by identity", err)
		}
		return got, false, nil
	}
	got, err = scanSession(rows)
	if err != nil {
		return got, false, d.wrap("session by identity", err)
	}
	if rows.Next() {
		return got, false, errors.New("sqlitestore: duplicate session identity")
	}
	if err := rows.Err(); err != nil {
		return got, false, d.wrap("session by identity", err)
	}
	return got, true, nil
}

// WalkSessions visits an organisation's sessions in stable order without
// retaining them in memory. The callback receives a short-lived batch.
func (d *DB) WalkSessions(ctx context.Context, org string, size int, fn func([]timeline.Session) error) error {
	if size < 1 {
		size = 1
	}
	rows, err := d.db.QueryContext(ctx, sessionSelect+`WHERE org_id = ?`+sessionOrder, org)
	if err != nil {
		return d.wrap("walk sessions", err)
	}
	defer func() { _ = rows.Close() }()
	batch := make([]timeline.Session, 0, size)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := fn(batch); err != nil {
			return err
		}
		batch = make([]timeline.Session, 0, size)
		return nil
	}
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return d.wrap("walk sessions", err)
		}
		batch = append(batch, s)
		if len(batch) == size {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return d.wrap("walk sessions", err)
	}
	return flush()
}

// SessionsByKey returns the org's sessions that issued accessKeyID with
// issued_at in [from, to], both ends inclusive; a zero from means no lower
// bound. The order is that of store.SessionsByKey: issue time, event id,
// tenant. The index on the org and the key's last eight characters
// (ADR-0021) finds the candidates; the full key is compared on the row.
func (d *DB) SessionsByKey(ctx context.Context, org, accessKeyID string, from, to time.Time) ([]timeline.Session, error) {
	st, err := d.byKey.get(d.db)
	if err != nil {
		return nil, d.wrap("sessions by key", err)
	}
	rows, err := st.QueryContext(ctx, org, accessKeyID, bound(from), bound(to))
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
	// The (org, arn_prefix, last eight characters of arn_tail, issued_at)
	// index serves the ARN's two parts (ADR-0021), the full tail compared
	// on the row; a prefix not in sc_session_strings matches nothing.
	prefix, tail := splitARN(sessionARN)
	st, err := d.byARN.get(d.db)
	if err != nil {
		return nil, d.wrap("sessions by arn", err)
	}
	rows, err := st.QueryContext(ctx, org, tail, prefix, bound(from), bound(to))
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
	q := `SELECT DISTINCT role_arn, coalesce(provider, '') AS p FROM sc_sts_sessions
WHERE org_id = ? AND kind = ? AND role_arn <> '' ORDER BY role_arn COLLATE BINARY, p COLLATE BINARY`
	args := []any{org, kind}
	if kind == timeline.SessionWebIdentity {
		// Through the view the planner walks every session of the org on
		// the time index, which fills the page cache in proportion to the
		// stored history (161 MB of a 14-day store); the partial index
		// holds only web identity sessions, by role.
		q = `SELECT DISTINCT r.value, v.value AS p FROM sc_sessions s INDEXED BY sc_sessions_roles
JOIN sc_session_strings r ON r.id = s.role
JOIN sc_session_strings v ON v.id = s.provider
WHERE s.org = (SELECT id FROM sc_session_strings WHERE value = ?) AND s.kind = ` + strconv.Itoa(kindWebIdentity) + ` AND r.value <> ''
ORDER BY r.value COLLATE BINARY, p COLLATE BINARY`
		args = []any{org}
	}
	rows, err := d.db.QueryContext(ctx, q, args...)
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
