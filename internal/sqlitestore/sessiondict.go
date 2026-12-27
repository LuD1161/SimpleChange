package sqlitestore

import (
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Sessions are stored in sc_sessions with their repeated strings in
// sc_session_strings (ADR-0020). The migration
// 20261227030000_session_strings.sql encodes the rows it moves with the
// same rules as the functions here, so a session written before the
// upgrade and one written after it are stored, and read back, alike.

// kindWebIdentity is web_identity's fixed id in sc_session_strings; the
// roles index is partial on it.
const kindWebIdentity = 3

// eventIDValue is how sc_sessions keeps an event id: the 16 bytes of a
// UUID written in the canonical lowercase form, so the view can print it
// back exactly, and any other id as it is.
func eventIDValue(id string) any {
	if !canonicalUUID(id) {
		return id
	}
	b, _ := hex.DecodeString(strings.ReplaceAll(id, "-", "")) // canonicalUUID checked every digit
	return b
}

func canonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// splitARN splits a session ARN at its last slash: the prefix, a string
// shared by every session of the role, and the tail, the session name. An
// ARN with no slash, or that ends with one, is all tail, so the tail is
// empty exactly when there is no ARN.
func splitARN(arn string) (prefix, tail string) {
	i := strings.LastIndexByte(arn, '/')
	if i < 0 || i == len(arn)-1 {
		return "", arn
	}
	return arn[:i+1], arn[i+1:]
}

// stringID returns the id of v in sc_session_strings, adding it in the
// transaction when it is missing. Ids never change once committed, so they
// are cached for the life of the DB; an id added by a transaction that may
// still roll back waits in st.added until the commit (mergeStrings).
func (d *DB) stringID(st *stmts, v string) (int64, error) {
	d.stringsMu.Lock()
	id, ok := d.strings[v]
	d.stringsMu.Unlock()
	if ok {
		return id, nil
	}
	if id, ok := st.added[v]; ok {
		return id, nil
	}
	if _, err := st.exec(`INSERT OR IGNORE INTO sc_session_strings (value) VALUES (?)`, v); err != nil {
		return 0, err
	}
	q, err := st.get(`SELECT id FROM sc_session_strings WHERE value = ?`)
	if err != nil {
		return 0, err
	}
	if err := q.QueryRowContext(st.ctx, v).Scan(&id); err != nil {
		return 0, err
	}
	if st.added == nil {
		st.added = map[string]int64{}
	}
	st.added[v] = id
	return id, nil
}

// mergeStrings caches the ids a committed transaction added.
func (d *DB) mergeStrings(added map[string]int64) {
	if len(added) == 0 {
		return
	}
	d.stringsMu.Lock()
	defer d.stringsMu.Unlock()
	if d.strings == nil {
		d.strings = map[string]int64{}
	}
	for v, id := range added {
		d.strings[v] = id
	}
}

const upsertSession = `INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, expires, role,
  session_name, arn_prefix, arn_tail, caller, provider, subject)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (org, tenant, event_id, issued_at) DO UPDATE SET
  kind = excluded.kind, access_key_id = excluded.access_key_id, expires = excluded.expires, role = excluded.role,
  session_name = excluded.session_name, arn_prefix = excluded.arn_prefix, arn_tail = excluded.arn_tail,
  caller = excluded.caller, provider = excluded.provider, subject = excluded.subject
WHERE (sc_sessions.kind, sc_sessions.access_key_id, sc_sessions.expires, sc_sessions.role, sc_sessions.session_name,
  sc_sessions.arn_prefix, sc_sessions.arn_tail, sc_sessions.caller, sc_sessions.provider, sc_sessions.subject)
  IS NOT (excluded.kind, excluded.access_key_id, excluded.expires, excluded.role, excluded.session_name,
  excluded.arn_prefix, excluded.arn_tail, excluded.caller, excluded.provider, excluded.subject)`

// sessionArgs encodes s for upsertSession.
func (d *DB) sessionArgs(st *stmts, org string, s *timeline.Session) ([]any, error) {
	callerJSON, err := json.Marshal(s.Caller)
	if err != nil {
		return nil, err
	}
	issued, err := ts(s.IssuedAt)
	if err != nil {
		return nil, err
	}
	var expires any
	if !s.Expires.IsZero() {
		if expires, err = ts(s.Expires); err != nil {
			return nil, err
		}
	}
	prefix, tail := splitARN(s.SessionARN)
	ids := make([]int64, 6)
	for i, v := range []string{org, s.Tenant, s.Kind, s.RoleARN, prefix, s.Provider} {
		if ids[i], err = d.stringID(st, v); err != nil {
			return nil, err
		}
	}
	// A caller with an access key is a chained session, unique to this
	// one: it stays inline. Every other caller repeats across sessions.
	var caller any = string(callerJSON)
	if s.Caller.AccessKeyID == "" {
		if caller, err = d.stringID(st, string(callerJSON)); err != nil {
			return nil, err
		}
	}
	return []any{ids[0], ids[1], eventIDValue(s.EventID), issued, ids[2], s.AccessKeyID, expires, ids[3],
		store.SessionNameColumn(s.SessionName, s.SessionARN), ids[4], tail, caller, ids[5], s.Subject}, nil
}
