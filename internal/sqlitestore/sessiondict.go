package sqlitestore

import (
	"context"
	"database/sql"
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

const sessionColumns = `org, tenant, event_id, issued_at, kind, access_key_id, expires, role,
  session_name, arn_prefix, arn_tail, caller, provider, subject`

const upsertSession = `INSERT INTO sc_sessions (` + sessionColumns + `, ingest_seq)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
` + sessionConflict

// stageSession appends a session to sc_sessions_staged (SetSessionStaging).
const stageSession = `INSERT INTO sc_sessions_staged (` + sessionColumns + `)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// mergeStaged moves one org's staged sessions into sc_sessions in the order
// they were staged, each with the upsert a direct write runs, so the last
// of several versions of a session wins and an unchanged session is not
// counted as a change. (The WHERE keeps SQLite's parser from reading ON as
// a join's.)
const mergeStaged = `INSERT INTO sc_sessions (` + sessionColumns + `, ingest_seq)
SELECT ` + sessionColumns + `, ?2 FROM sc_sessions_staged WHERE org = ?1 ORDER BY seq
` + sessionConflict

const sessionConflict = `ON CONFLICT (org, tenant, issued_at, event_id) DO UPDATE SET
  kind = excluded.kind, access_key_id = excluded.access_key_id, expires = excluded.expires, role = excluded.role,
  session_name = excluded.session_name, arn_prefix = excluded.arn_prefix, arn_tail = excluded.arn_tail,
  caller = excluded.caller, provider = excluded.provider, subject = excluded.subject, ingest_seq = excluded.ingest_seq
WHERE (sc_sessions.kind, sc_sessions.access_key_id, sc_sessions.expires, sc_sessions.role, sc_sessions.session_name,
  sc_sessions.arn_prefix, sc_sessions.arn_tail, sc_sessions.caller, sc_sessions.provider, sc_sessions.subject)
  IS NOT (excluded.kind, excluded.access_key_id, excluded.expires, excluded.role, excluded.session_name,
  excluded.arn_prefix, excluded.arn_tail, excluded.caller, excluded.provider, excluded.subject)`

// sessionArgs encodes s for upsertSession and stageSession.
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

// SetSessionStaging turns session staging on or off for this handle. While
// it is on, every session written (ReplaceEvents, PutSession) is appended to
// sc_sessions_staged instead of being written into sc_sessions and its
// indexes, and is not read back by the session lookups until MergeSessions
// moves it. A bulk ingest stages, and merges every few hundred thousand
// sessions and before it ends: the session indexes are keyed on random
// values, so writing them once per merge instead of once per batch writes
// far fewer pages (ADR-0021). Other processes are not affected.
func (d *DB) SetSessionStaging(on bool) { d.staging.Store(on) }

// MergeSessions moves every staged session into sc_sessions, organisation by
// organisation, in one write transaction, and bumps the generation of each
// organisation whose sessions changed. A merge with nothing staged writes
// nothing. Staged sessions left by a run that was killed are merged by the
// next call, before the newer ones, in the order they were staged.
func (d *DB) MergeSessions(ctx context.Context) error {
	// Nothing staged, the usual case for every process but a running
	// ingest: answer from a read, without taking the write lock.
	var any bool
	if err := d.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM sc_sessions_staged)`).Scan(&any); err != nil {
		return err
	}
	if !any {
		return nil
	}
	var merged, staged int64
	err := d.write(ctx, "merge sessions", func(tx *sql.Tx) error {
		merged, staged = 0, 0
		rows, err := tx.QueryContext(ctx, `SELECT g.org, s.value, g.n FROM (SELECT org, count(*) AS n FROM sc_sessions_staged GROUP BY org) g
JOIN sc_session_strings s ON s.id = g.org ORDER BY s.value`)
		if err != nil {
			return err
		}
		type org struct {
			id   int64
			name string
		}
		var orgs []org
		for rows.Next() {
			var o org
			var n int64
			if err := rows.Scan(&o.id, &o.name, &n); err != nil {
				_ = rows.Close()
				return err
			}
			orgs = append(orgs, o)
			staged += n
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		if len(orgs) == 0 {
			return nil
		}
		st := newStmts(ctx, tx)
		defer st.close()
		for _, o := range orgs {
			n, err := st.exec(mergeStaged, o.id, seqArg)
			if err != nil {
				return err
			}
			merged += n
			if n > 0 {
				if _, err := d.bumpTx(st, o.name); err != nil {
					return err
				}
			}
		}
		if _, err := st.exec(`DELETE FROM sc_sessions_staged`); err != nil {
			return err
		}
		return st.finishSeq()
	})
	if err != nil {
		return err
	}
	if d.tel != nil && staged > 0 {
		d.tel.SessionMerges.Add(1)
		d.tel.SessionsMerged.Add(uint64(staged))
		d.tel.SessionsChanged.Add(uint64(merged))
	}
	return nil
}
