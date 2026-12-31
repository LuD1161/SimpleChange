package pgstore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Sessions are stored in sc_sessions with their repeated strings in
// sc_session_strings, one dictionary per organisation (ADR-0020). The
// migration 20261227030000_session_strings.sql encodes the rows it moves
// with the same rules as the functions here, so a session written before
// the upgrade and one written after it are stored, and read back, alike.

// kindIDs are the fixed ids of the session kinds attribution knows. They
// are negative, so they never meet a dictionary id; the roles index is
// partial on web_identity's.
var kindIDs = map[string]int32{
	timeline.SessionAssumeRole:         -1,
	timeline.SessionWebIdentity:        -2,
	timeline.SessionSAML:               -3,
	timeline.SessionFederationToken:    -4,
	timeline.SessionToken:              -5,
	timeline.SessionSSOFederate:        -6,
	timeline.SessionSSORoleCredentials: -7,
}

// eventKey is how sc_sessions keeps an event id: the 16 bytes of a UUID
// written in the canonical lowercase form, so the view can print it back
// exactly, and any other id as its bytes, with a zero byte added when it is
// 16 bytes long. Text never holds a zero byte, so the length alone tells a
// UUID from any other id.
func eventKey(id string) []byte {
	if canonicalUUID(id) {
		b, _ := hex.DecodeString(strings.ReplaceAll(id, "-", "")) // canonicalUUID checked every digit
		return b
	}
	b := []byte(id)
	if len(b) == 16 {
		b = append(b, 0)
	}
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

// stringSQL decodes a dictionary id column as the sc_sts_sessions view
// does: one primary-key lookup, and none for 0, the empty string. The
// organisation is the query's $1.
func stringSQL(col string) string {
	return `CASE WHEN ` + col + ` = 0 THEN '' ELSE (SELECT d.value FROM sc_session_strings d WHERE d.org_id = $1 AND d.id = ` +
		col + `) END`
}

// kindSQL decodes a kind column as the sc_sts_sessions view does; the
// organisation is the query's $1.
func kindSQL(col string) string {
	var b strings.Builder
	b.WriteString(`CASE ` + col + ` WHEN 0 THEN ''`)
	for _, k := range kindNames {
		fmt.Fprintf(&b, ` WHEN %d THEN '%s'`, kindIDs[k], k)
	}
	b.WriteString(` ELSE (SELECT d.value FROM sc_session_strings d WHERE d.org_id = $1 AND d.id = ` + col + `) END`)
	return b.String()
}

// kindNames lists kindIDs in id order, so kindSQL is the same every time.
var kindNames = []string{timeline.SessionAssumeRole, timeline.SessionWebIdentity, timeline.SessionSAML, timeline.SessionFederationToken,
	timeline.SessionToken, timeline.SessionSSOFederate, timeline.SessionSSORoleCredentials}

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

// dictKey is one string of one organisation's dictionary. A caller is sent
// as Go writes the JSON and stored in jsonb's text form, so it is keyed
// apart from plain strings.
type dictKey struct {
	org, value string
	json       bool
}

// sessionStrings caches dictionary ids. Ids never change once committed,
// so they are kept for the life of the DB; ids a transaction resolves join
// the cache only after it commits.
type sessionStrings struct {
	mu  sync.Mutex
	ids map[dictKey]int32
}

func (c *sessionStrings) get(k dictKey) (int32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.ids[k]
	return id, ok
}

func (c *sessionStrings) merge(ids map[dictKey]int32) {
	if len(ids) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ids == nil {
		c.ids = map[dictKey]int32{}
	}
	for k, id := range ids {
		c.ids[k] = id
	}
}

// encodedSession is one session's sc_sessions values before the strings
// are resolved.
type encodedSession struct {
	org                                  string
	s                                    *timeline.Session
	tenant, kind, role, prefix, provider dictKey
	caller                               string // Go's JSON of the caller
	chained                              bool
	tail                                 string
	kindFixed                            int32 // 0 when the kind is a string
}

// The value of a dictionary key as stored: callers in jsonb's text form.
const dictValue = `CASE WHEN k.j THEN k.v::jsonb::text ELSE k.v END`

// The strings of a batch that are not cached: their ids are read, the
// missing ones added, and those read again. The organisation's writer lock
// (replaceTx) keeps a second writer of the same organisation out; ON
// CONFLICT DO NOTHING followed by a read still gives every writer the one
// committed id should two ever race, since each statement of a READ
// COMMITTED transaction sees rows committed before it began.
const (
	selectStrings = `SELECT k.n, s.id FROM unnest($1::text[], $2::text[], $3::boolean[]) WITH ORDINALITY AS k(o, v, j, n)
JOIN sc_session_strings s ON s.org_id = k.o AND s.value = ` + dictValue
	insertStrings = `INSERT INTO sc_session_strings (org_id, value)
SELECT DISTINCT k.o, ` + dictValue + ` FROM unnest($1::text[], $2::text[], $3::boolean[]) AS k(o, v, j)
ORDER BY 1, 2
ON CONFLICT (org_id, value) DO NOTHING`
)

// resolveStrings fills in the ids of keys, adding the missing strings in
// tx, and returns how many strings it added.
func (d *DB) resolveStrings(ctx context.Context, tx pgx.Tx, keys map[dictKey]int32) (n int64, err error) {
	var miss []dictKey
	for k := range keys {
		if id, ok := d.strings.get(k); ok {
			keys[k] = id
		} else {
			miss = append(miss, k)
		}
	}
	if len(miss) == 0 {
		return 0, nil
	}
	slices.SortFunc(miss, func(a, b dictKey) int {
		return strings.Compare(a.org+"\x00"+a.value, b.org+"\x00"+b.value)
	})
	read := func(ks []dictKey) ([]dictKey, error) {
		orgs, vals, js := make([]string, len(ks)), make([]string, len(ks)), make([]bool, len(ks))
		for i, k := range ks {
			orgs[i], vals[i], js[i] = k.org, k.value, k.json
		}
		rows, err := tx.Query(ctx, selectStrings, orgs, vals, js)
		if err != nil {
			return nil, err
		}
		found := make([]bool, len(ks))
		for rows.Next() {
			var i int64
			var id int32
			if err := rows.Scan(&i, &id); err != nil {
				rows.Close()
				return nil, err
			}
			keys[ks[i-1]] = id
			found[i-1] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		var left []dictKey
		for i, k := range ks {
			if !found[i] {
				left = append(left, k)
			}
		}
		return left, nil
	}
	left, err := read(miss)
	if err != nil || len(left) == 0 {
		return 0, err
	}
	orgs, vals, js := make([]string, len(left)), make([]string, len(left)), make([]bool, len(left))
	for i, k := range left {
		orgs[i], vals[i], js[i] = k.org, k.value, k.json
	}
	tag, err := tx.Exec(ctx, insertStrings, orgs, vals, js)
	if err != nil {
		return 0, err
	}
	if left, err = read(left); err != nil {
		return 0, err
	}
	if len(left) > 0 { // a row added above is visible to the next statement
		return 0, errMissingString
	}
	return tag.RowsAffected(), nil
}

var errMissingString = errors.New("pgstore: a session string is missing after it was added")

// sessionWrites encodes the sessions of a batch for upsertSession,
// resolving their strings in tx. ids is what the cache takes after commit.
func (d *DB) sessionWrites(ctx context.Context, tx pgx.Tx, batch []store.EventBatch, seq int64) (args [][][]any, ids map[dictKey]int32, added int64, err error) {
	keys := map[dictKey]int32{}
	need := func(k dictKey) {
		if k.value != "" {
			keys[k] = 0
		}
	}
	enc := make([][]encodedSession, len(batch))
	for i := range batch {
		b := &batch[i]
		for j := range b.Sessions {
			s := &b.Sessions[j]
			callerJSON, err := json.Marshal(s.Caller)
			if err != nil {
				return nil, nil, 0, &store.EventError{EventID: b.Key.EventID, Err: err}
			}
			org := b.Key.Org
			prefix, tail := splitARN(s.SessionARN)
			e := encodedSession{org: org, s: s, tail: tail, caller: string(callerJSON), chained: s.Caller.AccessKeyID != "",
				tenant: dictKey{org: org, value: s.Tenant}, role: dictKey{org: org, value: s.RoleARN},
				prefix: dictKey{org: org, value: prefix}, provider: dictKey{org: org, value: s.Provider}}
			if id, ok := kindIDs[s.Kind]; ok {
				e.kindFixed = id
			} else {
				e.kind = dictKey{org: org, value: s.Kind}
			}
			for _, k := range []dictKey{e.tenant, e.kind, e.role, e.prefix, e.provider} {
				need(k)
			}
			if !e.chained {
				need(dictKey{org: org, value: e.caller, json: true})
			}
			enc[i] = append(enc[i], e)
		}
	}
	if len(keys) > 0 {
		if added, err = d.resolveStrings(ctx, tx, keys); err != nil {
			return nil, nil, 0, d.wrap("session strings", err)
		}
	}
	id := func(k dictKey) int32 { return keys[k] } // "" is 0, and has no entry
	args = make([][][]any, len(batch))
	for i := range enc {
		for _, e := range enc[i] {
			s := e.s
			var expires any
			if !s.Expires.IsZero() {
				expires = s.Expires
			}
			kind := e.kindFixed
			if kind == 0 {
				kind = id(e.kind)
			}
			callerRef, caller := int32(0), e.caller
			if !e.chained {
				callerRef, caller = id(dictKey{org: e.org, value: e.caller, json: true}), ""
			}
			args[i] = append(args[i], []any{e.org, id(e.tenant), kind, id(e.role), id(e.prefix), id(e.provider), callerRef,
				s.IssuedAt, expires, eventKey(s.EventID), s.AccessKeyID, store.SessionNameColumn(s.SessionName, s.SessionARN),
				e.tail, caller, s.Subject, seq})
		}
	}
	return args, keys, added, nil
}

// upsertSession writes one session. A chained caller ($14) is kept in
// jsonb's text form, as the migration keeps it, so re-delivering a session
// stored before the upgrade changes nothing.
const upsertSession = `INSERT INTO sc_sessions (org_id, tenant, kind, role, arn_prefix, provider, caller_ref, issued_at, expires,
  event_key, access_key_id, session_name, arn_tail, caller, subject, ingest_seq)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, CASE WHEN $14::text = '' THEN '' ELSE $14::jsonb::text END, $15, $16)
ON CONFLICT (org_id, tenant, event_key, issued_at) DO UPDATE SET
  kind = EXCLUDED.kind, role = EXCLUDED.role, arn_prefix = EXCLUDED.arn_prefix, provider = EXCLUDED.provider,
  caller_ref = EXCLUDED.caller_ref, expires = EXCLUDED.expires, access_key_id = EXCLUDED.access_key_id,
  session_name = EXCLUDED.session_name, arn_tail = EXCLUDED.arn_tail, caller = EXCLUDED.caller, subject = EXCLUDED.subject,
  ingest_seq = EXCLUDED.ingest_seq
WHERE (sc_sessions.kind, sc_sessions.role, sc_sessions.arn_prefix, sc_sessions.provider, sc_sessions.caller_ref,
  sc_sessions.expires, sc_sessions.access_key_id, sc_sessions.session_name, sc_sessions.arn_tail, sc_sessions.caller, sc_sessions.subject)
  IS DISTINCT FROM (EXCLUDED.kind, EXCLUDED.role, EXCLUDED.arn_prefix, EXCLUDED.provider, EXCLUDED.caller_ref,
  EXCLUDED.expires, EXCLUDED.access_key_id, EXCLUDED.session_name, EXCLUDED.arn_tail, EXCLUDED.caller, EXCLUDED.subject)`
