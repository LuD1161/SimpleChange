package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var _ store.Answers = (*DB)(nil)

var errAnswerOrg = errors.New("store: an answer of another org")

var _ store.AnswerCounter = (*DB)(nil)

// AnswerCount implements store.AnswerCounter: one walk of the org's range
// of an answers index, no row read.
func (d *DB) AnswerCount(ctx context.Context, org string) (int64, error) {
	var n int64
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_attr_answers WHERE org_id = ?`, org).Scan(&n); err != nil {
		return 0, d.wrap("answer count", err)
	}
	return n, nil
}

// TopSeq implements store.Answers. SQLite has one writer, and every write
// transaction moves sc_ingest_seq's top before it commits, so a read of top
// has seen every row numbered at or below it.
func (d *DB) TopSeq(ctx context.Context, _ string) (int64, error) {
	var top int64
	if err := d.db.QueryRowContext(ctx, `SELECT top FROM sc_ingest_seq WHERE id = 1`).Scan(&top); err != nil {
		return 0, d.wrap("ingest sequence", err)
	}
	return top, nil
}

// ChangedRows implements store.Answers, off the partial (org_id,
// ingest_seq) index.
func (d *DB) ChangedRows(ctx context.Context, org string, after, upTo int64, fn func(k timeline.EventKey, subject string) error) error {
	if upTo <= after {
		return nil
	}
	rows, err := d.db.QueryContext(ctx, `SELECT source, source_tenant, source_event_id, subject FROM sc_timeline_rows
WHERE org_id = ? AND ingest_seq > ? AND ingest_seq <= ? AND ingest_seq > 0`, org, after, upTo)
	if err != nil {
		return d.wrap("changed rows", err)
	}
	// The keys are read first and fn called after, so fn may query the
	// file (a reader holds no statement open across fn).
	type ref struct {
		k       timeline.EventKey
		subject string
	}
	var refs []ref
	for rows.Next() {
		r := ref{k: timeline.EventKey{Org: org}}
		if err := rows.Scan(&r.k.Source, &r.k.Tenant, &r.k.EventID, &r.subject); err != nil {
			_ = rows.Close()
			return d.wrap("changed rows", err)
		}
		refs = append(refs, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return d.wrap("changed rows", err)
	}
	_ = rows.Close()
	for _, r := range refs {
		if err := fn(r.k, r.subject); err != nil {
			return err
		}
	}
	return nil
}

// ChangedSessions implements store.Answers, off the partial (org,
// ingest_seq) index.
func (d *DB) ChangedSessions(ctx context.Context, org string, after, upTo int64, fn func(s *timeline.Session) error) error {
	if upTo <= after {
		return nil
	}
	rows, err := d.db.QueryContext(ctx, sessionSelect+`WHERE sid IN (SELECT rowid FROM sc_sessions
WHERE org = (SELECT id FROM sc_session_strings WHERE value = ?) AND ingest_seq > ? AND ingest_seq <= ? AND ingest_seq > 0)`, org, after, upTo)
	if err != nil {
		return d.wrap("changed sessions", err)
	}
	ss, err := scanSessions(rows)
	if err != nil {
		return d.wrap("changed sessions", err)
	}
	for i := range ss {
		if err := fn(&ss[i]); err != nil {
			return err
		}
	}
	return nil
}

// eventRowsOf has no ORDER BY: with one, SQLite picks the time index and
// scans the org. EventRowsOf sorts the rows in Go.
const eventRowsOf = `SELECT ` + rowColumns + ` FROM sc_timeline_rows WHERE org_id = ? AND source = ? AND source_tenant = ? AND source_event_id = ?`

// EventRowsOf implements store.Answers, off the primary key.
func (d *DB) EventRowsOf(ctx context.Context, k timeline.EventKey) ([]timeline.Row, error) {
	st, err := d.eventRowsOf.get(d.db)
	if err != nil {
		return nil, d.wrap("event rows of", err)
	}
	rows, err := st.QueryContext(ctx, k.Org, k.Source, k.Tenant, k.EventID)
	if err != nil {
		return nil, d.wrap("event rows of", err)
	}
	defer func() { _ = rows.Close() }()
	var out []timeline.Row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, d.wrap("event rows of", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("event rows of", err)
	}
	slices.SortFunc(out, func(a, b timeline.Row) int { return strings.Compare(a.Subject, b.Subject) })
	return out, nil
}

const answersByLink = `SELECT a.source, a.source_tenant, a.source_event_id FROM sc_attr_link_values v
JOIN sc_attr_links l ON l.org_id = v.org_id AND l.link = v.id JOIN sc_attr_answers a ON a.id = l.answer
WHERE v.org_id = ? AND v.kind = ? AND v.value = ? AND a.occurred_at >= ?`

// AnswersByLink implements store.Answers: the link's interned id, then its
// answers off sc_attr_links_link, keeping those at or after since (ts
// maps a zero time to the smallest storable time, so every answer).
func (d *DB) AnswersByLink(ctx context.Context, org string, l store.Link, since time.Time, fn func(k timeline.EventKey) error) error {
	sinceNs, err := ts(since)
	if err != nil {
		return err
	}
	st, err := d.answersByLink.get(d.db)
	if err != nil {
		return d.wrap("answers by link", err)
	}
	rows, err := st.QueryContext(ctx, org, string(l.Kind), l.Value, sinceNs)
	if err != nil {
		return d.wrap("answers by link", err)
	}
	var keys []timeline.EventKey
	for rows.Next() {
		k := timeline.EventKey{Org: org}
		if err := rows.Scan(&k.Source, &k.Tenant, &k.EventID); err != nil {
			_ = rows.Close()
			return d.wrap("answers by link", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return d.wrap("answers by link", err)
	}
	_ = rows.Close()
	for _, k := range keys {
		if err := fn(k); err != nil {
			return err
		}
	}
	return nil
}

// AnswersBetween implements store.Answers: one range of the answers'
// unique key, which is in event order.
func (d *DB) AnswersBetween(ctx context.Context, org string, from, to store.AnswerKey, fn func(a *store.StoredAnswer) error) error {
	fromAt, err := ts(from.OccurredAt)
	if err != nil {
		return err
	}
	toAt, err := ts(to.OccurredAt)
	if err != nil {
		return err
	}
	rows, err := d.db.QueryContext(ctx, `SELECT occurred_at, source_event_id, source_tenant, source, answer FROM sc_attr_answers
WHERE org_id = ? AND occurred_at >= ? AND occurred_at <= ?
AND (occurred_at, source_event_id, source_tenant, source) >= (?, ?, ?, ?)
AND (occurred_at, source_event_id, source_tenant, source) <= (?, ?, ?, ?)
ORDER BY occurred_at, source_event_id, source_tenant, source`, org, fromAt, toAt,
		fromAt, from.Key.EventID, from.Key.Tenant, from.Key.Source, toAt, to.Key.EventID, to.Key.Tenant, to.Key.Source)
	if err != nil {
		return d.wrap("answers between", err)
	}
	var out []store.StoredAnswer
	for rows.Next() {
		a := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: timeline.EventKey{Org: org}}}
		var at int64
		if err := rows.Scan(&at, &a.Key.EventID, &a.Key.Tenant, &a.Key.Source, &a.Answer); err != nil {
			_ = rows.Close()
			return d.wrap("answers between", err)
		}
		a.OccurredAt = fromTS(at)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return d.wrap("answers between", err)
	}
	_ = rows.Close()
	for i := range out {
		if err := fn(&out[i]); err != nil {
			return err
		}
	}
	return nil
}

// AttrMeta implements store.Answers.
func (d *DB) AttrMeta(ctx context.Context, org string) (store.AttrMeta, bool, error) {
	return attrMeta(ctx, d.db, org, d)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func attrMeta(ctx context.Context, q queryRower, org string, d *DB) (store.AttrMeta, bool, error) {
	var m store.AttrMeta
	err := q.QueryRowContext(ctx, `SELECT mark, engine, config, state FROM sc_attr_meta WHERE org_id = ?`, org).Scan(&m.Mark, &m.Engine, &m.Config, &m.State)
	if err == sql.ErrNoRows {
		return store.AttrMeta{}, false, nil
	}
	if err != nil {
		return m, false, d.wrap("attribution meta", err)
	}
	return m, true, nil
}

// PutAnswers implements store.Answers in one write transaction.
func (d *DB) PutAnswers(ctx context.Context, org string, w store.AnswerWrite) error {
	return d.write(ctx, "write answers", func(tx *sql.Tx) error {
		if w.Expect != nil {
			m, ok, err := attrMeta(ctx, tx, org, d)
			if err != nil {
				return err
			}
			if !store.SameMeta(m, ok, w.Expect) {
				return &keepError{store.ErrAnswersMoved}
			}
		}
		st := newStmts(ctx, tx)
		defer st.close()
		if !w.Fill {
			// A fill, or the reset before one, drops the event index and
			// the fill's last write rebuilds it. If that fill never
			// finished, rebuild it here, before a write that deletes by
			// event key relies on it. A no-op when it exists.
			if _, err := tx.ExecContext(ctx, answersEventIndex); err != nil {
				return err
			}
		}
		if w.Fill {
			// A full rebuild (fill) writes events that have no stored answer
			// yet, so the per-answer deleteAnswer below is pure waste, and
			// maintaining the random-keyed event index on every insert
			// scatters each write to its own B-tree page, so a large fill
			// writes many times the database's growth once that index
			// outgrows the page cache. Drop it for the bulk inserts and
			// rebuild it once, after the fill, in one sorted pass. DROP IF
			// EXISTS is idempotent: only the fill's first batch does work, and
			// a resumed fill whose earlier run already dropped it is a no-op.
			// (The link index stays: a fill adds links in answer order, and
			// most land at the end of their link's range, so keeping it up
			// cost less than one sorted build of it on TestAttrScale.)
			if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS sc_attr_answers_event`); err != nil {
				return err
			}
		}
		for _, k := range w.Delete {
			if err := deleteAnswer(st, k); err != nil {
				return err
			}
		}
		if err := insertAnswers(st, org, w); err != nil {
			return err
		}
		if w.FillEnd {
			// The fill is done: rebuild the event index dropped for the bulk
			// inserts, in one sorted pass. The DDL matches the migration's.
			if _, err := tx.ExecContext(ctx, answersEventIndex); err != nil {
				return err
			}
		}
		if w.Meta != nil {
			if _, err := st.exec(`INSERT INTO sc_attr_meta (org_id, mark, engine, config, state) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (org_id) DO UPDATE SET mark = excluded.mark, engine = excluded.engine, config = excluded.config, state = excluded.state`,
				org, w.Meta.Mark, w.Meta.Engine, w.Meta.Config, metaState(w.Meta.State)); err != nil {
				return err
			}
		}
		return nil
	})
}

// answerInsertRows and linkInsertRows are how many answers and links one
// INSERT statement writes. A statement per row made the statement overhead
// (bind, step, reset through database/sql) most of a fill's write time;
// these stay far below SQLite's limit of 32,766 bound values.
const (
	answerInsertRows = 256
	linkInsertRows   = 512
)

// insertAnswers writes w.Put and their links, after removing the answers
// they replace (unless w.Fill: a fill writes only events with no stored
// answer yet, see AnswerWrite.Fill). Answer ids are given in the insert,
// counting up from the largest id stored, which is the id SQLite would
// choose for each row: the transaction holds the write lock, so no other
// writer takes one meanwhile.
func insertAnswers(st *stmts, org string, w store.AnswerWrite) error {
	if len(w.Put) == 0 {
		return nil
	}
	ats := make([]int64, len(w.Put))
	for i := range w.Put {
		a := &w.Put[i]
		if a.Key.Org != org {
			return &keepError{&store.EventError{EventID: a.Key.EventID, Err: errAnswerOrg}}
		}
		at, err := ts(a.OccurredAt)
		if err != nil {
			return &keepError{&store.EventError{EventID: a.Key.EventID, Err: err}}
		}
		ats[i] = at
		// A replaced event may have moved in time: its old answer goes by
		// key, whatever its time.
		if !w.Fill {
			if err := deleteAnswer(st, a.Key); err != nil {
				return err
			}
		}
	}
	var first int64
	if err := st.tx.QueryRowContext(st.ctx, `SELECT coalesce(max(id), 0) + 1 FROM sc_attr_answers`).Scan(&first); err != nil {
		return err
	}
	for lo := 0; lo < len(w.Put); lo += answerInsertRows {
		hi := min(lo+answerInsertRows, len(w.Put))
		ins, err := st.get(multiInsert(`INSERT INTO sc_attr_answers (id, org_id, occurred_at, source_event_id, source_tenant, source, answer) VALUES `, 7, hi-lo))
		if err != nil {
			return err
		}
		args := make([]any, 0, 7*(hi-lo))
		for i := lo; i < hi; i++ {
			a := &w.Put[i]
			args = append(args, first+int64(i), org, ats[i], a.Key.EventID, a.Key.Tenant, a.Key.Source, a.Answer)
		}
		if _, err := ins.ExecContext(st.ctx, args...); err != nil {
			return err
		}
	}
	var uniq []store.Link
	seen := map[store.Link]struct{}{}
	for i := range w.Put {
		for _, l := range w.Put[i].Links {
			if _, ok := seen[l]; !ok {
				seen[l] = struct{}{}
				uniq = append(uniq, l)
			}
		}
	}
	ids, err := linkIDs(st, org, uniq)
	if err != nil {
		return err
	}
	args := make([]any, 0, 3*linkInsertRows)
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		ins, err := st.get(multiInsert(`INSERT OR IGNORE INTO sc_attr_links (org_id, answer, link) VALUES `, 3, len(args)/3))
		if err != nil {
			return err
		}
		_, err = ins.ExecContext(st.ctx, args...)
		args = args[:0]
		return err
	}
	for i := range w.Put {
		for _, l := range w.Put[i].Links {
			args = append(args, org, first+int64(i), ids[l])
			if len(args) == cap(args) {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return flush()
}

// linkLookupRows is how many links one statement of linkIDs reads or adds.
const linkLookupRows = 400

// linkIDs is the interned id of each of links (no repeats), adding those
// not interned yet: a few statements for a batch, not one per link.
func linkIDs(st *stmts, org string, links []store.Link) (map[store.Link]int64, error) {
	ids := make(map[store.Link]int64, len(links))
	scan := func(q string, args []any) error {
		rows, err := st.tx.QueryContext(st.ctx, q, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var l store.Link
			var kind string
			var id int64
			if err := rows.Scan(&kind, &l.Value, &id); err != nil {
				_ = rows.Close()
				return err
			}
			l.Kind = store.LinkKind(kind)
			ids[l] = id
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		return rows.Close()
	}
	for lo := 0; lo < len(links); lo += linkLookupRows {
		part := links[lo:min(lo+linkLookupRows, len(links))]
		args := make([]any, 0, 1+2*len(part))
		args = append(args, org)
		for _, l := range part {
			args = append(args, string(l.Kind), l.Value)
		}
		if err := scan(multiInsert(`WITH o (org) AS (VALUES (?)), v (kind, value) AS (VALUES `, 2, len(part))+`)
SELECT v.kind, v.value, l.id FROM o, v JOIN sc_attr_link_values l ON l.org_id = o.org AND l.kind = v.kind AND l.value = v.value`, args); err != nil {
			return nil, err
		}
	}
	var missing []store.Link
	for _, l := range links {
		if _, ok := ids[l]; !ok {
			missing = append(missing, l)
		}
	}
	for lo := 0; lo < len(missing); lo += linkLookupRows {
		part := missing[lo:min(lo+linkLookupRows, len(missing))]
		args := make([]any, 0, 3*len(part))
		for _, l := range part {
			args = append(args, org, string(l.Kind), l.Value)
		}
		if err := scan(multiInsert(`INSERT INTO sc_attr_link_values (org_id, kind, value) VALUES `, 3, len(part))+` RETURNING kind, value, id`, args); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// multiInsert is insert followed by rows groups of cols placeholders.
func multiInsert(insert string, cols, rows int) string {
	one := "(" + strings.Repeat("?, ", cols-1) + "?)"
	var b strings.Builder
	b.Grow(len(insert) + rows*(len(one)+2))
	b.WriteString(insert)
	for i := range rows {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(one)
	}
	return b.String()
}

// metaState stores a nil state as an empty blob (the column is NOT NULL).
func metaState(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// deleteAnswer removes one event's answer and its links. The interned link
// values stay: they are shared and small.
func deleteAnswer(st *stmts, k timeline.EventKey) error {
	find, err := st.get(`SELECT id FROM sc_attr_answers WHERE org_id = ? AND source_event_id = ? AND source_tenant = ? AND source = ?`)
	if err != nil {
		return err
	}
	rows, err := find.QueryContext(st.ctx, k.Org, k.EventID, k.Tenant, k.Source)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, id := range ids {
		if _, err := st.exec(`DELETE FROM sc_attr_links WHERE org_id = ? AND answer = ?`, k.Org, id); err != nil {
			return err
		}
		if _, err := st.exec(`DELETE FROM sc_attr_answers WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

// answersEventIndex is the answers' event index as the migration creates
// it; fills drop it and build it again with this.
const answersEventIndex = `CREATE INDEX IF NOT EXISTS sc_attr_answers_event ON sc_attr_answers (org_id, source_event_id, source_tenant, source)`

// ResetAnswers implements store.Answers. A reset comes before a fill,
// which drops the random-keyed event index anyway, so it is dropped
// first: deleting every answer then does not update it row by row. The
// fill's last write builds it again (or, if the fill never finishes, the
// next write that is not part of a fill). When no other organisation has
// answers, as in most stores, the tables are emptied without a WHERE,
// which SQLite does by freeing their pages instead of deleting row by row.
func (d *DB) ResetAnswers(ctx context.Context, org string) error {
	return d.write(ctx, "reset answers", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS sc_attr_answers_event`); err != nil {
			return err
		}
		for _, t := range []string{"sc_attr_links", "sc_attr_answers", "sc_attr_link_values", "sc_attr_meta"} {
			var others bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+t+` WHERE org_id < ?1) OR EXISTS (SELECT 1 FROM `+t+` WHERE org_id > ?1)`, org).Scan(&others); err != nil {
				return err
			}
			q, args := `DELETE FROM `+t, []any{}
			if others {
				q, args = q+` WHERE org_id = ?`, []any{org}
			}
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return err
			}
		}
		return nil
	})
}
