package pgstore

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// DB also keeps the stored attribution answers of ADR-0022.
var _ store.Answers = (*DB)(nil)

var errAnswerOrg = errors.New("store: an answer of another org")

// lockOrgTx takes the per-organisation advisory ingest lock, the one
// ReplaceEvents takes: one writer per organisation, and the ingest
// sequence numbers of that organisation follow commit order.
func lockOrgTx(ctx context.Context, tx pgx.Tx, org string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sc_org:"+org)
	return err
}

// TopSeq implements store.Answers. It takes the organisation's ingest lock
// in its own short transaction, so no writer of that organisation is
// between drawing its number and committing, then reads the database
// sequence's last value. The sequence is shared by all organisations, so
// the value can include another organisation's in-flight number; that only
// makes the mark an upper bound for this one, and the next number this one
// draws is higher still.
func (d *DB) TopSeq(ctx context.Context, org string) (int64, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return 0, d.wrap("ingest sequence", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOrgTx(ctx, tx, org); err != nil {
		return 0, d.wrap("ingest sequence lock", err)
	}
	var last int64
	var called bool
	if err := tx.QueryRow(ctx, `SELECT last_value, is_called FROM sc_ingest_seq`).Scan(&last, &called); err != nil {
		return 0, d.wrap("ingest sequence", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, d.wrap("ingest sequence commit", err)
	}
	if !called {
		return 0, nil
	}
	return last, nil
}

// ChangedRows implements store.Answers, off the partial (org_id,
// ingest_seq) index of sc_timeline_rows.
func (d *DB) ChangedRows(ctx context.Context, org string, after, upTo int64, fn func(k timeline.EventKey, subject string) error) error {
	if upTo <= after {
		return nil
	}
	rows, err := d.pool.Query(ctx, `SELECT source, source_tenant, source_event_id, subject FROM sc_timeline_rows
WHERE org_id = $1 AND ingest_seq > $2 AND ingest_seq <= $3 AND ingest_seq > 0`, org, after, upTo)
	if err != nil {
		return d.wrap("changed rows", err)
	}
	type ref struct {
		k       timeline.EventKey
		subject string
	}
	var refs []ref
	for rows.Next() {
		r := ref{k: timeline.EventKey{Org: org}}
		if err := rows.Scan(&r.k.Source, &r.k.Tenant, &r.k.EventID, &r.subject); err != nil {
			rows.Close()
			return d.wrap("changed rows", err)
		}
		refs = append(refs, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d.wrap("changed rows", err)
	}
	rows.Close()
	for _, r := range refs {
		if err := fn(r.k, r.subject); err != nil {
			return err
		}
	}
	return nil
}

// ChangedSessions implements store.Answers, off the partial (org_id,
// ingest_seq) index of sc_sessions, through the sc_sts_sessions view.
func (d *DB) ChangedSessions(ctx context.Context, org string, after, upTo int64, fn func(s *timeline.Session) error) error {
	if upTo <= after {
		return nil
	}
	rows, err := d.pool.Query(ctx, sessionSelect+`WHERE org_id = $1 AND ingest_seq > $2 AND ingest_seq <= $3 AND ingest_seq > 0`,
		org, after, upTo)
	if err != nil {
		return d.wrap("changed sessions", err)
	}
	ss, err := pgx.CollectRows(rows, scanSession)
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

// EventRowsOf implements store.Answers, off the primary key.
func (d *DB) EventRowsOf(ctx context.Context, k timeline.EventKey) ([]timeline.Row, error) {
	rows, err := d.pool.Query(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows
WHERE org_id = $1 AND source = $2 AND source_tenant = $3 AND source_event_id = $4`,
		k.Org, k.Source, k.Tenant, k.EventID)
	if err != nil {
		return nil, d.wrap("event rows of", err)
	}
	defer rows.Close()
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

// AnswersByLink implements store.Answers: the link's interned value id,
// then its answers off sc_attr_links_link, keeping those at or after since
// (a zero since keeps every answer).
func (d *DB) AnswersByLink(ctx context.Context, org string, l store.Link, since time.Time, fn func(k timeline.EventKey) error) error {
	sinceAt, err := answerTS(since)
	if err != nil {
		return err
	}
	rows, err := d.pool.Query(ctx, `SELECT a.source, a.source_tenant, a.source_event_id
FROM sc_attr_link_values v
JOIN sc_attr_links l ON l.org_id = v.org_id AND l.link = v.id
JOIN sc_attr_answers a ON a.id = l.answer
WHERE v.org_id = $1 AND v.kind = $2 AND v.value = $3 AND a.occurred_at >= $4`, org, string(l.Kind), l.Value, sinceAt)
	if err != nil {
		return d.wrap("answers by link", err)
	}
	var keys []timeline.EventKey
	for rows.Next() {
		k := timeline.EventKey{Org: org}
		if err := rows.Scan(&k.Source, &k.Tenant, &k.EventID); err != nil {
			rows.Close()
			return d.wrap("answers by link", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d.wrap("answers by link", err)
	}
	rows.Close()
	for _, k := range keys {
		if err := fn(k); err != nil {
			return err
		}
	}
	return nil
}

// AnswersByLinkRange implements the bounded form of AnswersByLink: the
// answers that recorded l whose event time is at least from and before to.
func (d *DB) AnswersByLinkRange(ctx context.Context, org string, l store.Link, from, to time.Time, fn func(k timeline.EventKey) error) error {
	fromAt, err := answerTS(from)
	if err != nil {
		return err
	}
	toAt, err := answerTS(to)
	if err != nil {
		return err
	}
	rows, err := d.pool.Query(ctx, `SELECT a.source, a.source_tenant, a.source_event_id
FROM sc_attr_link_values v
JOIN sc_attr_links l ON l.org_id = v.org_id AND l.link = v.id
JOIN sc_attr_answers a ON a.id = l.answer
WHERE v.org_id = $1 AND v.kind = $2 AND v.value = $3 AND a.occurred_at >= $4 AND a.occurred_at < $5`,
		org, string(l.Kind), l.Value, fromAt, toAt)
	if err != nil {
		return d.wrap("answers by link range", err)
	}
	var keys []timeline.EventKey
	for rows.Next() {
		k := timeline.EventKey{Org: org}
		if err := rows.Scan(&k.Source, &k.Tenant, &k.EventID); err != nil {
			rows.Close()
			return d.wrap("answers by link range", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d.wrap("answers by link range", err)
	}
	rows.Close()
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
	fromAt, err := answerTS(from.OccurredAt)
	if err != nil {
		return err
	}
	toAt, err := answerTS(to.OccurredAt)
	if err != nil {
		return err
	}
	rows, err := d.pool.Query(ctx, `SELECT occurred_at, source_event_id, source_tenant, source, answer FROM sc_attr_answers
WHERE org_id = $1
AND (occurred_at, source_event_id, source_tenant, source) >= ($2, $3, $4, $5)
AND (occurred_at, source_event_id, source_tenant, source) <= ($6, $7, $8, $9)
ORDER BY occurred_at, source_event_id, source_tenant, source`, org,
		fromAt, from.Key.EventID, from.Key.Tenant, from.Key.Source,
		toAt, to.Key.EventID, to.Key.Tenant, to.Key.Source)
	if err != nil {
		return d.wrap("answers between", err)
	}
	var out []store.StoredAnswer
	for rows.Next() {
		a := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: timeline.EventKey{Org: org}}}
		var at int64
		if err := rows.Scan(&at, &a.Key.EventID, &a.Key.Tenant, &a.Key.Source, &a.Answer); err != nil {
			rows.Close()
			return d.wrap("answers between", err)
		}
		a.OccurredAt = answerFromTS(at)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d.wrap("answers between", err)
	}
	rows.Close()
	for i := range out {
		if err := fn(&out[i]); err != nil {
			return err
		}
	}
	return nil
}

// Times in sc_attr_answers.occurred_at are stored as Unix nanoseconds,
// UTC, as in the SQLite store: the zero time.Time (an unset time) is the
// smallest int64, so it sorts first, and any other time outside the range
// is refused rather than stored wrong.
var (
	answerMinTime = time.Unix(0, math.MinInt64+1).UTC()
	answerMaxTime = time.Unix(0, math.MaxInt64).UTC()
)

func answerTS(t time.Time) (int64, error) {
	if t.IsZero() {
		return math.MinInt64, nil
	}
	if t.Before(answerMinTime) || t.After(answerMaxTime) {
		return 0, errors.New("pgstore: answer time outside the storable range")
	}
	return t.UnixNano(), nil
}

func answerFromTS(n int64) time.Time {
	if n == math.MinInt64 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// AttrMeta implements store.Answers.
func (d *DB) AttrMeta(ctx context.Context, org string) (store.AttrMeta, bool, error) {
	var m store.AttrMeta
	err := d.pool.QueryRow(ctx, `SELECT mark, engine, config, state FROM sc_attr_meta WHERE org_id = $1`, org).
		Scan(&m.Mark, &m.Engine, &m.Config, &m.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.AttrMeta{}, false, nil
	}
	if err != nil {
		return m, false, d.wrap("attribution meta", err)
	}
	return m, true, nil
}

func attrMetaTx(ctx context.Context, tx pgx.Tx, org string) (store.AttrMeta, bool, error) {
	var m store.AttrMeta
	err := tx.QueryRow(ctx, `SELECT mark, engine, config, state FROM sc_attr_meta WHERE org_id = $1`, org).
		Scan(&m.Mark, &m.Engine, &m.Config, &m.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.AttrMeta{}, false, nil
	}
	if err != nil {
		return m, false, err
	}
	return m, true, nil
}

// PutAnswers implements store.Answers in one write transaction. The
// organisation's ingest lock serialises it with ingest and with another
// PutAnswers, so the compare-and-set on the meta row cannot race.
func (d *DB) PutAnswers(ctx context.Context, org string, w store.AnswerWrite) error {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return d.wrap("write answers", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOrgTx(ctx, tx, org); err != nil {
		return d.wrap("write answers lock", err)
	}
	if w.Expect != nil {
		m, ok, err := attrMetaTx(ctx, tx, org)
		if err != nil {
			return d.wrap("write answers meta", err)
		}
		if !store.SameMeta(m, ok, w.Expect) {
			return store.ErrAnswersMoved
		}
	}
	for _, k := range w.Delete {
		if err := deleteAnswerTx(ctx, tx, k); err != nil {
			return d.wrap("write answers delete", err)
		}
	}
	linkIDs := map[store.Link]int64{}
	for i := range w.Put {
		a := &w.Put[i]
		if a.Key.Org != org {
			return &store.EventError{EventID: a.Key.EventID, Err: errAnswerOrg}
		}
		// A replaced event may have moved in time: its old answer goes by
		// key, whatever its time.
		if err := deleteAnswerTx(ctx, tx, a.Key); err != nil {
			return d.wrap("write answers replace", err)
		}
		at, err := answerTS(a.OccurredAt)
		if err != nil {
			return &store.EventError{EventID: a.Key.EventID, Err: err}
		}
		var id int64
		if err := tx.QueryRow(ctx, `INSERT INTO sc_attr_answers (org_id, occurred_at, source_event_id, source_tenant, source, answer)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			org, at, a.Key.EventID, a.Key.Tenant, a.Key.Source, a.Answer).Scan(&id); err != nil {
			return d.wrap("write answers insert", err)
		}
		for _, l := range a.Links {
			lid, ok := linkIDs[l]
			if !ok {
				if err := tx.QueryRow(ctx, `INSERT INTO sc_attr_link_values (org_id, kind, value) VALUES ($1, $2, $3)
ON CONFLICT (org_id, kind, value) DO UPDATE SET value = EXCLUDED.value RETURNING id`,
					org, string(l.Kind), l.Value).Scan(&lid); err != nil {
					return d.wrap("write answer link value", err)
				}
				linkIDs[l] = lid
			}
			if _, err := tx.Exec(ctx, `INSERT INTO sc_attr_links (org_id, answer, link) VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING`, org, id, lid); err != nil {
				return d.wrap("write answer link", err)
			}
		}
	}
	if w.Meta != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO sc_attr_meta (org_id, mark, engine, config, state) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (org_id) DO UPDATE SET mark = EXCLUDED.mark, engine = EXCLUDED.engine, config = EXCLUDED.config, state = EXCLUDED.state`,
			org, w.Meta.Mark, w.Meta.Engine, w.Meta.Config, metaState(w.Meta.State)); err != nil {
			return d.wrap("write attribution meta", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return d.wrap("write answers commit", err)
	}
	return nil
}

// metaState stores a nil state as an empty blob (the column is NOT NULL).
func metaState(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// deleteAnswerTx removes one event's answer and its links. The interned
// link values stay: they are shared and small.
func deleteAnswerTx(ctx context.Context, tx pgx.Tx, k timeline.EventKey) error {
	rows, err := tx.Query(ctx, `SELECT id FROM sc_attr_answers WHERE org_id = $1 AND source_event_id = $2 AND source_tenant = $3 AND source = $4`,
		k.Org, k.EventID, k.Tenant, k.Source)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `DELETE FROM sc_attr_links WHERE org_id = $1 AND answer = $2`, k.Org, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sc_attr_answers WHERE id = $1`, id); err != nil {
			return err
		}
	}
	return nil
}

// ResetAnswers implements store.Answers.
func (d *DB) ResetAnswers(ctx context.Context, org string) error {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return d.wrap("reset answers", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOrgTx(ctx, tx, org); err != nil {
		return d.wrap("reset answers lock", err)
	}
	for _, q := range []string{
		`DELETE FROM sc_attr_links WHERE org_id = $1`,
		`DELETE FROM sc_attr_answers WHERE org_id = $1`,
		`DELETE FROM sc_attr_link_values WHERE org_id = $1`,
		`DELETE FROM sc_attr_meta WHERE org_id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, org); err != nil {
			return d.wrap("reset answers", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return d.wrap("reset answers commit", err)
	}
	return nil
}
