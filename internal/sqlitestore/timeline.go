package sqlitestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The SQLite store implements every part of ADR-0006's store interface.
var (
	_ store.Store         = (*DB)(nil)
	_ store.Cursors       = (*DB)(nil)
	_ store.Accounts      = (*DB)(nil)
	_ store.Generation    = (*DB)(nil)
	_ store.SessionPruner = (*DB)(nil)
)

// rowColumns are the columns of sc_timeline_rows in the order rowArgs and
// scanRow use.
const rowColumns = `org_id, source, source_tenant, source_event_id, subject, occurred_at, entity_key, entity_type,
source_region, event_class, observed_at, outcome, error_code, action, source_action, changed, actor, related,
subject_path, subject_from, causation_id, raw_ref, normalizer_version, ingest_mode, unredacted`

const upsertRow = `INSERT INTO sc_timeline_rows (` + rowColumns + `, facts_hash, ingest_seq)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (org_id, source, source_tenant, source_event_id, subject, occurred_at) DO UPDATE SET
  entity_key = excluded.entity_key, entity_type = excluded.entity_type, source_region = excluded.source_region,
  event_class = excluded.event_class, observed_at = excluded.observed_at, outcome = excluded.outcome,
  error_code = excluded.error_code, action = excluded.action, source_action = excluded.source_action,
  changed = excluded.changed, actor = excluded.actor, related = excluded.related, subject_path = excluded.subject_path,
  subject_from = excluded.subject_from, causation_id = excluded.causation_id, raw_ref = excluded.raw_ref,
  normalizer_version = excluded.normalizer_version, ingest_mode = excluded.ingest_mode, unredacted = excluded.unredacted,
  facts_hash = excluded.facts_hash, ingest_seq = excluded.ingest_seq
WHERE sc_timeline_rows.facts_hash IS NOT excluded.facts_hash
   OR sc_timeline_rows.unredacted IS NOT excluded.unredacted`

const deleteRow = `DELETE FROM sc_timeline_rows
WHERE org_id = ? AND source = ? AND source_tenant = ? AND source_event_id = ? AND subject = ? AND occurred_at = ?`

const upsertDropped = `INSERT INTO sc_dropped_writes (org_id, source, source_tenant, source_event_id, event_source, event_name,
region, reason, occurred_at, normalizer_version)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (org_id, source, source_tenant, source_event_id) DO UPDATE SET
  event_source = excluded.event_source, event_name = excluded.event_name, region = excluded.region,
  reason = excluded.reason, occurred_at = excluded.occurred_at, normalizer_version = excluded.normalizer_version`

const deleteDropped = `DELETE FROM sc_dropped_writes WHERE org_id = ? AND source = ? AND source_tenant = ? AND source_event_id = ?`

// upsertRaw keeps the record first stored when the same one comes again from
// another file (raw_ref differs, record does not). record holds the plain
// text only in rows written before record_z existed.
const upsertRaw = `INSERT INTO sc_raw_records (org_id, source, source_tenant, source_event_id, occurred_at, raw_ref, record, record_z, bytes, truncated, summary,
  unredacted)
VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?)
ON CONFLICT (org_id, source, source_tenant, source_event_id) DO UPDATE SET
  occurred_at = excluded.occurred_at, raw_ref = CASE WHEN excluded.summary AND NOT ?12 AND sc_raw_records.raw_ref <> '' THEN sc_raw_records.raw_ref ELSE excluded.raw_ref END, record = '', record_z = excluded.record_z,
  bytes = excluded.bytes, truncated = excluded.truncated, summary = excluded.summary, unredacted = excluded.unredacted
WHERE (sc_raw_records.record_z, sc_raw_records.bytes, sc_raw_records.truncated, sc_raw_records.summary, sc_raw_records.unredacted)
  IS NOT (excluded.record_z, excluded.bytes, excluded.truncated, excluded.summary, excluded.unredacted)
  OR (?12 AND sc_raw_records.raw_ref <> excluded.raw_ref)`

const deleteRaw = `DELETE FROM sc_raw_records WHERE org_id = ? AND source = ? AND source_tenant = ? AND source_event_id = ?`

const selectStored = `SELECT subject, occurred_at, facts_hash, normalizer_version FROM sc_timeline_rows
WHERE org_id = ? AND source = ? AND source_tenant = ? AND source_event_id = ?`

const selectDropped = `SELECT event_source, event_name, region, reason, occurred_at, normalizer_version FROM sc_dropped_writes
WHERE org_id = ? AND source = ? AND source_tenant = ? AND source_event_id = ?`

// encodedRow is a row with its stored columns and facts hash computed once,
// before the transaction, so a retry does not redo them.
type encodedRow struct {
	row      *timeline.Row
	occurred int64
	args     []any
	hash     []byte
}

func encodeRow(r *timeline.Row) (encodedRow, error) {
	facts, err := store.Facts(r)
	if err != nil {
		return encodedRow{}, err
	}
	sum := sha256.Sum256(facts)
	e := encodedRow{row: r, hash: sum[:]}
	var changed, related any
	if r.Changed != nil {
		b, err := json.Marshal(r.Changed)
		if err != nil {
			return encodedRow{}, err
		}
		changed = string(b)
	}
	actor, err := json.Marshal(r.Actor)
	if err != nil {
		return encodedRow{}, err
	}
	if r.Related != nil {
		b, err := json.Marshal(r.Related)
		if err != nil {
			return encodedRow{}, err
		}
		related = string(b)
	}
	if e.occurred, err = ts(r.OccurredAt); err != nil {
		return encodedRow{}, err
	}
	observed, err := ts(r.ObservedAt)
	if err != nil {
		return encodedRow{}, err
	}
	e.args = []any{r.OrgID, r.Source, r.SourceTenant, r.SourceEventID, r.Subject, e.occurred, r.EntityKey, r.EntityType,
		r.SourceRegion, r.EventClass, observed, string(r.Outcome), r.ErrorCode, r.Action, r.SourceAction, changed, string(actor),
		related, r.SubjectPath, r.SubjectFrom, r.CausationID, r.RawRef, r.NormalizerVersion, string(r.IngestMode), bit(r.Unredacted), e.hash}
	return e, nil
}

// stored is what a batch needs to know of a stored row.
type stored struct {
	occurred int64
	hash     []byte
	version  string
}

// ReplaceEvent implements store.Store as a batch of one.
func (d *DB) ReplaceEvent(ctx context.Context, k timeline.EventKey, version string, rows []timeline.Row) (store.Result, error) {
	if err := store.ValidateRows(k, version, rows); err != nil {
		return store.Result{}, err
	}
	res, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: k, Version: version, Rows: rows}})
	if err != nil {
		return store.Result{}, err
	}
	return res[0], nil
}

// PutSession implements store.Store as a batch of one.
func (d *DB) PutSession(ctx context.Context, org string, s timeline.Session) error {
	if err := store.ValidateSession(&s); err != nil {
		return err
	}
	_, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: org, Tenant: s.Tenant, EventID: s.EventID},
		SessionsOnly: true, Sessions: []timeline.Session{s}}})
	return err
}

// ReplaceEvents implements store.Store in one write transaction per batch
// (BEGIN IMMEDIATE holds the database's write lock for the whole batch, so
// the stored state read next cannot change under it). It reads the stored
// rows of each event in the batch (version and facts hash only), decides
// each event in Go exactly as store.Memory and the Postgres store do, runs
// the writes, bumps the generation of every organisation whose data
// changed, and commits.
func (d *DB) ReplaceEvents(ctx context.Context, batch []store.EventBatch) ([]store.Result, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	enc, err := encodeBatch(batch)
	if err != nil {
		return nil, err
	}
	return d.replaceEvents(ctx, batch, enc, nil)
}

// ReplaceEventsCursor is ReplaceEvents that also advances a stream's read
// cursor in the same transaction, so the cursor never names a position past
// rows that did not commit (ADR-0008). An empty batch still advances the
// cursor, so a page that normalized to nothing records its progress.
func (d *DB) ReplaceEventsCursor(ctx context.Context, batch []store.EventBatch, cur store.Cursor) ([]store.Result, error) {
	if err := cur.Validate(); err != nil {
		return nil, err
	}
	if len(batch) == 0 {
		return nil, d.SaveCursor(ctx, cur)
	}
	enc, err := encodeBatch(batch)
	if err != nil {
		return nil, err
	}
	return d.replaceEvents(ctx, batch, enc, &cur)
}

func encodeBatch(batch []store.EventBatch) ([][]encodedRow, error) {
	enc := make([][]encodedRow, len(batch))
	for i := range batch {
		b := &batch[i]
		if err := b.Validate(); err != nil {
			return nil, &store.EventError{EventID: b.Key.EventID, Err: err}
		}
		if b.Key.Org == "" {
			return nil, &store.EventError{EventID: b.Key.EventID, Err: errors.New("store: org id is empty")}
		}
		if b.SessionsOnly {
			continue
		}
		enc[i] = make([]encodedRow, len(b.Rows))
		for j := range b.Rows {
			var err error
			if enc[i][j], err = encodeRow(&b.Rows[j]); err != nil {
				return nil, &store.EventError{EventID: b.Key.EventID, Err: err}
			}
		}
	}
	return enc, nil
}

// stmts prepares each statement once per transaction, on first use.
type stmts struct {
	ctx context.Context
	tx  *sql.Tx
	m   map[string]*sql.Stmt
	// added are the session strings this transaction added (stringID).
	added map[string]int64
	// seqN is the ingest sequence number this transaction gives the rows
	// and sessions it writes (sc_ingest_seq's top + 1), read on first use;
	// 0 until then. finishSeq moves top to it before the commit.
	seqN int64
}

// seqPlaceholder stands for the transaction's ingest sequence number in a
// statement's arguments; exec puts the number in (stmts.seq).
type seqPlaceholder struct{}

// seqArg is the argument an insert or update of sc_timeline_rows or
// sc_sessions passes for ingest_seq.
var seqArg any = seqPlaceholder{}

// seq returns the transaction's ingest sequence number (ADR-0022): every
// row and session the transaction writes carries it, and the triggers of
// migration 20261231000000 refuse any other.
func (s *stmts) seq() (int64, error) {
	if s.seqN == 0 {
		if err := s.tx.QueryRowContext(s.ctx, `SELECT top + 1 FROM sc_ingest_seq WHERE id = 1`).Scan(&s.seqN); err != nil {
			return 0, err
		}
	}
	return s.seqN, nil
}

// finishSeq moves sc_ingest_seq's top to the number this transaction used,
// if it used one. It must run last before the commit: a later write in the
// same transaction would be refused by the triggers.
func (s *stmts) finishSeq() error {
	if s.seqN == 0 {
		return nil
	}
	_, err := s.tx.ExecContext(s.ctx, `UPDATE sc_ingest_seq SET top = ? WHERE id = 1`, s.seqN)
	return err
}

func newStmts(ctx context.Context, tx *sql.Tx) *stmts {
	return &stmts{ctx: ctx, tx: tx, m: map[string]*sql.Stmt{}}
}

func (s *stmts) get(q string) (*sql.Stmt, error) {
	if st, ok := s.m[q]; ok {
		return st, nil
	}
	st, err := s.tx.PrepareContext(s.ctx, q)
	if err != nil {
		return nil, err
	}
	s.m[q] = st
	return st, nil
}

func (s *stmts) exec(q string, args ...any) (int64, error) {
	st, err := s.get(q)
	if err != nil {
		return 0, err
	}
	for i, a := range args {
		if _, ok := a.(seqPlaceholder); ok {
			n, err := s.seq()
			if err != nil {
				return 0, err
			}
			args[i] = n
		}
	}
	r, err := st.ExecContext(s.ctx, args...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func (s *stmts) close() {
	for _, st := range s.m {
		_ = st.Close()
	}
}

func (d *DB) replaceEvents(ctx context.Context, batch []store.EventBatch, enc [][]encodedRow, cur *store.Cursor) ([]store.Result, error) {
	var results []store.Result
	var added map[string]int64
	err := d.write(ctx, "write batch", func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		var err error
		results, err = d.replaceTx(st, batch, enc, cur)
		added = st.added
		return err
	})
	if err != nil {
		return nil, err
	}
	d.mergeStrings(added)
	return results, nil
}

func (d *DB) replaceTx(st *stmts, batch []store.EventBatch, enc [][]encodedRow, cur *store.Cursor) ([]store.Result, error) {
	state, dropped, err := loadStored(st, batch)
	if err != nil {
		return nil, err
	}
	results := make([]store.Result, len(batch))
	changed := map[string]bool{}
	for i := range batch {
		b := &batch[i]
		fail := func(err error) error { return &keepError{&store.EventError{EventID: b.Key.EventID, Err: err}} }
		staging := d.staging.Load()
		for j := range b.Sessions {
			args, err := d.sessionArgs(st, b.Key.Org, &b.Sessions[j])
			if err != nil {
				return nil, fail(err)
			}
			if staging {
				// Staging changes nothing a reader sees, so it does not
				// move the generation; MergeSessions does when the merge
				// changes a session. A session prune that read before it
				// sees the staging table's high-water mark move and stops
				// (deleteOld).
				if _, err := st.exec(stageSession, args...); err != nil {
					return nil, fail(err)
				}
				continue
			}
			n, err := st.exec(upsertSession, append(args, seqArg)...)
			if err != nil {
				return nil, fail(err)
			}
			// A session upsert that changed nothing affects no row: a
			// re-delivery bumps no generation.
			if n > 0 {
				changed[b.Key.Org] = true
			}
		}
		if b.SessionsOnly {
			continue
		}
		res, err := decide(b, enc[i], state, dropped, func(q string, args ...any) error {
			_, err := st.exec(q, args...)
			return err
		})
		if err != nil {
			return nil, fail(err)
		}
		results[i] = res
		if res.Written+res.Removed+res.DroppedChanged > 0 {
			changed[b.Key.Org] = true
		}
	}
	var orgs []string
	for o := range changed {
		orgs = append(orgs, o)
	}
	slices.Sort(orgs)
	for _, o := range orgs {
		if _, err := d.bumpTx(st, o); err != nil {
			return nil, err
		}
	}
	// The cursor goes in before the commit, so the page's rows and where the
	// reader stopped are one atomic unit (ADR-0008).
	if cur != nil {
		if err := d.saveCursorTx(st, *cur); err != nil {
			return nil, err
		}
	}
	if err := st.finishSeq(); err != nil {
		return nil, err
	}
	return results, nil
}

// loadStored reads the stored rows and dropped writes of the batch's
// events, one primary-key lookup per event.
func loadStored(st *stmts, batch []store.EventBatch) (map[timeline.EventKey]map[string]stored, map[timeline.EventKey]store.DroppedRecord, error) {
	state := map[timeline.EventKey]map[string]stored{}
	dropped := map[timeline.EventKey]store.DroppedRecord{}
	rowsStmt, err := st.get(selectStored)
	if err != nil {
		return nil, nil, err
	}
	dropStmt, err := st.get(selectDropped)
	if err != nil {
		return nil, nil, err
	}
	seen := map[timeline.EventKey]bool{}
	for i := range batch {
		k := batch[i].Key
		if batch[i].SessionsOnly || seen[k] {
			continue
		}
		seen[k] = true
		rows, err := rowsStmt.QueryContext(st.ctx, k.Org, k.Source, k.Tenant, k.EventID)
		if err != nil {
			return nil, nil, fmt.Errorf("read stored rows: %w", err)
		}
		for rows.Next() {
			var subj string
			var s stored
			if err := rows.Scan(&subj, &s.occurred, &s.hash, &s.version); err != nil {
				_ = rows.Close()
				return nil, nil, fmt.Errorf("read stored rows: %w", err)
			}
			if state[k] == nil {
				state[k] = map[string]stored{}
			}
			state[k][subj] = s
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, nil, fmt.Errorf("read stored rows: %w", err)
		}
		_ = rows.Close()
		var r store.DroppedRecord
		var at int64
		err = dropStmt.QueryRowContext(st.ctx, k.Org, k.Source, k.Tenant, k.EventID).
			Scan(&r.EventSource, &r.EventName, &r.Region, &r.Reason, &at, &r.Version)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return nil, nil, fmt.Errorf("read stored dropped writes: %w", err)
		default:
			r.Key, r.OccurredAt = k, fromTS(at)
			dropped[k] = r
		}
	}
	return state, dropped, nil
}

// decide applies one event to the stored state as store.Memory's
// ReplaceEvent does, runs the writes that takes, and returns the counts.
// It is the Postgres store's decide, statement for statement.
func decide(b *store.EventBatch, rows []encodedRow, state map[timeline.EventKey]map[string]stored,
	dropped map[timeline.EventKey]store.DroppedRecord, exec func(string, ...any) error) (store.Result, error) {
	var res store.Result
	old := state[b.Key]
	versions := make([]string, 0, len(old)+1)
	for _, s := range old {
		versions = append(versions, s.version)
	}
	prevDropped, hadDropped := dropped[b.Key]
	if hadDropped {
		versions = append(versions, prevDropped.Version)
	}
	if store.OlderThan(b.Version, versions) {
		res.SkippedOlder = 1
		return res, nil
	}
	k := b.Key
	hadRows := len(old) > 0
	switch {
	case b.Dropped != nil:
		rec := store.DroppedRecord{Key: k, Version: b.Version, Dropped: *b.Dropped}
		rec.OccurredAt = rec.OccurredAt.UTC()
		if !hadDropped || !sameDropped(prevDropped, rec) {
			at, err := ts(rec.OccurredAt)
			if err != nil {
				return res, err
			}
			if err := exec(upsertDropped, k.Org, k.Source, k.Tenant, k.EventID, rec.EventSource, rec.EventName, rec.Region,
				rec.Reason, at, rec.Version); err != nil {
				return res, err
			}
			dropped[k] = rec
			res.DroppedChanged = 1
		}
	case hadDropped:
		if err := exec(deleteDropped, k.Org, k.Source, k.Tenant, k.EventID); err != nil {
			return res, err
		}
		delete(dropped, k)
		res.DroppedChanged = 1
	}
	seen := make(map[string]bool, len(rows))
	for i := range rows {
		seen[rows[i].row.Subject] = true
	}
	for _, subj := range sortedKeys(old) {
		if !seen[subj] {
			if err := exec(deleteRow, k.Org, k.Source, k.Tenant, k.EventID, subj, old[subj].occurred); err != nil {
				return res, err
			}
			delete(old, subj)
			res.Removed++
		}
	}
	if old == nil {
		old = map[string]stored{}
		state[k] = old
	}
	for i := range rows {
		e := &rows[i]
		r := e.row
		if prev, ok := old[r.Subject]; ok {
			if bytes.Equal(prev.hash, e.hash) {
				res.Deduplicated++
				continue
			}
			res.Replaced++
			if prev.occurred != e.occurred {
				// occurred_at is part of the key, so a row whose time
				// changed is a new key: the old one goes.
				if err := exec(deleteRow, k.Org, k.Source, k.Tenant, k.EventID, r.Subject, prev.occurred); err != nil {
					return res, err
				}
			}
		}
		res.Written++
		if err := exec(upsertRow, append(e.args[:len(e.args):len(e.args)], seqArg)...); err != nil {
			return res, err
		}
		old[r.Subject] = stored{occurred: e.occurred, hash: e.hash, version: r.NormalizerVersion}
	}
	// The raw record follows the rows (store.EventBatch.Raw): it goes with
	// the event's last row, and is written when given beside rows.
	switch {
	case len(old) == 0 && hadRows:
		if err := exec(deleteRaw, k.Org, k.Source, k.Tenant, k.EventID); err != nil {
			return res, err
		}
	case len(old) > 0 && b.Raw != nil:
		at, err := ts(b.Raw.OccurredAt.UTC())
		if err != nil {
			return res, err
		}
		if err := exec(upsertRaw, k.Org, k.Source, k.Tenant, k.EventID, at, b.Raw.RawRef, store.CompressRaw(b.Raw.Record),
			b.Raw.Bytes, bit(b.Raw.Truncated), bit(b.Raw.Summary), bit(b.Raw.Unredacted), bit(b.Raw.Repoints())); err != nil {
			return res, err
		}
	}
	return res, nil
}

// sameDropped compares two dropped writes. SQLite keeps times to the
// nanosecond, so they compare exactly, as in store.Memory.
func sameDropped(a, b store.DroppedRecord) bool {
	return a.Key == b.Key && a.Version == b.Version && a.EventSource == b.EventSource && a.EventName == b.EventName &&
		a.Region == b.Region && a.Reason == b.Reason && a.OccurredAt.Equal(b.OccurredAt)
}

func sortedKeys(m map[string]stored) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// bit is a boolean as the STRICT tables hold it.
func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

const rawRecordsByEvent = `SELECT source, source_tenant, occurred_at, raw_ref, record, record_z, bytes, truncated, summary, unredacted
FROM sc_raw_records WHERE org_id = ? AND source_event_id = ? ORDER BY source, source_tenant`

// RawRecords implements store.Store.
func (d *DB) RawRecords(ctx context.Context, org, eventID string) ([]store.RawRecord, error) {
	// The primary key (org_id, source_event_id, source, source_tenant)
	// serves both the lookup and the order (ADR-0021); TestRawRecordsPlan
	// holds the plan.
	rows, err := d.db.QueryContext(ctx, rawRecordsByEvent, org, eventID)
	if err != nil {
		return nil, d.wrap("raw records", err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.RawRecord
	for rows.Next() {
		r := store.RawRecord{Key: timeline.EventKey{Org: org, EventID: eventID}}
		var rec string
		var z []byte
		var at int64
		if err := rows.Scan(&r.Key.Source, &r.Key.Tenant, &at, &r.RawRef, &rec, &z, &r.Bytes, &r.Truncated, &r.Summary, &r.Unredacted); err != nil {
			return nil, d.wrap("raw records", err)
		}
		r.OccurredAt = fromTS(at)
		if r.Record, err = store.StoredRaw(rec, z); err != nil {
			return nil, d.wrap("raw records", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("raw records", err)
	}
	return out, nil
}

// DroppedWrites implements store.Store. SQLite adds them up; only the top
// calls are read out.
func (d *DB) DroppedWrites(ctx context.Context, org string, top int) (store.DroppedSummary, error) {
	s := store.DroppedSummary{Reasons: map[string]int{}, Calls: []store.DroppedCall{}}
	var since, until sql.NullInt64
	if err := d.db.QueryRowContext(ctx, `SELECT count(*), min(occurred_at), max(occurred_at),
  (SELECT count(*) FROM (SELECT DISTINCT event_source, event_name FROM sc_dropped_writes WHERE org_id = ?1))
FROM sc_dropped_writes WHERE org_id = ?1`, org).Scan(&s.Total, &since, &until, &s.CallNames); err != nil {
		return s, d.wrap("dropped writes", err)
	}
	if s.Total == 0 {
		return s, nil
	}
	if since.Valid {
		t := fromTS(since.Int64)
		s.Since = &t
	}
	if until.Valid {
		t := fromTS(until.Int64)
		s.Until = &t
	}
	rows, err := d.db.QueryContext(ctx, `SELECT reason, count(*) FROM sc_dropped_writes WHERE org_id = ? GROUP BY reason`, org)
	if err != nil {
		return s, d.wrap("dropped writes", err)
	}
	for rows.Next() {
		var r string
		var n int
		if err := rows.Scan(&r, &n); err != nil {
			_ = rows.Close()
			return s, d.wrap("dropped writes", err)
		}
		s.Reasons[r] = n
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return s, d.wrap("dropped writes", err)
	}
	_ = rows.Close()
	limit := -1 // SQLite: a negative LIMIT is no limit
	if top >= 0 {
		limit = top
	}
	rows, err = d.db.QueryContext(ctx, `SELECT event_source, event_name, count(*) AS n FROM sc_dropped_writes WHERE org_id = ?
GROUP BY event_source, event_name ORDER BY n DESC, event_source, event_name LIMIT ?`, org, limit)
	if err != nil {
		return s, d.wrap("dropped writes", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c store.DroppedCall
		if err := rows.Scan(&c.EventSource, &c.EventName, &c.Count); err != nil {
			return s, d.wrap("dropped writes", err)
		}
		s.Calls = append(s.Calls, c)
	}
	if err := rows.Err(); err != nil {
		return s, d.wrap("dropped writes", err)
	}
	return s, nil
}

// EntityRows implements store.Store, off the (org_id, subject, occurred_at)
// index.
func (d *DB) EntityRows(ctx context.Context, org, subject string) ([]timeline.Row, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows WHERE org_id = ? AND subject = ?`, org, subject)
	if err != nil {
		return nil, d.wrap("entity rows", err)
	}
	defer func() { _ = rows.Close() }()
	var out []timeline.Row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, d.wrap("entity rows", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("entity rows", err)
	}
	// Sorted in Go, with timeline order's own tie-breaks.
	slices.SortFunc(out, func(a, b timeline.Row) int { return timeline.Compare(&a, &b) })
	return out, nil
}

// eventOrder is store.CompareEventOrder in SQL (BINARY collation compares
// bytes, as Go does).
const eventOrder = `occurred_at, source_event_id, source_tenant, source, subject`

// EventRows implements store.Store: pages of store.EventPageRows rows, each
// read after the last row of the one before, off the (org_id, occurred_at)
// index. No statement stays open between pages, so fn may query the file.
func (d *DB) EventRows(ctx context.Context, org string, fn func(rows []timeline.Row) error) error {
	return store.PagedEventRows(ctx, func(ctx context.Context, after *timeline.Row) ([]timeline.Row, error) {
		var rows *sql.Rows
		var err error
		if after == nil {
			rows, err = d.db.QueryContext(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows WHERE org_id = ?
ORDER BY `+eventOrder+` LIMIT ?`, org, store.EventPageRows)
		} else {
			var at int64
			if at, err = ts(after.OccurredAt); err != nil {
				return nil, err
			}
			rows, err = d.db.QueryContext(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows WHERE org_id = ? AND occurred_at >= ?
AND (`+eventOrder+`) > (?, ?, ?, ?, ?)
ORDER BY `+eventOrder+` LIMIT ?`, org, at, at, after.SourceEventID, after.SourceTenant, after.Source, after.Subject, store.EventPageRows)
		}
		if err != nil {
			return nil, d.wrap("event rows", err)
		}
		defer func() { _ = rows.Close() }()
		out := make([]timeline.Row, 0, store.EventPageRows)
		for rows.Next() {
			r, err := scanRow(rows)
			if err != nil {
				return nil, d.wrap("event rows", err)
			}
			out = append(out, r)
		}
		if err := rows.Err(); err != nil {
			return nil, d.wrap("event rows", err)
		}
		return out, nil
	}, fn)
}

func scanRow(rows *sql.Rows) (timeline.Row, error) {
	var r timeline.Row
	var outcome, mode, actor string
	var occurred, observed int64
	var unredacted int
	var changed, related sql.NullString
	if err := rows.Scan(&r.OrgID, &r.Source, &r.SourceTenant, &r.SourceEventID, &r.Subject, &occurred, &r.EntityKey, &r.EntityType,
		&r.SourceRegion, &r.EventClass, &observed, &outcome, &r.ErrorCode, &r.Action, &r.SourceAction, &changed, &actor,
		&related, &r.SubjectPath, &r.SubjectFrom, &r.CausationID, &r.RawRef, &r.NormalizerVersion, &mode, &unredacted); err != nil {
		return r, err
	}
	r.Unredacted = unredacted != 0
	r.OccurredAt, r.ObservedAt = fromTS(occurred), fromTS(observed)
	r.Outcome, r.IngestMode = timeline.Outcome(outcome), timeline.Mode(mode)
	if changed.Valid {
		if err := json.Unmarshal([]byte(changed.String), &r.Changed); err != nil {
			return r, fmt.Errorf("changed: %w", err)
		}
	}
	if err := json.Unmarshal([]byte(actor), &r.Actor); err != nil {
		return r, fmt.Errorf("actor: %w", err)
	}
	if related.Valid {
		if err := json.Unmarshal([]byte(related.String), &r.Related); err != nil {
			return r, fmt.Errorf("related: %w", err)
		}
	}
	return r, nil
}

// Subjects implements store.Store, sorted bytewise (BINARY collation).
func (d *DB) Subjects(ctx context.Context, org string) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT DISTINCT subject FROM sc_timeline_rows WHERE org_id = ? ORDER BY subject`, org)
	if err != nil {
		return nil, d.wrap("subjects", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, d.wrap("subjects", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("subjects", err)
	}
	return out, nil
}

// AddCoverage implements store.Store. An identical interval (everything
// but the reason) is not added twice; a new one bumps the generation, so
// serve sees the progress.
func (d *DB) AddCoverage(ctx context.Context, org string, iv timeline.Interval) error {
	if iv.To.Before(iv.From) {
		return errors.New("store: coverage interval ends before it starts")
	}
	if org == "" {
		return errors.New("store: org id is empty")
	}
	from, err := ts(iv.From)
	if err != nil {
		return err
	}
	to, err := ts(iv.To)
	if err != nil {
		return err
	}
	return d.write(ctx, "coverage", func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		n, err := st.exec(`INSERT INTO sc_coverage (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status, reason)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
			org, iv.Source, iv.Tenant, iv.Region, iv.EventClass, from, to, string(iv.Status), iv.Reason)
		if err != nil || n == 0 {
			return err
		}
		_, err = d.bumpTx(st, org)
		return err
	})
}

// Coverage implements store.Store, in the order the intervals were added.
func (d *DB) Coverage(ctx context.Context, org string) ([]timeline.Interval, error) {
	out, err := coverageOf(ctx, d.db, org)
	if err != nil {
		return nil, d.wrap("coverage", err)
	}
	return out, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func coverageOf(ctx context.Context, q querier, org string) ([]timeline.Interval, error) {
	rows, err := q.QueryContext(ctx, `SELECT source, source_tenant, region, event_class, from_ts, to_ts, status, reason
FROM sc_coverage WHERE org_id = ? ORDER BY seq`, org)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []timeline.Interval
	for rows.Next() {
		var iv timeline.Interval
		var status string
		var from, to int64
		if err := rows.Scan(&iv.Source, &iv.Tenant, &iv.Region, &iv.EventClass, &from, &to, &status, &iv.Reason); err != nil {
			return nil, err
		}
		iv.From, iv.To, iv.Status = fromTS(from), fromTS(to), timeline.CoverageStatus(status)
		out = append(out, iv)
	}
	return out, rows.Err()
}

// TotalGeneration is the sum of every organisation's generation: it grows
// whenever any organisation's data does, so serve can tell from one cheap
// read whether a cached page is stale.
func (d *DB) TotalGeneration(ctx context.Context) (uint64, error) {
	var g int64
	if err := d.db.QueryRowContext(ctx, `SELECT coalesce(sum(generation), 0) FROM sc_org_generation`).Scan(&g); err != nil {
		return 0, d.wrap("read generation", err)
	}
	return uint64(g), nil
}
