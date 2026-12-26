package pgstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// DB is also the timeline store: the same interface as the JSONL-backed
// store.Memory, with the same results for the same inputs (the shared
// store tests run against both).
// The Postgres store implements every part of ADR-0006's store interface.
var (
	_ store.Store      = (*DB)(nil)
	_ store.Cursors    = (*DB)(nil)
	_ store.Accounts   = (*DB)(nil)
	_ store.Generation = (*DB)(nil)
)

// maxTxRetries bounds how often a batch transaction is run again after a
// serialization failure or a deadlock. One writer per organisation
// (the advisory lock) makes either rare: two organisations creating the
// same month's partition is the expected case.
const maxTxRetries = 3

// rowColumns are the columns of sc_timeline_rows in the order rowArgs and
// scanRow use.
const rowColumns = `org_id, source, source_tenant, source_event_id, subject, occurred_at, entity_key, entity_type,
source_region, event_class, observed_at, outcome, error_code, action, source_action, changed, actor, related,
subject_path, subject_from, causation_id, raw_ref, normalizer_version, ingest_mode, unredacted`

const upsertRow = `INSERT INTO sc_timeline_rows (` + rowColumns + `, facts_hash)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26)
ON CONFLICT (org_id, source, source_tenant, source_event_id, subject, occurred_at) DO UPDATE SET
  entity_key = EXCLUDED.entity_key, entity_type = EXCLUDED.entity_type, source_region = EXCLUDED.source_region,
  event_class = EXCLUDED.event_class, observed_at = EXCLUDED.observed_at, outcome = EXCLUDED.outcome,
  error_code = EXCLUDED.error_code, action = EXCLUDED.action, source_action = EXCLUDED.source_action,
  changed = EXCLUDED.changed, actor = EXCLUDED.actor, related = EXCLUDED.related, subject_path = EXCLUDED.subject_path,
  subject_from = EXCLUDED.subject_from, causation_id = EXCLUDED.causation_id, raw_ref = EXCLUDED.raw_ref,
  normalizer_version = EXCLUDED.normalizer_version, ingest_mode = EXCLUDED.ingest_mode, unredacted = EXCLUDED.unredacted,
  facts_hash = EXCLUDED.facts_hash
WHERE sc_timeline_rows.facts_hash IS DISTINCT FROM EXCLUDED.facts_hash
   OR sc_timeline_rows.unredacted IS DISTINCT FROM EXCLUDED.unredacted`

const deleteRow = `DELETE FROM sc_timeline_rows
WHERE org_id = $1 AND source = $2 AND source_tenant = $3 AND source_event_id = $4 AND subject = $5 AND occurred_at = $6`

const upsertDropped = `INSERT INTO sc_dropped_writes (org_id, source, source_tenant, source_event_id, event_source, event_name,
region, reason, occurred_at, normalizer_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (org_id, source, source_tenant, source_event_id) DO UPDATE SET
  event_source = EXCLUDED.event_source, event_name = EXCLUDED.event_name, region = EXCLUDED.region,
  reason = EXCLUDED.reason, occurred_at = EXCLUDED.occurred_at, normalizer_version = EXCLUDED.normalizer_version`

const deleteDropped = `DELETE FROM sc_dropped_writes WHERE org_id = $1 AND source = $2 AND source_tenant = $3 AND source_event_id = $4`

// upsertRaw keeps the record first stored when the same one comes again from
// another file (raw_ref differs, record does not), except that a summary
// follows its log file: $12 is RawRecord.Repoints. record holds the plain
// text only in rows written before record_z existed.
const upsertRaw = `INSERT INTO sc_raw_records (org_id, source, source_tenant, source_event_id, occurred_at, raw_ref, record, record_z, bytes, truncated, summary,
  unredacted)
VALUES ($1, $2, $3, $4, $5, $6, '', $7, $8, $9, $10, $11)
ON CONFLICT (org_id, source, source_tenant, source_event_id) DO UPDATE SET
  occurred_at = EXCLUDED.occurred_at, raw_ref = CASE WHEN EXCLUDED.summary AND NOT $12::boolean AND sc_raw_records.raw_ref <> '' THEN sc_raw_records.raw_ref ELSE EXCLUDED.raw_ref END, record = '', record_z = EXCLUDED.record_z,
  bytes = EXCLUDED.bytes, truncated = EXCLUDED.truncated, summary = EXCLUDED.summary, unredacted = EXCLUDED.unredacted
WHERE (sc_raw_records.record_z, sc_raw_records.bytes, sc_raw_records.truncated, sc_raw_records.summary, sc_raw_records.unredacted)
  IS DISTINCT FROM (EXCLUDED.record_z, EXCLUDED.bytes, EXCLUDED.truncated, EXCLUDED.summary, EXCLUDED.unredacted)
  OR ($12::boolean AND sc_raw_records.raw_ref <> EXCLUDED.raw_ref)`

const deleteRaw = `DELETE FROM sc_raw_records WHERE org_id = $1 AND source = $2 AND source_tenant = $3 AND source_event_id = $4`

const sessionColumns = `org_id, source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject`

const upsertSession = `INSERT INTO sc_sts_sessions (` + sessionColumns + `)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (org_id, source_tenant, source_event_id, issued_at) DO UPDATE SET
  kind = EXCLUDED.kind, access_key_id = EXCLUDED.access_key_id, expires = EXCLUDED.expires, role_arn = EXCLUDED.role_arn,
  session_name = EXCLUDED.session_name, session_arn = EXCLUDED.session_arn, caller = EXCLUDED.caller,
  provider = EXCLUDED.provider, subject = EXCLUDED.subject
WHERE (sc_sts_sessions.kind, sc_sts_sessions.access_key_id, sc_sts_sessions.expires, sc_sts_sessions.role_arn,
  sc_sts_sessions.session_name, sc_sts_sessions.session_arn, sc_sts_sessions.caller, sc_sts_sessions.provider, sc_sts_sessions.subject)
  IS DISTINCT FROM (EXCLUDED.kind, EXCLUDED.access_key_id, EXCLUDED.expires, EXCLUDED.role_arn,
  EXCLUDED.session_name, EXCLUDED.session_arn, EXCLUDED.caller, EXCLUDED.provider, EXCLUDED.subject)`

// encodedRow is a row with its JSON columns and facts hash computed once,
// before the transaction, so a retry does not redo them.
type encodedRow struct {
	row     *timeline.Row
	changed []byte // nil for no changed paths: NULL
	actor   []byte
	hash    []byte
}

func encodeRow(r *timeline.Row) (encodedRow, error) {
	facts, err := store.Facts(r)
	if err != nil {
		return encodedRow{}, err
	}
	sum := sha256.Sum256(facts)
	e := encodedRow{row: r, hash: sum[:]}
	if r.Changed != nil {
		if e.changed, err = json.Marshal(r.Changed); err != nil {
			return encodedRow{}, err
		}
	}
	if e.actor, err = json.Marshal(r.Actor); err != nil {
		return encodedRow{}, err
	}
	return e, nil
}

func (e *encodedRow) args() []any {
	r := e.row
	var changed any
	if e.changed != nil {
		changed = string(e.changed)
	}
	return []any{r.OrgID, r.Source, r.SourceTenant, r.SourceEventID, r.Subject, r.OccurredAt, r.EntityKey, r.EntityType,
		r.SourceRegion, r.EventClass, r.ObservedAt, string(r.Outcome), r.ErrorCode, r.Action, r.SourceAction, changed, string(e.actor),
		r.Related, r.SubjectPath, r.SubjectFrom, r.CausationID, r.RawRef, r.NormalizerVersion, string(r.IngestMode), r.Unredacted, e.hash}
}

func sessionArgs(org string, s *timeline.Session) ([]any, error) {
	caller, err := json.Marshal(s.Caller)
	if err != nil {
		return nil, err
	}
	var expires any
	if !s.Expires.IsZero() {
		expires = s.Expires
	}
	return []any{org, s.Tenant, s.EventID, s.IssuedAt, s.Kind, s.AccessKeyID, expires, s.RoleARN,
		store.SessionNameColumn(s.SessionName, s.SessionARN), s.SessionARN, string(caller), s.Provider, s.Subject}, nil
}

// stored is what a batch needs to know of a stored row.
type stored struct {
	occurred time.Time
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

// ReplaceEvents implements store.Store in one transaction per batch:
//
//  1. take the per-organisation advisory lock, so there is one writer per
//     organisation and the stored state read next cannot change under it;
//  2. create the monthly partitions the batch needs and this process has
//     not seen yet (sc_ensure_month);
//  3. read the stored rows of every event in the batch (version and facts
//     hash only), then decide each event in Go exactly as store.Memory
//     does: skip it when newer rules wrote it, leave rows with the same
//     facts hash alone (deduplicated), upsert the rest and delete the
//     event's rows the new set no longer has;
//  4. send every write in one pipelined round trip, bump the
//     organisation's generation and commit.
//
// Deciding in Go keeps the counts identical to the JSONL store's,
// including an event that appears twice in one batch.
func (d *DB) ReplaceEvents(ctx context.Context, batch []store.EventBatch) ([]store.Result, error) {
	if len(batch) == 0 {
		return nil, nil
	}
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
	return d.replaceEvents(ctx, batch, enc, nil)
}

// ReplaceEventsCursor is ReplaceEvents that also advances a stream's read
// cursor in the same transaction, so the cursor never names a position past
// rows that did not commit. It is backfill store mode's write (ADR-0008): a
// page's rows and where the reader stopped commit together or not at all. An
// empty batch still advances the cursor, so a page that normalized to nothing
// records its progress.
func (d *DB) ReplaceEventsCursor(ctx context.Context, batch []store.EventBatch, cur Cursor) ([]store.Result, error) {
	if err := cur.Validate(); err != nil {
		return nil, err
	}
	if len(batch) == 0 {
		return nil, d.SaveCursor(ctx, cur)
	}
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
	return d.replaceEvents(ctx, batch, enc, &cur)
}

// replaceEvents runs replaceTx with the batch-retry loop; cur, when set, is
// saved in the same transaction as the batch.
func (d *DB) replaceEvents(ctx context.Context, batch []store.EventBatch, enc [][]encodedRow, cur *Cursor) ([]store.Result, error) {
	months := d.monthsNeeded(batch)
	for attempt := 0; ; attempt++ {
		res, err := d.replaceTx(ctx, batch, enc, months, cur)
		if err == nil {
			d.monthsEnsured(months)
			return res, nil
		}
		if attempt < maxTxRetries && retryable(err) && ctx.Err() == nil {
			if d.tel != nil {
				d.tel.TxRetries.Add(1)
			}
			continue
		}
		return nil, err
	}
}

// retryable reports a serialization failure or deadlock: the transaction
// did nothing and can run again.
func retryable(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40001" || pe.Code == "40P01")
}

func (d *DB) replaceTx(ctx context.Context, batch []store.EventBatch, enc [][]encodedRow, months []string, cur *Cursor) ([]store.Result, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return nil, d.wrap("begin batch", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var orgs []string
	for i := range batch {
		orgs = append(orgs, batch[i].Key.Org)
	}
	slices.Sort(orgs)
	orgs = slices.Compact(orgs)
	// Locks are taken in a fixed order, so two batches that span the same
	// organisations cannot deadlock on them.
	for _, o := range orgs {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sc_org:"+o); err != nil {
			return nil, d.wrap("lock org", err)
		}
	}
	// Partitions come before any read or write of the tables: creating one
	// locks its parent, and taking that lock before this transaction holds
	// any lock on the tables means it can only wait, never deadlock.
	for _, m := range months {
		if _, err := tx.Exec(ctx, `SELECT sc_ensure_month($1::date)`, m); err != nil {
			return nil, d.wrap("create partition "+m, err)
		}
	}
	state, err := d.loadStored(ctx, tx, batch)
	if err != nil {
		return nil, err
	}
	dropped, err := d.loadDropped(ctx, tx, batch)
	if err != nil {
		return nil, err
	}
	results := make([]store.Result, len(batch))
	pb := &pgx.Batch{}
	var owner []int // the batch entry each queued statement belongs to
	queue := func(i int, sql string, args ...any) {
		pb.Queue(sql, args...)
		owner = append(owner, i)
	}
	for i := range batch {
		b := &batch[i]
		for j := range b.Sessions {
			args, err := sessionArgs(b.Key.Org, &b.Sessions[j])
			if err != nil {
				return nil, &store.EventError{EventID: b.Key.EventID, Err: err}
			}
			queue(i, upsertSession, args...)
		}
		if b.SessionsOnly {
			continue
		}
		results[i] = decide(b, enc[i], state, dropped, func(sql string, args ...any) { queue(i, sql, args...) })
	}
	br := tx.SendBatch(ctx, pb)
	// An org's generation moves only when its data did: a row written,
	// replaced or removed, or a session stored or changed (the session
	// upsert affects no row when nothing differs). A re-delivery of data
	// already stored bumps nothing, so serve keeps its cached pages.
	changed := map[string]bool{}
	for i := range results {
		if results[i].Written+results[i].Removed+results[i].DroppedChanged > 0 {
			changed[batch[i].Key.Org] = true
		}
	}
	for _, i := range owner {
		tag, err := br.Exec()
		if err != nil {
			_ = br.Close()
			return nil, &store.EventError{EventID: batch[i].Key.EventID, Err: d.wrap("write batch", err)}
		}
		if tag.RowsAffected() > 0 {
			changed[batch[i].Key.Org] = true
		}
	}
	if err := br.Close(); err != nil {
		return nil, d.wrap("write batch", err)
	}
	for _, o := range orgs {
		if !changed[o] {
			continue
		}
		if _, err := d.BumpGenerationTx(ctx, tx, o); err != nil {
			return nil, err
		}
	}
	// The cursor goes in before the commit, so the page's rows and where the
	// reader stopped are one atomic unit (ADR-0008).
	if cur != nil {
		if err := d.SaveCursorTx(ctx, tx, *cur); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, d.wrap("commit batch", err)
	}
	return results, nil
}

// decide applies one event to the stored state as store.Memory's
// ReplaceEvent does, queues the writes that takes, and returns the counts.
func decide(b *store.EventBatch, rows []encodedRow, state map[timeline.EventKey]map[string]stored,
	dropped map[timeline.EventKey]store.DroppedRecord, queue func(string, ...any)) store.Result {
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
		return res
	}
	k := b.Key
	hadRows := len(old) > 0
	switch {
	case b.Dropped != nil:
		rec := store.DroppedRecord{Key: k, Version: b.Version, Dropped: *b.Dropped}
		rec.OccurredAt = rec.OccurredAt.UTC()
		if !hadDropped || !sameDropped(prevDropped, rec) {
			queue(upsertDropped, k.Org, k.Source, k.Tenant, k.EventID, rec.EventSource, rec.EventName, rec.Region,
				rec.Reason, rec.OccurredAt, rec.Version)
			dropped[k] = rec
			res.DroppedChanged = 1
		}
	case hadDropped:
		queue(deleteDropped, k.Org, k.Source, k.Tenant, k.EventID)
		delete(dropped, k)
		res.DroppedChanged = 1
	}
	seen := make(map[string]bool, len(rows))
	for i := range rows {
		seen[rows[i].row.Subject] = true
	}
	// Stale rows go in subject order, so the statements (and their locks)
	// are the same on every run.
	for _, subj := range sortedKeys(old) {
		if !seen[subj] {
			queue(deleteRow, k.Org, k.Source, k.Tenant, k.EventID, subj, old[subj].occurred)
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
			if !prev.occurred.Equal(r.OccurredAt) {
				// The partition column is part of the key, so a row whose
				// time changed is a new key: the old one goes.
				queue(deleteRow, k.Org, k.Source, k.Tenant, k.EventID, r.Subject, prev.occurred)
			}
		}
		res.Written++
		queue(upsertRow, e.args()...)
		old[r.Subject] = stored{occurred: r.OccurredAt, hash: e.hash, version: r.NormalizerVersion}
	}
	// The raw record follows the rows (store.EventBatch.Raw): it goes with
	// the event's last row, and is written when given beside rows.
	switch {
	case len(old) == 0 && hadRows:
		queue(deleteRaw, k.Org, k.Source, k.Tenant, k.EventID)
	case len(old) > 0 && b.Raw != nil:
		queue(upsertRaw, k.Org, k.Source, k.Tenant, k.EventID, b.Raw.OccurredAt.UTC(), b.Raw.RawRef, store.CompressRaw(b.Raw.Record),
			b.Raw.Bytes, b.Raw.Truncated, b.Raw.Summary, b.Raw.Unredacted, b.Raw.Repoints())
	}
	return res
}

// RawRecords implements store.Store.
func (d *DB) RawRecords(ctx context.Context, org, eventID string) ([]store.RawRecord, error) {
	rows, err := d.pool.Query(ctx, `SELECT source, source_tenant, occurred_at, raw_ref, record, record_z, bytes, truncated, summary, unredacted
FROM sc_raw_records WHERE org_id = $1 AND source_event_id = $2 ORDER BY source, source_tenant`, org, eventID)
	if err != nil {
		return nil, d.wrap("raw records", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.RawRecord, error) {
		r := store.RawRecord{Key: timeline.EventKey{Org: org, EventID: eventID}}
		var rec string
		var z []byte
		if err := row.Scan(&r.Key.Source, &r.Key.Tenant, &r.OccurredAt, &r.RawRef, &rec, &z, &r.Bytes, &r.Truncated, &r.Summary, &r.Unredacted); err != nil {
			return r, err
		}
		r.OccurredAt = r.OccurredAt.UTC()
		var err error
		r.Record, err = store.StoredRaw(rec, z)
		return r, err
	})
	if err != nil {
		return nil, d.wrap("raw records", err)
	}
	return out, nil
}

// sameDropped compares two dropped writes as stored: times at the
// database's microsecond precision.
func sameDropped(a, b store.DroppedRecord) bool {
	a.OccurredAt = a.OccurredAt.Truncate(time.Microsecond)
	b.OccurredAt = b.OccurredAt.Truncate(time.Microsecond)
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

// loadStored reads the stored rows of the batch's events in one query.
func (d *DB) loadStored(ctx context.Context, tx pgx.Tx, batch []store.EventBatch) (map[timeline.EventKey]map[string]stored, error) {
	var orgs, sources, tenants, ids []string
	seen := map[timeline.EventKey]bool{}
	for i := range batch {
		k := batch[i].Key
		if batch[i].SessionsOnly || seen[k] {
			continue
		}
		seen[k] = true
		orgs, sources, tenants, ids = append(orgs, k.Org), append(sources, k.Source), append(tenants, k.Tenant), append(ids, k.EventID)
	}
	state := map[timeline.EventKey]map[string]stored{}
	if len(orgs) == 0 {
		return state, nil
	}
	rows, err := tx.Query(ctx, `SELECT r.org_id, r.source, r.source_tenant, r.source_event_id, r.subject, r.occurred_at, r.facts_hash, r.normalizer_version
FROM sc_timeline_rows r
JOIN unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS k(org_id, source, tenant, event_id)
  ON r.org_id = k.org_id AND r.source = k.source AND r.source_tenant = k.tenant AND r.source_event_id = k.event_id`,
		orgs, sources, tenants, ids)
	if err != nil {
		return nil, d.wrap("read stored rows", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k timeline.EventKey
		var subj string
		var s stored
		if err := rows.Scan(&k.Org, &k.Source, &k.Tenant, &k.EventID, &subj, &s.occurred, &s.hash, &s.version); err != nil {
			return nil, d.wrap("read stored rows", err)
		}
		if state[k] == nil {
			state[k] = map[string]stored{}
		}
		state[k][subj] = s
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("read stored rows", err)
	}
	return state, nil
}

// loadDropped reads the stored dropped writes of the batch's events in one
// query.
func (d *DB) loadDropped(ctx context.Context, tx pgx.Tx, batch []store.EventBatch) (map[timeline.EventKey]store.DroppedRecord, error) {
	var orgs, sources, tenants, ids []string
	seen := map[timeline.EventKey]bool{}
	for i := range batch {
		k := batch[i].Key
		if batch[i].SessionsOnly || seen[k] {
			continue
		}
		seen[k] = true
		orgs, sources, tenants, ids = append(orgs, k.Org), append(sources, k.Source), append(tenants, k.Tenant), append(ids, k.EventID)
	}
	out := map[timeline.EventKey]store.DroppedRecord{}
	if len(orgs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT w.org_id, w.source, w.source_tenant, w.source_event_id, w.event_source, w.event_name,
  w.region, w.reason, w.occurred_at, w.normalizer_version
FROM sc_dropped_writes w
JOIN unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS k(org_id, source, tenant, event_id)
  ON w.org_id = k.org_id AND w.source = k.source AND w.source_tenant = k.tenant AND w.source_event_id = k.event_id`,
		orgs, sources, tenants, ids)
	if err != nil {
		return nil, d.wrap("read stored dropped writes", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r store.DroppedRecord
		if err := rows.Scan(&r.Key.Org, &r.Key.Source, &r.Key.Tenant, &r.Key.EventID, &r.EventSource, &r.EventName,
			&r.Region, &r.Reason, &r.OccurredAt, &r.Version); err != nil {
			return nil, d.wrap("read stored dropped writes", err)
		}
		r.OccurredAt = r.OccurredAt.UTC()
		out[r.Key] = r
	}
	if err := rows.Err(); err != nil {
		return nil, d.wrap("read stored dropped writes", err)
	}
	return out, nil
}

// DroppedWrites implements store.Store. Postgres adds them up; only the
// top calls leave the database.
func (d *DB) DroppedWrites(ctx context.Context, org string, top int) (store.DroppedSummary, error) {
	s := store.DroppedSummary{Reasons: map[string]int{}, Calls: []store.DroppedCall{}}
	var since, until *time.Time
	if err := d.pool.QueryRow(ctx, `SELECT count(*), min(occurred_at), max(occurred_at),
  count(DISTINCT (event_source, event_name)) FROM sc_dropped_writes WHERE org_id = $1`, org).Scan(&s.Total, &since, &until, &s.CallNames); err != nil {
		return s, d.wrap("dropped writes", err)
	}
	if s.Total == 0 {
		return s, nil
	}
	if since != nil {
		t := since.UTC()
		s.Since = &t
	}
	if until != nil {
		t := until.UTC()
		s.Until = &t
	}
	rows, err := d.pool.Query(ctx, `SELECT reason, count(*) FROM sc_dropped_writes WHERE org_id = $1 GROUP BY reason`, org)
	if err != nil {
		return s, d.wrap("dropped writes", err)
	}
	for rows.Next() {
		var r string
		var n int
		if err := rows.Scan(&r, &n); err != nil {
			rows.Close()
			return s, d.wrap("dropped writes", err)
		}
		s.Reasons[r] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return s, d.wrap("dropped writes", err)
	}
	limit := any(nil) // NULL: no limit
	if top >= 0 {
		limit = top
	}
	rows, err = d.pool.Query(ctx, `SELECT event_source, event_name, count(*) AS n FROM sc_dropped_writes WHERE org_id = $1
GROUP BY event_source, event_name ORDER BY n DESC, event_source COLLATE "C", event_name COLLATE "C" LIMIT $2`, org, limit)
	if err != nil {
		return s, d.wrap("dropped writes", err)
	}
	calls, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.DroppedCall, error) {
		var c store.DroppedCall
		err := r.Scan(&c.EventSource, &c.EventName, &c.Count)
		return c, err
	})
	if err != nil {
		return s, d.wrap("dropped writes", err)
	}
	s.Calls = append(s.Calls, calls...)
	return s, nil
}

// EntityRows implements store.Store. The (org_id, subject, occurred_at)
// index serves it; with no time bound it reads every monthly partition.
func (d *DB) EntityRows(ctx context.Context, org, subject string) ([]timeline.Row, error) {
	rows, err := d.pool.Query(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows WHERE org_id = $1 AND subject = $2`, org, subject)
	if err != nil {
		return nil, d.wrap("entity rows", err)
	}
	defer rows.Close()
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
	// Sorted in Go: timeline order compares strings bytewise, which a
	// database collation may not.
	slices.SortFunc(out, func(a, b timeline.Row) int { return timeline.Compare(&a, &b) })
	return out, nil
}

// eventOrder is store.CompareEventOrder in SQL: strings in the C collation,
// which compares bytes as Go does.
const eventOrder = `occurred_at, source_event_id COLLATE "C", source_tenant COLLATE "C", source COLLATE "C", subject COLLATE "C"`

// EventRows implements store.Store: pages of store.EventPageRows rows, each
// read after the last row of the one before (keyset paging, so no cursor
// stays open between pages and a page costs the same however deep it is).
func (d *DB) EventRows(ctx context.Context, org string, fn func(rows []timeline.Row) error) error {
	return store.PagedEventRows(ctx, func(ctx context.Context, after *timeline.Row) ([]timeline.Row, error) {
		var rows pgx.Rows
		var err error
		if after == nil {
			rows, err = d.pool.Query(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows WHERE org_id = $1
ORDER BY `+eventOrder+` LIMIT $2`, org, store.EventPageRows)
		} else {
			rows, err = d.pool.Query(ctx, `SELECT `+rowColumns+` FROM sc_timeline_rows WHERE org_id = $1
AND (`+eventOrder+`) > ($2, $3, $4, $5, $6)
ORDER BY `+eventOrder+` LIMIT $7`, org, after.OccurredAt, after.SourceEventID, after.SourceTenant, after.Source, after.Subject, store.EventPageRows)
		}
		if err != nil {
			return nil, d.wrap("event rows", err)
		}
		defer rows.Close()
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

func scanRow(rows pgx.Rows) (timeline.Row, error) {
	var r timeline.Row
	var outcome, mode string
	var changed, actor []byte
	if err := rows.Scan(&r.OrgID, &r.Source, &r.SourceTenant, &r.SourceEventID, &r.Subject, &r.OccurredAt, &r.EntityKey, &r.EntityType,
		&r.SourceRegion, &r.EventClass, &r.ObservedAt, &outcome, &r.ErrorCode, &r.Action, &r.SourceAction, &changed, &actor,
		&r.Related, &r.SubjectPath, &r.SubjectFrom, &r.CausationID, &r.RawRef, &r.NormalizerVersion, &mode, &r.Unredacted); err != nil {
		return r, err
	}
	r.OccurredAt, r.ObservedAt = r.OccurredAt.UTC(), r.ObservedAt.UTC()
	r.Outcome, r.IngestMode = timeline.Outcome(outcome), timeline.Mode(mode)
	if changed != nil {
		if err := json.Unmarshal(changed, &r.Changed); err != nil {
			return r, fmt.Errorf("changed: %w", err)
		}
	}
	if err := json.Unmarshal(actor, &r.Actor); err != nil {
		return r, fmt.Errorf("actor: %w", err)
	}
	return r, nil
}

// Subjects implements store.Store.
func (d *DB) Subjects(ctx context.Context, org string) ([]string, error) {
	rows, err := d.pool.Query(ctx, `SELECT DISTINCT subject FROM sc_timeline_rows WHERE org_id = $1`, org)
	if err != nil {
		return nil, d.wrap("subjects", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, d.wrap("subjects", err)
	}
	slices.Sort(out)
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
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return d.wrap("coverage", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `INSERT INTO sc_coverage (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status, reason)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
		org, iv.Source, iv.Tenant, iv.Region, iv.EventClass, iv.From, iv.To, string(iv.Status), iv.Reason)
	if err != nil {
		return d.wrap("coverage", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, err := d.BumpGenerationTx(ctx, tx, org); err != nil {
		return d.wrap("coverage", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return d.wrap("coverage", err)
	}
	return nil
}

// Coverage implements store.Store, in the order the intervals were added.
func (d *DB) Coverage(ctx context.Context, org string) ([]timeline.Interval, error) {
	rows, err := d.pool.Query(ctx, `SELECT source, source_tenant, region, event_class, from_ts, to_ts, status, reason
FROM sc_coverage WHERE org_id = $1 ORDER BY seq`, org)
	if err != nil {
		return nil, d.wrap("coverage", err)
	}
	out, err := pgx.CollectRows(rows, scanInterval)
	if err != nil {
		return nil, d.wrap("coverage", err)
	}
	return out, nil
}

func scanInterval(row pgx.CollectableRow) (timeline.Interval, error) {
	var iv timeline.Interval
	var status string
	err := row.Scan(&iv.Source, &iv.Tenant, &iv.Region, &iv.EventClass, &iv.From, &iv.To, &status, &iv.Reason)
	iv.From, iv.To, iv.Status = iv.From.UTC(), iv.To.UTC(), timeline.CoverageStatus(status)
	return iv, err
}

// TotalGeneration is the sum of every organisation's generation: it grows
// whenever any organisation's data does, so serve can tell from one cheap
// read whether a cached page is stale.
func (d *DB) TotalGeneration(ctx context.Context) (uint64, error) {
	var g int64
	if err := d.pool.QueryRow(ctx, `SELECT coalesce(sum(generation), 0)::bigint FROM sc_org_generation`).Scan(&g); err != nil {
		return 0, d.wrap("read generation", err)
	}
	return uint64(g), nil
}
