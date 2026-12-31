package pgstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// ErrPruneNeedsMigrateRole means the connecting role may not drop the
// monthly partitions: they belong to the migrate role, and DROP TABLE is
// DDL, which the runtime role does not have.
var ErrPruneNeedsMigrateRole = errors.New("dropping partitions is DDL: run `simple-change db prune --yes` with the migrate role (docs/postgres.md)")

// partitionName is a monthly partition sc_ensure_month creates. Only these
// are ever dropped: never the DEFAULT partitions, never a table of another
// name.
var partitionName = regexp.MustCompile(`^(sc_timeline_rows|sc_sessions)_([0-9]{4})_([0-9]{2})$`)

// partition is one monthly partition and the month it holds.
type partition struct {
	name, parent string
	month        time.Time
}

// monthlyPartitions lists the monthly partitions of both partitioned
// tables, oldest first. The DEFAULT partitions are left out by their bound,
// not only by name.
func (d *DB) monthlyPartitions(ctx context.Context, q pgx.Tx) ([]partition, error) {
	query := `SELECT c.relname::text FROM pg_inherits i
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_class p ON p.oid = i.inhparent
WHERE p.relnamespace = 'public'::regnamespace AND p.relname IN ('sc_timeline_rows', 'sc_sessions')
  AND pg_get_expr(c.relpartbound, c.oid) <> 'DEFAULT'`
	var rows pgx.Rows
	var err error
	if q != nil {
		rows, err = q.Query(ctx, query)
	} else {
		rows, err = d.pool.Query(ctx, query)
	}
	if err != nil {
		return nil, d.wrap("list partitions", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, d.wrap("list partitions", err)
	}
	var out []partition
	for _, n := range names {
		m := partitionName.FindStringSubmatch(n)
		if m == nil {
			continue
		}
		month, err := time.Parse("2006_01", m[2]+"_"+m[3])
		if err != nil {
			continue
		}
		out = append(out, partition{name: n, parent: m[1], month: month})
	}
	slices.SortFunc(out, func(a, b partition) int {
		if c := a.month.Compare(b.month); c != 0 {
			return c
		}
		return strings.Compare(a.parent, b.parent)
	})
	return out, nil
}

// Prune applies retention (ADR-0005) to the whole database: it drops the
// monthly partitions of sc_timeline_rows that end at or before start and
// those of sc_sessions that end at or before store.SessionCutoff(start)
// (sessions lag one month), and merges and trims every org's coverage with
// store.TrimCoverage. Partitions hold every org's rows of their month, so
// the window applies to every org in the database. Rows are never deleted
// one by one, and the DEFAULT partitions are never dropped.
//
// With apply false it only reads: it counts what each partition holds
// through its parent table (the runtime role may read those) and returns
// what it would do. With apply true it does everything in one transaction:
// it takes every org's writer lock first, in the same order ingest does,
// so a running ingest is waited for and never deadlocked, then drops,
// rewrites the changed coverage, bumps the changed orgs' generations so
// serve rebuilds, and commits. Dropping needs the migrate role: the
// runtime role gets ErrPruneNeedsMigrateRole and nothing changes.
// lockWait bounds the wait for table locks (0: one minute).
func (d *DB) Prune(ctx context.Context, start time.Time, apply bool, lockWait time.Duration) (store.PruneResult, error) {
	res := store.PruneResult{Start: start}
	start = start.UTC()
	cut := store.SessionCutoff(start)
	parts, err := d.monthlyPartitions(ctx, nil)
	if err != nil {
		return res, err
	}
	var drop []partition
	for _, p := range parts {
		end := p.month.AddDate(0, 1, 0)
		limit := start
		if p.parent == "sc_sessions" {
			limit = cut
		}
		if !end.After(limit) {
			drop = append(drop, p)
		}
	}
	for _, p := range drop {
		col := "occurred_at"
		if p.parent == "sc_sessions" {
			col = "issued_at"
		}
		var n int64
		// Through the parent, bounded to the partition's month: the
		// planner reads only that partition, and the runtime role has
		// SELECT on the parent, not on the monthly partitions.
		if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{p.parent}.Sanitize()+` WHERE `+col+` >= $1 AND `+col+` < $2`,
			p.month, p.month.AddDate(0, 1, 0)).Scan(&n); err != nil {
			return res, d.wrap("count "+p.name, err)
		}
		mc := store.MonthCount{Month: store.MonthKey(p.month), N: uint64(n)}
		if p.parent == "sc_sessions" {
			res.SessionMonths = append(res.SessionMonths, mc)
			res.Sessions += uint64(n)
		} else {
			res.RowMonths = append(res.RowMonths, mc)
			res.Rows += uint64(n)
		}
	}
	var nd int64
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM sc_dropped_writes WHERE occurred_at < $1`, start).Scan(&nd); err != nil {
		return res, d.wrap("count dropped writes", err)
	}
	res.DroppedWrites = uint64(nd)
	var nr int64
	if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM sc_raw_records WHERE occurred_at < $1`, start).Scan(&nr); err != nil {
		return res, d.wrap("count raw records", err)
	}
	res.RawRecords = uint64(nr)
	orgs, err := d.orgsWithData(ctx)
	if err != nil {
		return res, err
	}
	trimmed := map[string][]timeline.Interval{}
	for _, org := range orgs {
		ivs, err := d.Coverage(ctx, org)
		if err != nil {
			return res, err
		}
		out, st := store.TrimCoverage(ivs, start)
		res.Coverage.Before += st.Before
		res.Coverage.After += st.After
		res.Coverage.Merged += st.Merged
		res.Coverage.Cut += st.Cut
		res.Coverage.Dropped += st.Dropped
		if st.Changed() {
			trimmed[org] = out
		}
	}
	if !apply || (len(drop) == 0 && len(trimmed) == 0 && nd == 0 && nr == 0) {
		res.Applied = apply
		return res, nil
	}
	if err := d.pruneTx(ctx, orgs, drop, trimmed, start, lockWait); err != nil {
		return res, err
	}
	res.Applied = true
	// The session prune's growth gate compares the org's session count
	// with what its last full pass kept; dropped months lower the count
	// and would hold the gate shut far longer, so the next session prune
	// runs its full pass (ADR-0015). Its own statement: losing it only
	// costs an extra full pass.
	if _, err := d.pool.Exec(ctx, `DELETE FROM sc_session_prune`); err != nil {
		return res, d.wrap("prune: reset session prune state", err)
	}
	return res, nil
}

// orgsWithData lists, sorted, every org that has written (its generation
// row) or has coverage.
func (d *DB) orgsWithData(ctx context.Context) ([]string, error) {
	rows, err := d.pool.Query(ctx, `SELECT org_id FROM sc_org_generation UNION SELECT org_id FROM sc_coverage
UNION SELECT org_id FROM sc_dropped_writes UNION SELECT org_id FROM sc_raw_records`)
	if err != nil {
		return nil, d.wrap("list orgs", err)
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, d.wrap("list orgs", err)
	}
	slices.Sort(orgs)
	return orgs, nil
}

func (d *DB) pruneTx(ctx context.Context, orgs []string, drop []partition, trimmed map[string][]timeline.Interval, start time.Time, lockWait time.Duration) error {
	if lockWait <= 0 {
		lockWait = time.Minute
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return d.wrap("prune", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockWait.Milliseconds())); err != nil {
		return d.wrap("prune", err)
	}
	// Organisations with stored attribution answers may have records and
	// answers to prune even if the plan above did not name them; they take
	// their locks with the rest, in the same order.
	answerRows, err := tx.Query(ctx, `SELECT org_id FROM sc_attr_meta ORDER BY org_id`)
	if err != nil {
		return d.wrap("prune: answers orgs", err)
	}
	answerOrgs, err := pgx.CollectRows(answerRows, pgx.RowTo[string])
	if err != nil {
		return d.wrap("prune: answers orgs", err)
	}
	lockSet := map[string]bool{}
	for _, o := range orgs {
		lockSet[o] = true
	}
	for _, o := range answerOrgs {
		lockSet[o] = true
	}
	lockOrgs := slices.Sorted(maps.Keys(lockSet))
	// The writer locks first, sorted, as a write batch takes them: a batch
	// holds its org's lock before it touches a table, so taking the same
	// locks before DROP TABLE means prune waits for it, never deadlocks.
	for _, o := range lockOrgs {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "sc_org:"+o); err != nil {
			return d.wrap("prune: lock org", err)
		}
	}
	// Stored answers (ADR-0022 section 4), before the rows go: the IAM
	// users' rows deleted here can move an owner tag, so their links are
	// written as deletion records; answers of events before the window
	// and deletion records below the mark go. All in this transaction,
	// under the org locks, with one ingest sequence number for the whole
	// prune.
	//
	// Rows go only with whole monthly partitions dropped above, so the
	// cutoff is the first day of the month containing start, not start
	// itself: with a mid-month start the current month's partition stays
	// (rows before start included), and deleting their answers would
	// leave stored events without answers.
	cutoff := time.Date(start.Year(), start.Month(), 1, 0, 0, 0, 0, time.UTC)
	startNs, err := answerTS(cutoff)
	if err != nil {
		return d.wrap("prune: answers window", err)
	}
	var seq, prunedAnswers int64
	for _, org := range answerOrgs {
		users, n, err := retentionAnswersTx(ctx, tx, org, cutoff, startNs)
		if err != nil {
			return d.wrap("prune: answers", err)
		}
		prunedAnswers += n
		if len(users) > 0 {
			if seq == 0 {
				if err := tx.QueryRow(ctx, `SELECT nextval('sc_ingest_seq')`).Scan(&seq); err != nil {
					return d.wrap("prune: answers sequence", err)
				}
			}
			if err := putReopensTx(ctx, tx, org, seq, users); err != nil {
				return d.wrap("prune: answers records", err)
			}
		}
	}
	// Ingest may have created a partition since the plan was read: the
	// drop list is checked again under the locks, and only partitions
	// still present are dropped.
	present, err := d.monthlyPartitions(ctx, tx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, p := range present {
		have[p.name] = true
	}
	for _, p := range drop {
		if !have[p.name] {
			continue
		}
		if _, err := tx.Exec(ctx, "DROP TABLE "+pgx.Identifier{"public", p.name}.Sanitize()); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == insufficientPrivilege {
				return d.wrap("drop "+p.name, fmt.Errorf("%s: %w", pe.Message, ErrPruneNeedsMigrateRole))
			}
			return d.wrap("drop "+p.name, err)
		}
	}
	// Dropped writes are not partitioned: they are few, one per dropped
	// event, and go by time like the rows.
	if _, err := tx.Exec(ctx, `DELETE FROM sc_dropped_writes WHERE occurred_at < $1`, start); err != nil {
		return d.wrap("prune: dropped writes", err)
	}
	// Raw records go with their rows: an event's rows all occurred at its
	// time, so the records before start are those of the dropped months.
	if _, err := tx.Exec(ctx, `DELETE FROM sc_raw_records WHERE occurred_at < $1`, start); err != nil {
		return d.wrap("prune: raw records", err)
	}
	for _, org := range slices.Sorted(maps.Keys(trimmed)) {
		// Re-read under the lock: an ingest that finished between the plan
		// and the lock may have added an interval.
		ivs, err := coverageTx(ctx, tx, org)
		if err != nil {
			return d.wrap("prune: coverage", err)
		}
		out, _ := store.TrimCoverage(ivs, start)
		if _, err := tx.Exec(ctx, `DELETE FROM sc_coverage WHERE org_id = $1`, org); err != nil {
			return d.wrap("prune: coverage", err)
		}
		for _, iv := range out {
			if _, err := tx.Exec(ctx, `INSERT INTO sc_coverage (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status, reason)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, org, iv.Source, iv.Tenant, iv.Region, iv.EventClass, iv.From, iv.To, string(iv.Status), iv.Reason); err != nil {
				return d.wrap("prune: coverage", err)
			}
		}
	}
	// Every org's data may have changed (partitions hold all orgs), so
	// every org's generation moves and serve rebuilds its pages.
	for _, o := range orgs {
		if _, err := d.BumpGenerationTx(ctx, tx, o); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return d.wrap("prune: commit", err)
	}
	if d.tel != nil && prunedAnswers > 0 {
		d.tel.AnswersPruned.Add(uint64(prunedAnswers))
	}
	// A dropped month must be ensured again before a later write to it.
	d.monthsMu.Lock()
	for _, p := range drop {
		delete(d.months, monthOf(p.month))
	}
	d.monthsMu.Unlock()
	return nil
}

func coverageTx(ctx context.Context, tx pgx.Tx, org string) ([]timeline.Interval, error) {
	rows, err := tx.Query(ctx, `SELECT source, source_tenant, region, event_class, from_ts, to_ts, status, reason
FROM sc_coverage WHERE org_id = $1 ORDER BY seq`, org)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanInterval)
}
