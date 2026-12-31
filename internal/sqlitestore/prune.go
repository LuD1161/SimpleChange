package sqlitestore

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Prune applies retention (ADR-0005) to the whole database with the rules
// the other stores use: rows, dropped writes and raw records that occurred
// before start go, sessions issued before store.SessionCutoff(start) go
// (sessions lag one month), and every org's coverage is merged and trimmed
// with store.TrimCoverage. There are no partitions to drop: rows go by
// their time index, one organisation at a time, and afterwards
// PRAGMA incremental_vacuum hands the freed pages back to the file system,
// so the file shrinks (the database is created with auto_vacuum=INCREMENTAL).
//
// With apply false it only counts, by month, and returns what it would do
// (after merging staged sessions, which changes no answer).
// With apply true it deletes in one write transaction, which also bumps
// every organisation's generation so serve rebuilds; the vacuum runs after
// the commit. lockWait is not used: the write lock is waited for with the
// store's busy timeout.
func (d *DB) Prune(ctx context.Context, start time.Time, apply bool, _ time.Duration) (store.PruneResult, error) {
	res := store.PruneResult{Start: start}
	// Sessions an ingest left staged are merged first, so they are counted
	// and pruned with the rest instead of coming back at the next merge.
	if err := d.MergeSessions(ctx); err != nil {
		return res, err
	}
	start = start.UTC()
	startN, cutN := bound(start), bound(store.SessionCutoff(start))
	plan := func(q rowQuerier) error {
		var err error
		if res.RowMonths, res.Rows, err = monthCounts(ctx, q, `SELECT occurred_at AS t FROM sc_timeline_rows WHERE occurred_at < ?`, startN); err != nil {
			return err
		}
		if res.SessionMonths, res.Sessions, err = monthCounts(ctx, q, `SELECT issued_at AS t FROM sc_sessions WHERE issued_at < ?`, cutN); err != nil {
			return err
		}
		if res.DroppedWrites, err = count(ctx, q, `SELECT count(*) FROM sc_dropped_writes WHERE occurred_at < ?`, startN); err != nil {
			return err
		}
		res.RawRecords, err = count(ctx, q, `SELECT count(*) FROM sc_raw_records WHERE occurred_at < ?`, startN)
		return err
	}
	if !apply {
		if err := plan(d.db); err != nil {
			return res, d.wrap("prune", err)
		}
		orgs, err := orgsWithData(ctx, d.db)
		if err != nil {
			return res, d.wrap("prune", err)
		}
		for _, org := range orgs {
			ivs, err := coverageOf(ctx, d.db, org)
			if err != nil {
				return res, d.wrap("prune: coverage", err)
			}
			_, st := store.TrimCoverage(ivs, start)
			addTrim(&res.Coverage, st)
		}
		return res, nil
	}
	err := d.write(ctx, "prune", func(tx *sql.Tx) error {
		// Planned again inside the transaction: the counts are what the
		// deletes remove, whatever ingest wrote meanwhile.
		r := store.PruneResult{Start: res.Start}
		res = r
		if err := plan(tx); err != nil {
			return err
		}
		orgs, err := orgsWithData(ctx, tx)
		if err != nil {
			return err
		}
		st := newStmts(ctx, tx)
		defer st.close()
		trimmed := map[string][]timeline.Interval{}
		for _, org := range orgs {
			ivs, err := coverageOf(ctx, tx, org)
			if err != nil {
				return err
			}
			out, t := store.TrimCoverage(ivs, start)
			addTrim(&res.Coverage, t)
			if t.Changed() {
				trimmed[org] = out
			}
		}
		if res.Rows+res.Sessions+res.DroppedWrites+res.RawRecords == 0 && len(trimmed) == 0 {
			return nil
		}
		var answers int64
		for _, org := range orgs {
			// Stored answers first: they are found by the rows' age, and
			// the IAM users whose rows go are read from the rows.
			n, err := retentionAnswers(st, org, startN)
			if err != nil {
				return err
			}
			answers += n
			for _, q := range []struct {
				sql string
				at  int64
			}{
				{`DELETE FROM sc_timeline_rows WHERE org_id = ? AND occurred_at < ?`, startN},
				{`DELETE FROM sc_sessions WHERE org = (SELECT id FROM sc_session_strings WHERE value = ?) AND issued_at < ?`, cutN},
				{`DELETE FROM sc_dropped_writes WHERE org_id = ? AND occurred_at < ?`, startN},
				{`DELETE FROM sc_raw_records WHERE org_id = ? AND occurred_at < ?`, startN},
			} {
				if _, err := st.exec(q.sql, org, q.at); err != nil {
					return err
				}
			}
		}
		for _, org := range slices.Sorted(maps.Keys(trimmed)) {
			if _, err := st.exec(`DELETE FROM sc_coverage WHERE org_id = ?`, org); err != nil {
				return err
			}
			for _, iv := range trimmed[org] {
				from, err := ts(iv.From)
				if err != nil {
					return err
				}
				to, err := ts(iv.To)
				if err != nil {
					return err
				}
				if _, err := st.exec(`INSERT INTO sc_coverage (org_id, source, source_tenant, region, event_class, from_ts, to_ts, status, reason)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, org, iv.Source, iv.Tenant, iv.Region, iv.EventClass, from, to, string(iv.Status), iv.Reason); err != nil {
					return err
				}
			}
		}
		// As in Postgres, where a dropped partition holds every org's rows,
		// every org's generation moves and serve rebuilds its pages.
		for _, o := range orgs {
			if _, err := d.bumpTx(st, o); err != nil {
				return err
			}
		}
		if d.tel != nil {
			d.tel.AnswersPruned.Add(uint64(answers))
		}
		return st.finishSeq()
	})
	if err != nil {
		return res, err
	}
	res.Applied = true
	if err := d.resetSessionPruneGate(ctx); err != nil {
		return res, err
	}
	if err := d.vacuum(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// vacuumIfWorthIt runs vacuum when at least a quarter of the file is free,
// as after a backfill whose sessions were nearly all pruned. Below that the
// next ingest reuses the pages, which is cheaper than moving them.
func (d *DB) vacuumIfWorthIt(ctx context.Context) error {
	var free, pages int64
	if err := d.db.QueryRowContext(ctx, `SELECT (SELECT freelist_count FROM pragma_freelist_count), (SELECT page_count FROM pragma_page_count)`).Scan(&free, &pages); err != nil {
		return d.wrap("prune: free pages", err)
	}
	if free*4 < pages {
		return nil
	}
	return d.vacuum(ctx)
}

// vacuum returns the free pages to the file system, outside any
// transaction (incremental_vacuum cannot run inside one).
func (d *DB) vacuum(ctx context.Context) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	var before int64
	if err := d.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return d.wrap("prune: vacuum", err)
	}
	if before == 0 {
		return nil
	}
	// incremental_vacuum returns one row per page freed; draining them is
	// what runs it to the end.
	rows, err := d.db.QueryContext(ctx, `PRAGMA incremental_vacuum`)
	if err != nil {
		return d.wrap("prune: vacuum", err)
	}
	for rows.Next() {
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return d.wrap("prune: vacuum", err)
	}
	var after int64
	if err := d.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return d.wrap("prune: vacuum", err)
	}
	if d.tel != nil && before > after {
		d.tel.VacuumedPages.Add(uint64(before - after))
	}
	// Move the WAL's pages into the main file and cut the WAL back, so the
	// space freed shows in the file size now, not at the next checkpoint.
	if _, err := d.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return d.wrap("prune: checkpoint", err)
	}
	return nil
}

func addTrim(c *store.CoverageTrim, o store.CoverageTrim) {
	c.Before += o.Before
	c.After += o.After
	c.Merged += o.Merged
	c.Cut += o.Cut
	c.Dropped += o.Dropped
}

type rowQuerier interface {
	querier
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func count(ctx context.Context, q rowQuerier, query string, args ...any) (uint64, error) {
	var n int64
	err := q.QueryRowContext(ctx, query, args...).Scan(&n)
	return uint64(n), err
}

// monthCounts runs query, which returns a time column t (Unix
// nanoseconds), and counts its rows by UTC month. The seconds are floored,
// not truncated toward zero, so a time before 1970 falls in its own month.
func monthCounts(ctx context.Context, q querier, query string, args ...any) ([]store.MonthCount, uint64, error) {
	rows, err := q.QueryContext(ctx, `SELECT strftime('%Y-%m', (t - ((t % 1000000000) + 1000000000) % 1000000000) / 1000000000, 'unixepoch') AS m,
  count(*) FROM (`+query+`) GROUP BY m ORDER BY m`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.MonthCount
	var total uint64
	for rows.Next() {
		var c store.MonthCount
		if err := rows.Scan(&c.Month, &c.N); err != nil {
			return nil, 0, err
		}
		out = append(out, c)
		total += c.N
	}
	return out, total, rows.Err()
}

// orgsWithData lists, sorted, every org that has written (its generation
// row) or has coverage, dropped writes or raw records, as in Postgres.
func orgsWithData(ctx context.Context, q querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT org_id FROM sc_org_generation UNION SELECT org_id FROM sc_coverage
UNION SELECT org_id FROM sc_dropped_writes UNION SELECT org_id FROM sc_raw_records ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
