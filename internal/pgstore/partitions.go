package pgstore

import (
	"context"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// monthOf is the first day of t's month in UTC, as sc_ensure_month takes it.
func monthOf(t time.Time) string {
	return t.UTC().Format("2006-01") + "-01"
}

// monthsNeeded lists, sorted, the months the batch's rows and sessions fall
// in that this process has not ensured yet. Old backfill (a 2023 record)
// gets its partition the same way as today's.
func (d *DB) monthsNeeded(batch []store.EventBatch) []string {
	d.monthsMu.Lock()
	defer d.monthsMu.Unlock()
	need := map[string]bool{}
	add := func(t time.Time) {
		if m := monthOf(t); !d.months[m] {
			need[m] = true
		}
	}
	for i := range batch {
		b := &batch[i]
		if !b.SessionsOnly {
			for j := range b.Rows {
				add(b.Rows[j].OccurredAt)
			}
		}
		for j := range b.Sessions {
			add(b.Sessions[j].IssuedAt)
		}
	}
	out := make([]string, 0, len(need))
	for m := range need {
		out = append(out, m)
	}
	slices.Sort(out)
	return out
}

// monthsEnsured records months whose partitions a committed transaction
// created or found. Only after the commit: a rolled-back batch rolls its
// partitions back too.
func (d *DB) monthsEnsured(months []string) {
	if len(months) == 0 {
		return
	}
	d.monthsMu.Lock()
	defer d.monthsMu.Unlock()
	if d.months == nil {
		d.months = map[string]bool{}
	}
	for _, m := range months {
		d.months[m] = true
	}
	if d.tel != nil {
		d.tel.PartitionsEnsured.Add(uint64(len(months)))
	}
}

// DefaultPartitionRows counts the rows and sessions in the DEFAULT
// partitions and records the count in telemetry. Ingest creates each
// month's partition before writing to it, so it should be 0; anything else
// means a write bypassed sc_ensure_month, and retention cannot drop those
// rows by month.
func (d *DB) DefaultPartitionRows(ctx context.Context) (uint64, error) {
	var n int64
	if err := d.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sc_timeline_rows_default) + (SELECT count(*) FROM sc_sts_sessions_default)`).Scan(&n); err != nil {
		return 0, d.wrap("count default partitions", err)
	}
	if d.tel != nil {
		d.tel.DefaultPartitionRows.Store(uint64(n))
	}
	return uint64(n), nil
}
