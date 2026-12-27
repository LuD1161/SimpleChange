package store

import (
	"context"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Retention (ADR-0005, "Retention"): history older than a window of whole
// months is dropped, a month at a time. The window starts on the first day
// of the month that lies Months before the current month, in UTC, so with
// 13 months on 2026-12-19 it starts on 2025-11-01 and at least 13 whole
// months are always kept.

// WindowStart is the start of a retention window of months whole months
// before now's month.
func WindowStart(now time.Time, months int) time.Time {
	now = now.UTC()
	return time.Date(now.Year(), now.Month()-time.Month(months), 1, 0, 0, 0, 0, time.UTC)
}

// SessionCutoff is where kept sessions start for a window starting at
// start: one month earlier. A session issued on the last day of a month
// can sign calls early in the next, so a session month is dropped only
// together with the row month after it.
func SessionCutoff(start time.Time) time.Time { return start.AddDate(0, -1, 0) }

// coverageJoin joins two backfilled intervals of one stream that overlap
// or meet within CloudTrail's one-second precision; the view already reads
// such a pair as one span (view.Coverage.Covered), so merging them changes
// no answer.
const coverageJoin = time.Second

// CoverageTrim counts what TrimCoverage changed.
type CoverageTrim struct {
	Before  int `json:"before"`  // intervals read
	After   int `json:"after"`   // intervals kept
	Merged  int `json:"merged"`  // intervals folded into another of their stream
	Cut     int `json:"cut"`     // backfilled intervals that crossed the window start and now start there
	Dropped int `json:"dropped"` // intervals that ended before the window start
}

// Changed reports whether TrimCoverage changed anything.
func (c CoverageTrim) Changed() bool { return c.Merged+c.Cut+c.Dropped > 0 }

func (c *CoverageTrim) add(o CoverageTrim) {
	c.Before += o.Before
	c.After += o.After
	c.Merged += o.Merged
	c.Cut += o.Cut
	c.Dropped += o.Dropped
}

// TrimCoverage merges and trims one org's coverage intervals to a window
// starting at start, so dropped history reads as "before the log", never
// as covered:
//
//   - an interval that ends before start is dropped;
//   - a backfilled interval that crosses start is cut there, its tail kept,
//     so kept months never lose coverage;
//   - backfilled intervals of one stream that overlap or meet (within a
//     second) are merged into one, which keeps the reason of the first;
//   - other statuses that cross start are kept as they are: they claim no
//     coverage of their own, and the trail-stop check reads their end
//     points (events_seen).
//
// The result keeps the input order: a merged interval takes the place of
// its first member. Both backends read coverage in the order it was added,
// so they trim it to the same list.
func TrimCoverage(ivs []timeline.Interval, start time.Time) ([]timeline.Interval, CoverageTrim) {
	st := CoverageTrim{Before: len(ivs)}
	type item struct {
		iv  timeline.Interval
		pos int
	}
	var kept []item
	streams := map[timeline.Stream][]item{}
	for i, iv := range ivs {
		if iv.To.Before(start) {
			st.Dropped++
			continue
		}
		if iv.Status != timeline.CoverageBackfilled {
			kept = append(kept, item{iv, i})
			continue
		}
		if iv.From.Before(start) {
			iv.From = start
			st.Cut++
		}
		streams[iv.Stream] = append(streams[iv.Stream], item{iv, i})
	}
	for _, list := range streams {
		slices.SortStableFunc(list, func(a, b item) int { return a.iv.From.Compare(b.iv.From) })
		cur := list[0]
		for _, next := range list[1:] {
			if !next.iv.From.After(cur.iv.To.Add(coverageJoin)) {
				st.Merged++
				if next.iv.To.After(cur.iv.To) {
					cur.iv.To = next.iv.To
				}
				if next.pos < cur.pos {
					cur.pos, cur.iv.Reason = next.pos, next.iv.Reason
				}
				continue
			}
			kept = append(kept, cur)
			cur = next
		}
		kept = append(kept, cur)
	}
	slices.SortFunc(kept, func(a, b item) int { return a.pos - b.pos })
	out := make([]timeline.Interval, len(kept))
	for i := range kept {
		out[i] = kept[i].iv
	}
	st.After = len(out)
	return out, st
}

// PruneResult is what a prune dropped, or would drop on a dry run.
type PruneResult struct {
	// Start is the window start: rows before it are dropped, and sessions
	// before SessionCutoff(Start).
	Start time.Time
	// RowMonths and SessionMonths are the months dropped ("2024-01"),
	// sorted, with the rows and sessions each held.
	RowMonths     []MonthCount
	SessionMonths []MonthCount
	Rows          uint64
	Sessions      uint64
	// DroppedWrites is how many stored dropped writes (Store.DroppedWrites)
	// occurred before Start.
	DroppedWrites uint64
	// RawRecords is how many redacted source records (Store.RawRecords)
	// belong to events that occurred before Start: they go with the rows.
	RawRecords uint64
	// Coverage sums the trim over every org.
	Coverage CoverageTrim
	Applied  bool
}

// MonthCount is one month and how many rows or sessions it held.
type MonthCount struct {
	Month string
	N     uint64
}

// MonthKey is the month of t in PruneResult's form.
func MonthKey(t time.Time) string { return t.UTC().Format("2006-01") }

func monthCounts(m map[string]uint64) ([]MonthCount, uint64) {
	var out []MonthCount
	var total uint64
	for k, n := range m {
		out = append(out, MonthCount{k, n})
		total += n
	}
	slices.SortFunc(out, func(a, b MonthCount) int {
		switch {
		case a.Month < b.Month:
			return -1
		case a.Month > b.Month:
			return 1
		}
		return 0
	})
	return out, total
}

// Prune applies retention to every org in the store, as the Postgres
// store does by dropping monthly partitions: rows and dropped writes that
// occurred before start, sessions issued before SessionCutoff(start), and coverage
// trimmed with TrimCoverage. With apply false it only reports. The
// in-memory store removes entries one by one; that is only memory, and
// the snapshot is rewritten whole on save anyway.
func (m *Memory) Prune(_ context.Context, start time.Time, apply bool) (PruneResult, error) {
	res := PruneResult{Start: start, Applied: apply}
	cut := SessionCutoff(start)
	if apply {
		m.mu.Lock()
		defer m.mu.Unlock()
	} else {
		m.mu.RLock()
		defer m.mu.RUnlock()
	}
	rowMonths := map[string]uint64{}
	var oldRows []timeline.Key
	for k, r := range m.rows {
		if r.OccurredAt.Before(start) {
			rowMonths[MonthKey(r.OccurredAt)]++
			oldRows = append(oldRows, k)
		}
	}
	res.RowMonths, res.Rows = monthCounts(rowMonths)
	sessMonths := map[string]uint64{}
	var oldSessions []*timeline.Session
	var oldSessionOrgs []string
	for org, t := range m.sessions {
		for _, s := range t.byEvent {
			if s.IssuedAt.Before(cut) {
				sessMonths[MonthKey(s.IssuedAt)]++
				oldSessions = append(oldSessions, s)
				oldSessionOrgs = append(oldSessionOrgs, org)
			}
		}
	}
	res.SessionMonths, res.Sessions = monthCounts(sessMonths)
	var oldDropped []timeline.EventKey
	for _, recs := range m.dropped {
		for k, r := range recs {
			if r.OccurredAt.Before(start) {
				oldDropped = append(oldDropped, k)
			}
		}
	}
	res.DroppedWrites = uint64(len(oldDropped))
	var oldRaw []timeline.EventKey
	for _, recs := range m.raw {
		for k, r := range recs {
			if r.OccurredAt.Before(start) {
				oldRaw = append(oldRaw, k)
			}
		}
	}
	res.RawRecords = uint64(len(oldRaw))
	trimmed := map[string][]timeline.Interval{}
	for org, ivs := range m.coverage {
		out, st := TrimCoverage(ivs, start)
		res.Coverage.add(st)
		if st.Changed() {
			trimmed[org] = out
		}
	}
	if !apply {
		return res, nil
	}
	// The session prune's growth gate counts from its last full pass; the
	// sessions deleted here would skew that count, so the next session
	// prune runs its full pass (ADR-0015).
	for _, t := range m.sessions {
		t.pruned = false
	}
	for _, k := range oldRows {
		m.drop(k)
		ek := k.EventKey
		if left := slices.DeleteFunc(m.byEvent[ek], func(x timeline.Key) bool { return x == k }); len(left) == 0 {
			delete(m.byEvent, ek)
		} else {
			m.byEvent[ek] = left
		}
	}
	for i, s := range oldSessions {
		t := m.sessions[oldSessionOrgs[i]]
		t.unindex(s)
		delete(t.byEvent, sessionKey{s.Tenant, s.EventID})
		if len(t.byEvent) == 0 {
			delete(m.sessions, oldSessionOrgs[i])
		}
	}
	for _, k := range oldDropped {
		m.setDroppedLocked(k, "", nil)
	}
	for _, k := range oldRaw {
		m.deleteRawLocked(k)
	}
	for org, ivs := range trimmed {
		if len(ivs) == 0 {
			delete(m.coverage, org)
		} else {
			m.coverage[org] = ivs
		}
	}
	return res, nil
}
