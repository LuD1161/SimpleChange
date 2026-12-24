package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestWindowStart(t *testing.T) {
	for _, c := range []struct {
		now    time.Time
		months int
		want   string
	}{
		{time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC), 13, "2025-11-01"},
		{time.Date(2026, 1, 31, 23, 59, 59, 0, time.UTC), 1, "2025-12-01"},
		{time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), 84, "2019-03-01"},
		// A local time is read in UTC: 2026-01-01 01:00 +02:00 is still December.
		{time.Date(2026, 1, 1, 1, 0, 0, 0, time.FixedZone("x", 2*3600)), 1, "2025-11-01"},
	} {
		if got := WindowStart(c.now, c.months).Format(time.DateOnly); got != c.want {
			t.Errorf("%v, %d months: %s, want %s", c.now, c.months, got, c.want)
		}
	}
	if got := SessionCutoff(time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)); got.Format(time.DateOnly) != "2025-02-01" {
		t.Errorf("session cutoff %v", got)
	}
}

func day(m time.Month, d int) time.Time { return time.Date(2026, m, d, 0, 0, 0, 0, time.UTC) }

func iv(region string, status timeline.CoverageStatus, from, to time.Time, reason string) timeline.Interval {
	return timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: region, EventClass: "management"},
		From: from, To: to, Status: status, Reason: reason}
}

func TestTrimCoverage(t *testing.T) {
	start := day(6, 1)
	in := []timeline.Interval{
		iv("a", timeline.CoverageBackfilled, day(5, 20), day(6, 10), "r1"),                     // crosses: cut to 06-01
		iv("b", timeline.CoverageBackfilled, day(3, 1), day(4, 1), ""),                         // before: dropped
		iv("a", timeline.CoverageBackfilled, day(6, 10).Add(time.Second), day(6, 20), "r2"),    // meets a within 1s: merged
		iv("a", timeline.CoverageBackfilled, day(6, 15), day(6, 18), ""),                       // inside: merged
		iv("a", timeline.CoverageBackfilled, day(6, 20).Add(2*time.Second), day(7, 1), ""),     // 2s gap: kept apart
		iv("a", timeline.CoverageEventsSeen, day(5, 1), day(6, 5), ""),                         // crosses, not backfilled: kept as is
		iv("a", timeline.CoverageFailed, day(5, 1), day(5, 2), "throttled"),                    // before: dropped
		iv("b", timeline.CoverageBackfilled, day(7, 1), day(7, 2), ""),                         // other stream: kept
		iv("b", timeline.CoverageBackfilled, day(5, 31).Add(23*time.Hour), start, "edge"),      // ends exactly at start: kept, cut
		iv("a", timeline.CoverageBackfilled, day(6, 18), day(6, 19), ""),                       // inside: merged
		iv("b", timeline.CoverageNotBackfilled, day(6, 2), day(6, 3), ""),                      // kept
		iv("a", timeline.CoverageBackfilled, day(5, 1), day(5, 31).Add(23*time.Hour), "early"), // before: dropped
	}
	out, st := TrimCoverage(in, start)
	want := []timeline.Interval{
		iv("a", timeline.CoverageBackfilled, start, day(6, 20), "r1"),
		iv("a", timeline.CoverageBackfilled, day(6, 20).Add(2*time.Second), day(7, 1), ""),
		iv("a", timeline.CoverageEventsSeen, day(5, 1), day(6, 5), ""),
		iv("b", timeline.CoverageBackfilled, day(7, 1), day(7, 2), ""),
		iv("b", timeline.CoverageBackfilled, start, start, "edge"),
		iv("b", timeline.CoverageNotBackfilled, day(6, 2), day(6, 3), ""),
	}
	if fmt.Sprint(out) != fmt.Sprint(want) {
		t.Errorf("got\n%v\nwant\n%v", out, want)
	}
	if st != (CoverageTrim{Before: 12, After: 6, Merged: 3, Cut: 2, Dropped: 3}) || !st.Changed() {
		t.Errorf("stats %+v", st)
	}
	again, st2 := TrimCoverage(out, start)
	if fmt.Sprint(again) != fmt.Sprint(out) || st2.Changed() {
		t.Errorf("a second trim changed %+v", st2)
	}
	if got, st := TrimCoverage(nil, start); len(got) != 0 || st.Changed() {
		t.Errorf("empty: %v %+v", got, st)
	}
}

// Merging keeps the reason and place of the interval added first, even
// when a later one starts earlier.
func TestTrimCoverageMergeOrder(t *testing.T) {
	in := []timeline.Interval{
		iv("x", timeline.CoverageNotBackfilled, day(7, 1), day(7, 2), ""),
		iv("a", timeline.CoverageBackfilled, day(6, 10), day(6, 20), "first"),
		iv("a", timeline.CoverageBackfilled, day(6, 5), day(6, 12), "second"),
	}
	out, st := TrimCoverage(in, day(6, 1))
	if len(out) != 2 || out[1].Reason != "first" || !out[1].From.Equal(day(6, 5)) || !out[1].To.Equal(day(6, 20)) || st.Merged != 1 {
		t.Errorf("%v %+v", out, st)
	}
}

func TestMemoryPrune(t *testing.T) {
	m := NewMemory()
	at := func(mon time.Month, d int) time.Time { return time.Date(2026, mon, d, 12, 0, 0, 0, time.UTC) }
	row := func(org, id, subject string, t time.Time) timeline.Row {
		return timeline.Row{OrgID: org, Source: timeline.SourceCloudTrail, SourceTenant: "111111111111", SourceEventID: id, Subject: subject,
			OccurredAt: t, Outcome: timeline.OutcomeSuccess, Action: "update"}
	}
	for _, r := range []timeline.Row{row("o", "e1", "s", at(3, 1)), row("o", "e2", "s", at(4, 30)), row("o", "e3", "s", at(5, 1)), row("p", "e4", "t", at(3, 2))} {
		if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	// Two rows of one event, of two subjects.
	two := []timeline.Row{row("o", "e5", "s", at(3, 5)), row("o", "e5", "u", at(3, 5))}
	if _, err := m.ReplaceEvent(ctx, two[0].EventKey(), "", two); err != nil {
		t.Fatal(err)
	}
	for _, s := range []timeline.Session{session("s1", "ASIAEXAMPLEA", 0), session("s2", "ASIAEXAMPLEA", 0), session("s3", "ASIAEXAMPLEB", 0)} {
		switch s.EventID {
		case "s1":
			s.IssuedAt = at(2, 28)
		case "s2":
			s.IssuedAt = at(4, 15) // kept: the lag month (row month April is dropped, its sessions are not)
		case "s3":
			s.IssuedAt = at(5, 2)
		}
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	// Dropped writes go by time like rows: one before the window, one after.
	if _, err := m.ReplaceEvents(ctx, []EventBatch{
		{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "d1"},
			Dropped: &Dropped{EventSource: "ec2.amazonaws.com", EventName: "RebootInstances", Reason: "failed", OccurredAt: at(4, 2)}},
		{Key: timeline.EventKey{Org: "p", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "d2"},
			Dropped: &Dropped{EventSource: "ec2.amazonaws.com", EventName: "RebootInstances", Reason: "failed", OccurredAt: at(5, 3)}},
	}); err != nil {
		t.Fatal(err)
	}
	_ = m.AddCoverage(ctx, "o", iv("a", timeline.CoverageBackfilled, at(2, 1), at(5, 10), ""))
	_ = m.AddCoverage(ctx, "p", iv("a", timeline.CoverageBackfilled, at(2, 1), at(3, 10), ""))
	start := day(5, 1)

	dry, err := m.Prune(ctx, start, false)
	if err != nil || dry.Applied || dry.Rows != 5 || dry.Sessions != 1 || dry.DroppedWrites != 1 || fmt.Sprint(dry.RowMonths) != "[{2026-03 4} {2026-04 1}]" ||
		fmt.Sprint(dry.SessionMonths) != "[{2026-02 1}]" || dry.Coverage != (CoverageTrim{Before: 2, After: 1, Cut: 1, Dropped: 1}) {
		t.Fatalf("dry run %+v %v", dry, err)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s"); len(rows) != 4 {
		t.Fatalf("dry run removed rows: %d left", len(rows))
	}
	res, err := m.Prune(ctx, start, true)
	if err != nil || !res.Applied || res.Rows != 5 || res.Sessions != 1 || res.DroppedWrites != 1 {
		t.Fatalf("prune %+v %v", res, err)
	}
	if d, _ := m.DroppedWrites(ctx, "o", -1); d.Total != 0 {
		t.Errorf("org o dropped writes left %+v", d)
	}
	if d, _ := m.DroppedWrites(ctx, "p", -1); d.Total != 1 {
		t.Errorf("org p dropped writes %+v", d)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s"); len(rows) != 1 || rows[0].SourceEventID != "e3" {
		t.Errorf("rows left %+v", rows)
	}
	if subs, _ := m.Subjects(ctx, "o"); fmt.Sprint(subs) != "[s]" {
		t.Errorf("subjects %v", subs)
	}
	if subs, _ := m.Subjects(ctx, "p"); len(subs) != 0 {
		t.Errorf("org p subjects %v", subs)
	}
	if len(m.byEvent) != 1 {
		t.Errorf("event index holds %d events", len(m.byEvent))
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEA", time.Time{}, at(12, 1)); ids(got) != "s2" {
		t.Errorf("sessions of A %q", ids(got))
	}
	if cov, _ := m.Coverage(ctx, "o"); len(cov) != 1 || !cov[0].From.Equal(start) {
		t.Errorf("coverage %v", cov)
	}
	if cov, _ := m.Coverage(ctx, "p"); len(cov) != 0 {
		t.Errorf("org p coverage %v", cov)
	}
	again, _ := m.Prune(ctx, start, true)
	if again.Rows+again.Sessions+again.DroppedWrites != 0 || again.Coverage.Changed() {
		t.Errorf("second prune %+v", again)
	}
	// Every session of an org gone: its table goes too.
	if _, err := m.Prune(ctx, day(12, 1), true); err != nil {
		t.Fatal(err)
	}
	if len(m.sessions) != 0 || len(m.rows) != 0 || len(m.dropped) != 0 {
		t.Errorf("left %d session tables, %d rows, %d dropped-write orgs", len(m.sessions), len(m.rows), len(m.dropped))
	}
}
