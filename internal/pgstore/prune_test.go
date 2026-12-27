package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func at(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }

func pruneIv(region string, status timeline.CoverageStatus, from, to time.Time) timeline.Interval {
	return timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: region, EventClass: "management"},
		From: from, To: to, Status: status}
}

// pruneFixture writes the same rows, sessions and coverage to every store
// given: rows in 2024-10 .. 2025-01 (two orgs), sessions in 2024-09 ..
// 2024-11, and coverage that crosses, precedes and overlaps the window.
func pruneFixture(t *testing.T, stores ...store.Store) {
	t.Helper()
	ctx := context.Background()
	var batch []store.EventBatch
	for i, ts := range []time.Time{at(2024, 10, 3), at(2024, 10, 30), at(2024, 11, 15), at(2024, 12, 1), at(2025, 1, 20)} {
		r := rowAt(fmt.Sprintf("e%d", i), "arn:aws:s3:::example-bucket", ts)
		batch = append(batch, store.EventBatch{Key: r.EventKey(), Rows: []timeline.Row{r}, Raw: rawAt(ts)})
	}
	p := rowAt("p1", "arn:aws:s3:::example-other", at(2024, 10, 4))
	p.OrgID = "p"
	batch = append(batch, store.EventBatch{Key: p.EventKey(), Rows: []timeline.Row{p}, Raw: rawAt(p.OccurredAt)})
	for i, ts := range []time.Time{at(2024, 9, 30), at(2024, 10, 31), at(2024, 11, 1), at(2024, 12, 2)} {
		s := storetest.Session(fmt.Sprintf("s%d", i), fmt.Sprintf("ASIAEXAMPLE%d", i), 0)
		s.IssuedAt = ts
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	// Dropped writes: two before the window start, one after, one of org p.
	for i, w := range []struct {
		org string
		ts  time.Time
	}{{"o", at(2024, 10, 5)}, {"o", at(2024, 11, 30)}, {"o", at(2024, 12, 3)}, {"p", at(2024, 9, 1)}} {
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: w.org, Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: fmt.Sprintf("d%d", i)},
			Dropped: &store.Dropped{EventSource: "ec2.amazonaws.com", EventName: "RebootInstances", Reason: "failed", OccurredAt: w.ts}})
	}
	cov := []timeline.Interval{
		pruneIv("a", timeline.CoverageBackfilled, at(2024, 10, 1), at(2024, 12, 10)),
		pruneIv("a", timeline.CoverageBackfilled, at(2024, 12, 10), at(2025, 1, 31)),
		pruneIv("b", timeline.CoverageFailed, at(2024, 10, 1), at(2024, 10, 2)),
		pruneIv("b", timeline.CoverageEventsSeen, at(2024, 11, 1), at(2024, 12, 5)),
	}
	for _, st := range stores {
		if _, err := st.ReplaceEvents(ctx, batch); err != nil {
			t.Fatal(err)
		}
		for _, iv := range cov {
			if err := st.AddCoverage(ctx, "o", iv); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.AddCoverage(ctx, "p", pruneIv("a", timeline.CoverageBackfilled, at(2024, 10, 1), at(2024, 11, 1))); err != nil {
			t.Fatal(err)
		}
	}
}

// rawAt is a raw record of an event at ts: raw records go with their rows.
func rawAt(ts time.Time) *store.RawRecord {
	return &store.RawRecord{OccurredAt: ts, RawRef: "in.jsonl#L1", Record: json.RawMessage(`{"eventVersion":"1.10"}`), Bytes: 22}
}

func tableExists(t *testing.T, d *DB, name string) bool {
	t.Helper()
	var ok bool
	if err := d.pool.QueryRow(context.Background(), `SELECT to_regclass($1) IS NOT NULL`, "public."+name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// A dry run reads only (the runtime role may run it) and reports what
// --yes would drop; the runtime role's --yes is refused with the hint and
// changes nothing; the migrate role's drops the right partitions (sessions
// one month later), never the DEFAULT ones, trims coverage exactly as the
// in-memory store does, and a second run finds nothing.
func TestPrune(t *testing.T) {
	d, db := migrated(t)
	ctx := context.Background()
	mem := store.NewMemory()
	pruneFixture(t, d, mem)
	start := time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC)
	genBefore, _ := d.Generation(ctx, "o")

	dry, err := d.Prune(ctx, start, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dry.Applied || dry.Rows != 4 || fmt.Sprint(dry.RowMonths) != "[{2024-09 0} {2024-10 3} {2024-11 1}]" ||
		dry.Sessions != 2 || fmt.Sprint(dry.SessionMonths) != "[{2024-09 1} {2024-10 1}]" || dry.DroppedWrites != 3 || dry.RawRecords != 4 {
		t.Fatalf("dry run %+v", dry)
	}
	memDry, _ := mem.Prune(ctx, start, false)
	// sc_ensure_month creates a month of both tables, so Postgres also
	// lists the empty row partition of 2024-09; the counts match memory.
	if fmt.Sprint(dry.Rows, dry.Sessions, dry.SessionMonths, dry.Coverage, dry.DroppedWrites, dry.RawRecords) !=
		fmt.Sprint(memDry.Rows, memDry.Sessions, memDry.SessionMonths, memDry.Coverage, memDry.DroppedWrites, memDry.RawRecords) {
		t.Errorf("dry run differs from memory:\n%+v\n%+v", dry, memDry)
	}
	if !tableExists(t, d, "sc_timeline_rows_2024_10") || countRows(t, d, "o") != 5 {
		t.Fatal("the dry run changed something")
	}
	if g, _ := d.Generation(ctx, "o"); g != genBefore {
		t.Errorf("dry run bumped the generation")
	}

	_, err = d.Prune(ctx, start, true, 0)
	if !errors.Is(err, ErrPruneNeedsMigrateRole) || !strings.Contains(err.Error(), "migrate role") {
		t.Fatalf("runtime role: %v", err)
	}
	if strings.Contains(err.Error(), testCluster.runtimePW) {
		t.Error("the error shows the password")
	}
	if !tableExists(t, d, "sc_timeline_rows_2024_10") || countRows(t, d, "o") != 5 {
		t.Fatal("a refused prune changed something")
	}
	if cov, _ := d.Coverage(ctx, "o"); len(cov) != 4 {
		t.Errorf("a refused prune changed coverage: %v", cov)
	}

	admin := open(t, db.migrateURL, &Telemetry{})
	res, err := admin.Prune(ctx, start, true, 0)
	if err != nil || !res.Applied || res.Rows != 4 || res.Sessions != 2 || res.DroppedWrites != 3 || res.RawRecords != 4 {
		t.Fatalf("prune %+v %v", res, err)
	}
	memRes, _ := mem.Prune(ctx, start, true)
	if memRes.RawRecords != 4 {
		t.Errorf("memory pruned %d raw records, want 4", memRes.RawRecords)
	}
	// The raw records of the dropped months went with their rows, in both
	// stores; the kept months' records stay.
	for id, want := range map[[2]string]int{{"o", "e0"}: 0, {"o", "e2"}: 0, {"o", "e3"}: 1, {"o", "e4"}: 1, {"p", "p1"}: 0} {
		a, _ := d.RawRecords(ctx, id[0], id[1])
		b, _ := mem.RawRecords(ctx, id[0], id[1])
		if len(a) != want || len(b) != want {
			t.Errorf("%v: %d raw records, memory %d, want %d", id, len(a), len(b), want)
		}
	}
	for _, want := range []struct {
		name   string
		exists bool
	}{
		{"sc_timeline_rows_2024_09", false}, {"sc_timeline_rows_2024_10", false}, {"sc_timeline_rows_2024_11", false}, {"sc_timeline_rows_2024_12", true}, {"sc_timeline_rows_2025_01", true},
		{"sc_sessions_2024_09", false}, {"sc_sessions_2024_10", false}, {"sc_sessions_2024_11", true}, {"sc_sessions_2024_12", true},
		{"sc_timeline_rows_default", true}, {"sc_sessions_default", true},
	} {
		if got := tableExists(t, d, want.name); got != want.exists {
			t.Errorf("%s exists %v, want %v", want.name, got, want.exists)
		}
	}
	// Same state as the in-memory store after the same prune.
	for _, org := range []string{"o", "p"} {
		subs, _ := d.Subjects(ctx, org)
		msubs, _ := mem.Subjects(ctx, org)
		if fmt.Sprint(subs) != fmt.Sprint(msubs) {
			t.Errorf("%s subjects %v, memory %v", org, subs, msubs)
		}
		for _, s := range subs {
			a, _ := d.EntityRows(ctx, org, s)
			b, _ := mem.EntityRows(ctx, org, s)
			if len(a) != len(b) {
				t.Errorf("%s %s: %d rows, memory %d", org, s, len(a), len(b))
			}
		}
		dw, _ := d.DroppedWrites(ctx, org, -1)
		mdw, _ := mem.DroppedWrites(ctx, org, -1)
		if dw.Total != mdw.Total || dw.Total != map[string]int{"o": 1, "p": 0}[org] {
			t.Errorf("%s dropped writes %d, memory %d", org, dw.Total, mdw.Total)
		}
		c, _ := d.Coverage(ctx, org)
		mc, _ := mem.Coverage(ctx, org)
		if fmt.Sprint(c) != fmt.Sprint(mc) {
			t.Errorf("%s coverage\n%v\nmemory\n%v", org, c, mc)
		}
	}
	for i := range 4 {
		key := fmt.Sprintf("ASIAEXAMPLE%d", i)
		a, _ := d.SessionsByKey(ctx, "o", key, time.Time{}, at(2030, 1, 1))
		b, _ := mem.SessionsByKey(ctx, "o", key, time.Time{}, at(2030, 1, 1))
		if len(a) != len(b) || len(a) != map[bool]int{true: 0, false: 1}[i < 2] {
			t.Errorf("%s: %d sessions, memory %d", key, len(a), len(b))
		}
	}
	if res.Coverage != memRes.Coverage {
		t.Errorf("coverage stats %+v, memory %+v", res.Coverage, memRes.Coverage)
	}
	cov, _ := d.Coverage(ctx, "o")
	if len(cov) != 2 || !cov[0].From.Equal(start) || !cov[0].To.Equal(at(2025, 1, 31)) || cov[1].Status != timeline.CoverageEventsSeen {
		t.Errorf("coverage %v", cov)
	}
	if g, _ := d.Generation(ctx, "o"); g <= genBefore {
		t.Error("prune did not bump the generation")
	}

	again, err := admin.Prune(ctx, start, true, 0)
	if err != nil || again.Rows+again.Sessions+again.DroppedWrites != 0 || len(again.RowMonths) != 0 || again.Coverage.Changed() {
		t.Errorf("second prune %+v %v", again, err)
	}
	// A later write to a dropped month creates its partition again.
	r := rowAt("late", "arn:aws:s3:::example-bucket", at(2024, 10, 9))
	if _, err := open(t, db.runtimeURL, nil).ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	if !tableExists(t, d, "sc_timeline_rows_2024_10") {
		t.Error("the dropped month was not created again")
	}
	if n, _ := d.DefaultPartitionRows(ctx); n != 0 {
		t.Errorf("%d rows in the DEFAULT partitions", n)
	}
}

func countRows(t *testing.T, d *DB, org string) int {
	t.Helper()
	var n int
	if err := d.pool.QueryRow(context.Background(), `SELECT count(*) FROM sc_timeline_rows WHERE org_id = $1`, org).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Only names sc_ensure_month gives are monthly partitions.
func TestPartitionName(t *testing.T) {
	for name, want := range map[string]bool{
		"sc_timeline_rows_2024_10": true, "sc_sessions_1999_01": true, "sc_sts_sessions_1999_01": false, "sc_session_strings": false,
		"sc_timeline_rows_default": false, "sc_timeline_rows_2024_1": false, "sc_coverage_2024_10": false, "x_sc_timeline_rows_2024_10": false,
	} {
		if got := partitionName.MatchString(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Prune fails cleanly once the pool is closed.
func TestPruneErrors(t *testing.T) {
	d, _ := migrated(t)
	d.Close()
	if _, err := d.Prune(context.Background(), time.Now(), false, 0); err == nil {
		t.Error("prune succeeded on a closed pool")
	}
}
