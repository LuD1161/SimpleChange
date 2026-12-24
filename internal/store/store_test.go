package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var ctx = context.Background()

func row(tenant, id, subject string, sec int) timeline.Row {
	return timeline.Row{
		OrgID: "o", Source: timeline.SourceCloudTrail, SourceTenant: tenant, SourceEventID: id, Subject: subject,
		OccurredAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC), ObservedAt: time.Now(),
		Outcome: timeline.OutcomeSuccess, Action: "update", NormalizerVersion: "v1",
	}
}

func TestReplaceEventIdempotent(t *testing.T) {
	m := NewMemory()
	r := row("111111111111", "e1", "s", 1)
	k := r.EventKey()
	if res, err := m.ReplaceEvent(ctx, k, "", []timeline.Row{r}); err != nil || res.Written != 1 {
		t.Fatalf("first write %+v %v", res, err)
	}
	// A re-delivery observed later, from another file and mode, is the same fact.
	again := r
	again.ObservedAt, again.RawRef, again.IngestMode = time.Now().Add(time.Hour), "other#L1", timeline.ModeLive
	if res, _ := m.ReplaceEvent(ctx, k, "", []timeline.Row{again}); res.Deduplicated != 1 || res.Written != 0 {
		t.Errorf("re-delivery %+v", res)
	}
	// Re-normalized with a new rule version: replaced, and stale rows of the event removed.
	two := []timeline.Row{r, row("111111111111", "e1", "s2", 1)}
	if res, _ := m.ReplaceEvent(ctx, k, "", two); res.Written != 1 || res.Deduplicated != 1 {
		t.Errorf("second subject %+v", res)
	}
	v2 := r
	v2.NormalizerVersion = "v2"
	res, _ := m.ReplaceEvent(ctx, k, "", []timeline.Row{v2})
	if res.Replaced != 1 || res.Removed != 1 {
		t.Errorf("re-normalize %+v", res)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s2"); len(rows) != 0 {
		t.Errorf("stale row left: %+v", rows)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s"); len(rows) != 1 || rows[0].NormalizerVersion != "v2" {
		t.Errorf("rows %+v", rows)
	}
	if res, _ := m.ReplaceEvent(ctx, k, "", nil); res.Removed != 1 {
		t.Errorf("empty set did not remove: %+v", res)
	}
	if subs, _ := m.Subjects(ctx, "o"); len(subs) != 0 {
		t.Errorf("subjects left %v", subs)
	}
}

// docs/adr/0003: the row key includes source_tenant, so two tenants that
// reuse an event id never overwrite each other.
func TestRowKeyIncludesTenant(t *testing.T) {
	m := NewMemory()
	a, b := row("111111111111", "same-id", "s", 1), row("222222222222", "same-id", "s", 2)
	for _, r := range []timeline.Row{a, b} {
		if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := m.EntityRows(ctx, "o", "s")
	if len(rows) != 2 || rows[0].SourceTenant == rows[1].SourceTenant {
		t.Fatalf("two tenants with one event id gave %d rows: %+v", len(rows), rows)
	}
	if a.Key() == b.Key() {
		t.Error("row keys of two tenants are equal")
	}
}

func TestReplaceEventRejects(t *testing.T) {
	m := NewMemory()
	r := row("111111111111", "e1", "s", 1)
	other := row("111111111111", "e2", "s", 1)
	if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{other}); !errors.Is(err, ErrBadRows) {
		t.Errorf("foreign row: %v", err)
	}
	if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r, r}); !errors.Is(err, ErrBadRows) {
		t.Errorf("duplicate subject: %v", err)
	}
}

func TestOrderAndSubjects(t *testing.T) {
	m := NewMemory()
	for i, sec := range []int{5, 1, 3} {
		r := row("111111111111", fmt.Sprintf("e%d", i), "s", sec)
		_, _ = m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r})
	}
	other := row("111111111111", "x", "a", 0)
	other.OrgID = "p"
	_, _ = m.ReplaceEvent(ctx, other.EventKey(), "", []timeline.Row{other})
	rows, _ := m.EntityRows(ctx, "o", "s")
	for i := 1; i < len(rows); i++ {
		if timeline.Compare(&rows[i-1], &rows[i]) >= 0 {
			t.Fatalf("rows out of order: %v then %v", rows[i-1].OccurredAt, rows[i].OccurredAt)
		}
	}
	if subs, _ := m.Subjects(ctx, "o"); len(subs) != 1 || subs[0] != "s" {
		t.Errorf("subjects %v", subs)
	}
}

func TestCoverage(t *testing.T) {
	m := NewMemory()
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	iv := timeline.Interval{Stream: timeline.Stream{Source: "aws.cloudtrail", Tenant: "1", Region: "r", EventClass: "management"}, From: t0, To: t0.Add(time.Hour), Status: timeline.CoverageBackfilled}
	_ = m.AddCoverage(ctx, "o", iv)
	_ = m.AddCoverage(ctx, "o", iv)
	if got, _ := m.Coverage(ctx, "o"); len(got) != 1 {
		t.Errorf("duplicate interval kept: %d", len(got))
	}
	bad := iv
	bad.To = t0.Add(-time.Hour)
	if err := m.AddCoverage(ctx, "o", bad); err == nil {
		t.Error("backwards interval accepted")
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	m := NewMemory()
	for i := 0; i < 3; i++ {
		r := row("111111111111", fmt.Sprintf("e%d", i), fmt.Sprintf("s%d", i%2), i)
		var raw *RawRecord
		if i > 0 {
			rec := fmt.Sprintf(`{"eventID":"e%d","z":1,"a":[2],"p":"<a & b>"}`, i)
			raw = &RawRecord{OccurredAt: r.OccurredAt, RawRef: fmt.Sprintf("in.jsonl#L%d", i), Record: json.RawMessage(rec), Bytes: len(rec), Truncated: i == 2}
		}
		if _, err := m.ReplaceEvents(ctx, []EventBatch{{Key: r.EventKey(), Rows: []timeline.Row{r}, Raw: raw}}); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	_ = m.AddCoverage(ctx, "o", timeline.Interval{From: t0, To: t0, Status: timeline.CoverageFailed, Reason: "throttled"})
	for i, org := range []string{"o", "o", "p"} {
		k := timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: fmt.Sprintf("d%d", i)}
		if _, err := m.ReplaceEvents(ctx, []EventBatch{{Key: k, Version: "aws.cloudtrail/v14+x",
			Dropped: &Dropped{EventSource: "ec2.amazonaws.com", EventName: "RebootInstances", Region: "us-east-1", Reason: "failed", OccurredAt: t0.Add(time.Duration(i) * time.Second)}}}); err != nil {
			t.Fatal(err)
		}
	}
	var a, b bytes.Buffer
	if err := m.Save(&a); err != nil {
		t.Fatal(err)
	}
	n := NewMemory()
	if err := n.Load(bytes.NewReader(a.Bytes())); err != nil {
		t.Fatal(err)
	}
	_ = n.Save(&b)
	if a.String() != b.String() {
		t.Errorf("snapshot changed on round trip:\n%s\n---\n%s", a.String(), b.String())
	}
	if d, _ := n.DroppedWrites(ctx, "o", -1); d.Total != 2 {
		t.Errorf("dropped writes after load %+v", d)
	}
	if !strings.Contains(a.String(), `"kind":"dropped"`) {
		t.Error("no dropped line in the snapshot")
	}
	// Raw records round-trip byte for byte, key order included.
	if r, _ := n.RawRecords(ctx, "o", "e2"); len(r) != 1 || string(r[0].Record) != `{"eventID":"e2","z":1,"a":[2],"p":"<a & b>"}` || !r[0].Truncated || r[0].RawRef != "in.jsonl#L2" {
		t.Errorf("raw record after load %+v", r)
	}
	if r, _ := n.RawRecords(ctx, "o", "e0"); len(r) != 0 {
		t.Errorf("e0 has no raw record: %+v", r)
	}
	if !strings.Contains(a.String(), `"kind":"raw"`) {
		t.Error("no raw line in the snapshot")
	}
	// A raw line whose event has no rows is not kept (a copy is kept only
	// beside rows); one naming another org than its line is refused.
	head := `{"schema":"` + SnapshotSchema + `"}` + "\n"
	orphan := head + `{"kind":"raw","org":"o","raw":{"key":{"Org":"o","Source":"cloudtrail","Tenant":"111111111111","EventID":"zz"},"occurred_at":"2026-10-25T00:00:00Z","record":{},"bytes":2}}`
	o := NewMemory()
	if err := o.Load(strings.NewReader(orphan)); err != nil {
		t.Fatal(err)
	}
	if r, _ := o.RawRecords(ctx, "o", "zz"); len(r) != 0 {
		t.Errorf("orphan raw record kept: %+v", r)
	}
	if err := NewMemory().Load(strings.NewReader(strings.Replace(orphan, `"org":"o","raw"`, `"org":"p","raw"`, 1))); err == nil {
		t.Error("a raw line of another org was accepted")
	}
	if err := NewMemory().Load(strings.NewReader("")); err != nil {
		t.Errorf("empty snapshot: %v", err)
	}
	for _, bad := range []string{`{"schema":"other"}`, `nope`, `{"schema":"` + SnapshotSchema + `"}` + "\n" + `{"kind":"what"}`, `{"schema":"` + SnapshotSchema + `"}` + "\n{"} {
		if err := NewMemory().Load(strings.NewReader(bad)); err == nil {
			t.Errorf("Load(%q) accepted", bad)
		}
	}
	bad := `{"schema":"` + SnapshotSchema + `"}` + "\n" + `{"kind":"coverage","org":"o","interval":{"from":"2026-10-02T00:00:00Z","to":"2026-10-01T00:00:00Z"}}`
	if err := NewMemory().Load(strings.NewReader(bad)); err == nil {
		t.Error("backwards interval in snapshot accepted")
	}
	if err := m.Save(failWriter{}); err == nil {
		t.Error("write error not returned")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestConcurrentUse(t *testing.T) {
	m := NewMemory()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				r := row("111111111111", fmt.Sprintf("e%d-%d", g, i), fmt.Sprintf("s%d", i%5), i)
				_, _ = m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r})
				_, _ = m.EntityRows(ctx, "o", r.Subject)
				_, _ = m.Subjects(ctx, "o")
			}
		}(g)
	}
	wg.Wait()
	n := 0
	subs, _ := m.Subjects(ctx, "o")
	for _, s := range subs {
		rows, _ := m.EntityRows(ctx, "o", s)
		n += len(rows)
	}
	if n != 400 {
		t.Errorf("%d rows, want 400", n)
	}
}

// Re-normalizing with an older rule set must not overwrite or remove rows a
// newer one wrote, even when the older rules map the event to no rows: the
// event is skipped and counted. Versions that cannot be ordered (another
// source, or not in source/vN+hash form) still replace.
func TestNormalizerDowngradeSkipped(t *testing.T) {
	const v3, v2 = "aws.cloudtrail/v3+aaaaaaaaaaaa", "aws.cloudtrail/v2+bbbbbbbbbbbb"
	m := NewMemory()
	newer := row("111111111111", "e1", "s", 1)
	newer.NormalizerVersion = v3
	k := newer.EventKey()
	if _, err := m.ReplaceEvent(ctx, k, v3, []timeline.Row{newer}); err != nil {
		t.Fatal(err)
	}
	older := newer
	older.NormalizerVersion = v2
	older.Action = "delete"
	res, err := m.ReplaceEvent(ctx, k, v2, []timeline.Row{older})
	if err != nil || res.SkippedOlder != 1 || res.Written != 0 {
		t.Errorf("downgrade %+v %v", res, err)
	}
	if res, _ := m.ReplaceEvent(ctx, k, v2, nil); res.SkippedOlder != 1 || res.Removed != 0 {
		t.Errorf("older rules that map the event to no rows removed newer rows: %+v", res)
	}
	other := row("111111111111", "e1", "s2", 1)
	other.NormalizerVersion = v2
	if res, _ := m.ReplaceEvent(ctx, k, v2, []timeline.Row{older, other}); res.SkippedOlder != 1 {
		t.Errorf("a downgrade that adds a subject must skip the whole event: %+v", res)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s"); len(rows) != 1 || rows[0].NormalizerVersion != v3 || rows[0].Action != newer.Action {
		t.Errorf("newer row overwritten: %+v", rows)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s2"); len(rows) != 0 {
		t.Errorf("skipped event still wrote %+v", rows)
	}
	if _, err := m.ReplaceEvent(ctx, k, v3, []timeline.Row{older}); !errors.Is(err, ErrBadRows) {
		t.Errorf("a row whose version is not the given one was accepted: %v", err)
	}
	same := newer
	same.NormalizerVersion = "aws.cloudtrail/v3+cccccccccccc"
	same.Action = "delete"
	if res, _ := m.ReplaceEvent(ctx, k, same.NormalizerVersion, []timeline.Row{same}); res.SkippedOlder != 0 || res.Replaced != 1 {
		t.Errorf("same rule version, other content: %+v", res)
	}
	if res, _ := m.ReplaceEvent(ctx, k, "aws.cloudtrail/v4+d", nil); res.Removed != 1 {
		t.Errorf("a newer rule set that maps the event to no rows must remove: %+v", res)
	}
	for in, want := range map[string]int{"aws.cloudtrail/v12+x": 12, "aws.cloudtrail/v1": 1, "v2": -1, "aws.cloudtrail/vx+1": -1, "": -1} {
		if src, n := parseVersion(in); n != want || (n >= 0 && src != "aws.cloudtrail") {
			t.Errorf("parseVersion(%q) = %q %d, want %d", in, src, n, want)
		}
	}
}
