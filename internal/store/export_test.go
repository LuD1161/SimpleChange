package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func exportFixture(t *testing.T) *Memory {
	t.Helper()
	ctx := context.Background()
	m := NewMemory()
	at := time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC)
	for _, org := range []string{"b", "a"} {
		for i, id := range []string{"e2", "e1", "e3"} {
			k := timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id}
			rows := []timeline.Row{
				{OrgID: org, Source: k.Source, SourceTenant: k.Tenant, SourceEventID: id, Subject: "arn:aws:s3:::example-" + id, OccurredAt: at.Add(time.Duration(i) * time.Minute), NormalizerVersion: "cloudtrail/v3+abc"},
				{OrgID: org, Source: k.Source, SourceTenant: k.Tenant, SourceEventID: id, Subject: "arn:aws:s3:::example-z-" + id, OccurredAt: at, NormalizerVersion: "cloudtrail/v3+abc"},
			}
			b := EventBatch{Key: k, Version: "cloudtrail/v3+abc", Rows: rows}
			if id != "e3" {
				b.Raw = &RawRecord{Key: k, OccurredAt: at, Record: []byte(`{"eventID":"` + id + `","p":"<x>"}`), Bytes: 30}
			}
			if _, err := m.ReplaceEvents(ctx, []EventBatch{b}); err != nil {
				t.Fatal(err)
			}
		}
		dk := timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "d1"}
		if _, err := m.ReplaceEvents(ctx, []EventBatch{{Key: dk, Version: "cloudtrail/v3+abc", Dropped: &Dropped{EventSource: "s3.amazonaws.com", EventName: "DeleteBucket", Reason: "failed", OccurredAt: at}}}); err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			s := timeline.Session{Tenant: "111111111111", EventID: "s" + string(rune('0'+i)), AccessKeyID: "ASIAEXAMPLE" + string(rune('A'+i)), IssuedAt: at.Add(time.Duration(i) * time.Second), RoleARN: "arn:aws:iam::111111111111:role/example"}
			if err := m.PutSession(ctx, org, s); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 2 {
			if err := m.AddCoverage(ctx, org, iv(fmt.Sprintf("us-east-%d", i+1), timeline.CoverageBackfilled, at, at.Add(time.Hour), "")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return m
}

// saved is the store's snapshot as a sorted set of lines: Save orders rows
// that tie on timeline.Compare (here, the same event in two orgs) as the
// map hands them over, so two equal stores can write them in either order.
func saved(t *testing.T, m *Memory) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := m.Save(&b); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	slices.Sort(lines)
	return []byte(strings.Join(lines, "\n"))
}

// Export into an empty store gives back the same snapshot, whatever the
// batch size, and exporting again into the filled store changes nothing.
func TestExportRoundTrip(t *testing.T) {
	ctx := context.Background()
	src := exportFixture(t)
	want := saved(t, src)
	for _, size := range []int{0, 1, 2, 7, 1000} {
		dst := NewMemory()
		write := func(b []EventBatch) error {
			if size > 0 && len(b) > size {
				t.Errorf("size %d: batch of %d", size, len(b))
			}
			_, err := dst.ReplaceEvents(ctx, b)
			return err
		}
		cov := func(org string, iv timeline.Interval) error { return dst.AddCoverage(ctx, org, iv) }
		n, err := src.Export(ctx, size, write, cov)
		if err != nil {
			t.Fatal(err)
		}
		if n.Events != 6 || n.Rows != 12 || n.Raw != 4 || n.Dropped != 2 || n.Sessions != 10 || n.Coverage != 4 || n.DroppedSkipped != 0 {
			t.Errorf("size %d: counts %+v", size, n)
		}
		if got := saved(t, dst); !bytes.Equal(got, want) {
			t.Errorf("size %d: round trip differs\n--- want ---\n%s\n--- got ---\n%s", size, want, got)
		}
		if _, err := src.Export(ctx, size, write, cov); err != nil {
			t.Fatal(err)
		}
		if got := saved(t, dst); !bytes.Equal(got, want) {
			t.Errorf("size %d: second export changed the store", size)
		}
	}
}

// A dropped write beside rows of the same event (only a hand-edited
// snapshot has one) is left out: as a write entry it would remove the rows.
func TestExportSkipsDroppedBesideRows(t *testing.T) {
	ctx := context.Background()
	src := exportFixture(t)
	k := timeline.EventKey{Org: "a", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "e1"}
	src.mu.Lock()
	src.setDroppedLocked(k, "cloudtrail/v3+abc", &Dropped{EventSource: "s3.amazonaws.com", EventName: "PutBucketPolicy", Reason: "failed", OccurredAt: time.Unix(0, 0)})
	src.mu.Unlock()
	dst := NewMemory()
	n, err := src.Export(ctx, 10, func(b []EventBatch) error { _, err := dst.ReplaceEvents(ctx, b); return err },
		func(org string, iv timeline.Interval) error { return dst.AddCoverage(ctx, org, iv) })
	if err != nil {
		t.Fatal(err)
	}
	if n.DroppedSkipped != 1 || n.Rows != 12 {
		t.Errorf("counts %+v", n)
	}
	if rows, _ := dst.EntityRows(ctx, "a", "arn:aws:s3:::example-e1"); len(rows) != 1 {
		t.Errorf("rows of e1: %d", len(rows))
	}
}

// An emit error stops the export and is returned; coverage is not claimed.
func TestExportStopsOnError(t *testing.T) {
	ctx := context.Background()
	src := exportFixture(t)
	calls, covs := 0, 0
	stop := context.Canceled
	_, err := src.Export(ctx, 2, func([]EventBatch) error {
		calls++
		if calls == 2 {
			return stop
		}
		return nil
	}, func(string, timeline.Interval) error { covs++; return nil })
	if !errors.Is(err, stop) || calls != 2 || covs != 0 {
		t.Errorf("err %v, calls %d, coverage %d", err, calls, covs)
	}
}
