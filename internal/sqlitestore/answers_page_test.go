package sqlitestore

import (
	"fmt"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// ChangedRows, ChangedSessions and AnswersByLink deliver every row when
// there is more than one page, in the same way as when everything fit one.
func TestAnswerQueriesPageAcrossBoundaries(t *testing.T) {
	d := migrated(t, nil)
	const n = changedPage + 37
	var batches []store.EventBatch
	wantARN := make(map[string]string, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("e%05d", i)
		r := storetest.Row("111111111111", id, "arn:aws:s3:::bucket", i)
		batches = append(batches, store.EventBatch{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}})
		s := storetest.Session("s"+id, fmt.Sprintf("ASIAEXAMPLE%09d", i), i)
		s.SessionARN = fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/deploy/s-%d", i)
		wantARN[s.AccessKeyID] = s.SessionARN
		batches = append(batches, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail,
			Tenant: s.Tenant, EventID: s.EventID}, SessionsOnly: true, Sessions: []timeline.Session{s}})
		if len(batches) >= 400 {
			if _, err := d.ReplaceEvents(ctx, batches); err != nil {
				t.Fatal(err)
			}
			batches = batches[:0]
		}
	}
	if len(batches) > 0 {
		if _, err := d.ReplaceEvents(ctx, batches); err != nil {
			t.Fatal(err)
		}
	}
	top, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	gotRows := map[string]bool{}
	if err := d.ChangedRows(ctx, "o", 0, top, func(k timeline.EventKey, _ string) error {
		gotRows[k.EventID] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(gotRows) != n {
		t.Errorf("ChangedRows returned %d unique events, want %d", len(gotRows), n)
	}
	gotSessions := map[string]bool{}
	if err := d.ChangedSessions(ctx, "o", 0, top, func(s *timeline.Session) error {
		gotSessions[s.EventID] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(gotSessions) != n {
		t.Errorf("ChangedSessions returned %d unique sessions, want %d", len(gotSessions), n)
	}
	gotLinks := map[string]bool{}
	if err := d.ChangedSessionLinks(ctx, "o", 0, top, func(key, arn string, _ time.Time) error {
		if arn != wantARN[key] {
			t.Errorf("session link %s has ARN %q, want %q", key, arn, wantARN[key])
		}
		gotLinks[key] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(gotLinks) != n {
		t.Errorf("ChangedSessionLinks returned %d unique keys, want %d", len(gotLinks), n)
	}
	if got, err := d.CountChangedSessions(ctx, "o", 0, top); err != nil || got != n {
		t.Errorf("CountChangedSessions = %d, %v; want %d", got, err, n)
	}
	// One link shared by more answers than one page, written over several
	// transactions.
	link := store.Link{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLEPAGEKEY"}
	for start := 0; start < n; start += 500 {
		end := min(start+500, n)
		put := make([]store.StoredAnswer, 0, end-start)
		for i := start; i < end; i++ {
			put = append(put, store.StoredAnswer{AnswerKey: store.AnswerKey{Key: timeline.EventKey{Org: "o",
				Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: fmt.Sprintf("e%05d", i)},
				OccurredAt: time.Date(2026, 10, 25, 0, 0, i, 0, time.UTC)}, Answer: []byte("a"), Links: []store.Link{link}})
		}
		if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: put}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	count := 0
	if err := d.AnswersByLink(ctx, "o", link, time.Time{}, func(k timeline.EventKey) error {
		if seen[k.EventID] {
			t.Errorf("answer %s returned twice", k.EventID)
		}
		seen[k.EventID] = true
		count++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != n {
		t.Errorf("AnswersByLink returned %d answers, want %d", count, n)
	}
	rangeCount := 0
	from := time.Date(2026, 10, 25, 0, 0, 10, 0, time.UTC)
	to := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC).Add(time.Duration(n-5) * time.Second)
	if err := d.AnswersByLinkRange(ctx, "o", link, from, to, func(k timeline.EventKey) error {
		rangeCount++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := n - 5 - 10; rangeCount != want {
		t.Errorf("AnswersByLinkRange returned %d answers, want %d", rangeCount, want)
	}
}
