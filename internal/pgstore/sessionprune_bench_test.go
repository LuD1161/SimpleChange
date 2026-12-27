package pgstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// pruneScale is a busy account's sessions: n sessions over three days from
// 50 roles and 20 service callers, one in ten used by a stored change, one
// in twenty chained from the session before it.
func pruneScale(b *testing.B, d *DB, n int) {
	b.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	step := 3 * 24 * time.Hour / time.Duration(n)
	var batch []store.EventBatch
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if _, err := d.ReplaceEvents(ctx, batch); err != nil {
			b.Fatal(err)
		}
		batch = batch[:0]
	}
	for i := range n {
		at := t0.Add(time.Duration(i) * step)
		role := i % 50
		s := timeline.Session{Tenant: acct, EventID: fmt.Sprintf("%08x-0000-4000-8000-000000000000", i), Kind: timeline.SessionAssumeRole,
			AccessKeyID: fmt.Sprintf("ASIA%016d", i), IssuedAt: at, Expires: at.Add(time.Hour),
			RoleARN:    fmt.Sprintf("arn:aws:iam::111111111111:role/svc-%d", role),
			SessionARN: fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/svc-%d/s-%d", role, i),
			Caller:     timeline.Actor{Type: "AWSService", SourceIdentity: fmt.Sprintf("svc%d.amazonaws.com", i%20)}}
		if i%20 == 1 {
			s.Caller = timeline.Actor{Type: "AssumedRole", SourceIdentity: fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/svc-%d/s-%d", (i-1)%50, i-1),
				AccessKeyID: fmt.Sprintf("ASIA%016d", i-1)}
		}
		e := store.EventBatch{Key: timeline.EventKey{Org: org, Tenant: acct, EventID: s.EventID}, SessionsOnly: true, Sessions: []timeline.Session{s}}
		batch = append(batch, e)
		if i%10 == 0 {
			r := storetest.Row(acct, fmt.Sprintf("chg-%d", i), "arn:aws:iam::111111111111:role/app", 0)
			r.OrgID = org
			r.OccurredAt = at.Add(time.Minute)
			r.Actor = timeline.Actor{Type: "AssumedRole", SourceIdentity: s.SessionARN, AccessKeyID: s.AccessKeyID}
			batch = append(batch, store.EventBatch{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}})
		}
		if len(batch) >= 500 {
			flush()
		}
	}
	flush()
}

// BenchmarkPruneSessions60k times one session prune (grace 24h) of 60,000
// sessions over three days, one in ten used by a change: the cleanup every
// ingest runs at its end. Each iteration loads a fresh database first,
// outside the timer.
func BenchmarkPruneSessions60k(b *testing.B) {
	if testCluster == nil {
		b.Skip("set " + TestDatabaseURLEnv)
	}
	ctx := context.Background()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		d := benchDB(b, nil)
		pruneScale(b, d, 60000)
		b.StartTimer()
		st, err := d.PruneSessions(ctx, org, store.SessionPruneOptions{Grace: 24 * time.Hour})
		if err != nil {
			b.Fatal(err)
		}
		if st.Before != 60000 || st.Pruned == 0 {
			b.Fatalf("prune: %+v", st)
		}
	}
}
