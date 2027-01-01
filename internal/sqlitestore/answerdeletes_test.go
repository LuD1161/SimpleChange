package sqlitestore

import (
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func linkedAnswers(t *testing.T, d *DB, l store.Link) []timeline.EventKey {
	t.Helper()
	var out []timeline.EventKey
	if err := d.AnswersByLink(ctx, "o", l, time.Time{}, func(k timeline.EventKey) error {
		out = append(out, k)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func reopensSince(t *testing.T, d *DB, after int64) []store.Link {
	t.Helper()
	top, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Link
	if err := d.ChangedReopens(ctx, "o", after, top, func(l store.Link) error {
		out = append(out, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Retention deletes the answers of the events whose rows it deletes, with
// their links, in the same transaction; writes the IAM users whose rows go
// as deletion records (their owner can move); and removes the deletion
// records the org's mark has passed. Answers of kept events stay.
func TestRetentionDeletesAnswers(t *testing.T) {
	tel := &Telemetry{}
	d := migrated(t, tel)
	const bot = "arn:aws:iam::111111111111:user/build-bot"
	old := storetest.Row("111111111111", "old", bot, 1)
	kept := storetest.Row("111111111111", "kept", "arn:aws:s3:::bucket", 1)
	kept.OccurredAt = old.OccurredAt.AddDate(0, 2, 0)
	for _, r := range []timeline.Row{old, kept} {
		if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	key := store.Link{Kind: store.LinkAccessKey, Value: "ASIAKEY0000000000001"}
	if err := d.PutReopens(ctx, "o", []store.Link{key}); err != nil {
		t.Fatal(err)
	}
	consumed, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	w := store.AnswerWrite{
		Put: []store.StoredAnswer{
			{AnswerKey: store.AnswerKey{Key: old.EventKey(), OccurredAt: old.OccurredAt}, Answer: []byte("a"), Links: []store.Link{key}},
			{AnswerKey: store.AnswerKey{Key: kept.EventKey(), OccurredAt: kept.OccurredAt}, Answer: []byte("b"), Links: []store.Link{key}},
		},
		Meta: &store.AttrMeta{Mark: consumed, Engine: "e", Config: "c"},
	}
	if err := d.PutAnswers(ctx, "o", w); err != nil {
		t.Fatal(err)
	}
	res, err := d.Prune(ctx, old.OccurredAt.AddDate(0, 1, 0), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows != 1 {
		t.Fatalf("pruned %d rows, want 1", res.Rows)
	}
	if got := linkedAnswers(t, d, key); !slices.Equal(got, []timeline.EventKey{kept.EventKey()}) {
		t.Fatalf("answers by link after retention %v, want only the kept event", got)
	}
	var n int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_attr_answers`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("answers left %d, %v", n, err)
	}
	if got := tel.AnswersPruned.Load(); got != 1 {
		t.Errorf("answers pruned counter %d, want 1", got)
	}
	got := reopensSince(t, d, 0)
	if !slices.Equal(got, []store.Link{{Kind: store.LinkIAMUser, Value: bot}}) {
		t.Fatalf("deletion records after retention %v: want the pruned user's link, and the consumed record gone", got)
	}
}

// A store without stored answers is pruned as before: no deletion record,
// no sequence number taken.
func TestRetentionWithoutAnswers(t *testing.T) {
	d := migrated(t, nil)
	r := storetest.Row("111111111111", "old", "arn:aws:iam::111111111111:user/build-bot", 1)
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	before, _ := d.TopSeq(ctx, "o")
	if _, err := d.Prune(ctx, r.OccurredAt.AddDate(0, 1, 0), true, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := d.TopSeq(ctx, "o")
	if after != before {
		t.Fatalf("top moved %d to %d without stored answers", before, after)
	}
}

// Session cleanup's check: a session it deletes whose access key or
// session ARN a stored answer recorded is written as a deletion record in
// the delete transaction, and counted. The cleanup rules keep every session
// a stored change names, so the case is forced here: the answer records a
// key no stored change's actor carries.
func TestSessionCleanupWritesDeletionRecords(t *testing.T) {
	tel := &Telemetry{}
	d := migrated(t, tel)
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	gone := timeline.Session{Tenant: "111111111111", EventID: "gone", Kind: timeline.SessionAssumeRole,
		AccessKeyID: "ASIAGONE00000001", IssuedAt: base, Expires: base.Add(time.Hour),
		RoleARN: "arn:aws:iam::111111111111:role/deploy", SessionName: "carol",
		SessionARN: "arn:aws:sts::111111111111:assumed-role/deploy/carol"}
	unrelated := gone
	unrelated.EventID, unrelated.AccessKeyID, unrelated.SessionName, unrelated.SessionARN = "other", "ASIAOTHER0000001", "dave",
		"arn:aws:sts::111111111111:assumed-role/deploy/dave"
	newest := gone
	newest.EventID, newest.AccessKeyID, newest.SessionName, newest.SessionARN = "newest", "ASIANEWEST000001", "newest",
		"arn:aws:sts::111111111111:assumed-role/deploy/newest"
	newest.IssuedAt, newest.Expires = base.AddDate(0, 0, 10), base.AddDate(0, 0, 10).Add(time.Hour)
	var batch []store.EventBatch
	for _, s := range []timeline.Session{gone, unrelated, newest} {
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	c := storetest.Row("111111111111", "change", "arn:aws:s3:::bucket", 0)
	c.OccurredAt = base.Add(time.Minute)
	if _, err := d.ReplaceEvent(ctx, c.EventKey(), c.NormalizerVersion, []timeline.Row{c}); err != nil {
		t.Fatal(err)
	}
	top, _ := d.TopSeq(ctx, "o")
	keyLink := store.Link{Kind: store.LinkAccessKey, Value: gone.AccessKeyID}
	arnLink := store.Link{Kind: store.LinkSessionARN, Value: gone.SessionARN}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{
		Put:  []store.StoredAnswer{{AnswerKey: store.AnswerKey{Key: c.EventKey(), OccurredAt: c.OccurredAt}, Answer: []byte("a"), Links: []store.Link{keyLink, arnLink}}},
		Meta: &store.AttrMeta{Mark: top, Engine: "e", Config: "c"},
	}); err != nil {
		t.Fatal(err)
	}
	st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if st.Pruned < 2 {
		t.Fatalf("pruned %+v, want the two old sessions gone", st)
	}
	got := reopensSince(t, d, top)
	slices.SortFunc(got, func(a, b store.Link) int {
		if a.Kind < b.Kind {
			return -1
		}
		if a.Kind > b.Kind {
			return 1
		}
		return 0
	})
	if !slices.Equal(got, []store.Link{arnLink, keyLink}) {
		t.Fatalf("deletion records %v, want the recorded key and ARN only", got)
	}
	if n := tel.AnswerReopens.Load(); n != 2 {
		t.Errorf("answer reopens counter %d, want 2", n)
	}
	if after, _ := d.TopSeq(ctx, "o"); after <= top {
		t.Errorf("top %d not above the mark %d: a read would serve the stale answer", after, top)
	}
}

// The copy-and-swap path writes the same deletion records and bumps the
// top sequence as the delete path.
func TestSessionCleanupSwapWritesDeletionRecords(t *testing.T) {
	defer func(swap int) { pruneSwapMinSessions = swap }(pruneSwapMinSessions)
	pruneSwapMinSessions = 1
	tel := &Telemetry{}
	d := migrated(t, tel)
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	gone := timeline.Session{Tenant: "111111111111", EventID: "gone", Kind: timeline.SessionAssumeRole,
		AccessKeyID: "ASIAGONE00000001", IssuedAt: base, Expires: base.Add(time.Hour),
		RoleARN: "arn:aws:iam::111111111111:role/deploy", SessionName: "carol",
		SessionARN: "arn:aws:sts::111111111111:assumed-role/deploy/carol"}
	unrelated := gone
	unrelated.EventID, unrelated.AccessKeyID, unrelated.SessionName, unrelated.SessionARN = "other", "ASIAOTHER0000001", "dave",
		"arn:aws:sts::111111111111:assumed-role/deploy/dave"
	newest := gone
	newest.EventID, newest.AccessKeyID, newest.SessionName, newest.SessionARN = "newest", "ASIANEWEST000001", "newest",
		"arn:aws:sts::111111111111:assumed-role/deploy/newest"
	newest.IssuedAt, newest.Expires = base.AddDate(0, 0, 10), base.AddDate(0, 0, 10).Add(time.Hour)
	var batch []store.EventBatch
	for _, s := range []timeline.Session{gone, unrelated, newest} {
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	c := storetest.Row("111111111111", "change", "arn:aws:s3:::bucket", 0)
	c.OccurredAt = base.Add(time.Minute)
	if _, err := d.ReplaceEvent(ctx, c.EventKey(), c.NormalizerVersion, []timeline.Row{c}); err != nil {
		t.Fatal(err)
	}
	top, _ := d.TopSeq(ctx, "o")
	keyLink := store.Link{Kind: store.LinkAccessKey, Value: gone.AccessKeyID}
	arnLink := store.Link{Kind: store.LinkSessionARN, Value: gone.SessionARN}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{
		Put:  []store.StoredAnswer{{AnswerKey: store.AnswerKey{Key: c.EventKey(), OccurredAt: c.OccurredAt}, Answer: []byte("a"), Links: []store.Link{keyLink, arnLink}}},
		Meta: &store.AttrMeta{Mark: top, Engine: "e", Config: "c"},
	}); err != nil {
		t.Fatal(err)
	}
	st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if st.Timing.Path != prunePathSwap || st.Pruned < 2 {
		t.Fatalf("pruned %+v, want the swap path and the two old sessions gone", st)
	}
	got := reopensSince(t, d, top)
	slices.SortFunc(got, func(a, b store.Link) int {
		if a.Kind < b.Kind {
			return -1
		}
		if a.Kind > b.Kind {
			return 1
		}
		return 0
	})
	if !slices.Equal(got, []store.Link{arnLink, keyLink}) {
		t.Fatalf("deletion records %v, want the recorded key and ARN only", got)
	}
	if n := tel.AnswerReopens.Load(); n != 2 {
		t.Errorf("answer reopens counter %d, want 2", n)
	}
	if after, _ := d.TopSeq(ctx, "o"); after <= top {
		t.Errorf("top %d not above the mark %d: a read would serve the stale answer", after, top)
	}
}
