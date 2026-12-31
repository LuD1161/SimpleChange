package storetest

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// AnswerStore is a store that keeps stored attribution answers
// (ADR-0022) beside its timeline.
type AnswerStore interface {
	store.Store
	store.Answers
}

// RunAnswers runs the stored-answer tests against the backend open
// returns: the ingest sequence on rows and sessions, answers and their
// links, the meta row's compare-and-set, org isolation and reset.
func RunAnswers(t *testing.T, open func(t *testing.T) AnswerStore) {
	t.Run("IngestSequence", func(t *testing.T) { testIngestSequence(t, open(t)) })
	t.Run("AnswersRoundTrip", func(t *testing.T) { testAnswersRoundTrip(t, open(t)) })
	t.Run("AnswersReplaceAndDelete", func(t *testing.T) { testAnswersReplaceAndDelete(t, open(t)) })
	t.Run("AnswersMetaCompareAndSet", func(t *testing.T) { testAnswersMeta(t, open(t)) })
	t.Run("AnswersOrgIsolationAndReset", func(t *testing.T) { testAnswersIsolation(t, open(t)) })
	t.Run("EventRowsOf", func(t *testing.T) { testEventRowsOf(t, open(t)) })
	t.Run("CallbackErrorsStop", func(t *testing.T) { testAnswerCallbackErrors(t, open(t)) })
}

// An error from a callback ends the read and comes back unchanged, so an
// update that fails half way does not advance its mark.
func testAnswerCallbackErrors(t *testing.T, s AnswerStore) {
	r := Row("111111111111", "e1", "arn:aws:iam::111111111111:user/carol", 1)
	if _, err := s.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSession(ctx, "o", Session("s1", "ASIAEXAMPLE", 1)); err != nil {
		t.Fatal(err)
	}
	a := answer("o", "e1", 1, "one", linkK1)
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{a}}); err != nil {
		t.Fatal(err)
	}
	top, err := s.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop")
	for name, err := range map[string]error{
		"ChangedRows":     s.ChangedRows(ctx, "o", 0, top, func(timeline.EventKey, string) error { return stop }),
		"ChangedSessions": s.ChangedSessions(ctx, "o", 0, top, func(*timeline.Session) error { return stop }),
		"AnswersByLink":   s.AnswersByLink(ctx, "o", linkK1, time.Time{}, func(timeline.EventKey) error { return stop }),
		"AnswersBetween":  s.AnswersBetween(ctx, "o", a.AnswerKey, a.AnswerKey, func(*store.StoredAnswer) error { return stop }),
	} {
		if !errors.Is(err, stop) {
			t.Errorf("%s: callback error came back as %v", name, err)
		}
	}
}

type changed struct {
	k       timeline.EventKey
	subject string
}

func changedRows(t *testing.T, s AnswerStore, org string, after, upTo int64) []changed {
	t.Helper()
	var out []changed
	if err := s.ChangedRows(ctx, org, after, upTo, func(k timeline.EventKey, subject string) error {
		out = append(out, changed{k, subject})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(out, func(a, b changed) int {
		if a.k.EventID != b.k.EventID {
			if a.k.EventID < b.k.EventID {
				return -1
			}
			return 1
		}
		if a.subject < b.subject {
			return -1
		}
		if a.subject > b.subject {
			return 1
		}
		return 0
	})
	return out
}

func changedSessions(t *testing.T, s AnswerStore, org string, after, upTo int64) []string {
	t.Helper()
	var out []string
	if err := s.ChangedSessions(ctx, org, after, upTo, func(ss *timeline.Session) error {
		out = append(out, ss.EventID+"/"+ss.AccessKeyID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func topSeq(t *testing.T, s AnswerStore) int64 {
	t.Helper()
	n, err := s.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func testIngestSequence(t *testing.T, s AnswerStore) {
	if n := topSeq(t, s); n != 0 {
		t.Fatalf("new store top %d, want 0", n)
	}
	r1, r2 := Row("111111111111", "e1", "s1", 1), Row("111111111111", "e1", "s2", 1)
	r3 := Row("111111111111", "e2", "s1", 2)
	batch := []store.EventBatch{
		{Key: r1.EventKey(), Rows: []timeline.Row{r1, r2}},
		{Key: r3.EventKey(), Rows: []timeline.Row{r3}, Sessions: []timeline.Session{Session("e2", "ASIAKEY0000000000001", 2)}},
	}
	if _, err := s.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	s1 := topSeq(t, s)
	if s1 <= 0 {
		t.Fatalf("top after a write %d, want > 0", s1)
	}
	got := changedRows(t, s, "o", 0, s1)
	want := []changed{{r1.EventKey(), "s1"}, {r1.EventKey(), "s2"}, {r3.EventKey(), "s1"}}
	if !slices.Equal(got, want) {
		t.Errorf("changed rows %v, want %v", got, want)
	}
	if got := changedSessions(t, s, "o", 0, s1); !slices.Equal(got, []string{"e2/ASIAKEY0000000000001"}) {
		t.Errorf("changed sessions %v", got)
	}
	if got := changedRows(t, s, "o", s1, s1); len(got) != 0 {
		t.Errorf("empty range returned %v", got)
	}

	// A re-delivery with the same content gives nothing a new number.
	if _, err := s.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	s2 := topSeq(t, s)
	if got := changedRows(t, s, "o", s1, s2); len(got) != 0 {
		t.Errorf("re-delivery renumbered rows %v", got)
	}
	if got := changedSessions(t, s, "o", s1, s2); len(got) != 0 {
		t.Errorf("re-delivery renumbered sessions %v", got)
	}

	// A replaced row and a replaced session come back under a new number;
	// the untouched row of the same event does not.
	r2b := r2
	r2b.Action = "delete"
	sess := Session("e2", "ASIAKEY0000000000001", 2)
	sess.RoleARN = "arn:aws:iam::111111111111:role/other"
	if _, err := s.ReplaceEvents(ctx, []store.EventBatch{
		{Key: r1.EventKey(), Rows: []timeline.Row{r1, r2b}},
		{Key: r3.EventKey(), SessionsOnly: true, Sessions: []timeline.Session{sess}},
	}); err != nil {
		t.Fatal(err)
	}
	s3 := topSeq(t, s)
	if s3 <= s2 {
		t.Fatalf("top did not move on a replace: %d then %d", s2, s3)
	}
	if got := changedRows(t, s, "o", s2, s3); !slices.Equal(got, []changed{{r1.EventKey(), "s2"}}) {
		t.Errorf("replaced rows %v", got)
	}
	if got := changedSessions(t, s, "o", s2, s3); !slices.Equal(got, []string{"e2/ASIAKEY0000000000001"}) {
		t.Errorf("replaced sessions %v", got)
	}
	// Another org's writes are not this org's changes.
	other := r1
	other.OrgID = "p"
	if _, err := s.ReplaceEvent(ctx, other.EventKey(), "v1", []timeline.Row{other}); err != nil {
		t.Fatal(err)
	}
	s4 := topSeq(t, s)
	if got := changedRows(t, s, "o", s3, s4); len(got) != 0 {
		t.Errorf("org o sees org p's rows %v", got)
	}
	if got := changedRows(t, s, "p", s3, s4); len(got) != 1 {
		t.Errorf("org p's rows %v", got)
	}
}

func answer(org, id string, sec int, body string, links ...store.Link) store.StoredAnswer {
	return store.StoredAnswer{
		AnswerKey: store.AnswerKey{Key: timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id},
			OccurredAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC)},
		Answer: []byte(body), Links: links,
	}
}

func between(t *testing.T, s AnswerStore, org string, from, to store.AnswerKey) []string {
	t.Helper()
	var out []string
	if err := s.AnswersBetween(ctx, org, from, to, func(a *store.StoredAnswer) error {
		out = append(out, a.Key.EventID+"="+string(a.Answer))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func byLink(t *testing.T, s AnswerStore, org string, l store.Link) []string {
	t.Helper()
	return byLinkSince(t, s, org, l, time.Time{})
}

func byLinkSince(t *testing.T, s AnswerStore, org string, l store.Link, since time.Time) []string {
	t.Helper()
	var out []string
	if err := s.AnswersByLink(ctx, org, l, since, func(k timeline.EventKey) error {
		out = append(out, k.EventID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

var (
	linkK1 = store.Link{Kind: store.LinkAccessKey, Value: "ASIAKEY0000000000001"}
	linkA1 = store.Link{Kind: store.LinkSessionARN, Value: "arn:aws:sts::111111111111:assumed-role/r/s"}
	linkR1 = store.Link{Kind: store.LinkRole, Value: "arn:aws:iam::111111111111:role/r"}
	linkU1 = store.Link{Kind: store.LinkIAMUser, Value: "arn:aws:iam::111111111111:user/carol"}
)

func testAnswersRoundTrip(t *testing.T, s AnswerStore) {
	a1 := answer("o", "e1", 1, "one", linkK1, linkR1)
	a2 := answer("o", "e2", 2, "two", linkK1, linkA1)
	// Same second as e2, ordered after it by event id.
	a3 := answer("o", "e3", 2, "three", linkU1)
	a4 := answer("o", "e4", 3, "four")
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{a4, a2, a1, a3}}); err != nil {
		t.Fatal(err)
	}
	all := between(t, s, "o", a1.AnswerKey, a4.AnswerKey)
	if want := []string{"e1=one", "e2=two", "e3=three", "e4=four"}; !slices.Equal(all, want) {
		t.Errorf("between %v, want %v", all, want)
	}
	// Inclusive ends, and bytewise tie-breaks inside one second.
	if got := between(t, s, "o", a2.AnswerKey, a3.AnswerKey); !slices.Equal(got, []string{"e2=two", "e3=three"}) {
		t.Errorf("between e2..e3 %v", got)
	}
	if got := between(t, s, "o", a3.AnswerKey, a3.AnswerKey); !slices.Equal(got, []string{"e3=three"}) {
		t.Errorf("between e3..e3 %v", got)
	}
	if got := byLink(t, s, "o", linkK1); !slices.Equal(got, []string{"e1", "e2"}) {
		t.Errorf("by key %v", got)
	}
	// since keeps answers at or after that event time, and drops earlier ones.
	if got := byLinkSince(t, s, "o", linkK1, a2.OccurredAt); !slices.Equal(got, []string{"e2"}) {
		t.Errorf("by key since e2 %v", got)
	}
	if got := byLinkSince(t, s, "o", linkK1, a1.OccurredAt.Add(time.Second)); !slices.Equal(got, []string{"e2"}) {
		t.Errorf("by key since e2 minus its own time %v", got)
	}
	if got := byLinkSince(t, s, "o", linkK1, a2.OccurredAt.Add(time.Second)); len(got) != 0 {
		t.Errorf("by key since after e2 %v", got)
	}
	if got := byLink(t, s, "o", linkA1); !slices.Equal(got, []string{"e2"}) {
		t.Errorf("by ARN %v", got)
	}
	if got := byLink(t, s, "o", linkR1); !slices.Equal(got, []string{"e1"}) {
		t.Errorf("by role %v", got)
	}
	if got := byLink(t, s, "o", linkU1); !slices.Equal(got, []string{"e3"}) {
		t.Errorf("by user %v", got)
	}
	// A link value of one kind does not match another kind.
	if got := byLink(t, s, "o", store.Link{Kind: store.LinkSessionARN, Value: linkK1.Value}); len(got) != 0 {
		t.Errorf("kind ignored: %v", got)
	}
	// Answer bytes come back as given, binary included.
	bin := answer("o", "e5", 4, "\x00\xff\x01")
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{bin}}); err != nil {
		t.Fatal(err)
	}
	if got := between(t, s, "o", bin.AnswerKey, bin.AnswerKey); !slices.Equal(got, []string{"e5=\x00\xff\x01"}) {
		t.Errorf("binary answer %q", got)
	}
}

func testAnswersReplaceAndDelete(t *testing.T, s AnswerStore) {
	a1 := answer("o", "e1", 1, "one", linkK1, linkR1)
	a2 := answer("o", "e2", 2, "two", linkK1)
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{a1, a2}}); err != nil {
		t.Fatal(err)
	}
	// Replacing e1 replaces its links: the old key no longer finds it.
	a1b := answer("o", "e1", 1, "one-b", linkA1)
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{a1b}}); err != nil {
		t.Fatal(err)
	}
	if got := byLink(t, s, "o", linkK1); !slices.Equal(got, []string{"e2"}) {
		t.Errorf("old link still finds the replaced answer: %v", got)
	}
	if got := byLink(t, s, "o", linkR1); len(got) != 0 {
		t.Errorf("old role link %v", got)
	}
	if got := byLink(t, s, "o", linkA1); !slices.Equal(got, []string{"e1"}) {
		t.Errorf("new link %v", got)
	}
	// An event whose time moved replaces its old answer.
	moved := answer("o", "e1", 5, "one-moved", linkA1)
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{moved}}); err != nil {
		t.Fatal(err)
	}
	from := answer("o", "", 0, "").AnswerKey
	to := answer("o", "~", 9, "").AnswerKey
	if got := between(t, s, "o", from, to); !slices.Equal(got, []string{"e2=two", "e1=one-moved"}) {
		t.Errorf("after a move %v", got)
	}
	// Delete removes the answer and its links.
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Delete: []timeline.EventKey{a2.Key}}); err != nil {
		t.Fatal(err)
	}
	if got := between(t, s, "o", from, to); !slices.Equal(got, []string{"e1=one-moved"}) {
		t.Errorf("after delete %v", got)
	}
	if got := byLink(t, s, "o", linkK1); len(got) != 0 {
		t.Errorf("deleted answer's link %v", got)
	}
	// Deleting an event with no answer is not an error.
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Delete: []timeline.EventKey{a2.Key}}); err != nil {
		t.Errorf("delete of a missing answer: %v", err)
	}
}

func testAnswersMeta(t *testing.T, s AnswerStore) {
	if _, ok, err := s.AttrMeta(ctx, "o"); err != nil || ok {
		t.Fatalf("meta on a new store: ok %v err %v", ok, err)
	}
	m1 := store.AttrMeta{Mark: 7, Engine: "e1", Config: "c1", State: []byte(`{"roles":[]}`)}
	a1 := answer("o", "e1", 1, "one", linkK1)
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{a1}, Meta: &m1, Expect: &store.AttrMeta{None: true}}); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.AttrMeta(ctx, "o")
	if err != nil || !ok || got.Mark != 7 || got.Engine != "e1" || got.Config != "c1" || string(got.State) != `{"roles":[]}` {
		t.Fatalf("meta %+v ok %v err %v", got, ok, err)
	}
	// None no longer holds: nothing of the write is stored.
	a2 := answer("o", "e2", 2, "two")
	err = s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{a2}, Meta: &m1, Expect: &store.AttrMeta{None: true}})
	if !errors.Is(err, store.ErrAnswersMoved) {
		t.Fatalf("second None write: %v, want ErrAnswersMoved", err)
	}
	if got := between(t, s, "o", a1.AnswerKey, a2.AnswerKey); !slices.Equal(got, []string{"e1=one"}) {
		t.Errorf("a refused write stored answers: %v", got)
	}
	// A stale expectation (other mark) is refused; the current one is not.
	stale := m1
	stale.Mark = 6
	m2 := store.AttrMeta{Mark: 9, Engine: "e1", Config: "c1", State: []byte(`{}`)}
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &m2, Expect: &stale}); !errors.Is(err, store.ErrAnswersMoved) {
		t.Errorf("stale mark: %v", err)
	}
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &m2, Expect: &m1}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.AttrMeta(ctx, "o"); got.Mark != 9 || string(got.State) != `{}` {
		t.Errorf("meta after CAS %+v", got)
	}
	// An empty state is stored and read back empty.
	m3 := store.AttrMeta{Mark: 10, Engine: "e1", Config: "c1"}
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &m3, Expect: &m2}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.AttrMeta(ctx, "o"); got.Mark != 10 || len(got.State) != 0 {
		t.Errorf("meta with no state %+v", got)
	}
}

func testAnswersIsolation(t *testing.T, s AnswerStore) {
	ao := answer("o", "e1", 1, "o-one", linkK1)
	ap := answer("p", "e1", 1, "p-one", linkK1)
	mo := store.AttrMeta{Mark: 1, Engine: "e", Config: "c"}
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{ao}, Meta: &mo}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutAnswers(ctx, "p", store.AnswerWrite{Put: []store.StoredAnswer{ap}, Meta: &mo}); err != nil {
		t.Fatal(err)
	}
	if got := byLink(t, s, "o", linkK1); !slices.Equal(got, []string{"e1"}) {
		t.Errorf("org o by link %v", got)
	}
	if got := between(t, s, "p", ap.AnswerKey, ap.AnswerKey); !slices.Equal(got, []string{"e1=p-one"}) {
		t.Errorf("org p answers %v", got)
	}
	// An answer for another org than the write's is refused.
	if err := s.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{ap}}); err == nil {
		t.Error("an answer of org p was written under org o")
	}
	if err := s.ResetAnswers(ctx, "o"); err != nil {
		t.Fatal(err)
	}
	if got := byLink(t, s, "o", linkK1); len(got) != 0 {
		t.Errorf("org o after reset %v", got)
	}
	if _, ok, _ := s.AttrMeta(ctx, "o"); ok {
		t.Error("org o meta survived reset")
	}
	if got := byLink(t, s, "p", linkK1); !slices.Equal(got, []string{"e1"}) {
		t.Errorf("org p lost answers in org o's reset: %v", got)
	}
	if _, ok, _ := s.AttrMeta(ctx, "p"); !ok {
		t.Error("org p meta lost in org o's reset")
	}
}

func testEventRowsOf(t *testing.T, s AnswerStore) {
	rb, ra := Row("111111111111", "e1", "b", 1), Row("111111111111", "e1", "a", 1)
	if _, err := s.ReplaceEvent(ctx, rb.EventKey(), "v1", []timeline.Row{rb, ra}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.EventRowsOf(ctx, rb.EventKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Subject != "a" || rows[1].Subject != "b" {
		t.Errorf("rows %+v", rows)
	}
	none, err := s.EventRowsOf(ctx, timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "nope"})
	if err != nil || len(none) != 0 {
		t.Errorf("unknown event: %v %v", none, err)
	}
}
