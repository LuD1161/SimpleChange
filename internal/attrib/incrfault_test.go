package attrib

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var errInjected = errors.New("injected store failure")

// flaky is a SQLite store whose stored-attribution calls fail from the
// failAt-th call on (0 never fails).
type flaky struct {
	*sqlitestore.DB
	calls, failAt int
}

func (f *flaky) hit() error {
	f.calls++
	if f.failAt > 0 && f.calls >= f.failAt {
		return fmt.Errorf("call %d: %w", f.calls, errInjected)
	}
	return nil
}

func (f *flaky) TopSeq(ctx context.Context, org string) (int64, error) {
	if err := f.hit(); err != nil {
		return 0, err
	}
	return f.DB.TopSeq(ctx, org)
}

func (f *flaky) ChangedRows(ctx context.Context, org string, after, upTo int64, fn func(timeline.EventKey, string) error) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.ChangedRows(ctx, org, after, upTo, fn)
}

func (f *flaky) ChangedSessions(ctx context.Context, org string, after, upTo int64, fn func(*timeline.Session) error) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.ChangedSessions(ctx, org, after, upTo, fn)
}

func (f *flaky) EventRowsOf(ctx context.Context, k timeline.EventKey) ([]timeline.Row, error) {
	if err := f.hit(); err != nil {
		return nil, err
	}
	return f.DB.EventRowsOf(ctx, k)
}

func (f *flaky) AnswersByLink(ctx context.Context, org string, l store.Link, since time.Time, fn func(timeline.EventKey) error) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.AnswersByLink(ctx, org, l, since, fn)
}

func (f *flaky) AnswersBetween(ctx context.Context, org string, from, to store.AnswerKey, fn func(*store.StoredAnswer) error) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.AnswersBetween(ctx, org, from, to, fn)
}

func (f *flaky) AttrMeta(ctx context.Context, org string) (store.AttrMeta, bool, error) {
	if err := f.hit(); err != nil {
		return store.AttrMeta{}, false, err
	}
	return f.DB.AttrMeta(ctx, org)
}

func (f *flaky) PutAnswers(ctx context.Context, org string, w store.AnswerWrite) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.PutAnswers(ctx, org, w)
}

func (f *flaky) ResetAnswers(ctx context.Context, org string) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.ResetAnswers(ctx, org)
}

func (f *flaky) ChangedReopens(ctx context.Context, org string, after, upTo int64, fn func(store.Link) error) error {
	if err := f.hit(); err != nil {
		return err
	}
	return f.DB.ChangedReopens(ctx, org, after, upTo, fn)
}

func (f *flaky) ManualActors(ctx context.Context, org string, all bool) ([]store.ManualActor, error) {
	if err := f.hit(); err != nil {
		return nil, err
	}
	return f.DB.ManualActors(ctx, org, all)
}

// putRows is store1 for code that has no *testing.T.
func putRows(st store.Store, rows []timeline.Row, sessions ...timeline.Session) error {
	var b []store.EventBatch
	for _, r := range rows {
		b = append(b, store.EventBatch{Key: r.EventKey(), Rows: []timeline.Row{r}})
	}
	for _, s := range sessions {
		b = append(b, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	_, err := st.ReplaceEvents(ctx, b)
	return err
}

// storedLifecycle runs a fill, an incremental update with deletion records
// and a config change, a rebuild, and a read of every stored answer.
func storedLifecycle(f *flaky) error {
	if err := putRows(f.DB, []timeline.Row{carolCall("e1", 1), roleCall("e2", 2, "ASIAEXAMPLEKEY000001")}); err != nil {
		return err
	}
	if _, err := Update(ctx, f, f, "o", UpdateOptions{Batch: 1}); err != nil {
		return err
	}
	if err := putRows(f.DB, []timeline.Row{carolCall("e3", 3)}, carolSession("s1", "ASIAEXAMPLEKEY000001", 0)); err != nil {
		return err
	}
	if err := f.PutReopens(ctx, "o", []store.Link{{Kind: store.LinkIAMUser, Value: carol}}); err != nil {
		return err
	}
	cfg := Config{Owners: map[string]string{carol: "carol@example.com"}}
	if _, err := Update(ctx, f, f, "o", UpdateOptions{Config: cfg, Batch: 1, Reopens: StoreReopens(f)}); err != nil {
		return err
	}
	if _, _, err := Ready(ctx, f, "o", cfg); err != nil {
		return err
	}
	e, err := NewForStore(ctx, f.DB, "o", Options{})
	if err != nil {
		return err
	}
	if err := e.LoadManual(ctx, f, "o", nil); err != nil {
		return err
	}
	n := 0
	if err := EachStoredEvent(ctx, f.DB, f, "o", e, &IncrTelemetry{}, func(*Event) error { n++; return nil }); err != nil {
		return err
	}
	if n != 3 {
		return fmt.Errorf("read %d stored events, want 3", n)
	}
	return nil
}

// Every store failure on the stored-answer paths comes back to the caller
// as an error (the commands then attribute in full); none is swallowed
// into a wrong or partial answer. Each round fails one call later than the
// last, until the whole lifecycle runs without a failure.
func TestStoredAnswerStoreFailuresSurface(t *testing.T) {
	for failAt := 1; ; failAt++ {
		f := &flaky{DB: answerDB(t), failAt: failAt}
		err := storedLifecycle(f)
		if f.calls < failAt {
			if err != nil {
				t.Fatalf("lifecycle without a failure: %v", err)
			}
			if failAt < 10 {
				t.Fatalf("only %d store calls: the lifecycle no longer exercises the stored paths", failAt-1)
			}
			return
		}
		if !errors.Is(err, errInjected) {
			t.Fatalf("failure at call %d came back as %v", failAt, err)
		}
	}
}

// A stored answer this version cannot decode (an unknown format byte, or
// bytes that do not inflate) stops the read with an error instead of
// passing a zero answer off as the actor.
func TestCorruptStoredAnswerIsAnError(t *testing.T) {
	for name, bad := range map[string][]byte{"unknown format": {9}, "empty": {}, "not deflate": {answerCodecV1, 0xff, 0xff}} {
		d := answerDB(t)
		store1(t, d, []timeline.Row{carolCall("e1", 1)})
		mustUpdate(t, d, UpdateOptions{}, ModeFill)
		r := carolCall("e1", 1)
		if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{{
			AnswerKey: store.AnswerKey{Key: r.EventKey(), OccurredAt: r.OccurredAt}, Answer: bad,
		}}}); err != nil {
			t.Fatal(err)
		}
		e, err := NewForStore(ctx, d, "o", Options{})
		if err != nil {
			t.Fatal(err)
		}
		err = EachStoredEvent(ctx, d, d, "o", e, &IncrTelemetry{}, func(*Event) error { return nil })
		if err == nil {
			t.Errorf("%s: corrupt answer read without an error", name)
		}
	}
}
