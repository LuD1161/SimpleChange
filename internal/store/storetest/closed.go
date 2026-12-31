package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// AttributionStore is a store with every stored-attribution interface
// (ADR-0022).
type AttributionStore interface {
	store.Answers
	store.Reopens
	store.ManualActors
}

// AttributionFailsAfterClose checks that every stored-attribution call on a
// closed store returns an error instead of succeeding or panicking. A
// caller that sees an error falls back to the full engine; one that saw a
// silent empty result would trust it.
func AttributionFailsAfterClose(t *testing.T, s AttributionStore, org string) {
	t.Helper()
	ctx := context.Background()
	r := Row("111111111111", "e1", "arn:aws:iam::111111111111:user/carol", 0)
	k := r.EventKey()
	ak := store.AnswerKey{Key: k, OccurredAt: r.OccurredAt}
	l := store.Link{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLE"}
	meta := &store.AttrMeta{Mark: 1, Engine: "e", Config: "c"}
	none := func(timeline.EventKey) error { return nil }
	calls := map[string]func() error{
		"TopSeq": func() error { _, err := s.TopSeq(ctx, org); return err },
		"ChangedRows": func() error {
			return s.ChangedRows(ctx, org, 0, 10, func(timeline.EventKey, string) error { return nil })
		},
		"ChangedSessions": func() error {
			return s.ChangedSessions(ctx, org, 0, 10, func(*timeline.Session) error { return nil })
		},
		"EventRowsOf":   func() error { _, err := s.EventRowsOf(ctx, k); return err },
		"AnswersByLink": func() error { return s.AnswersByLink(ctx, org, l, time.Time{}, none) },
		"AnswersBetween": func() error {
			return s.AnswersBetween(ctx, org, ak, ak, func(*store.StoredAnswer) error { return nil })
		},
		"AttrMeta": func() error { _, _, err := s.AttrMeta(ctx, org); return err },
		"PutAnswers": func() error {
			return s.PutAnswers(ctx, org, store.AnswerWrite{
				Put:    []store.StoredAnswer{{AnswerKey: ak, Answer: []byte{1}, Links: []store.Link{l}}},
				Delete: []timeline.EventKey{k},
				Meta:   meta,
				Expect: meta,
			})
		},
		"ResetAnswers": func() error { return s.ResetAnswers(ctx, org) },
		"PutReopens":   func() error { return s.PutReopens(ctx, org, []store.Link{l}) },
		"ChangedReopens": func() error {
			return s.ChangedReopens(ctx, org, 0, 10, func(store.Link) error { return nil })
		},
		"PutManualActor": func() error {
			_, err := s.PutManualActor(ctx, org, store.ManualActor{
				Principal: "arn:aws:iam::111111111111:user/carol", PrincipalKind: "iam_user",
				ActorKind: "person", ActorID: "carol@example.com", SetBy: "admin@example.com", SetAt: time.Unix(1, 0).UTC(),
			})
			return err
		},
		"RevokeManualActor": func() error {
			return s.RevokeManualActor(ctx, org, 1, "admin@example.com", time.Unix(2, 0).UTC())
		},
		"ManualActors": func() error { _, err := s.ManualActors(ctx, org, true); return err },
	}
	for name, call := range calls {
		if err := call(); err == nil {
			t.Errorf("%s on a closed store succeeded", name)
		}
	}
}
