package storetest

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// ReopenStore is a store that keeps stored answers and deletion records
// (ADR-0022 section 4).
type ReopenStore interface {
	AnswerStore
	store.Reopens
}

// RunReopens runs the deletion record tests against the backend open
// returns: records take a new ingest sequence number shared with no other
// transaction, are read back by sequence range, and stay per org.
func RunReopens(t *testing.T, open func(t *testing.T) ReopenStore) {
	t.Run("SequenceAndRange", func(t *testing.T) { testReopensSequence(t, open(t)) })
	t.Run("OrgIsolation", func(t *testing.T) { testReopensIsolation(t, open(t)) })
}

func changedReopens(t *testing.T, s ReopenStore, org string, after, upTo int64) []store.Link {
	t.Helper()
	var out []store.Link
	if err := s.ChangedReopens(ctx, org, after, upTo, func(l store.Link) error {
		out = append(out, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(out, func(a, b store.Link) int {
		if a.Kind != b.Kind {
			if a.Kind < b.Kind {
				return -1
			}
			return 1
		}
		if a.Value < b.Value {
			return -1
		}
		if a.Value > b.Value {
			return 1
		}
		return 0
	})
	return out
}

func testReopensSequence(t *testing.T, s ReopenStore) {
	if err := s.PutReopens(ctx, "o", nil); err != nil {
		t.Fatal(err)
	}
	if n := topSeq(t, s); n != 0 {
		t.Fatalf("writing no record took number %d", n)
	}
	r := Row("111111111111", "e1", "s1", 1)
	if _, err := s.ReplaceEvents(ctx, []store.EventBatch{{Key: r.EventKey(), Rows: []timeline.Row{r}}}); err != nil {
		t.Fatal(err)
	}
	s1 := topSeq(t, s)
	links := []store.Link{
		{Kind: store.LinkAccessKey, Value: "ASIAKEY0000000000001"},
		{Kind: store.LinkSessionARN, Value: "arn:aws:sts::111111111111:assumed-role/deploy/carol"},
		{Kind: store.LinkIAMUser, Value: "arn:aws:iam::111111111111:user/build-bot"},
	}
	if err := s.PutReopens(ctx, "o", links); err != nil {
		t.Fatal(err)
	}
	s2 := topSeq(t, s)
	if s2 != s1+1 {
		t.Fatalf("top %d after records, want %d (one number per transaction)", s2, s1+1)
	}
	want := slices.Clone(links)
	slices.SortFunc(want, func(a, b store.Link) int {
		if a.Kind < b.Kind {
			return -1
		}
		if a.Kind > b.Kind {
			return 1
		}
		return 0
	})
	if got := changedReopens(t, s, "o", s1, s2); !slices.Equal(got, want) {
		t.Errorf("records %v, want %v", got, want)
	}
	if got := changedReopens(t, s, "o", 0, s1); len(got) != 0 {
		t.Errorf("records below their number: %v", got)
	}
	if got := changedReopens(t, s, "o", s2, s2); len(got) != 0 {
		t.Errorf("empty range returned %v", got)
	}
	// Rows changed in that range: none, records are not rows.
	if got := changedRows(t, s, "o", s1, s2); len(got) != 0 {
		t.Errorf("records showed up as rows: %v", got)
	}
	// A link written again is reported again.
	if err := s.PutReopens(ctx, "o", links[:1]); err != nil {
		t.Fatal(err)
	}
	s3 := topSeq(t, s)
	if got := changedReopens(t, s, "o", s1, s3); len(got) != 4 {
		t.Errorf("records over both writes %v, want 4", got)
	}
}

func testReopensIsolation(t *testing.T, s ReopenStore) {
	if err := s.PutReopens(ctx, "a", []store.Link{{Kind: store.LinkAccessKey, Value: "ASIAKEY0000000000001"}}); err != nil {
		t.Fatal(err)
	}
	top, err := s.TopSeq(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if got := changedReopens(t, s, "b", 0, top); len(got) != 0 {
		t.Errorf("org b sees org a's records %v", got)
	}
	if got := changedReopens(t, s, "a", 0, top); len(got) != 1 {
		t.Errorf("org a records %v", got)
	}
}

// ManualStore is a store that keeps manual actor rows (ADR-0022 section 5).
type ManualStore interface {
	store.Store
	store.ManualActors
}

// RunManualActors runs the manual row tests against the backend open
// returns: rows round-trip with open and bounded ranges, ids increase, a
// revoke is recorded once and hides the row unless every row is asked for,
// and rows stay per org.
func RunManualActors(t *testing.T, open func(t *testing.T) ManualStore) {
	t.Run("RoundTripAndRevoke", func(t *testing.T) { testManualRoundTrip(t, open(t)) })
	t.Run("OrgIsolation", func(t *testing.T) { testManualIsolation(t, open(t)) })
}

func testManualRoundTrip(t *testing.T, s ManualStore) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	a := store.ManualActor{Principal: "arn:aws:iam::111111111111:user/build-bot", PrincipalKind: "iam_user",
		ActorKind: "person", ActorID: "carol@example.com", From: t0, To: t0.AddDate(0, 0, 14),
		Reason: "covering for bob", SetBy: "admin@example.com", SetAt: t0.Add(time.Minute)}
	b := store.ManualActor{Principal: "222222222222", PrincipalKind: "account", ActorKind: "service", ActorID: "backup",
		Reason: "our backup vendor", SetBy: "admin@example.com", SetAt: t0.Add(2 * time.Minute)}
	ia, err := s.PutManualActor(ctx, "o", a)
	if err != nil {
		t.Fatal(err)
	}
	ib, err := s.PutManualActor(ctx, "o", b)
	if err != nil {
		t.Fatal(err)
	}
	if ib <= ia {
		t.Fatalf("ids %d then %d, want increasing", ia, ib)
	}
	got, err := s.ManualActors(ctx, "o", false)
	if err != nil {
		t.Fatal(err)
	}
	a.ID, b.ID = ia, ib
	if len(got) != 2 || !sameManual(got[0], a) || !sameManual(got[1], b) {
		t.Fatalf("rows %+v, want %+v and %+v", got, a, b)
	}
	at := t0.Add(time.Hour)
	if err := s.RevokeManualActor(ctx, "o", ia, "admin@example.com", at); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeManualActor(ctx, "o", ia, "admin@example.com", at); !errors.Is(err, store.ErrManualActorRevoked) {
		t.Fatalf("second revoke: %v, want ErrManualActorRevoked", err)
	}
	if err := s.RevokeManualActor(ctx, "o", ib+100, "admin@example.com", at); !errors.Is(err, store.ErrManualActorNotFound) {
		t.Fatalf("revoke of a missing row: %v, want ErrManualActorNotFound", err)
	}
	live, err := s.ManualActors(ctx, "o", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].ID != ib {
		t.Fatalf("rows in force %+v, want only %d", live, ib)
	}
	all, err := s.ManualActors(ctx, "o", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].RevokedBy != "admin@example.com" || !all[0].RevokedAt.Equal(at) || all[1].RevokedBy != "" {
		t.Fatalf("all rows %+v", all)
	}
}

func testManualIsolation(t *testing.T, s ManualStore) {
	id, err := s.PutManualActor(ctx, "a", store.ManualActor{Principal: "222222222222", PrincipalKind: "account",
		ActorKind: "service", ActorID: "backup", SetBy: "admin@example.com", SetAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ManualActors(ctx, "b", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("org b sees %+v", got)
	}
	if err := s.RevokeManualActor(ctx, "b", id, "admin@example.com", time.Now()); !errors.Is(err, store.ErrManualActorNotFound) {
		t.Fatalf("org b revoked org a's row: %v", err)
	}
}

func sameManual(a, b store.ManualActor) bool {
	return a.ID == b.ID && a.Principal == b.Principal && a.PrincipalKind == b.PrincipalKind && a.ActorKind == b.ActorKind &&
		a.ActorID == b.ActorID && a.From.Equal(b.From) && a.To.Equal(b.To) && a.Reason == b.Reason && a.SetBy == b.SetBy &&
		a.SetAt.Equal(b.SetAt) && a.RevokedBy == b.RevokedBy && a.RevokedAt.Equal(b.RevokedAt)
}
