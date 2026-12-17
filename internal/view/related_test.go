package view

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// An access key's create, update and delete are rows on the key, with its
// user in related (hub ADR-0002 rule 4: "so the user's timeline still lists
// the key"). The user's timeline lists them, marked as related, and they
// change nothing of the user's own timeline: rows, lifetimes and before
// values are those the user's rows alone give, and Reader.All (what export
// reads) does not add them. A group membership, which writes a row on each
// side, is not listed twice. Synthetic ids.
func TestRelatedRowsOnTheUser(t *testing.T) {
	const (
		user  = "arn:aws:iam::111111111111:user/dave"
		group = "arn:aws:iam::111111111111:group/ops"
		key   = "AKIAEXAMPLEDAVE00001"
	)
	on := func(subj, et string) opt {
		return func(r *timeline.Row) { r.Subject, r.EntityKey, r.EntityType = subj, "aws:"+subj, et }
	}
	rel := func(s string) opt { return func(r *timeline.Row) { r.Related = append(r.Related, s) } }
	failed := func(r *timeline.Row) { r.Outcome, r.ErrorCode = timeline.OutcomeFailure, "AccessDenied" }
	events := [][]timeline.Row{
		{mk("u-create", 0, "create", on(user, "iam_user"))},
		{mk("u-tag", 1, "update", on(user, "iam_user"), pathAfter("tags", "", `[]`))},
		{mk("k-create", 2, "create", on(key, "iam_access_key"), rel(user))},
		{mk("k-off", 3, "update", on(key, "iam_access_key"), rel("arn:aws:iam::111111111111:user/eng/dave"), pathAfter("status", "", `"Inactive"`))},
		{mk("k-on", 4, "update", on(key, "iam_access_key"), rel(user), pathAfter("status", "", `"Active"`), failed)},
		{mk("k-delete", 5, "delete", on(key, "iam_access_key"), rel(user))},
		{mk("g-user", 6, "update", on(user, "iam_user"), rel(group), pathAfter("groups", timeline.OpAdd, `"ops"`)),
			mk("g-group", 6, "update", on(group, "iam_group"), rel(user), pathAfter("members", timeline.OpAdd, `"dave"`))},
		{mk("u-delete", 7, "delete", on(user, "iam_user"))},
		{mk("other", 8, "create", on("AKIAEXAMPLEOTHER0001", "iam_access_key"), rel("arn:aws:iam::111111111111:user/erin"))},
	}
	m := store.NewMemory()
	for _, ev := range events {
		for i := range ev {
			ev[i].SourceEventID = ev[0].SourceEventID // one event, its rows on each side
		}
		if _, err := m.ReplaceEvent(ctx, ev[0].EventKey(), "", ev); err != nil {
			t.Fatal(err)
		}
	}
	tel := &telemetry.Read{}
	rd := &Reader{Store: m, Rules: rs, Tel: tel}
	plain, err := rd.Entity(ctx, "o", user)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rd.Entity(ctx, "o", user)
	if err != nil {
		t.Fatal(err)
	}
	if err := rd.WithRelated(ctx, "o", got); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, rr := range got.RelatedRows {
		ids = append(ids, rr.Row.Row.SourceEventID)
		if rr.ViaType != "iam_access_key" || rr.ViaSubject != key || rr.Lifetime != got.Incarnations[0].ID {
			t.Errorf("%s: via %s %s in lifetime %q", rr.Row.Row.SourceEventID, rr.ViaType, rr.ViaSubject, rr.Lifetime)
		}
	}
	if want := []string{"k-create", "k-off", "k-on", "k-delete"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("related rows %v, want %v", ids, want)
	}
	// The key's rows keep the key's own before values.
	keyEnt, err := rd.Entity(ctx, "o", key)
	if err != nil {
		t.Fatal(err)
	}
	for i := range keyEnt.Rows {
		if !reflect.DeepEqual(got.RelatedRows[i].Row, keyEnt.Rows[i]) {
			t.Errorf("related row %d differs from the key's own view:\n%+v\n%+v", i, got.RelatedRows[i].Row, keyEnt.Rows[i])
		}
	}
	// The user's own timeline is unchanged.
	got.RelatedRows = nil
	if !reflect.DeepEqual(got, plain) {
		t.Errorf("WithRelated changed the user's timeline:\n%+v\nwant\n%+v", got, plain)
	}
	if len(plain.Incarnations) != 1 || len(plain.Rows) != 4 {
		t.Errorf("user: %d lifetimes, %d rows", len(plain.Incarnations), len(plain.Rows))
	}
	if tel.RelatedRows.Load() != 4 {
		t.Errorf("related_rows counted %d", tel.RelatedRows.Load())
	}
	all, err := rd.All(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if len(e.RelatedRows) != 0 {
			t.Errorf("All filled related rows of %s", e.Subject)
		}
	}
	// A key row after the user's delete falls in no lifetime of the user.
	late := mk("k-late", 9, "update", on(key, "iam_access_key"), rel(user), pathAfter("status", "", `"Inactive"`))
	if _, err := m.ReplaceEvent(ctx, late.EventKey(), "", []timeline.Row{late}); err != nil {
		t.Fatal(err)
	}
	if err := rd.WithRelated(ctx, "o", got); err != nil {
		t.Fatal(err)
	}
	if n := len(got.RelatedRows); n != 5 || got.RelatedRows[4].Lifetime != "" {
		t.Errorf("late row: %d rows, %+v", n, got.RelatedRows[n-1])
	}
	if err := (&Reader{Store: failingStore{m}, Rules: rs}).WithRelated(ctx, "o", got); err == nil {
		t.Error("store error not returned")
	}
}

// failingStore fails to read an entity's rows.
type failingStore struct{ *store.Memory }

func (failingStore) EntityRows(context.Context, string, string) ([]timeline.Row, error) {
	return nil, errors.New("down")
}

// A failed access-key call with no key id is a failed update of the user's
// accessKeys. It moves nothing: no lifetime starts or ends at it, and the
// before of the user's next write of that path still comes from the last
// successful one.
func TestFailedKeyRowMovesNothing(t *testing.T) {
	keys := func(r *timeline.Row) {
		r.Changed = append(r.Changed, timeline.Changed{Path: "accessKeys"})
	}
	base := []timeline.Row{
		mk("c", 1, "create", pathAfter("accessKeys", "", `[]`)),
		mk("w", 5, "update", pathAfter("accessKeys", "", `["AKIAEXAMPLEDAVE00001"]`)),
	}
	with := []timeline.Row{
		mk("f0", 0, "update", keys, failed), // before any lifetime
		base[0],
		mk("f1", 2, "update", keys, failed),
		base[1],
		mk("f2", 6, "update", keys, failed),
	}
	plain, got := Build("o", subject, base, all, rs, nil), Build("o", subject, with, all, rs, nil)
	if len(got.Incarnations) != 1 || got.Incarnations[0].ID != plain.Incarnations[0].ID || got.Incarnations[0].Ended != nil {
		t.Errorf("lifetimes %+v, want %+v", got.Incarnations, plain.Incarnations)
	}
	if b := before(t, got, "w", "accessKeys"); !b.Known || b.From != "c" {
		t.Errorf("before of w %+v, want from the create", b)
	}
	if incOf(got, "f0") != "" || incOf(got, "f1") != plain.Incarnations[0].ID {
		t.Errorf("failed rows placed %q and %q", incOf(got, "f0"), incOf(got, "f1"))
	}
}
