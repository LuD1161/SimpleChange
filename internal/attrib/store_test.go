package attrib

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var ctx = context.Background()

func userRow(id, user, action, tags string, sec int) timeline.Row {
	r := timeline.Row{OrgID: "o", Source: timeline.SourceCloudTrail, SourceTenant: "111111111111", SourceEventID: id,
		Subject: "arn:aws:iam::111111111111:user/" + user, OccurredAt: t0.Add(time.Duration(sec) * time.Second),
		Outcome: timeline.OutcomeSuccess, Action: action, Actor: timeline.Actor{Type: "Root", SourceIdentity: "arn:aws:iam::111111111111:root"}}
	if tags != "" {
		r.Changed = []timeline.Changed{{Path: "tags", After: json.RawMessage(tags), AfterKnown: true}}
	}
	return r
}

func put(t *testing.T, m store.Store, rows ...timeline.Row) {
	t.Helper()
	for _, r := range rows {
		if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOwnersAndStore(t *testing.T) {
	m := store.NewMemory()
	put(t, m,
		userRow("c1", "ana", "create", `[{"key":"team","value":"x"},{"key":"email","value":"ana@example.com"},{"key":"owner","value":"lead@example.com"}]`, 1),
		userRow("c2", "bob", "create", `[{"key":"display_name","value":"Bob"}]`, 2),
		userRow("c3", "gone", "create", `[{"key":"owner","value":"g@example.com"}]`, 3),
		userRow("d3", "gone", "delete", "", 4),
		userRow("c4", "odd", "create", `{"not":"a list"}`, 5),
	)
	failed := userRow("c5", "fail", "create", `[{"key":"owner","value":"f@example.com"}]`, 6)
	failed.Outcome = timeline.OutcomeFailure
	put(t, m, failed)
	owners, err := OwnersFromTimeline(ctx, m, "o")
	if err != nil {
		t.Fatal(err)
	}
	if len(owners) != 1 || owners["arn:aws:iam::111111111111:user/ana"] != "lead@example.com" {
		t.Errorf("owners %v", owners)
	}
	path := filepath.Join(t.TempDir(), "owners.json")
	if err := os.WriteFile(path, []byte(`{"arn:aws:iam::111111111111:user/ana":"other@example.com","arn:aws:iam::111111111111:user/old":"old@example.com","x":""}`), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := OwnerMap{}
	if err := extra.LoadOwners(path); err != nil {
		t.Fatal(err)
	}
	if err := extra.LoadOwners(path + ".missing"); err == nil {
		t.Error("missing file loaded")
	}
	if err := m.PutSession(ctx, "o", timeline.Session{EventID: "s", AccessKeyID: "ASIAEXAMPLE", Kind: timeline.SessionAssumeRole, IssuedAt: t0}); err != nil {
		t.Fatal(err)
	}
	eng, err := NewForStore(ctx, m, "o", Options{Owners: extra, Tel: &Telemetry{}})
	if err != nil {
		t.Fatal(err)
	}
	if p, _, _ := eng.owners.Owner("arn:aws:iam::111111111111:user/ana"); p != "lead@example.com" {
		t.Errorf("the timeline's owner should win, got %s", p)
	}
	if p, _, _ := eng.owners.Owner("arn:aws:iam::111111111111:user/old"); p != "old@example.com" {
		t.Errorf("inventory owner %s", p)
	}
	if s, ok := eng.session("ASIAEXAMPLE", t0); !ok || s.EventID != "s" {
		t.Error("sessions not loaded")
	}
	evs, err := AttributeStore(ctx, m, "o", eng)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 6 || evs[0].SourceEventID != "c1" || evs[0].Attribution.ActorKind != KindRoot || !evs[0].Write || evs[5].Write {
		t.Errorf("events %+v", evs)
	}
	if eng.tel.Writes.Load() != 5 {
		t.Errorf("writes counted %d", eng.tel.Writes.Load())
	}
	broken := failing{m}
	if _, err := NewForStore(ctx, broken, "o", Options{}); err == nil {
		t.Error("store error not returned")
	}
	if _, err := AttributeStore(ctx, broken, "o", eng); err == nil {
		t.Error("store error not returned")
	}
	if _, err := OwnersFromTimeline(ctx, failing{nil}, "o"); err == nil {
		t.Error("store error not returned")
	}
	if _, err := NewForStore(ctx, noSessions{m}, "o", Options{}); err == nil {
		t.Error("session error not returned")
	}
	// A failed lookup while attributing fails the read; it is not taken
	// for an access key with no session.
	tel := &Telemetry{}
	eng, err = NewForStore(ctx, lookupFails{m}, "o", Options{Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := eng.session("ASIAEXAMPLE", t0); ok || eng.Err() == nil {
		t.Error("lookup error not kept")
	}
	if tel.SessionLookupErrors.Load() == 0 {
		t.Error("lookup error not counted")
	}
	if _, err := AttributeStore(ctx, lookupFails{m}, "o", eng); err == nil {
		t.Error("lookup error not returned")
	}
}

type lookupFails struct{ *store.Memory }

func (lookupFails) SessionsByKey(context.Context, string, string, time.Time, time.Time) ([]timeline.Session, error) {
	return nil, errors.New("down")
}

type failing struct{ *store.Memory }

func (f failing) Subjects(ctx context.Context, org string) ([]string, error) {
	if f.Memory == nil {
		return nil, errors.New("down")
	}
	return f.Memory.Subjects(ctx, org)
}

func (failing) EntityRows(context.Context, string, string) ([]timeline.Row, error) {
	return nil, errors.New("down")
}

func (failing) SessionRoles(context.Context, string, string) ([]store.SessionRole, error) {
	return nil, nil
}

type noSessions struct{ *store.Memory }

func (noSessions) SessionRoles(context.Context, string, string) ([]store.SessionRole, error) {
	return nil, errors.New("down")
}

// TestStoreIAMPathSubjects: an attributed event names the role by its
// lifetime's full ARN, as export does; a role re-created under another
// path gets the new ARN.
func TestStoreIAMPathSubjects(t *testing.T) {
	m := store.NewMemory()
	role := func(id, action, path string, sec int) timeline.Row {
		r := userRow(id, "x", action, "", sec)
		r.Subject, r.EntityKey, r.SubjectPath = "arn:aws:iam::111111111111:role/app", "aws:arn:aws:iam::111111111111:role/app", path
		return r
	}
	put(t, m, role("c1", "create", "/service/", 1), role("u1", "update", "", 2), role("d1", "delete", "", 3), role("c2", "create", "/app/", 4))
	evs, err := AttributeStore(ctx, m, "o", New(Options{}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"c1": "role/service/app", "u1": "role/service/app", "d1": "role/service/app", "c2": "role/app/app"}
	if len(evs) != len(want) {
		t.Fatalf("%d events", len(evs))
	}
	for _, ev := range evs {
		if len(ev.Subjects) != 1 || ev.Subjects[0] != "arn:aws:iam::111111111111:"+want[ev.SourceEventID] {
			t.Errorf("%s: %v", ev.SourceEventID, ev.Subjects)
		}
	}
}

// An IAM user created under a path (user/eng/dave) with an owner tag is
// attributed to the owner at low confidence, as design-v1 §5 says for an
// IAM user mapped to a person by tag. The owner map is keyed by the
// name-only user, as the timeline keys IAM users, while the user's own
// calls carry the pathed ARN; the lookup used to compare the two as they
// were and left such a user unattributed (drift-audit repro D25, synthetic).
func TestPathedIAMUserOwnerTag(t *testing.T) {
	m := store.NewMemory()
	dave := userRow("c-dave", "dave", "create", `[{"key":"owner","value":"dave@example.com"}]`, 1)
	dave.SubjectPath = "/eng/"
	put(t, m, dave, userRow("c-erin", "erin", "create", `[{"key":"owner","value":"erin@example.com"}]`, 3))
	eng, err := NewForStore(ctx, m, "o", Options{})
	if err != nil {
		t.Fatal(err)
	}
	caller := func(arn string) Input {
		return Input{Tenant: "111111111111", OccurredAt: t0, Write: true,
			Actor: timeline.Actor{Type: "IAMUser", SourceIdentity: arn, AccessKeyID: "AKIAEXAMPLEDAVE00001"}}
	}
	for arn, want := range map[string]string{
		"arn:aws:iam::111111111111:user/eng/dave": "dave@example.com",
		"arn:aws:iam::111111111111:user/erin":     "erin@example.com",
	} {
		got := eng.Attribute(caller(arn))
		if got.ActorKind != KindPerson || got.ActorID != want || got.Confidence != Low || got.Rule != RuleIAMUserOwnerTag {
			t.Errorf("%s: %s %q %s %s (%s), want person %s low iam_user_owner_tag", arn, got.ActorKind, got.ActorID, got.Confidence, got.Rule, got.Unattributed, want)
		}
	}
	// An owners file may name the user with its path; it joins the same user.
	path := filepath.Join(t.TempDir(), "owners.json")
	if err := os.WriteFile(path, []byte(`{"arn:aws:iam::111111111111:user/ops/svc-backup":"ops@example.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := OwnerMap{}
	if err := inv.LoadOwners(path); err != nil {
		t.Fatal(err)
	}
	for _, arn := range []string{"arn:aws:iam::111111111111:user/ops/svc-backup", "arn:aws:iam::111111111111:user/svc-backup"} {
		if p, _, ok := inv.Owner(arn); !ok || p != "ops@example.com" {
			t.Errorf("owners file, %s: %q %v", arn, p, ok)
		}
	}
	if _, _, ok := inv.Owner("arn:aws:iam::222222222222:user/ops/svc-backup"); ok {
		t.Error("an owner leaked to another account's user of the same name")
	}
}
