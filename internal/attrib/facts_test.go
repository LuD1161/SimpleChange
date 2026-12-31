package attrib

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const (
	factsDeploy = "arn:aws:iam::111111111111:role/deploy"
	factsCI     = "arn:aws:iam::111111111111:role/ci-build"
	factsPod    = "arn:aws:iam::111111111111:role/pod-reader"
	factsBot    = "arn:aws:iam::111111111111:user/build-bot"
	factsCarol  = "arn:aws:iam::111111111111:user/carol"
	githubOIDC  = "token.actions.githubusercontent.com"
	clusterOIDC = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
)

func TestFactsEncodeRoundTripAndDeterminism(t *testing.T) {
	a := Facts{
		PlatformRoles:  []string{"b", "a", "a"},
		OwnersFile:     map[string]string{factsBot: "carol@example.com"},
		TimelineOwners: map[string]string{factsCarol: "carol@example.com"},
		WebRoles:       []store.SessionRole{{RoleARN: factsCI, Provider: githubOIDC}, {RoleARN: factsPod, Provider: clusterOIDC}},
	}
	b := Facts{
		PlatformRoles:  []string{"a", "b"},
		OwnersFile:     map[string]string{factsBot: "carol@example.com"},
		TimelineOwners: map[string]string{factsCarol: "carol@example.com"},
		WebRoles:       []store.SessionRole{{RoleARN: factsPod, Provider: clusterOIDC}, {RoleARN: factsCI, Provider: githubOIDC}},
	}
	ea, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	eb, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ea, eb) {
		t.Fatalf("equal facts encode differently:\n%s\n%s", ea, eb)
	}
	got, ok, err := DecodeFacts(ea)
	if err != nil || !ok {
		t.Fatalf("decode: ok=%v err=%v", ok, err)
	}
	if !slices.Equal(got.PlatformRoles, []string{"a", "b"}) || len(got.WebRoles) != 2 || got.OwnersFile[factsBot] != "carol@example.com" {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestDecodeFactsNoStateOrOtherVersion(t *testing.T) {
	if _, ok, err := DecodeFacts(nil); ok || err != nil {
		t.Fatalf("empty: ok=%v err=%v", ok, err)
	}
	b, _ := json.Marshal(map[string]any{"v": FactsVersion + 1})
	if _, ok, err := DecodeFacts(b); ok || err != nil {
		t.Fatalf("other version: ok=%v err=%v", ok, err)
	}
	if _, _, err := DecodeFacts([]byte("{")); err == nil {
		t.Fatal("broken state: no error")
	}
}

func TestConfigVersion(t *testing.T) {
	a := ConfigVersion([]string{factsDeploy}, map[string]string{factsBot: "carol@example.com"})
	if a != ConfigVersion([]string{factsDeploy, factsDeploy}, map[string]string{factsBot: "carol@example.com"}) {
		t.Fatal("duplicate platform role changed the version")
	}
	if a == ConfigVersion(nil, map[string]string{factsBot: "carol@example.com"}) {
		t.Fatal("platform role removed, same version")
	}
	if a == ConfigVersion([]string{factsDeploy}, map[string]string{factsBot: "dave@example.com"}) {
		t.Fatal("owner changed, same version")
	}
	if ConfigVersion(nil, nil) != ConfigVersion([]string{}, map[string]string{}) {
		t.Fatal("nil and empty differ")
	}
}

func TestConfigFactsKeysLikeTheEngine(t *testing.T) {
	f := ConfigFacts([]string{factsDeploy, "not-an-arn"}, map[string]string{
		"arn:aws:iam::111111111111:user/eng/build-bot": "carol@example.com",
		factsCarol: "",
	})
	k, _ := PlatformRoleKey(factsDeploy)
	if !slices.Equal(f.PlatformRoles, []string{k}) {
		t.Fatalf("platform roles %v", f.PlatformRoles)
	}
	if len(f.OwnersFile) != 1 || f.OwnersFile[factsBot] != "carol@example.com" {
		t.Fatalf("owners file %v", f.OwnersFile)
	}
}

func TestFactsOwnersTimelineWins(t *testing.T) {
	f := Facts{
		OwnersFile:     map[string]string{factsBot: "file@example.com", factsCarol: "carol@example.com"},
		TimelineOwners: map[string]string{factsBot: "tag@example.com"},
	}
	o := f.Owners()
	if o[factsBot] != "tag@example.com" || o[factsCarol] != "carol@example.com" {
		t.Fatalf("owners %v", o)
	}
}

func TestFactLinks(t *testing.T) {
	deployKey, _ := PlatformRoleKey(factsDeploy)
	base := Facts{
		TimelineOwners: map[string]string{factsBot: "carol@example.com"},
		WebRoles:       []store.SessionRole{{RoleARN: factsCI, Provider: githubOIDC}},
	}
	cases := []struct {
		name string
		cur  Facts
		want []store.Link
	}{
		{"nothing changed", base, nil},
		{"platform role added", Facts{PlatformRoles: []string{deployKey}, TimelineOwners: base.TimelineOwners, WebRoles: base.WebRoles},
			[]store.Link{RoleLink(factsDeploy)}},
		{"first web identity session of a role", Facts{TimelineOwners: base.TimelineOwners,
			WebRoles: []store.SessionRole{{RoleARN: factsCI, Provider: githubOIDC}, {RoleARN: factsPod, Provider: clusterOIDC}}},
			[]store.Link{RoleLink(factsPod)}},
		{"role lost its last web identity session", Facts{TimelineOwners: base.TimelineOwners},
			[]store.Link{RoleLink(factsCI)}},
		{"role gained a second provider", Facts{TimelineOwners: base.TimelineOwners,
			WebRoles: []store.SessionRole{{RoleARN: factsCI, Provider: githubOIDC}, {RoleARN: factsCI, Provider: clusterOIDC}}},
			[]store.Link{RoleLink(factsCI)}},
		{"owner tag replaced", Facts{TimelineOwners: map[string]string{factsBot: "dave@example.com"}, WebRoles: base.WebRoles},
			[]store.Link{UserLink(factsBot)}},
		{"owner tag removed or user deleted", Facts{WebRoles: base.WebRoles},
			[]store.Link{UserLink(factsBot)}},
		{"owners file names a new user", Facts{TimelineOwners: base.TimelineOwners, WebRoles: base.WebRoles,
			OwnersFile: map[string]string{factsCarol: "carol@example.com"}},
			[]store.Link{UserLink(factsCarol)}},
		{"owners file entry hidden by the timeline tag", Facts{TimelineOwners: base.TimelineOwners, WebRoles: base.WebRoles,
			OwnersFile: map[string]string{factsBot: "file@example.com"}},
			nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := FactLinks(&base, &c.cur)
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			back := FactLinks(&c.cur, &base)
			if !slices.Equal(back, c.want) {
				t.Fatalf("reverse: got %v, want %v", back, c.want)
			}
		})
	}
}

func TestRoleAndUserLinks(t *testing.T) {
	k, _ := PlatformRoleKey(factsDeploy)
	if RoleLink(factsDeploy).Value != k {
		t.Fatalf("role link %v, platform key %s", RoleLink(factsDeploy), k)
	}
	if RoleLink("x").Value != "x" || RoleLink("x").Kind != store.LinkRole {
		t.Fatal("unparsable role ARN not kept")
	}
	if UserLink("arn:aws:iam::111111111111:user/eng/build-bot") != UserLink(factsBot) {
		t.Fatal("user link keeps the path")
	}
}

// ownerRows is a store.Timeline that serves EntityRows from a map.
type ownerRows struct {
	store.Timeline
	rows map[string][]timeline.Row
	read []string
}

func (o *ownerRows) EntityRows(_ context.Context, _ string, subject string) ([]timeline.Row, error) {
	o.read = append(o.read, subject)
	return o.rows[subject], nil
}

func tagsRow(at time.Time, action string, tags string) timeline.Row {
	r := timeline.Row{OccurredAt: at, Action: action, Outcome: timeline.OutcomeSuccess}
	if tags != "" {
		r.Changed = []timeline.Changed{{Path: "tags", After: json.RawMessage(tags), AfterKnown: true}}
	}
	return r
}

func TestUpdateTimelineOwnersMatchesFullRead(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	st := &ownerRows{rows: map[string][]timeline.Row{
		factsBot:   {tagsRow(t0, "create", `[{"key":"owner","value":"carol@example.com"}]`), tagsRow(t0.Add(time.Hour), "update", `[{"key":"owner","value":"dave@example.com"}]`)},
		factsCarol: {tagsRow(t0, "create", `[{"key":"owner","value":"carol@example.com"}]`), tagsRow(t0.Add(time.Hour), "delete", "")},
	}}
	prev := map[string]string{factsBot: "carol@example.com", factsCarol: "carol@example.com", "arn:aws:iam::111111111111:user/other": "x@example.com"}
	got, err := UpdateTimelineOwners(context.Background(), st, "org", prev,
		[]string{factsBot, factsCarol, factsBot, factsDeploy})
	if err != nil {
		t.Fatal(err)
	}
	if got[factsBot] != "dave@example.com" {
		t.Fatalf("bot owner %q", got[factsBot])
	}
	if _, ok := got[factsCarol]; ok {
		t.Fatal("deleted user keeps an owner")
	}
	if got["arn:aws:iam::111111111111:user/other"] != "x@example.com" {
		t.Fatal("an unchanged user lost its owner")
	}
	if prev[factsBot] != "carol@example.com" {
		t.Fatal("prev modified")
	}
	if !slices.Equal(st.read, []string{factsBot, factsCarol}) {
		t.Fatalf("read %v: want each changed user once, no role", st.read)
	}
}
