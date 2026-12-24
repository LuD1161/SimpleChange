package storetest

import (
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// testPruneSessions: the four keep rules of store.PlanSessionPrune, counted
// the same way by every backend, a dry run that deletes nothing, and a
// second prune that finds nothing more.
func testPruneSessions(t *testing.T, m store.Store) {
	p, ok := m.(store.SessionPruner)
	if !ok {
		t.Skip("backend does not prune sessions")
	}
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	const (
		arnA   = "arn:aws:sts::111111111111:assumed-role/stackset-exec/op-1"
		role1  = "arn:aws:iam::111111111111:role/ci-deploy"
		role2  = "arn:aws:iam::111111111111:role/ci-test"
		gh     = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
		issuer = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef"
	)
	ssoKey := timeline.SSOSignInKey("111111111111", "Admin", "user-0001")
	mk := func(id, key string, issued time.Time, life time.Duration, callerKey string) timeline.Session {
		s := timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: key,
			IssuedAt: issued, Caller: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/example-user", AccessKeyID: callerKey}}
		if life > 0 {
			s.Expires = issued.Add(life)
		}
		return s
	}
	withARN := func(s timeline.Session, arn string) timeline.Session { s.SessionARN = arn; return s }
	withRole := func(s timeline.Session, role string) timeline.Session {
		s.Kind, s.RoleARN, s.Provider = timeline.SessionWebIdentity, role, gh
		return s
	}
	sso := mk("sso", ssoKey, t0, 0, "")
	sso.Kind = timeline.SessionSSOFederate
	sessions := []timeline.Session{
		mk("unused-old", "ASIAUNUSED01", t0, time.Hour, ""),
		mk("ref-key", "ASIAREFKEY01", t0, time.Hour, "ASIAPARENT01"),
		withARN(mk("ref-arn-a", "ASIAREFARNA1", t0, time.Hour, ""), arnA),
		withARN(mk("ref-arn-b", "ASIAREFARNB1", t0.Add(2*time.Hour), time.Hour, ""), arnA),
		mk("chain-parent", "ASIAPARENT01", t0.Add(-time.Hour), time.Hour, "ASIAGRANDPA1"),
		mk("chain-gp", "ASIAGRANDPA1", t0.Add(-2*time.Hour), time.Hour, ""),
		mk("recent", "ASIARECENT01", t0.Add(9*24*time.Hour+12*time.Hour), time.Hour, "ASIARECPAR01"),
		mk("recent-parent", "ASIARECPAR01", t0, time.Hour, ""),
		mk("noexp-recent", "ASIANOEXPR01", t0.Add(8*24*time.Hour), 0, ""),
		mk("noexp-old", "ASIANOEXPO01", t0.Add(7*24*time.Hour), 0, ""),
		sso,
		withRole(mk("wi1-old", "ASIAWI1OLD01", t0, time.Hour, ""), role1),
		withRole(mk("wi1-new", "ASIAWI1NEW01", t0.Add(time.Hour), time.Hour, ""), role1),
		withRole(mk("wi2-old", "ASIAWI2OLD01", t0, time.Hour, ""), role2),
		withRole(mk("wi2-recent", "ASIAWI2REC01", t0.Add(9*24*time.Hour+12*time.Hour), time.Hour, ""), role2),
	}
	for _, s := range sessions {
		must(t, m.PutSession(ctx, "o", s))
	}
	must(t, m.PutSession(ctx, "other", mk("other-org", "ASIAUNUSED01", t0, time.Hour, "")))
	row := func(id string, at time.Time, a timeline.Actor) {
		r := Row("111111111111", id, "arn:aws:iam::111111111111:role/app", 0)
		r.OccurredAt, r.Actor = at, a
		_, err := m.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
		must(t, err)
	}
	row("chg-key", t0.Add(30*time.Minute), timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/app/s1", Type: "AssumedRole", AccessKeyID: "ASIAREFKEY01"})
	row("chg-arn", t0.Add(3*time.Hour), timeline.Actor{SourceIdentity: arnA, Type: "AssumedRole", AccessKeyID: "ASIANOSESSION"})
	row("chg-sso", t0.Add(time.Hour), timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/person",
		Type: "AssumedRole", AccessKeyID: "ASIASSOCALL1", IssuerARN: issuer, OnBehalfOfUserID: "user-0001", SessionCreatedAt: t0})
	newest := t0.Add(10 * 24 * time.Hour)
	row("chg-newest", newest, timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/example-user", Type: "IAMUser"})

	want := store.SessionPruneStats{Before: 15, Pruned: 4, KeptRecent: 3, KeptReferenced: 3, KeptSSO: 1, KeptChain: 3, KeptRoles: 1, Newest: newest}
	keys := make([]string, len(sessions))
	for i, s := range sessions {
		keys[i] = s.AccessKeyID
	}
	ids := func() []string {
		ss, err := sessionsOf(m, "o", keys...)
		must(t, err)
		var out []string
		for _, s := range ss {
			out = append(out, s.EventID)
		}
		slices.Sort(out)
		return out
	}
	all := ids()
	dry, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour, DryRun: true})
	must(t, err)
	if dry != want {
		t.Fatalf("dry run %+v\nwant     %+v", dry, want)
	}
	if got := ids(); !slices.Equal(got, all) {
		t.Fatalf("a dry run deleted sessions: %v", got)
	}
	got, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	must(t, err)
	if got != want {
		t.Fatalf("prune %+v\nwant  %+v", got, want)
	}
	if got.Kept() != 11 {
		t.Errorf("Kept() = %d", got.Kept())
	}
	left := ids()
	for _, gone := range []string{"unused-old", "noexp-old", "wi1-old", "wi2-old"} {
		if slices.Contains(left, gone) {
			t.Errorf("%s kept", gone)
		}
	}
	if len(left) != 11 {
		t.Errorf("left %v", left)
	}
	if other, _ := sessionsOf(m, "other", "ASIAUNUSED01"); len(other) != 1 {
		t.Errorf("another org's session pruned: %d left", len(other))
	}
	roles, err := m.SessionRoles(ctx, "o", timeline.SessionWebIdentity)
	must(t, err)
	if len(roles) != 2 {
		t.Errorf("roles after prune: %+v", roles)
	}
	again, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	must(t, err)
	if again.Pruned != 0 || again.Before != 11 {
		t.Errorf("second prune %+v", again)
	}
	// An org with no sessions prunes nothing.
	if st, err := p.PruneSessions(ctx, "empty", store.SessionPruneOptions{}); err != nil || st.Before != 0 {
		t.Errorf("empty org: %+v %v", st, err)
	}
}
