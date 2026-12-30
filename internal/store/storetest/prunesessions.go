package storetest

import (
	"fmt"
	"slices"
	"strings"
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
	dry.Timing = store.PruneTiming{}
	if dry != want {
		t.Fatalf("dry run %+v\nwant     %+v", dry, want)
	}
	if got := ids(); !slices.Equal(got, all) {
		t.Fatalf("a dry run deleted sessions: %v", got)
	}
	got, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	must(t, err)
	got.Timing = store.PruneTiming{}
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

// testPruneSessionsSkips: the two early returns every backend takes. With
// nothing issued and expired a grace before the newest event the prune
// reads nothing (Skipped nothing_expired); with Growth set it skips its
// full pass until the org gained that share of the sessions the last full
// pass kept, and the sessions it would delete wait, untouched.
func testPruneSessionsSkips(t *testing.T, m store.Store) {
	p, ok := m.(store.SessionPruner)
	if !ok {
		t.Skip("backend does not prune sessions")
	}
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	mk := func(id string, at time.Time) timeline.Session {
		return timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIA" + id,
			IssuedAt: at, Expires: at.Add(time.Hour), Caller: timeline.Actor{SourceIdentity: "ecs-tasks.amazonaws.com"}}
	}
	put := func(ids ...string) {
		for _, id := range ids {
			at := t0
			if id[0] == 'r' { // recent
				at = t0.Add(72 * time.Hour)
			}
			must(t, m.PutSession(ctx, "o", mk(id, at)))
		}
	}
	left := func() int {
		n := 0
		for _, id := range []string{"old1", "old2", "old3", "rec1", "rec2", "rec3", "rec4"} {
			ss, err := sessionsOf(m, "o", "ASIA"+id)
			must(t, err)
			n += len(ss)
		}
		return n
	}
	o := store.SessionPruneOptions{Grace: 24 * time.Hour, Growth: 0.5}

	put("old1")
	st, err := p.PruneSessions(ctx, "o", o)
	must(t, err)
	if st.Skipped != store.PruneSkippedNothingExpired || st.Before != 0 || st.Pruned != 0 || !st.Newest.Equal(t0) {
		t.Fatalf("one fresh session: %+v", st)
	}
	put("rec1", "rec2", "rec3", "rec4")
	// No full pass yet, so the gate is open.
	st, err = p.PruneSessions(ctx, "o", o)
	must(t, err)
	if st.Skipped != "" || st.Before != 5 || st.Pruned != 1 || left() != 4 {
		t.Fatalf("first full pass: %+v, %d left", st, left())
	}
	// One new session, under half of the 4 kept: skipped, nothing deleted.
	put("old2")
	if st, err = p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != store.PruneSkippedTooSoon || st.Pruned != 0 || left() != 5 {
		t.Fatalf("one new session: %+v %v, %d left", st, err, left())
	}
	// A dry run with Growth unset always plans, and records nothing.
	if st, err = p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour, DryRun: true}); err != nil || st.Skipped != "" || st.Pruned != 1 || left() != 5 {
		t.Fatalf("dry run: %+v %v, %d left", st, err, left())
	}
	// Two new sessions, half of 4: the full pass runs.
	put("old3")
	if st, err = p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != "" || st.Pruned != 2 || left() != 4 {
		t.Fatalf("two new sessions: %+v %v, %d left", st, err, left())
	}
	// Every old session is gone, so the first check returns.
	if st, err = p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != store.PruneSkippedNothingExpired {
		t.Fatalf("nothing old left: %+v %v", st, err)
	}
	// One more old session: too few for the gate, but Growth zero runs
	// the full pass whatever was added.
	put("old1")
	if st, err = p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != store.PruneSkippedTooSoon {
		t.Fatalf("one more: %+v %v", st, err)
	}
	if st, err = p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err != nil || st.Skipped != "" || st.Before != 5 || st.Pruned != 1 || left() != 4 {
		t.Fatalf("growth zero: %+v %v, %d left", st, err, left())
	}
}

// testPruneSessionsFewExpired: with MinExpired set the prune skips its full
// pass while the sessions issued before the cutoff, less the old ones the
// last full pass kept, are under that share of the org's sessions; the
// sessions it would delete wait, untouched, and a later full pass deletes
// exactly what one without the gate deletes.
func testPruneSessionsFewExpired(t *testing.T, m store.Store) {
	p, ok := m.(store.SessionPruner)
	if !ok {
		t.Skip("backend does not prune sessions")
	}
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	recent := t0.Add(72 * time.Hour)
	var keys []string
	put := func(id string, at time.Time) {
		s := timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIA" + id,
			IssuedAt: at, Expires: at.Add(time.Hour), Caller: timeline.Actor{SourceIdentity: "ecs-tasks.amazonaws.com"}}
		must(t, m.PutSession(ctx, "o", s))
		keys = append(keys, s.AccessKeyID)
	}
	left := func() int {
		ss, err := sessionsOf(m, "o", keys...)
		must(t, err)
		return len(ss)
	}
	for i := range 18 {
		put(fmt.Sprintf("rec%02d", i), recent.Add(time.Duration(i)*time.Minute))
	}
	// A change uses old0, so every full pass keeps it.
	put("old0", t0)
	r := Row("111111111111", "chg-0001", "arn:aws:s3:::example-bucket", 0)
	r.OccurredAt, r.Actor = recent, timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAold0"}
	_, err := m.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
	must(t, err)
	o := store.SessionPruneOptions{Grace: 24 * time.Hour, MinExpired: 0.1}

	// Before any full pass the kept count is zero: one old of 19 is under
	// a tenth, so the pass waits.
	st, err := p.PruneSessions(ctx, "o", o)
	must(t, err)
	if st.Skipped != store.PruneSkippedFewExpired || st.ExpiredEstimate != 1 || st.Pruned != 0 || left() != 19 {
		t.Fatalf("one old of 19: %+v, %d left", st, left())
	}
	// Two of 20: a tenth, so the full pass runs and keeps old0.
	put("old1", t0.Add(time.Minute))
	if st, err = p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != "" || st.ExpiredEstimate != 2 || st.Pruned != 1 || left() != 19 {
		t.Fatalf("two old of 20: %+v %v, %d left", st, err, left())
	}
	// old0 stays old and kept, so it is not counted again: one deletable
	// of 21 waits even though two sessions were issued before the cutoff.
	put("old2", t0.Add(2*time.Minute))
	put("rec18", recent.Add(18*time.Minute))
	if st, err = p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != store.PruneSkippedFewExpired || st.ExpiredEstimate != 1 || left() != 21 {
		t.Fatalf("one deletable of 21: %+v %v, %d left", st, err, left())
	}
	// MinExpired zero runs the full pass whatever is old.
	if st, err = p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err != nil || st.Skipped != "" || st.Pruned != 1 || left() != 20 {
		t.Fatalf("min expired zero: %+v %v, %d left", st, err, left())
	}
}

// testPruneSessionsSteadyState: a long-lived store fed an hour at a time
// for four days, with the cleanup ingest runs (Growth and MinExpired set,
// at their defaults) after every
// hour. It covers role chains (a session assumed with another session's
// credentials), changes that name a session by ARN, Identity Center
// sign-ins, and late files (an hour that brings a day-old change together
// with its session and the session's parent). Every sixth hour, every
// session a stored change can reach, directly or up its chain, and every
// recent session must still be stored. At the end, one full pass leaves
// exactly what a store pruned in full after every hour leaves.
func testPruneSessionsSteadyState(t *testing.T, m store.Store) {
	p, ok := m.(store.SessionPruner)
	if !ok {
		t.Skip("backend does not prune sessions")
	}
	ref := store.NewMemory()
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	const issuer = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef"
	type sess struct {
		s      timeline.Session
		parent string // key of the session whose credentials assumed it
	}
	var all []sess
	byKey := map[string]sess{}
	needed := map[string]bool{} // keys a stored change reaches
	var mark func(key string)
	mark = func(key string) {
		if needed[key] {
			return
		}
		needed[key] = true
		if s, ok := byKey[key]; ok && s.parent != "" {
			mark(s.parent)
		}
	}
	nextChange := 0
	putSession := func(s timeline.Session, parent string) {
		for _, st := range []store.Store{m, ref} {
			must(t, st.PutSession(ctx, "o", s))
		}
		all = append(all, sess{s, parent})
		byKey[s.AccessKeyID] = sess{s, parent}
	}
	putChange := func(at time.Time, a timeline.Actor) {
		nextChange++
		r := Row("111111111111", fmt.Sprintf("chg-%04d", nextChange), "arn:aws:s3:::example-bucket", 0)
		r.OccurredAt, r.Actor = at, a
		for _, st := range []store.Store{m, ref} {
			_, err := st.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
			must(t, err)
		}
	}
	session := func(id string, at time.Time, parent string) timeline.Session {
		s := timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIA" + id,
			IssuedAt: at, Expires: at.Add(time.Hour), RoleARN: "arn:aws:iam::111111111111:role/svc",
			SessionARN: "arn:aws:sts::111111111111:assumed-role/svc/" + id,
			Caller:     timeline.Actor{SourceIdentity: "ecs-tasks.amazonaws.com", Type: "AWSService"}}
		if parent != "" {
			s.Caller = timeline.Actor{Type: "AssumedRole", AccessKeyID: parent,
				SourceIdentity: "arn:aws:sts::111111111111:assumed-role/svc/" + strings.TrimPrefix(parent, "ASIA")}
		}
		return s
	}
	var skipped, ran, pruned int
	for h := 0; h < 96; h++ {
		at := t0.Add(time.Duration(h) * time.Hour)
		for i := 0; i < 8; i++ {
			id := fmt.Sprintf("h%02d-%02d", h, i)
			parent := ""
			if i%4 == 3 { // chained from the session before it
				parent = fmt.Sprintf("ASIAh%02d-%02d", h, i-1)
			}
			putSession(session(id, at.Add(time.Duration(i)*time.Minute), parent), parent)
		}
		// A change signed by the hour's chained session (so its parent is
		// needed too), and every third hour one naming a session by ARN.
		k := fmt.Sprintf("ASIAh%02d-07", h)
		putChange(at.Add(20*time.Minute), timeline.Actor{Type: "AssumedRole", AccessKeyID: k, SourceIdentity: byKey[k].s.SessionARN})
		mark(k)
		if h%3 == 0 {
			k := fmt.Sprintf("ASIAh%02d-01", h)
			putChange(at.Add(30*time.Minute), timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAUNKNOWN", SourceIdentity: byKey[k].s.SessionARN})
			mark(k)
		}
		// Every ten hours a late file: a change from 30 hours back, with
		// its session and that session's parent, both long expired.
		if h%10 == 9 && h >= 30 {
			lt := at.Add(-30 * time.Hour)
			pid, cid := fmt.Sprintf("late%02d-p", h), fmt.Sprintf("late%02d-c", h)
			putSession(session(pid, lt, ""), "")
			putSession(session(cid, lt.Add(time.Minute), "ASIA"+pid), "ASIA"+pid)
			putChange(lt.Add(5*time.Minute), timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIA" + cid})
			mark("ASIA" + cid)
		}
		// An Identity Center sign-in, used by a change on day two.
		if h == 30 {
			sso := timeline.Session{Tenant: "111111111111", EventID: "sso-1", Kind: timeline.SessionSSOFederate,
				AccessKeyID: timeline.SSOSignInKey("111111111111", "Admin", "user-0001"), IssuedAt: at,
				Caller: timeline.Actor{SourceIdentity: "person@example.com"}}
			putSession(sso, "")
			putChange(at.Add(10*time.Minute), timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIASSOCALL1",
				SourceIdentity: "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/person",
				IssuerARN:      issuer, OnBehalfOfUserID: "user-0001", SessionCreatedAt: at})
			mark(sso.AccessKeyID)
		}
		st, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour, Growth: store.DefaultSessionPruneGrowth,
			MinExpired: store.DefaultSessionPruneMinExpired})
		must(t, err)
		if _, err := ref.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err != nil {
			t.Fatal(err)
		}
		switch st.Skipped {
		case "":
			ran++
			pruned += st.Pruned
		case store.PruneSkippedTooSoon, store.PruneSkippedFewExpired:
			skipped++
		}
		// Checked every sixth hour (and the last): a lookup per session
		// reads the whole JSONL state.
		if h%6 != 5 && h != 95 {
			continue
		}
		newest := at.Add(30 * time.Minute)
		for _, s := range all {
			recent := store.SessionRecent(&s.s, newest, 24*time.Hour)
			if !needed[s.s.AccessKeyID] && !recent {
				continue
			}
			got, err := m.SessionsByKey(ctx, "o", s.s.AccessKeyID, time.Time{}, FarFuture)
			must(t, err)
			if len(got) != 1 {
				t.Fatalf("hour %d: session %s (needed %v, recent %v) is gone", h, s.s.EventID, needed[s.s.AccessKeyID], recent)
			}
		}
	}
	if ran < 3 || skipped < 20 || pruned == 0 {
		t.Fatalf("the gate did not both skip and run: %d full passes (%d pruned), %d skipped", ran, pruned, skipped)
	}
	// One full pass now leaves what pruning in full every hour left.
	if _, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, len(all))
	for i, s := range all {
		keys[i] = s.s.AccessKeyID
	}
	ids := func(s store.Store) []string {
		ss, err := sessionsOf(s, "o", keys...)
		must(t, err)
		var out []string
		for _, x := range ss {
			out = append(out, x.EventID)
		}
		slices.Sort(out)
		return out
	}
	if got, want := ids(m), ids(ref); !slices.Equal(got, want) {
		t.Fatalf("after a final full pass\n got %v\nwant %v", got, want)
	}
}

// PruneSessionsInterrupted checks a SQL store's prune against a writer that
// stores a change between its reads and its deletes. hook and batch are
// the store's test hook (run before each delete transaction) and its batch
// size; the test sets and restores them. The prune plans with the change
// absent, so it would delete the session the change uses: it must notice
// the org's generation moved, stop before that delete, and report
// Interrupted; the next prune keeps the session.
func PruneSessionsInterrupted(t *testing.T, m store.Store, hook *func(int), batch *int) {
	t.Helper()
	p := m.(store.SessionPruner)
	defer func(h func(int), b int) { *hook, *batch = h, b }(*hook, *batch)
	*batch = 2
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var keys []string
	for i := 0; i < 6; i++ {
		s := Session(fmt.Sprintf("old-%d", i), fmt.Sprintf("ASIAOLD%05d", i), 0)
		s.IssuedAt, s.Expires = t0.Add(time.Duration(i)*time.Minute), t0.Add(time.Hour)
		must(t, m.PutSession(ctx, "o", s))
		keys = append(keys, s.AccessKeyID)
	}
	recent := Session("recent", "ASIARECENT0001", 0)
	recent.IssuedAt = t0.Add(72 * time.Hour)
	must(t, m.PutSession(ctx, "o", recent))
	// Before the second delete transaction, a change that uses the
	// fifth old session arrives.
	*hook = func(b int) {
		if b != 1 {
			return
		}
		r := Row("111111111111", "late-change", "arn:aws:s3:::example-bucket", 0)
		r.OccurredAt = t0.Add(10 * time.Minute)
		r.Actor = timeline.Actor{Type: "AssumedRole", AccessKeyID: keys[4]}
		_, err := m.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
		must(t, err)
	}
	st, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	must(t, err)
	if !st.Interrupted || st.Pruned != 2 {
		t.Fatalf("prune with a write between its batches: %+v", st)
	}
	if ss, _ := sessionsOf(m, "o", keys[4]); len(ss) != 1 {
		t.Fatal("the session the new change uses was deleted")
	}
	*hook = nil
	st, err = p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	must(t, err)
	if st.Interrupted || st.Pruned != 3 || st.KeptReferenced != 1 {
		t.Fatalf("next prune: %+v", st)
	}
	if ss, _ := sessionsOf(m, "o", keys...); len(ss) != 1 || ss[0].AccessKeyID != keys[4] {
		t.Fatalf("left %+v", ss)
	}
}

// PruneSessionsInterruptedBeforeDeletes checks a SQL store's prune against
// a writer that lands during its reads, after the generation read and
// before the first delete transaction (hook and batch as for
// PruneSessionsInterrupted). Once the write stores a change that uses an
// old session, once it stores only a session assumed with an old session's
// key. Both times the prune must report Interrupted, delete nothing, and
// count the interruptions in a row; the next prune keeps both sessions and
// resets the count.
func PruneSessionsInterruptedBeforeDeletes(t *testing.T, m store.Store, hook *func(int), batch *int) {
	t.Helper()
	p := m.(store.SessionPruner)
	defer func(h func(int), b int) { *hook, *batch = h, b }(*hook, *batch)
	*batch = 2
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var keys []string
	for i := 0; i < 6; i++ {
		s := Session(fmt.Sprintf("old-%d", i), fmt.Sprintf("ASIAOLD%05d", i), 0)
		s.IssuedAt, s.Expires = t0.Add(time.Duration(i)*time.Minute), t0.Add(time.Hour)
		must(t, m.PutSession(ctx, "o", s))
		keys = append(keys, s.AccessKeyID)
	}
	recent := Session("recent", "ASIARECENT0001", 0)
	recent.IssuedAt = t0.Add(72 * time.Hour)
	must(t, m.PutSession(ctx, "o", recent))
	left := func() int {
		ss, err := sessionsOf(m, "o", keys...)
		must(t, err)
		return len(ss)
	}
	writes := []func(){
		func() { // a change signed with the second old session's key
			r := Row("111111111111", "late-change", "arn:aws:s3:::example-bucket", 0)
			r.OccurredAt = t0.Add(10 * time.Minute)
			r.Actor = timeline.Actor{Type: "AssumedRole", AccessKeyID: keys[1]}
			_, err := m.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
			must(t, err)
		},
		func() { // only a session, assumed with the third old session's key
			s := Session("chained", "ASIACHAINED0001", 0)
			s.IssuedAt = t0.Add(72 * time.Hour)
			s.Caller = timeline.Actor{Type: "AssumedRole", AccessKeyID: keys[2]}
			must(t, m.PutSession(ctx, "o", s))
		},
	}
	// The write lands before the first delete transaction, whatever its
	// number (a batch with nothing to delete has none).
	once := func(w func()) func(int) {
		done := false
		return func(int) {
			if !done {
				done = true
				w()
			}
		}
	}
	for i, w := range writes {
		*hook = once(w)
		st, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
		must(t, err)
		if !st.Interrupted || st.Pruned != 0 || st.ConsecutiveInterrupted != i+1 || left() != 6 {
			t.Fatalf("write %d during the reads: %+v, %d of 6 old sessions left", i, st, left())
		}
	}
	*hook = nil
	st, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	must(t, err)
	if st.Interrupted || st.Pruned != 4 || st.KeptReferenced != 1 || st.KeptChain != 1 || left() != 2 {
		t.Fatalf("next prune: %+v, %d left", st, left())
	}
	// The finished pass reset the count: the next interruption is the first.
	writes[0] = func() {
		s := Session("chained-2", "ASIACHAINED0002", 0)
		s.IssuedAt = t0.Add(73 * time.Hour)
		must(t, m.PutSession(ctx, "o", s))
	}
	old := Session("old-6", "ASIAOLD00006", 0)
	old.IssuedAt, old.Expires = t0.Add(time.Hour), t0.Add(2*time.Hour)
	must(t, m.PutSession(ctx, "o", old))
	*hook = once(writes[0])
	if st, err := p.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err != nil || !st.Interrupted || st.ConsecutiveInterrupted != 1 {
		t.Fatalf("after a finished pass: %+v %v", st, err)
	}
}

// PruneSessionsGateAfterDBPrune checks that db prune (dbPrune, applied
// with the given start) resets the session prune's growth gate: a gated
// prune right after a full pass skips, but after db prune deleted sessions
// it runs its full pass, since the sessions added since the last pass can
// no longer be counted from it.
func PruneSessionsGateAfterDBPrune(t *testing.T, m store.Store, dbPrune func(start time.Time) error) {
	t.Helper()
	p := m.(store.SessionPruner)
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	put := func(id string, at time.Time) {
		s := Session(id, "ASIA"+id, 0)
		s.IssuedAt, s.Expires = at, at.Add(time.Hour)
		must(t, m.PutSession(ctx, "o", s))
	}
	// Two months back (db prune deletes them), one old session a change
	// keeps, and recent ones.
	for i := 0; i < 3; i++ {
		put(fmt.Sprintf("ANCIENT%d", i), t0.AddDate(0, -2, 0).Add(time.Duration(i)*time.Minute))
	}
	put("USED0", t0.Add(50*time.Hour))
	for i := 0; i < 4; i++ {
		put(fmt.Sprintf("RECENT%d", i), t0.Add(80*time.Hour+time.Duration(i)*time.Minute))
	}
	// Changes inside db prune's window use every old session, so the
	// session prune keeps them all and db prune is what deletes the
	// ancient ones.
	for i, k := range []string{"ASIAUSED0", "ASIAANCIENT0", "ASIAANCIENT1", "ASIAANCIENT2"} {
		r := Row("111111111111", fmt.Sprintf("chg-%d", i), "arn:aws:s3:::example-bucket", 0)
		r.OccurredAt, r.Actor = t0.Add(80*time.Hour), timeline.Actor{Type: "AssumedRole", AccessKeyID: k}
		_, err := m.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
		must(t, err)
	}
	o := store.SessionPruneOptions{Grace: 24 * time.Hour, Growth: store.DefaultSessionPruneGrowth}
	st, err := p.PruneSessions(ctx, "o", o)
	must(t, err)
	if st.Skipped != "" || st.KeptReferenced != 4 {
		t.Fatalf("first prune: %+v", st)
	}
	if st, err := p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != store.PruneSkippedTooSoon {
		t.Fatalf("gated prune right after: %+v %v", st, err)
	}
	must(t, dbPrune(t0))
	if st, err := p.PruneSessions(ctx, "o", o); err != nil || st.Skipped != "" || st.KeptReferenced != 1 {
		t.Fatalf("gated prune after db prune: %+v %v", st, err)
	}
}
