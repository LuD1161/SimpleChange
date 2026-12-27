package storetest

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// PruneSessionsMatchesMemory: a SQL store's PruneSessions reads only the
// old sessions the planner could keep. On random session graphs (role chains, shared session ARNs, Identity Center
// sign-ins, roles with and without recent sessions, sessions without an
// expiry) it must keep exactly the sessions, with exactly the counts, that
// the in-memory store keeps when it hands every session to the planner.
func PruneSessionsMatchesMemory(t *testing.T, open func(t *testing.T) store.Store) {
	t.Helper()
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var total store.SessionPruneStats
	for seed := uint64(1); seed <= 40; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 7))
			sessions, rows := randomGraph(r, base)
			mem := store.NewMemory()
			d := open(t)
			p, ok := d.(store.SessionPruner)
			if !ok {
				t.Fatalf("%T does not prune sessions", d)
			}
			gen, hasGen := d.(store.Generation) // the SQL stores; Memory has none
			for _, s := range []store.Store{mem, d} {
				for _, se := range sessions {
					if err := s.PutSession(ctx, "o", se); err != nil {
						t.Fatal(err)
					}
				}
				for _, row := range rows {
					if _, err := s.ReplaceEvent(ctx, row.EventKey(), row.NormalizerVersion, []timeline.Row{row}); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, dry := range []bool{true, false} {
				o := store.SessionPruneOptions{Grace: time.Duration(r.IntN(48)+1) * time.Hour, DryRun: dry}
				want, err := mem.PruneSessions(ctx, "o", o)
				if err != nil {
					t.Fatal(err)
				}
				got, err := p.PruneSessions(ctx, "o", o)
				if err != nil {
					t.Fatal(err)
				}
				want.Newest, got.Newest = want.Newest.UTC(), got.Newest.UTC()
				if !dry {
					total.Pruned += got.Pruned
					total.KeptReferenced += got.KeptReferenced
					total.KeptSSO += got.KeptSSO
					total.KeptChain += got.KeptChain
					total.KeptRoles += got.KeptRoles
					total.KeptRecent += got.KeptRecent
				}
				got.Timing = store.PruneTiming{}
				if got != want {
					t.Fatalf("dry=%v stats\n got %+v\nwant %+v", dry, got, want)
				}
				if a, b := keptIDs(t, mem, sessions), keptIDs(t, d, sessions); !reflect.DeepEqual(a, b) {
					t.Fatalf("dry=%v kept\n got %v\nwant %v", dry, b, a)
				}
			}
			if hasGen {
				if g, _ := gen.Generation(ctx, "o"); g == 0 {
					t.Error("an applied prune did not bump the generation")
				}
			}
		})
	}
	// The graphs must exercise every rule, or the comparison proves little.
	if total.Pruned == 0 || total.KeptReferenced == 0 || total.KeptSSO == 0 || total.KeptChain == 0 || total.KeptRoles == 0 || total.KeptRecent == 0 {
		t.Errorf("a rule never fired: %+v", total)
	}
}

// randomGraph builds sessions whose callers sign with other sessions' keys
// or name their session ARNs, and changes that use some of them.
func randomGraph(r *rand.Rand, base time.Time) ([]timeline.Session, []timeline.Row) {
	n := 30 + r.IntN(60)
	roles := []string{"", "arn:aws:iam::111111111111:role/ci", "arn:aws:iam::111111111111:role/deploy", "arn:aws:iam::111111111111:role/read"}
	kinds := []string{timeline.SessionAssumeRole, timeline.SessionAssumeRole, timeline.SessionWebIdentity, timeline.SessionSSORoleCredentials}
	var out []timeline.Session
	key := func(i int) string { return fmt.Sprintf("ASIAEXAMPLE%05d", i) }
	arn := func(i int) string { return fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/deploy/s%d", i%7) }
	for i := 0; i < n; i++ {
		s := Session(fmt.Sprintf("ev-%03d", i), key(i), 0)
		if i == 0 { // an Identity Center sign-in, keyed as the SSO join looks it up
			s.AccessKeyID = timeline.SSOSignInKey("111111111111", "Admin", "user-0001")
		}
		s.IssuedAt = base.Add(time.Duration(r.IntN(30*24)) * time.Hour)
		s.Kind = kinds[r.IntN(len(kinds))]
		s.RoleARN = roles[r.IntN(len(roles))]
		if r.IntN(3) == 0 {
			s.Provider = "arn:aws:iam::111111111111:oidc-provider/token.actions.example.com"
		}
		if r.IntN(4) > 0 {
			s.Expires = s.IssuedAt.Add(time.Duration(r.IntN(12)+1) * time.Hour)
		}
		if r.IntN(2) == 0 {
			s.SessionARN = arn(i)
		}
		s.Caller = timeline.Actor{}
		switch r.IntN(4) {
		case 0:
			// A chained caller: stored inline, its key and often its
			// session ARN pointing up the chain.
			s.Caller.AccessKeyID = key(r.IntN(n))
			if r.IntN(2) == 0 {
				s.Caller.SourceIdentity = arn(r.IntN(n))
			}
			if r.IntN(4) == 0 { // an Identity Center session's call: it names session 0's sign-in
				s.Caller.IssuerARN = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef"
				s.Caller.OnBehalfOfUserID, s.Caller.SessionCreatedAt = "user-0001", base
			}
		case 1:
			s.Caller.SourceIdentity = arn(r.IntN(n))
		case 2:
			s.Caller.AccessKeyID = "AKIAEXAMPLEUSER"
		}
		out = append(out, s)
	}
	var rows []timeline.Row
	for i := 0; i < n/3; i++ {
		row := Row("111111111111", fmt.Sprintf("ch-%03d", i), fmt.Sprintf("subj-%d", i%5), 0)
		row.OccurredAt = base.Add(time.Duration(r.IntN(31*24)) * time.Hour)
		switch r.IntN(3) {
		case 0:
			row.Actor.AccessKeyID = key(r.IntN(n))
		case 1:
			row.Actor.SourceIdentity = arn(r.IntN(n))
		}
		rows = append(rows, row)
	}
	return out, rows
}

// keptIDs lists the event IDs of the given sessions still stored.
func keptIDs(t *testing.T, s store.Store, all []timeline.Session) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, se := range all {
		got, err := s.SessionsByKey(ctx, "o", se.AccessKeyID, time.Time{}, FarFuture)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range got {
			seen[g.EventID] = true
		}
	}
	var ids []string
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
