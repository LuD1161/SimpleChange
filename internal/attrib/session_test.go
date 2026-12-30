package attrib

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// TestSessionWindow: the engine joins a key to the latest session issued
// no later than the call (plus skew), whether the session could still sign
// the call or expired long before, and the store-backed engine answers
// exactly as the engine over a slice does.
func TestSessionWindow(t *testing.T) {
	caller := timeline.Actor{Type: "Root", SourceIdentity: "arn:aws:iam::111111111111:root"}
	mk := func(id, key string, issued time.Duration, kind string) timeline.Session {
		s := timeline.Session{Tenant: "111111111111", EventID: id, Kind: kind, AccessKeyID: key, IssuedAt: t0.Add(issued),
			Expires: t0.Add(issued + store.MaxSessionLifetime), RoleARN: "arn:aws:iam::111111111111:role/app", Caller: caller}
		if kind == timeline.SessionWebIdentity {
			s.Provider, s.Subject = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com", "repo:example-org/infra:ref:refs/heads/main"
			s.RoleARN = "arn:aws:iam::111111111111:role/ci"
		}
		return s
	}
	sessions := []timeline.Session{
		mk("old", "ASIAEXAMPLEOLD", 0, timeline.SessionAssumeRole),
		// Two records claim one key: the later one before the call wins.
		mk("twice-a", "ASIAEXAMPLETWICE", 0, timeline.SessionAssumeRole),
		mk("twice-b", "ASIAEXAMPLETWICE", 20*time.Hour, timeline.SessionAssumeRole),
		mk("future", "ASIAEXAMPLEFUTURE", 100*time.Hour, timeline.SessionAssumeRole),
		mk("ci", "ASIAEXAMPLECI", 0, timeline.SessionWebIdentity),
	}
	m := store.NewMemory()
	for _, s := range sessions {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	tel := &Telemetry{}
	byStore, err := NewForStore(ctx, m, "o", Options{Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	bySlice := New(Options{Sessions: sessions})
	at := t0.Add(48 * time.Hour)
	cases := []struct {
		key, want string
		late      bool
	}{
		{"ASIAEXAMPLEOLD", "old", true}, // issued 48h before: only the unbounded lookup finds it
		{"ASIAEXAMPLETWICE", "twice-b", false},
		{"ASIAEXAMPLEFUTURE", "", false}, // issued after the call
		{"ASIAEXAMPLENONE", "", false},
	}
	for _, c := range cases {
		s, ok, _ := byStore.session(c.key, "", at)
		if ok != (c.want != "") || s.EventID != c.want {
			t.Errorf("%s: got %q %v, want %q", c.key, s.EventID, ok, c.want)
		}
		if ok && (lateNote(&s, at) != "") != c.late {
			t.Errorf("%s: late note %q", c.key, lateNote(&s, at))
		}
		s2, ok2, _ := bySlice.session(c.key, "", at)
		if ok2 != ok || !reflect.DeepEqual(s, s2) {
			t.Errorf("%s: store engine %+v, slice engine %+v", c.key, s, s2)
		}
	}
	// A call just inside the skew before the issue still joins.
	if s, ok, _ := byStore.session("ASIAEXAMPLEFUTURE", "", t0.Add(100*time.Hour-sessionSkew)); !ok || s.EventID != "future" {
		t.Error("skew not allowed for")
	}
	if !byStore.ciRoles["arn:aws:iam::111111111111:role/ci"] || len(byStore.ciRoles) != 1 {
		t.Errorf("ci roles %v", byStore.ciRoles)
	}
	if !reflect.DeepEqual(byStore.ciRoles, bySlice.ciRoles) {
		t.Errorf("ci roles differ: %v %v", byStore.ciRoles, bySlice.ciRoles)
	}
	// OLD, FUTURE and NONE miss the bounded lookup and ask again; TWICE
	// and the skew call find theirs in it.
	if n, u := tel.SessionLookups.Load(), tel.SessionLookupsUnbounded.Load(); n != 8 || u != 3 {
		t.Errorf("lookups %d, unbounded %d", n, u)
	}
	if r := tel.SessionLookupRows.Load(); r != 3 {
		t.Errorf("rows %d", r)
	}
	snap := tel.Snapshot()
	var hist uint64
	for k, v := range snap["session_lookup_latency_us_histogram"] {
		if !strings.HasPrefix(k, "lt_") && !strings.HasPrefix(k, "ge_") {
			t.Errorf("bucket %q", k)
		}
		hist += v
	}
	if hist != 8 || snap["totals"]["session_lookups"] != 8 {
		t.Errorf("snapshot %v", snap)
	}
}
