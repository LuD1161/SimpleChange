package storetest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// testSessionsByKeyWindow: one key's sessions within the issue-time window,
// both ends included, across months; ties on issue time sort by event id
// then tenant, bytewise; a re-delivery under another key moves the
// session; another org sees nothing.
func testSessionsByKeyWindow(t *testing.T, m store.Store) {
	at := func(day, sec int) time.Time { return time.Date(2026, 10, day, 0, 0, sec, 0, time.UTC) }
	mk := func(id, tenant, key string, issued time.Time) timeline.Session {
		s := Session(id, key, 0)
		s.Tenant, s.IssuedAt = tenant, issued
		return s
	}
	for _, s := range []timeline.Session{
		mk("e2", "111111111111", "ASIAEXAMPLEK", at(5, 0)),
		mk("E1", "111111111111", "ASIAEXAMPLEK", at(5, 0)), // tie on time: "E1" < "e2" bytewise
		mk("e2", "000000000000", "ASIAEXAMPLEK", at(5, 0)), // tie on time and id: tenant decides
		mk("e0", "111111111111", "ASIAEXAMPLEK", time.Date(2025, 9, 30, 23, 0, 0, 0, time.UTC)),
		mk("e9", "111111111111", "ASIAEXAMPLEK", at(20, 0)),
		mk("x1", "111111111111", "ASIAEXAMPLEOTHER", at(5, 0)),
	} {
		must(t, m.PutSession(ctx, "o", s))
	}
	ids := func(ss []timeline.Session) string {
		var out []string
		for _, s := range ss {
			out = append(out, s.EventID+"@"+s.Tenant[:1])
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		key      string
		from, to time.Time
		want     string
	}{
		{"ASIAEXAMPLEK", at(5, 0), at(5, 0), "E1@1 e2@0 e2@1"},               // both ends included, ties in byte order
		{"ASIAEXAMPLEK", at(5, 1), at(20, 0), "e9@1"},                        // a bound one second past excludes
		{"ASIAEXAMPLEK", time.Time{}, at(5, 0), "e0@1 E1@1 e2@0 e2@1"},       // no lower bound, across months
		{"ASIAEXAMPLEK", time.Time{}, FarFuture, "e0@1 E1@1 e2@0 e2@1 e9@1"}, // everything
		{"ASIAEXAMPLEK", at(21, 0), at(31, 0), ""},
		{"ASIAEXAMPLEOTHER", time.Time{}, FarFuture, "x1@1"},
		{"ASIAEXAMPLENONE", time.Time{}, FarFuture, ""},
	} {
		got, err := m.SessionsByKey(ctx, "o", c.key, c.from, c.to)
		must(t, err)
		if ids(got) != c.want {
			t.Errorf("%s [%v, %v]: %q, want %q", c.key, c.from, c.to, ids(got), c.want)
		}
	}
	if got, _ := m.SessionsByKey(ctx, "other", "ASIAEXAMPLEK", time.Time{}, FarFuture); len(got) != 0 {
		t.Errorf("another org sees %d sessions", len(got))
	}
	// A caller's change to what it was given never reaches the store.
	lent, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEOTHER", time.Time{}, FarFuture)
	if len(lent) == 1 {
		lent[0].EventID = "changed"
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEOTHER", time.Time{}, FarFuture); ids(got) != "x1@1" {
		t.Errorf("a caller's change reached the store: %q", ids(got))
	}
	// A re-delivery of e9 under another key moves it, and a slice a caller
	// was given before keeps the session as it was.
	held, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEK", time.Time{}, FarFuture)
	must(t, m.PutSession(ctx, "o", mk("e9", "111111111111", "ASIAEXAMPLEZ", at(20, 0))))
	if ids(held) != "e0@1 E1@1 e2@0 e2@1 e9@1" || held[4].AccessKeyID != "ASIAEXAMPLEK" {
		t.Errorf("a held slice changed after re-delivery: %q %+v", ids(held), held)
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEK", time.Time{}, FarFuture); ids(got) != "e0@1 E1@1 e2@0 e2@1" {
		t.Errorf("after re-delivery K has %q", ids(got))
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEZ", time.Time{}, FarFuture); ids(got) != "e9@1" {
		t.Errorf("after re-delivery Z has %q", ids(got))
	}
}

// testSessionRoles: the distinct (role ARN, provider) pairs of one session
// kind, sorted by role ARN then provider, bytewise; sessions with no role
// name none; a re-delivery that changes the role drops the old pair once
// no session names it; another org sees nothing.
func testSessionRoles(t *testing.T, m store.Store) {
	const (
		gh    = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
		samlZ = "arn:aws:iam::111111111111:saml-provider/z"
		samlY = "arn:aws:iam::111111111111:saml-provider/Y"
		roleA = "arn:aws:iam::111111111111:role/a"
		roleB = "arn:aws:iam::111111111111:role/B"
	)
	mk := func(id, kind, role, provider string) timeline.Session {
		s := Session(id, "ASIA"+strings.ToUpper(id), 1)
		s.Kind, s.RoleARN, s.Provider = kind, role, provider
		return s
	}
	for _, s := range []timeline.Session{
		mk("w1", timeline.SessionWebIdentity, roleA, gh),
		mk("w2", timeline.SessionWebIdentity, roleA, gh), // same pair: listed once
		mk("w3", timeline.SessionWebIdentity, roleB, gh),
		mk("s1", timeline.SessionSAML, roleA, samlZ),
		mk("s2", timeline.SessionSAML, roleA, samlY),
		mk("s3", timeline.SessionSAML, "", "p"), // names no role
		mk("a1", timeline.SessionAssumeRole, roleA, ""),
		mk("a2", timeline.SessionAssumeRole, roleB, ""),
		mk("n1", timeline.SessionToken, "", ""),
	} {
		must(t, m.PutSession(ctx, "o", s))
	}
	roles := func(org, kind string) string {
		rs, err := m.SessionRoles(ctx, org, kind)
		must(t, err)
		return fmt.Sprint(rs)
	}
	for _, c := range []struct{ kind, want string }{
		{timeline.SessionWebIdentity, "[{" + roleB + " " + gh + "} {" + roleA + " " + gh + "}]"},
		{timeline.SessionSAML, "[{" + roleA + " " + samlY + "} {" + roleA + " " + samlZ + "}]"},
		{timeline.SessionAssumeRole, "[{" + roleB + " } {" + roleA + " }]"},
		{timeline.SessionToken, "[]"},
	} {
		if got := roles("o", c.kind); got != c.want {
			t.Errorf("%s roles %s, want %s", c.kind, got, c.want)
		}
	}
	// w3 re-delivered with role a: no session names role B any more.
	must(t, m.PutSession(ctx, "o", mk("w3", timeline.SessionWebIdentity, roleA, gh)))
	if got, want := roles("o", timeline.SessionWebIdentity), "[{"+roleA+" "+gh+"}]"; got != want {
		t.Errorf("after re-delivery %s, want %s", got, want)
	}
	if got := roles("other", timeline.SessionWebIdentity); got != "[]" {
		t.Errorf("another org sees %s", got)
	}
}
