package store

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func session(id, key string, sec int) timeline.Session {
	return timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: key,
		IssuedAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC), Caller: timeline.Actor{SourceIdentity: "caller"}}
}

func TestSessions(t *testing.T) {
	m := NewMemory()
	if err := m.PutSession(ctx, "o", timeline.Session{EventID: "e"}); err == nil {
		t.Error("a session without a key was accepted")
	}
	for _, s := range []timeline.Session{session("e2", "ASIAEXAMPLEB", 2), session("e1", "ASIAEXAMPLEA", 1), session("e1", "ASIAEXAMPLEA", 1)} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := all(m, "o")
	if len(got) != 2 || got[0].EventID != "e1" || got[1].EventID != "e2" {
		t.Fatalf("sessions %+v", got)
	}
	if other, _ := all(m, "other"); len(other) != 0 {
		t.Errorf("another org sees %d sessions", len(other))
	}
	var buf bytes.Buffer
	if err := m.Save(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"kind":"session"`) || strings.Contains(buf.String(), "sessionToken") {
		t.Errorf("snapshot:\n%s", buf.String())
	}
	back := NewMemory()
	if err := back.Load(&buf); err != nil {
		t.Fatal(err)
	}
	if got2, _ := all(back, "o"); len(got2) != 2 || got2[1].AccessKeyID != "ASIAEXAMPLEB" {
		t.Errorf("reloaded %+v", got2)
	}
	bad := `{"schema":"` + SnapshotSchema + `"}` + "\n" + `{"kind":"session","org":"o","session":{"source_event_id":"x"}}` + "\n"
	if err := NewMemory().Load(strings.NewReader(bad)); err == nil {
		t.Error("a session line without a key loaded")
	}
}

// all returns an org's sessions in snapshot order, for tests.
func all(m *Memory, org string) ([]timeline.Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []timeline.Session
	for _, p := range m.sessions[org].sortedLocked() {
		out = append(out, *p)
	}
	return out, nil
}

func ids(ss []timeline.Session) string {
	var out []string
	for _, s := range ss {
		out = append(out, s.EventID)
	}
	return strings.Join(out, ",")
}

// SessionsByKey reads one key's sessions through the index, within the
// issue-time window, sorted; a re-delivery under another key moves the
// session, and a caller's copy never changes under it.
func TestSessionsByKey(t *testing.T) {
	m := NewMemory()
	for _, s := range []timeline.Session{session("e3", "ASIAEXAMPLEA", 3), session("e1", "ASIAEXAMPLEA", 1),
		session("e2", "ASIAEXAMPLEA", 2), session("e9", "ASIAEXAMPLEB", 9)} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	at := func(sec int) time.Time { return time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC) }
	for _, c := range []struct {
		key      string
		from, to time.Time
		want     string
	}{
		{"ASIAEXAMPLEA", time.Time{}, at(10), "e1,e2,e3"},
		{"ASIAEXAMPLEA", at(2), at(3), "e2,e3"}, // both ends included
		{"ASIAEXAMPLEA", time.Time{}, at(1), "e1"},
		{"ASIAEXAMPLEA", at(4), at(10), ""},
		{"ASIAEXAMPLEB", time.Time{}, at(10), "e9"},
		{"ASIAEXAMPLEC", time.Time{}, at(10), ""},
	} {
		got, err := m.SessionsByKey(ctx, "o", c.key, c.from, c.to)
		if err != nil || ids(got) != c.want {
			t.Errorf("%s [%v, %v]: %q %v, want %q", c.key, c.from, c.to, ids(got), err, c.want)
		}
	}
	if got, _ := m.SessionsByKey(ctx, "other", "ASIAEXAMPLEA", time.Time{}, at(10)); len(got) != 0 {
		t.Errorf("another org sees %d sessions", len(got))
	}
	lent, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEA", time.Time{}, at(10))
	// Re-delivery of e2 under another key.
	if err := m.PutSession(ctx, "o", session("e2", "ASIAEXAMPLEZ", 2)); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEA", time.Time{}, at(10)); ids(got) != "e1,e3" {
		t.Errorf("after re-delivery A has %q", ids(got))
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEZ", time.Time{}, at(10)); ids(got) != "e2" {
		t.Errorf("after re-delivery Z has %q", ids(got))
	}
	if ids(lent) != "e1,e2,e3" || lent[1].AccessKeyID != "ASIAEXAMPLEA" {
		t.Errorf("caller's copy changed: %+v", lent)
	}
	lent[0].EventID = "changed"
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEA", time.Time{}, at(10)); ids(got) != "e1,e3" {
		t.Errorf("a caller's change reached the store: %q", ids(got))
	}
	// The last session of a key moves away: the key is gone.
	for _, id := range []string{"e1", "e3"} {
		if err := m.PutSession(ctx, "o", session(id, "ASIAEXAMPLEY", 1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := m.sessions["o"].byKey["ASIAEXAMPLEA"]; ok {
		t.Error("empty key left in the index")
	}
	if got, _ := all(m, "o"); len(got) != 4 {
		t.Errorf("%d sessions", len(got))
	}
}

func TestSessionRoles(t *testing.T) {
	m := NewMemory()
	gh := "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
	mk := func(id, kind, role, provider string) timeline.Session {
		s := session(id, "ASIA"+id, 1)
		s.Kind, s.RoleARN, s.Provider = kind, role, provider
		return s
	}
	for _, s := range []timeline.Session{
		mk("w1", timeline.SessionWebIdentity, "arn:aws:iam::111111111111:role/deploy", gh),
		mk("w2", timeline.SessionWebIdentity, "arn:aws:iam::111111111111:role/deploy", gh),
		mk("w3", timeline.SessionWebIdentity, "arn:aws:iam::111111111111:role/build", gh),
		mk("a1", timeline.SessionAssumeRole, "arn:aws:iam::111111111111:role/admin", ""),
		mk("n1", timeline.SessionToken, "", ""),
	} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	roles := func(kind string) string {
		rs, err := m.SessionRoles(ctx, "o", kind)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rs {
			out = append(out, roleName(r.RoleARN)+"@"+r.Provider)
		}
		return strings.Join(out, ",")
	}
	if got := roles(timeline.SessionWebIdentity); got != "build@"+gh+",deploy@"+gh {
		t.Errorf("web identity roles %q", got)
	}
	if got := roles(timeline.SessionAssumeRole); got != "admin@" {
		t.Errorf("assume role roles %q", got)
	}
	// A re-delivery that changes the role drops the old pair once no
	// session names it.
	if err := m.PutSession(ctx, "o", mk("w3", timeline.SessionWebIdentity, "arn:aws:iam::111111111111:role/deploy", gh)); err != nil {
		t.Fatal(err)
	}
	if got := roles(timeline.SessionWebIdentity); got != "deploy@"+gh {
		t.Errorf("after re-delivery %q", got)
	}
	if rs, _ := m.SessionRoles(ctx, "other", timeline.SessionWebIdentity); len(rs) != 0 {
		t.Errorf("another org sees %v", rs)
	}
}

func roleName(arn string) string { return arn[strings.LastIndexByte(arn, '/')+1:] }

func TestInternSession(t *testing.T) {
	mk := func() timeline.Session {
		s := session("e1", "ASIAEXAMPLEA", 1)
		s.RoleARN = strings.Repeat("r", 3) + ":role/x"
		s.Caller.Evidence = []string{"userIdentity." + "arn"}
		return s
	}
	a, b := mk(), mk()
	InternSession(&a)
	InternSession(&b)
	if a.RoleARN != b.RoleARN || unsafeData(a.RoleARN) != unsafeData(b.RoleARN) || unsafeData(a.Caller.Evidence[0]) != unsafeData(b.Caller.Evidence[0]) {
		t.Error("repeated strings not shared")
	}
	if a.EventID != "e1" || a.AccessKeyID != "ASIAEXAMPLEA" {
		t.Errorf("values changed: %+v", a)
	}
}

func unsafeData(s string) *byte { return unsafe.StringData(s) }
