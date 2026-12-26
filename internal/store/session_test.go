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

// The last session of a key moving to another key leaves no empty entry
// in Memory's key index. The window, ordering, re-delivery and role cases
// every backend shares are in storetest.
func TestSessionsByKeyIndexCleanup(t *testing.T) {
	m := NewMemory()
	for _, s := range []timeline.Session{session("e1", "ASIAEXAMPLEA", 1), session("e3", "ASIAEXAMPLEA", 3), session("e9", "ASIAEXAMPLEB", 9)} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"e1", "e3"} {
		if err := m.PutSession(ctx, "o", session(id, "ASIAEXAMPLEY", 1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := m.sessions["o"].byKey["ASIAEXAMPLEA"]; ok {
		t.Error("empty key left in the index")
	}
	if got, _ := m.SessionsByKey(ctx, "o", "ASIAEXAMPLEY", time.Time{}, time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)); ids(got) != "e1,e3" {
		t.Errorf("moved sessions %q", ids(got))
	}
	if got, _ := all(m, "o"); len(got) != 3 {
		t.Errorf("%d sessions", len(got))
	}
}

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
