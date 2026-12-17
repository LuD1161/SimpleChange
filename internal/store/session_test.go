package store

import (
	"bytes"
	"slices"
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
	got, _ := m.Sessions(ctx, "o")
	if len(got) != 2 || got[0].EventID != "e1" || got[1].EventID != "e2" {
		t.Fatalf("sessions %+v", got)
	}
	if other, _ := m.Sessions(ctx, "other"); len(other) != 0 {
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
	if got2, _ := back.Sessions(ctx, "o"); len(got2) != 2 || got2[1].AccessKeyID != "ASIAEXAMPLEB" {
		t.Errorf("reloaded %+v", got2)
	}
	bad := `{"schema":"` + SnapshotSchema + `"}` + "\n" + `{"kind":"session","org":"o","session":{"source_event_id":"x"}}` + "\n"
	if err := NewMemory().Load(strings.NewReader(bad)); err == nil {
		t.Error("a session line without a key loaded")
	}
}

// A later change to the store, a re-delivery or an earlier session, must
// not show through the slice a caller of Sessions holds.
func TestSessionsCallerSliceStable(t *testing.T) {
	m := NewMemory()
	for _, s := range []timeline.Session{session("e1", "ASIAEXAMPLEA", 1), session("e3", "ASIAEXAMPLEC", 3)} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	lent, _ := m.Sessions(ctx, "o")
	// Re-delivery of e1 with another key, and an earlier session that puts
	// the table out of order.
	changed := session("e1", "ASIAEXAMPLEZ", 1)
	for _, s := range []timeline.Session{changed, session("e0", "ASIAEXAMPLE0", 0)} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	if len(lent) != 2 || lent[0].AccessKeyID != "ASIAEXAMPLEA" || lent[1].EventID != "e3" {
		t.Errorf("lent slice changed under its holder: %+v", lent)
	}
	got, _ := m.Sessions(ctx, "o")
	if len(got) != 3 || got[0].EventID != "e0" || got[1].AccessKeyID != "ASIAEXAMPLEZ" || got[2].EventID != "e3" {
		t.Errorf("sessions %+v", got)
	}
	// An out-of-order put after a lend re-sorts a copy, not the lent slice.
	lent2, _ := m.Sessions(ctx, "o")
	if err := m.PutSession(ctx, "o", session("e-1", "ASIAEXAMPLEM", -1)); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := m.Save(&buf); err != nil {
		t.Fatal(err)
	}
	if lent2[0].EventID != "e0" || len(lent2) != 3 {
		t.Errorf("lent slice re-sorted: %+v", lent2)
	}
	if i := strings.Index(buf.String(), `"e-1"`); i < 0 || i > strings.Index(buf.String(), `"e0"`) {
		t.Errorf("snapshot not in session order:\n%s", buf.String())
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

// Sessions shares its result with the store (one copy of a large table);
// the store must still read the same sessions after the call.
func TestSessionsSharedWithStore(t *testing.T) {
	m := NewMemory()
	for _, s := range []timeline.Session{session("e2", "ASIAEXAMPLEB", 2), session("e1", "ASIAEXAMPLEA", 1)} {
		if err := m.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	first, _ := m.Sessions(ctx, "o")
	second, _ := m.Sessions(ctx, "o")
	if !slices.EqualFunc(first, second, func(a, b timeline.Session) bool { return a.EventID == b.EventID && a.AccessKeyID == b.AccessKeyID }) {
		t.Errorf("sessions changed between reads: %+v %+v", first, second)
	}
}
