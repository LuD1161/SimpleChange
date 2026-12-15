package store

import (
	"bytes"
	"strings"
	"testing"
	"time"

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
