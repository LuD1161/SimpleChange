package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// actor set, list and revoke on SQLite: rows round-trip, a revoke is kept in
// the audit trail, and bad input is a usage error.
func TestActorCommands(t *testing.T) {
	migratedSQLite(t)
	r := sc(t, "actor", "set", "--telemetry", "off", "--by", "admin@example.com",
		"--principal", "arn:aws:iam::111111111111:user/eng/build-bot", "--actor", "person:carol@example.com",
		"--from", "2026-11-01", "--to", "2026-11-15", "--reason", "covering for bob", "--json")
	if r.code != 0 {
		t.Fatalf("set: %d %s%s", r.code, r.stdout, r.stderr)
	}
	var row manualJSON
	if err := json.Unmarshal([]byte(r.stdout), &row); err != nil {
		t.Fatal(err)
	}
	if row.ID == 0 || row.Principal != "arn:aws:iam::111111111111:user/build-bot" || row.PrincipalKind != "iam_user" ||
		row.ActorKind != "person" || row.ActorID != "carol@example.com" || row.From == nil || row.To == nil || row.SetBy != "admin@example.com" {
		t.Fatalf("row %+v", row)
	}
	r = sc(t, "actor", "set", "--telemetry", "off", "--by", "admin@example.com", "--principal", "arn:aws:iam::111111111111:role/deploy",
		"--actor", "service:backup")
	if r.code != 0 || !strings.Contains(r.stderr, "covers every session of that role") || !strings.Contains(r.stdout, "(all of time)") {
		t.Fatalf("set on a role: %d %s%s", r.code, r.stdout, r.stderr)
	}
	r = sc(t, "actor", "list", "--telemetry", "off")
	if r.code != 0 || strings.Count(r.stdout, "in force") != 2 {
		t.Fatalf("list: %s%s", r.stdout, r.stderr)
	}
	r = sc(t, "actor", "revoke", "--telemetry", "off", "--by", "admin@example.com", "--id", "1")
	if r.code != 0 || !strings.Contains(r.stdout, "manual row 1 revoked") {
		t.Fatalf("revoke: %d %s%s", r.code, r.stdout, r.stderr)
	}
	if r = sc(t, "actor", "revoke", "--telemetry", "off", "--by", "admin@example.com", "--id", "1"); r.code != 2 {
		t.Fatalf("second revoke: %d %s", r.code, r.stderr)
	}
	r = sc(t, "actor", "list", "--telemetry", "off", "--json")
	if r.code != 0 || strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 {
		t.Fatalf("list in force after revoke: %s%s", r.stdout, r.stderr)
	}
	r = sc(t, "actor", "list", "--telemetry", "off", "--all")
	if r.code != 0 || !strings.Contains(r.stdout, "revoked by admin@example.com") {
		t.Fatalf("list --all: %s%s", r.stdout, r.stderr)
	}
	for _, args := range [][]string{
		{"actor", "set", "--telemetry", "off", "--principal", "222222222222", "--actor", "service:backup"},
		{"actor", "set", "--telemetry", "off", "--by", "a@example.com", "--principal", "carol", "--actor", "person:carol@example.com"},
		{"actor", "set", "--telemetry", "off", "--by", "a@example.com", "--principal", "222222222222", "--actor", "root:x"},
		{"actor", "set", "--telemetry", "off", "--by", "a@example.com", "--principal", "222222222222", "--actor", "person:x", "--from", "2026-11-02", "--to", "2026-11-01"},
		{"actor", "set", "--telemetry", "off", "--by", "a@example.com", "--principal", "222222222222", "--actor", "person:x", "--from", "yesterday"},
		{"actor", "revoke", "--telemetry", "off", "--by", "a@example.com"},
		{"actor", "revoke", "--telemetry", "off", "--id", "2"},
		{"actor", "revoke", "--telemetry", "off", "--by", "a@example.com", "--id", "99"},
	} {
		if r := sc(t, args...); r.code != 2 {
			t.Errorf("%v: code %d, want 2 (usage): %s", args, r.code, r.stderr)
		}
	}
}

// The JSONL snapshot keeps no manual rows.
func TestActorCommandsNeedADatabase(t *testing.T) {
	state := t.TempDir() + "/state.jsonl"
	r := sc(t, "actor", "list", "--telemetry", "off", "--db", "jsonl", "--state", state)
	if r.code != 2 || !strings.Contains(r.stderr, "need a database store") {
		t.Fatalf("jsonl: %d %s", r.code, r.stderr)
	}
}
