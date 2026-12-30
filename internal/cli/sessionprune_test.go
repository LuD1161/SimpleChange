package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/config"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// Synthetic records for the session-prune tests: account 111111111111,
// invented keys and ids.

var pruneT0 = time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)

func assumeRoleRec(id string, at time.Time, key, session string) string {
	return fmt.Sprintf(`{"eventVersion":"1.11","eventTime":%q,"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","awsRegion":"us-east-1","eventID":%q,"eventType":"AwsApiCall","readOnly":true,"recipientAccountId":"111111111111","sourceIPAddress":"198.51.100.10","userAgent":"aws-cli/2.17.50",`+
		`"userIdentity":{"type":"IAMUser","principalId":"AIDAEXAMPLEUSER0001","arn":"arn:aws:iam::111111111111:user/deployer","accountId":"111111111111","accessKeyId":"AKIAEXAMPLEDEPLOY01","userName":"deployer"},`+
		`"requestParameters":{"roleArn":"arn:aws:iam::111111111111:role/app-deploy","roleSessionName":%q,"durationSeconds":3600},`+
		`"responseElements":{"credentials":{"accessKeyId":%q,"expiration":%q},"assumedRoleUser":{"arn":"arn:aws:sts::111111111111:assumed-role/app-deploy/%s","assumedRoleId":"AROAEXAMPLEAPPDEPLOY:%s"}}}`,
		at.Format(time.RFC3339), id, session, key, at.Add(time.Hour).Format(time.RFC3339), session, session)
}

func tagBucketRec(id string, at time.Time, key, session string) string {
	return fmt.Sprintf(`{"eventVersion":"1.11","eventTime":%q,"eventSource":"s3.amazonaws.com","eventName":"PutBucketTagging","awsRegion":"us-east-1","eventID":%q,"eventType":"AwsApiCall","readOnly":false,"managementEvent":true,"recipientAccountId":"111111111111","sourceIPAddress":"198.51.100.10","userAgent":"aws-cli/2.17.50",`+
		`"userIdentity":{"type":"AssumedRole","principalId":"AROAEXAMPLEAPPDEPLOY:%s","arn":"arn:aws:sts::111111111111:assumed-role/app-deploy/%s","accountId":"111111111111","accessKeyId":%q,"sessionContext":{"sessionIssuer":{"type":"Role","principalId":"AROAEXAMPLEAPPDEPLOY","arn":"arn:aws:iam::111111111111:role/app-deploy","accountId":"111111111111","userName":"app-deploy"},"attributes":{"creationDate":%q,"mfaAuthenticated":"false"}}},`+
		`"requestParameters":{"bucketName":"example-artifacts","Tagging":{"TagSet":{"Tag":{"Key":"team","Value":"platform"}}}}}`,
		at.Format(time.RFC3339), id, session, session, key, at.Add(-time.Minute).Format(time.RFC3339))
}

// noise is n AssumeRole records at at that no change uses.
func noise(prefix string, at time.Time, n int) []string {
	var out []string
	for i := range n {
		out = append(out, assumeRoleRec(fmt.Sprintf("%s-%04d", prefix, i), at, fmt.Sprintf("ASIANOISE%s%06d", strings.ToUpper(prefix), i), fmt.Sprintf("noise-%d", i)))
	}
	return out
}

func writeRecs(t *testing.T, dir, name string, recs ...string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(strings.Join(recs, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// pruneRun ingests one file and returns the run's session_prune counts.
func pruneRun(t *testing.T, state, tel, file string, extra ...string) map[string]any {
	t.Helper()
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel, "--in", file}, extra...)
	r := sc(t, args...)
	if r.code != 0 {
		t.Fatalf("ingest %s: %s", file, r.stderr)
	}
	s := readSummaries(t, tel)
	sp, _ := s[len(s)-1].Store["session_prune"].(map[string]any)
	return sp
}

func attributeOf(t *testing.T, state, eventID string) attrib.Event {
	t.Helper()
	out := filepath.Join(filepath.Dir(state), "attr.jsonl")
	if r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatalf("attribute: %s", r.stderr)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var ev attrib.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.SourceEventID == eventID {
			return ev
		}
	}
	t.Fatalf("event %s not attributed", eventID)
	return attrib.Event{}
}

func joined(ev attrib.Event, sessionEvent string) bool {
	return strings.Contains(strings.Join(ev.Attribution.Evidence, " | "), "(event "+sessionEvent+",")
}

func num(m map[string]any, k string) int {
	f, _ := m[k].(float64)
	return int(f)
}

// A trail backfill reads newest first: the change is stored before the
// AssumeRole that issued its key. The session must be kept when it arrives
// days older than the newest event, and the noise around it removed.
func TestSessionPruneChangeBeforeItsSession(t *testing.T) {
	dir := t.TempDir()
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	at := pruneT0.Add(3 * 24 * time.Hour)
	// The newest file also holds later traffic, so the session read next is
	// days older than the newest event: only the change keeps it.
	newest := append([]string{tagBucketRec("chg-1", at, "ASIAEXAMPLEKEEP0001", "deploy-1")}, noise("n", at.Add(3*24*time.Hour), 1)...)
	pruneRun(t, state, tel, writeRecs(t, dir, "new.jsonl", newest...))
	old := append([]string{assumeRoleRec("sess-keep", at.Add(-10*time.Minute), "ASIAEXAMPLEKEEP0001", "deploy-1")}, noise("a", pruneT0, 50)...)
	sp := pruneRun(t, state, tel, writeRecs(t, dir, "old.jsonl", old...))
	if num(sp, "before") != 52 || num(sp, "pruned") != 50 || num(sp, "kept_referenced") != 1 || num(sp, "kept_recent") != 1 {
		t.Fatalf("session_prune %v", sp)
	}
	if ev := attributeOf(t, state, "chg-1"); !joined(ev, "sess-keep") {
		t.Errorf("change not joined to its session: %+v", ev.Attribution)
	}
	m, err := loadState(state)
	if err != nil {
		t.Fatal(err)
	}
	if ss, _ := m.SessionsByKey(t.Context(), "local", "ASIANOISEA000001", time.Time{}, pruneT0.AddDate(1, 0, 0)); len(ss) != 0 {
		t.Errorf("noise kept in the snapshot: %+v", ss)
	}
}

// Forward ingest: the AssumeRole arrives first and stays (recent) until the
// change that uses it is read; the next run's newer traffic then ages the
// unused sessions out.
func TestSessionPruneSessionBeforeItsChange(t *testing.T) {
	dir := t.TempDir()
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	first := append([]string{assumeRoleRec("sess-fwd", pruneT0, "ASIAEXAMPLEFWD00001", "deploy-2")}, noise("b", pruneT0, 20)...)
	sp := pruneRun(t, state, tel, writeRecs(t, dir, "1.jsonl", first...))
	// Nothing expired yet: the prune returns after its first check.
	if num(sp, "skipped_nothing_expired") != 1 || num(sp, "before") != 0 || num(sp, "pruned") != 0 {
		t.Fatalf("first run %v", sp)
	}
	later := pruneT0.Add(3 * 24 * time.Hour)
	second := append([]string{tagBucketRec("chg-2", pruneT0.Add(30*time.Minute), "ASIAEXAMPLEFWD00001", "deploy-2")}, noise("c", later, 5)...)
	sp = pruneRun(t, state, tel, writeRecs(t, dir, "2.jsonl", second...))
	if num(sp, "before") != 26 || num(sp, "pruned") != 20 || num(sp, "kept_referenced") != 1 || num(sp, "kept_recent") != 5 {
		t.Fatalf("second run %v", sp)
	}
	if ev := attributeOf(t, state, "chg-2"); !joined(ev, "sess-fwd") {
		t.Errorf("change not joined to its session: %+v", ev.Attribution)
	}
}

// The documented limit: a change whose record arrives more than the grace
// after its session expired finds no session. It stays unattributed with
// its caller ARN, never gets another actor; a longer --session-grace keeps
// the link.
func TestSessionPruneLateChangeLosesItsSession(t *testing.T) {
	for _, c := range []struct {
		grace  string
		joined bool
	}{{"", false}, {"96h", true}} {
		t.Run("grace="+c.grace, func(t *testing.T) {
			dir := t.TempDir()
			state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
			var extra []string
			if c.grace != "" {
				extra = []string{"--session-grace", c.grace}
			}
			pruneRun(t, state, tel, writeRecs(t, dir, "1.jsonl", assumeRoleRec("sess-late", pruneT0, "ASIAEXAMPLELATE0001", "deploy-3")), extra...)
			pruneRun(t, state, tel, writeRecs(t, dir, "2.jsonl", noise("d", pruneT0.Add(3*24*time.Hour), 1)...), extra...)
			pruneRun(t, state, tel, writeRecs(t, dir, "3.jsonl", tagBucketRec("chg-3", pruneT0.Add(30*time.Minute), "ASIAEXAMPLELATE0001", "deploy-3")), extra...)
			ev := attributeOf(t, state, "chg-3")
			if joined(ev, "sess-late") != c.joined {
				t.Fatalf("joined %v, want %v: %+v", !c.joined, c.joined, ev.Attribution)
			}
			if !c.joined && (ev.Attribution.Attributed() || ev.SourceIdent != "arn:aws:sts::111111111111:assumed-role/app-deploy/deploy-3") {
				t.Errorf("late change: %+v (caller %s)", ev.Attribution, ev.SourceIdent)
			}
		})
	}
}

func TestSessionGraceFlagAndConfig(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	in := writeRecs(t, dir, "1.jsonl", assumeRoleRec("s1", pruneT0, "ASIAEXAMPLEFLAG0001", "x"))
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in, "--session-grace", "-1h"); r.code != 2 || !strings.Contains(r.stderr, "--session-grace") {
		t.Errorf("negative grace: %d %s", r.code, r.stderr)
	}
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"retention":{"session_grace":"nonsense"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in, "--config", cfg); r.code == 0 || !strings.Contains(r.stderr, "session_grace") {
		t.Errorf("bad config: %d %s", r.code, r.stderr)
	}
	if err := os.WriteFile(cfg, []byte(`{"retention":{"session_grace":"72h"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	tel := filepath.Join(dir, "tel.jsonl")
	sp := pruneRun(t, state, tel, in, "--config", cfg)
	if num(sp, "grace_seconds") != int((72 * time.Hour).Seconds()) {
		t.Errorf("config grace not used: %v", sp)
	}
	sp = pruneRun(t, state, tel, in, "--config", cfg, "--session-grace", "2h")
	if num(sp, "grace_seconds") != 7200 {
		t.Errorf("flag does not override the config: %v", sp)
	}
	if store.DefaultSessionGrace != 24*time.Hour {
		t.Error("default grace")
	}
}

// The same out-of-order case with the timeline in Postgres: the backend
// prunes with the same counts, and the change still joins its session.
func TestSessionPruneChangeBeforeItsSessionPostgres(t *testing.T) {
	migratedDB(t) // sets the database URL; skips without a test database
	dir := t.TempDir()
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	at := pruneT0.Add(3 * 24 * time.Hour)
	newest := append([]string{tagBucketRec("chg-1", at, "ASIAEXAMPLEKEEP0001", "deploy-1")}, noise("n", at.Add(3*24*time.Hour), 1)...)
	pruneRun(t, state, tel, writeRecs(t, dir, "new.jsonl", newest...))
	old := append([]string{assumeRoleRec("sess-keep", at.Add(-10*time.Minute), "ASIAEXAMPLEKEEP0001", "deploy-1")}, noise("a", pruneT0, 50)...)
	sp := pruneRun(t, state, tel, writeRecs(t, dir, "old.jsonl", old...))
	if num(sp, "before") != 52 || num(sp, "pruned") != 50 || num(sp, "kept_referenced") != 1 || num(sp, "kept_recent") != 1 {
		t.Fatalf("session_prune %v", sp)
	}
	if ev := attributeOf(t, state, "chg-1"); !joined(ev, "sess-keep") {
		t.Errorf("change not joined to its session: %+v", ev.Attribution)
	}
}

// With progress on, the cleanup after the last record prints that it runs
// and, at its end, what it did and how long it took, instead of a rate
// that would read 0 rec/s; the summary line gives the time too.
func TestSessionPruneProgress(t *testing.T) {
	dir := t.TempDir()
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", tel, "--progress", "on",
		"--in", writeRecs(t, dir, "1.jsonl", noise("p", pruneT0, 3)...))
	if r.code != 0 || !strings.Contains(r.stderr, "simple-change: cleaning up sessions: nothing expired, took ") {
		t.Fatalf("first run (%d):\n%s", r.code, r.stderr)
	}
	r = sc(t, "timeline", "ingest", "--state", state, "--telemetry", tel, "--progress", "on",
		"--in", writeRecs(t, dir, "2.jsonl", noise("q", pruneT0.Add(72*time.Hour), 2)...))
	if r.code != 0 || !strings.Contains(r.stderr, "simple-change: cleaning up sessions: removed 3 of 5, took ") ||
		!strings.Contains(r.stderr, "removed 3 that no stored change uses, in ") {
		t.Fatalf("second run (%d):\n%s", r.code, r.stderr)
	}
	s := readSummaries(t, tel)
	sp, _ := s[len(s)-1].Store["session_prune"].(map[string]any)
	if num(sp, "pruned") != 3 || num(sp, "skipped_nothing_expired") != 0 || num(sp, "skipped_too_soon") != 0 || num(sp, "interrupted") != 0 {
		t.Fatalf("session_prune %v", sp)
	}
}

// fixedPruner returns a set result from PruneSessions.
type fixedPruner struct {
	store.Store
	res store.SessionPruneStats
	err error
}

func (f fixedPruner) PruneSessions(context.Context, string, store.SessionPruneOptions) (store.SessionPruneStats, error) {
	return f.res, f.err
}

// A failed cleanup fails the run; an interrupted one says so, and that the
// next run finishes it.
func TestSessionPruneFailedAndInterrupted(t *testing.T) {
	var out strings.Builder
	e := &env{ctx: context.Background(), stderr: &out}
	c := &common{telemetry: "off", config: config.Default}
	boom := errors.New("boom")
	if err := e.pruneSessions(c, time.Hour, fixedPruner{store.NewMemory(), store.SessionPruneStats{}, boom}, "o", nil); !errors.Is(err, boom) {
		t.Fatalf("error %v", err)
	}
	res := store.SessionPruneStats{Before: 10, Pruned: 4, KeptRecent: 6, Interrupted: true}
	if err := e.pruneSessions(c, time.Hour, fixedPruner{store.NewMemory(), res, nil}, "o", nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "removed 4 that no stored change uses") || !strings.Contains(out.String(), "session cleanup stopped early") {
		t.Fatalf("stderr:\n%s", out.String())
	}
}
