package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// importInputs are the CloudTrail fixtures plus a failed write and an AWS
// service event with no rule (a dropped write), so the snapshot holds every
// kind of line: rows, raw records, a dropped write, sessions and coverage.
func importInputs(t *testing.T, dir string) []string {
	t.Helper()
	failed := filepath.Join(dir, "failed.jsonl")
	rec := `{"eventVersion":"1.08","eventID":"22222222-0000-0000-0000-000000000001","eventTime":"2026-10-28T09:00:00Z","eventSource":"s3.amazonaws.com","eventName":"DeleteBucket","readOnly":false,"errorCode":"AccessDenied","awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/example-user"},"requestParameters":{"bucketName":"example-bucket"}}`
	svc := `{"eventVersion":"1.08","eventID":"22222222-0000-0000-0000-000000000002","eventTime":"2026-10-28T09:01:00Z","eventSource":"health.amazonaws.com","eventName":"ExampleServiceNotice","eventType":"AwsServiceEvent","readOnly":false,"awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"accountId":"111111111111","invokedBy":"health.amazonaws.com"}}`
	if err := os.WriteFile(failed, []byte(rec+"\n"+svc+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return append(fixtureInputs(t), "--in", failed)
}

// outputsOf runs export and attribute on a store and returns their bytes.
func outputsOf(t *testing.T, dir string, storeArgs ...string) (string, string) {
	t.Helper()
	pred, attr := filepath.Join(dir, "pred.jsonl"), filepath.Join(dir, "attr.jsonl")
	if r := sc(t, append([]string{"timeline", "export", "--telemetry", "off", "--out", pred}, storeArgs...)...); r.code != 0 {
		t.Fatalf("export %v: %s", storeArgs, r.stderr)
	}
	if r := sc(t, append([]string{"timeline", "attribute", "--telemetry", "off", "--out", attr}, storeArgs...)...); r.code != 0 {
		t.Fatalf("attribute %v: %s", storeArgs, r.stderr)
	}
	p, err := os.ReadFile(pred)
	if err != nil {
		t.Fatal(err)
	}
	a, err := os.ReadFile(attr)
	if err != nil {
		t.Fatal(err)
	}
	return string(p), string(a)
}

// db import copies a JSONL snapshot into the default store: export and
// attribute give the same bytes on both, and a re-run writes nothing.
func TestDBImport(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	state := filepath.Join(dir, "st", "timeline.jsonl")
	if r := sc(t, append([]string{"timeline", "ingest", "--db", "jsonl", "--state", state, "--telemetry", "off"}, importInputs(t, dir)...)...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"row", "raw", "dropped", "session", "coverage"} {
		if !strings.Contains(string(b), `"kind":"`+kind+`"`) {
			t.Fatalf("snapshot has no %s line", kind)
		}
	}
	wantPred, wantAttr := outputsOf(t, t.TempDir(), "--db", "jsonl", "--state", state)

	// Before the import, the default store does not exist and every
	// command says how to bring the snapshot over.
	for _, args := range [][]string{
		{"timeline", "export", "--state", state, "--telemetry", "off"},
		{"timeline", "ingest", "--state", state, "--telemetry", "off", "--in", filepath.Join(dir, "failed.jsonl")},
	} {
		if r := sc(t, args...); r.code == 0 || !strings.Contains(r.stderr, "simple-change db import --from "+state) {
			t.Errorf("%v: %d %q", args, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(defaultDBPath(state)); !os.IsNotExist(err) {
		t.Fatalf("default store created before the import: %v", err)
	}

	tel := filepath.Join(dir, "tel.jsonl")
	r := sc(t, "db", "import", "--from", state, "--telemetry", tel, "--batch-size", "3")
	if r.code != 0 || !strings.Contains(r.stdout, "imported "+state+" into "+defaultDBPath(state)) {
		t.Fatalf("import: %d %q %q", r.code, r.stdout, r.stderr)
	}
	fi, err := os.Stat(defaultDBPath(state))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("default store: %v %v", fi, err)
	}
	s := readSummaries(t, tel)[0]
	imp, _ := s.Store["import"].(map[string]any)
	if s.Store["backend"] != "sqlite" || s.Store["default_store"] != true || imp == nil {
		t.Fatalf("telemetry %v", s.Store)
	}
	rows := imp["rows"].(float64)
	if rows == 0 || imp["rows_written"] != rows || imp["raw_records"].(float64) == 0 || imp["dropped_writes"] != float64(1) ||
		imp["sessions"].(float64) == 0 || imp["coverage_intervals"].(float64) == 0 || imp["duration_us"] == nil {
		t.Errorf("import counts %v", imp)
	}

	gotPred, gotAttr := outputsOf(t, t.TempDir(), "--state", state)
	if gotPred != wantPred || gotAttr != wantAttr {
		t.Errorf("default store differs from the snapshot\n--- export snapshot ---\n%s\n--- export sqlite ---\n%s\n--- attribute snapshot ---\n%s\n--- attribute sqlite ---\n%s", wantPred, gotPred, wantAttr, gotAttr)
	}
	// What export and attribute do not print matches too: dropped writes,
	// coverage, raw records and sessions.
	sameStoreContents(t, state, defaultDBPath(state))

	// A re-run writes nothing new and changes no output.
	if r := sc(t, "db", "import", "--from", state, "--telemetry", tel); r.code != 0 {
		t.Fatalf("re-run: %s", r.stderr)
	}
	imp = readSummaries(t, tel)[1].Store["import"].(map[string]any)
	if imp["rows_written"] != float64(0) || imp["rows_unchanged"] != rows {
		t.Errorf("re-run counts %v", imp)
	}
	if p, a := outputsOf(t, t.TempDir(), "--state", state); p != wantPred || a != wantAttr {
		t.Error("outputs changed after a re-run")
	}
}

func TestDBImportErrors(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	if r := sc(t, "db", "import", "--from", filepath.Join(dir, "missing.jsonl"), "--telemetry", "off"); r.code != 1 || !strings.Contains(r.stderr, "missing.jsonl") {
		t.Errorf("missing snapshot: %d %q", r.code, r.stderr)
	}
	if r := sc(t, "db", "import", "--from", dir, "--telemetry", "off"); r.code != 1 || !strings.Contains(r.stderr, "not a regular file") {
		t.Errorf("directory: %d %q", r.code, r.stderr)
	}
	bad := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(bad, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "db", "import", "--from", bad, "--telemetry", "off"); r.code != 1 {
		t.Errorf("bad snapshot: %d %q", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, DefaultDBFile)); !os.IsNotExist(err) {
		t.Errorf("a failed read created the store: %v", err)
	}
	if r := sc(t, "db", "import", "--from", bad, "--db", "jsonl", "--telemetry", "off"); r.code != 2 {
		t.Errorf("--db jsonl: %d %q", r.code, r.stderr)
	}
	if r := sc(t, "db", "import", "--from", bad, "--batch-size", "0", "--telemetry", "off"); r.code != 2 {
		t.Errorf("--batch-size 0: %d %q", r.code, r.stderr)
	}
	// A file named by URL must be migrated first, as for any command.
	good := filepath.Join(dir, "good.jsonl")
	if err := os.WriteFile(good, []byte(`{"schema":"simple-change.timeline-snapshot.v1"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "db", "import", "--from", good, "--db", "sqlite://"+filepath.Join(dir, "new.db"), "--telemetry", "off"); r.code != 1 || !strings.Contains(r.stderr, "db migrate") {
		t.Errorf("unmigrated URL: %d %q", r.code, r.stderr)
	}
}

// With no URL the default store is a SQLite file in the state directory:
// ingest creates it (0600, directory 0700) and reading commands use it; a
// reading command before any ingest says how to get data.
func TestDefaultStore(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	state := filepath.Join(dir, "new", "timeline.jsonl")
	r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off")
	if r.code != 1 || !strings.Contains(r.stderr, "no timeline yet") || !strings.Contains(r.stderr, "timeline ingest") {
		t.Errorf("read before ingest: %d %q", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Dir(state)); !os.IsNotExist(err) {
		t.Errorf("a read created the state directory: %v", err)
	}
	tel := filepath.Join(dir, "tel.jsonl")
	if r := sc(t, append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel}, fixtureInputs(t)...)...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	fi, err := os.Stat(defaultDBPath(state))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("default store: %v %v", fi, err)
	}
	if di, err := os.Stat(filepath.Dir(state)); err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("state directory: %v %v", di, err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("ingest wrote a JSONL snapshot: %v", err)
	}
	if s := readSummaries(t, tel)[0]; s.Store["backend"] != "sqlite" || s.Store["default_store"] != true || s.Store["sqlite_write_txs"] == nil {
		t.Errorf("telemetry %v", s.Store)
	}
	wantPred, wantAttr := outputsOf(t, t.TempDir(), "--state", state)
	// The same input on the JSONL store gives the same outputs.
	jstate := filepath.Join(dir, "j", "timeline.jsonl")
	if r := sc(t, append([]string{"timeline", "ingest", "--db", "jsonl", "--state", jstate, "--telemetry", tel}, fixtureInputs(t)...)...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if s := readSummaries(t, tel)[1]; s.Store["backend"] != "jsonl" || s.Store["default_store"] != false {
		t.Errorf("jsonl telemetry %v", s.Store)
	}
	if p, a := outputsOf(t, t.TempDir(), "--db", "JSONL", "--state", jstate); p != wantPred || a != wantAttr {
		t.Error("default store and JSONL snapshot give different outputs")
	}
	// The variable picks the JSONL store too.
	t.Setenv(pgstore.URLEnv, "jsonl")
	if p, _ := outputsOf(t, t.TempDir(), "--state", jstate); p != wantPred {
		t.Error("SIMPLE_CHANGE_DATABASE_URL=jsonl did not read the snapshot")
	}
}

// sameStoreContents compares what the JSONL snapshot and the SQLite file
// hold for org "local" through the store interface.
func sameStoreContents(t *testing.T, snapshot, db string) {
	t.Helper()
	ctx := context.Background()
	m, err := loadState(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	d, err := sqlitestore.Open(ctx, db, sqlitestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	const org = "local"
	check := func(what string, a, b any, errA, errB error) {
		t.Helper()
		if errA != nil || errB != nil {
			t.Fatalf("%s: %v %v", what, errA, errB)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s differs:\nsnapshot %+v\nsqlite   %+v", what, a, b)
		}
	}
	dm, e1 := m.DroppedWrites(ctx, org, -1)
	dd, e2 := d.DroppedWrites(ctx, org, -1)
	check("dropped writes", dm, dd, e1, e2)
	if dm.Total == 0 {
		t.Error("no dropped write to compare")
	}
	cm, e1 := m.Coverage(ctx, org)
	cd, e2 := d.Coverage(ctx, org)
	check("coverage", cm, cd, e1, e2)
	roles := 0
	for _, kind := range []string{timeline.SessionAssumeRole, timeline.SessionWebIdentity, timeline.SessionSAML, timeline.SessionFederationToken,
		timeline.SessionToken, timeline.SessionSSOFederate, timeline.SessionSSORoleCredentials} {
		rm, e1 := m.SessionRoles(ctx, org, kind)
		rd, e2 := d.SessionRoles(ctx, org, kind)
		check("session roles "+kind, rm, rd, e1, e2)
		roles += len(rm)
	}
	if roles == 0 {
		t.Error("no session role to compare")
	}
	subjects, err := m.Subjects(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	raws := 0
	for _, s := range subjects {
		rows, err := m.EntityRows(ctx, org, s)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			am, e1 := m.RawRecords(ctx, org, r.SourceEventID)
			ad, e2 := d.RawRecords(ctx, org, r.SourceEventID)
			check("raw records of "+r.SourceEventID, rawLines(am), rawLines(ad), e1, e2)
			raws += len(am)
		}
	}
	if raws == 0 {
		t.Error("no raw record to compare")
	}
}

func rawLines(rs []store.RawRecord) []string {
	out := make([]string, len(rs))
	for i := range rs {
		b, _ := json.Marshal(rs[i])
		out[i] = string(b)
	}
	return out
}
