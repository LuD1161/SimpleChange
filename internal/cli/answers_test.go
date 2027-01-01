package cli

import (
	"bufio"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

// corpusChunks splits the benchmark corpus into n files of interleaved
// lines, so each holds some of every session chain: ingested one at a
// time, a later chunk brings sessions an earlier one's calls needed.
func corpusChunks(t *testing.T, n int) []string {
	t.Helper()
	f, err := os.Open("../../testdata/corpus/aws-2000.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := make([]*os.File, n)
	paths := make([]string, n)
	for i := range out {
		paths[i] = filepath.Join(dir, "chunk"+string(rune('a'+i))+".jsonl")
		if out[i], err = os.Create(paths[i]); err != nil {
			t.Fatal(err)
		}
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(nil, 4<<20)
	for i := 0; sc.Scan(); i++ {
		if _, err := out[(i/7)%n].Write(append(sc.Bytes(), '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, o := range out {
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

// Stored answers give the same output as the full engine, byte for byte,
// after every ingest of a store filled in steps whose later inputs bring
// sessions, roles and owner tags earlier changes read (ADR-0022 "How to
// verify"), and with a changed configuration.
func TestStoredAnswersMatchFullPass(t *testing.T) {
	migratedSQLite(t)
	dir := t.TempDir()
	owners := filepath.Join(dir, "owners.json")
	if err := os.WriteFile(owners, []byte(`{"arn:aws:iam::111111111111:user/deploy-legacy":"priya.sharma@example.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	attr := func(step string, extra ...string) {
		t.Helper()
		tel := filepath.Join(dir, step+".tel.jsonl")
		stored := filepath.Join(dir, step+".stored.jsonl")
		full := filepath.Join(dir, step+".full.jsonl")
		args := append([]string{"timeline", "attribute", "--telemetry", tel, "--out", stored}, extra...)
		r := sc(t, args...)
		if r.code != 0 || strings.Contains(r.stderr, "not used") || strings.Contains(r.stderr, "not updated") {
			t.Fatalf("%s: stored attribute: %d %s", step, r.code, r.stderr)
		}
		args = append([]string{"timeline", "attribute", "--telemetry", "off", "--full", "--out", full}, extra...)
		if r := sc(t, args...); r.code != 0 {
			t.Fatalf("%s: full attribute: %d %s", step, r.code, r.stderr)
		}
		a, _ := os.ReadFile(stored)
		b, _ := os.ReadFile(full)
		if len(b) == 0 || string(a) != string(b) {
			al, bl := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
			for i := 0; i < len(al) && i < len(bl); i++ {
				if al[i] != bl[i] {
					t.Fatalf("%s: line %d differs:\nstored %s\nfull   %s", step, i+1, al[i], bl[i])
				}
			}
			t.Fatalf("%s: %d stored lines, %d full", step, len(al), len(bl))
		}
		s := readSummaries(t, tel)[0]
		if s.StoredAnswers["read_full"] != float64(0) || s.StoredAnswers["read_stored"].(float64) == 0 {
			t.Errorf("%s: stored answer telemetry %v", step, s.StoredAnswers)
		}
	}
	cfg := []string{"--platform-role", "arn:aws:iam::111111111111:role/remediation-bot", "--owners", owners}
	chunks := corpusChunks(t, 4)
	// Last chunk first: its calls' sessions come later.
	for i := len(chunks) - 1; i >= 0; i-- {
		r := sc(t, "timeline", "ingest", "--telemetry", "off", "--in", chunks[i])
		if r.code != 0 {
			t.Fatalf("ingest %d: %s", i, r.stderr)
		}
		if i < len(chunks)-1 && !strings.Contains(r.stderr, "stored answers: incremental") {
			t.Errorf("ingest %d did not update the stored answers: %s", i, r.stderr)
		}
		t.Logf("ingest %d: %s", i, lastLine(r.stderr, "stored answers"))
		attr("chunk"+string(rune('a'+i)), cfg...)
	}
	args := append([]string{"timeline", "ingest", "--telemetry", "off", "--in", "../attrib/testdata/context.jsonl"}, fixtureInputs(t)...)
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest fixtures: %s", r.stderr)
	}
	attr("fixtures", cfg...)
	// A manual row is applied at read, the same way on both paths.
	if r := sc(t, "actor", "set", "--telemetry", "off", "--by", "admin@example.com", "--principal", "arn:aws:iam::111111111111:user/deploy-legacy",
		"--actor", "person:carol@example.com", "--reason", "shared key"); r.code != 0 {
		t.Fatalf("actor set: %s", r.stderr)
	}
	attr("manual", cfg...)
	if b, _ := os.ReadFile(filepath.Join(dir, "manual.stored.jsonl")); !strings.Contains(string(b), `"rule":"manual"`) {
		t.Error("the manual row changed no answer")
	}
	// Another configuration: rebuilt, and the same as the full engine.
	attr("noconfig")
	attr("noconfig-again")
}

func lastLine(s, has string) string {
	out := ""
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, has) {
			out = l
		}
	}
	return out
}

// A refill's summary says why every answer was written.
func TestStoredAnswersSummaryRefill(t *testing.T) {
	got := storedAnswersSummary(attrib.UpdateResult{Mode: attrib.ModeRefill, Attributed: 1000, Pending: 500, Stored: 500})
	want := "1000 written, 0 removed (500 answers to work out of 500 stored: rebuilt every answer)"
	if got != want {
		t.Errorf("summary %q, want %q", got, want)
	}
}
