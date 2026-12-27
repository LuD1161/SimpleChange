package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// writeTruncatedGzip writes recs as gzipped JSON lines with the 8-byte gzip
// trailer cut off, so a reader decodes every line and then fails at EOF: a
// damaged file whose valid prefix reads cleanly first.
func writeTruncatedGzip(t *testing.T, path string, recs ...string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, r := range recs {
		if _, err := zw.Write([]byte(r + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if err := os.WriteFile(path, b[:len(b)-8], 0o644); err != nil {
		t.Fatal(err)
	}
}

// jsonRec is one CloudTrail CreateBucket record with the given event id and
// minute, as a single JSON line.
func jsonRec(id string, minute int) string {
	return fmt.Sprintf(`{"eventVersion":"1.10","eventID":"%s","eventTime":"2026-10-25T00:%02d:00Z","eventSource":"s3.amazonaws.com","eventName":"CreateBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"},"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`, id, minute)
}

// Without --skip-damaged a damaged input stops the run and the error names the
// file. With it, the run skips the file, reads the later input, lists the
// skipped file (and that no coverage was claimed) on stderr, still records
// telemetry (files_skipped), and exits non-zero so a caller notices.
func TestIngestSkipDamaged(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	good1 := filepath.Join(dir, "a-good.jsonl")
	if err := os.WriteFile(good1, []byte(jsonRec("g1", 1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "b-bad.jsonl.gz")
	writeTruncatedGzip(t, bad, jsonRec("bad0", 10), jsonRec("bad1", 11))
	good2 := filepath.Join(dir, "c-good.jsonl")
	if err := os.WriteFile(good2, []byte(jsonRec("g2", 20)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Without the flag: non-zero, and the damaged file is named.
	state := filepath.Join(dir, "s.jsonl")
	r := sc(t, "timeline", "ingest", "--db", "jsonl", "--state", state, "--telemetry", "off", "--in", good1, "--in", bad, "--in", good2)
	if r.code == 0 {
		t.Fatal("a damaged input was accepted without --skip-damaged")
	}
	if !strings.Contains(r.stderr, filepath.Base(bad)) {
		t.Errorf("error does not name the damaged file: %s", r.stderr)
	}

	// With the flag: non-zero exit, the file is listed, and the later input is
	// read (telemetry shows two records read and one file skipped).
	state2 := filepath.Join(dir, "s2.jsonl")
	tel := filepath.Join(dir, "tel.jsonl")
	r = sc(t, "timeline", "ingest", "--db", "jsonl", "--state", state2, "--telemetry", tel, "--skip-damaged", "--in", good1, "--in", bad, "--in", good2)
	if r.code == 0 {
		t.Fatal("--skip-damaged exited zero; a caller cannot tell a file was skipped")
	}
	if !strings.Contains(r.stderr, "skipped damaged input") || !strings.Contains(r.stderr, filepath.Base(bad)) {
		t.Errorf("stderr does not list the skipped file: %s", r.stderr)
	}
	if !strings.Contains(r.stderr, "no coverage") {
		t.Errorf("stderr does not say coverage was not claimed: %s", r.stderr)
	}
	b, err := os.ReadFile(tel)
	if err != nil {
		t.Fatalf("no telemetry after a skip run: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	ing := s["ingest"].(map[string]any)
	if ing["files_skipped"].(float64) != 1 {
		t.Errorf("files_skipped = %v, want 1", ing["files_skipped"])
	}
	// Both good files were read (one record each); the later file was reached.
	if ing["rows_written"].(float64) != 2 {
		t.Errorf("rows_written = %v, want 2 (both good files read past the damaged one)", ing["rows_written"])
	}
}

func TestHasIngestSuffix(t *testing.T) {
	yes := []string{"a.json", "a.json.gz", "a.jsonl", "a.jsonl.gz", "deep.name.jsonl"}
	no := []string{"a.txt", "a.csv", "a.json.bak", "json", "a.gz", ""}
	for _, n := range yes {
		if !hasIngestSuffix(n) {
			t.Errorf("hasIngestSuffix(%q) = false, want true", n)
		}
	}
	for _, n := range no {
		if hasIngestSuffix(n) {
			t.Errorf("hasIngestSuffix(%q) = true, want false", n)
		}
	}
}

func TestCountIngestFiles(t *testing.T) {
	dir := t.TempDir()
	// Matching files, a hidden match (skipped), a non-match, and a nested match.
	writeFile(t, filepath.Join(dir, "a.json"))
	writeFile(t, filepath.Join(dir, "b.jsonl.gz"))
	writeFile(t, filepath.Join(dir, ".hidden.json")) // leading dot -> skipped
	writeFile(t, filepath.Join(dir, "notes.txt"))    // wrong suffix -> skipped
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(sub, "c.jsonl"))

	single := filepath.Join(dir, "a.json")

	cases := []struct {
		name  string
		paths []string
		want  int
	}{
		{"single file", []string{single}, 1},
		{"directory walk", []string{dir}, 3}, // a.json, b.jsonl.gz, sub/c.jsonl
		{"stdin dash is unknown", []string{"-"}, 0},
		{"missing path is skipped", []string{filepath.Join(dir, "nope.json")}, 0},
		{"dir plus a file", []string{dir, single}, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := countIngestFiles(c.paths); got != c.want {
				t.Fatalf("countIngestFiles(%v) = %d, want %d", c.paths, got, c.want)
			}
		})
	}
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}
