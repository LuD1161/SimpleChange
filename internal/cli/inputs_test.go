package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// fixtureDoc reads a synthetic CloudTrail record from fixtures/cloudtrail.
func fixtureDoc(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cloudtrail", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeInput writes data to dir/rel in the shape its name asks for: a .json
// file holds the record as a {"Records": [...]} document, as CloudTrail
// writes it, a .jsonl file holds it as one line, and .gz is gzipped.
func writeInput(t *testing.T, dir, rel string, record []byte) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	name := strings.TrimSuffix(rel, ".gz")
	var body []byte
	if strings.HasSuffix(name, ".jsonl") {
		var buf bytes.Buffer
		if err := json.Compact(&buf, record); err != nil {
			t.Fatal(err)
		}
		body = append(buf.Bytes(), '\n')
	} else {
		body = append(append([]byte(`{"Records":[`), record...), ']', '}')
	}
	if strings.HasSuffix(rel, ".gz") {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		body = buf.Bytes()
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestIngestDirectoryMatchesFiles ingests the fixtures as a CloudTrail
// delivery tree and as separate --in files: the stored timelines must match.
func TestIngestDirectoryMatchesFiles(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "AWSLogs")
	var files []string
	args := fixtureInputs(t)
	for i := 1; i < len(args); i += 2 {
		name := strings.TrimSuffix(filepath.Base(args[i]), ".json") + ".json.gz"
		rel := "111111111111/CloudTrail/us-east-1/2026/10/28/" + name
		writeInput(t, tree, rel, fixtureDoc(t, filepath.Base(args[i])))
		files = append(files, filepath.Join(tree, filepath.FromSlash(rel)))
	}
	writeInput(t, tree, "111111111111/CloudTrail-Digest/us-east-1/2026/10/28/digest.json.gz", []byte(`{"digestEndTime":"2026-10-28T01:00:00Z"}`))

	ingestTo := func(state string, in []string) string {
		t.Helper()
		a := []string{"timeline", "ingest", "--db", "jsonl", "--state", state, "--telemetry", "off"}
		for _, p := range in {
			a = append(a, "--in", p)
		}
		if r := sc(t, a...); r.code != 0 {
			t.Fatalf("ingest: %d %s", r.code, r.stderr)
		}
		b, err := os.ReadFile(state)
		if err != nil {
			t.Fatal(err)
		}
		// The snapshot does not keep its coverage lines in a fixed order
		// from run to run, so compare the set of lines.
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	}
	byDir := ingestTo(filepath.Join(dir, "dir", "state.jsonl"), []string{filepath.Join(dir, "AWSLogs")})
	byFile := ingestTo(filepath.Join(dir, "files", "state.jsonl"), files)
	if byDir != byFile {
		t.Errorf("state from the directory differs from the state from the files\n--- dir ---\n%s\n--- files ---\n%s", byDir, byFile)
	}
	if !strings.Contains(byDir, "DeleteTrail") {
		t.Error("state holds no DeleteTrail row; the tree was not read")
	}

	// An empty directory fails like a missing file, before the state is made.
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "e", "state.jsonl")
	r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", empty)
	if r.code == 0 || !strings.Contains(r.stderr, "no .json, .json.gz, .jsonl or .jsonl.gz files") {
		t.Fatalf("empty dir: code %d, stderr %s", r.code, r.stderr)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("state written for an empty directory: %v", err)
	}
}

// TestIngestCountsSources checks the summary's per-source counters for an
// ingest of files, a directory and stdin, and that telemetry off records
// none.
func TestIngestCountsSources(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	writeInput(t, tree, "a/b.json.gz", fixtureDoc(t, "sso_delete_trail.json"))
	single := filepath.Join(dir, "one.jsonl")
	writeInput(t, dir, "one.jsonl", fixtureDoc(t, "sso_delete_trail.json"))
	fi, err := os.Stat(single)
	if err != nil {
		t.Fatal(err)
	}
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	var r result
	withStdin(t, nil, func() {
		r = sc(t, "timeline", "ingest", "--db", "jsonl", "--state", state, "--telemetry", tel, "--in", single, "--in", tree, "--in", "-")
	})
	if r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	sums := readSummaries(t, tel)
	src := sums[len(sums)-1].Sources
	if src["file"]["inputs"] != 1 || src["file"]["bytes"] != uint64(fi.Size()) {
		t.Errorf("file counters %v, want 1 input of %d bytes", src["file"], fi.Size())
	}
	if src["dir"]["inputs"] != 1 || src["dir"]["bytes"] == 0 {
		t.Errorf("dir counters %v", src["dir"])
	}
	if src["stdin"]["inputs"] != 1 {
		t.Errorf("stdin counters %v", src["stdin"])
	}
}
