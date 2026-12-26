package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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

func TestExpandInputs(t *testing.T) {
	rec := fixtureDoc(t, "sso_delete_trail.json")
	tests := []struct {
		name  string
		files []string // relative paths created under the temp dir
		in    []string // --in values; "D" is the temp dir, "D/x" a path in it
		want  []string // expanded, relative to the temp dir ("-" kept)
		err   string
	}{
		{
			name:  "nested CloudTrail tree, mixed shapes, lexical order",
			files: []string{"AWSLogs/111111111111/CloudTrail/us-east-1/2026/10/28/b.json.gz", "AWSLogs/111111111111/CloudTrail/us-east-1/2026/10/28/a.json", "AWSLogs/111111111111/CloudTrail/eu-west-1/2026/10/28/c.jsonl", "AWSLogs/111111111111/CloudTrail/eu-west-1/2026/10/27/d.jsonl.gz", "a.json"},
			in:    []string{"D"},
			want:  []string{"AWSLogs/111111111111/CloudTrail/eu-west-1/2026/10/27/d.jsonl.gz", "AWSLogs/111111111111/CloudTrail/eu-west-1/2026/10/28/c.jsonl", "AWSLogs/111111111111/CloudTrail/us-east-1/2026/10/28/a.json", "AWSLogs/111111111111/CloudTrail/us-east-1/2026/10/28/b.json.gz", "a.json"},
		},
		{
			name:  "digest directory skipped",
			files: []string{"AWSLogs/111111111111/CloudTrail/us-east-1/x.json.gz", "AWSLogs/111111111111/CloudTrail-Digest/us-east-1/x-Digest.json.gz"},
			in:    []string{"D"},
			want:  []string{"AWSLogs/111111111111/CloudTrail/us-east-1/x.json.gz"},
		},
		{
			name:  "hidden files and directories skipped",
			files: []string{"logs/.partial.json", "logs/.cache/x.json", "logs/ok.jsonl"},
			in:    []string{"D"},
			want:  []string{"logs/ok.jsonl"},
		},
		{
			name:  "other names skipped",
			files: []string{"x.txt", "x.json.bak", "x.gz", "manifest.csv", "y.json"},
			in:    []string{"D"},
			want:  []string{"y.json"},
		},
		{
			name: "empty directory is an error",
			in:   []string{"D"},
			err:  "no .json, .json.gz, .jsonl or .jsonl.gz files",
		},
		{
			name:  "only non-matching files is an error",
			files: []string{"readme.txt", "CloudTrail-Digest/d.json.gz"},
			in:    []string{"D"},
			err:   "no .json, .json.gz, .jsonl or .jsonl.gz files",
		},
		{
			name:  "digest directory given directly reads nothing",
			files: []string{"CloudTrail-Digest/d.json.gz"},
			in:    []string{"D/CloudTrail-Digest"},
			err:   "no .json, .json.gz, .jsonl or .jsonl.gz files",
		},
		{
			name:  "directory, file and stdin mixed, repeated, order kept",
			files: []string{"one/b.json", "one/a.jsonl", "two/c.json.gz", "single.jsonl"},
			in:    []string{"D/two", "D/single.jsonl", "-", "D/one"},
			want:  []string{"two/c.json.gz", "single.jsonl", "-", "one/a.jsonl", "one/b.json"},
		},
		{
			name: "missing path passes through to fail when read",
			in:   []string{"D/missing.jsonl"},
			want: []string{"missing.jsonl"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				writeInput(t, dir, f, rec)
			}
			var in []string
			for _, p := range tc.in {
				if p == "-" {
					in = append(in, p)
				} else {
					in = append(in, filepath.Join(dir, strings.TrimPrefix(p, "D")))
				}
			}
			got, err := expandInputs(in)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for i, p := range got {
				if p != "-" {
					rel, err := filepath.Rel(dir, p)
					if err != nil {
						t.Fatal(err)
					}
					got[i] = filepath.ToSlash(rel)
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestExpandInputsSymlinks(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "logs")
	writeInput(t, root, "real/a.json", fixtureDoc(t, "sso_delete_trail.json"))
	// A link back to the root would loop if followed; a link to a file is
	// read like the file.
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if err := os.Symlink(filepath.Join(root, "real", "a.json"), filepath.Join(root, "link.json")); err != nil {
		t.Fatal(err)
	}
	// A dangling link is skipped, not an error.
	if err := os.Symlink(filepath.Join(dir, "gone.json"), filepath.Join(root, "dangling.json")); err != nil {
		t.Fatal(err)
	}
	// The directory named on the command line may itself be a link.
	if err := os.Symlink(root, filepath.Join(dir, "via")); err != nil {
		t.Fatal(err)
	}
	got, err := expandInputs([]string{filepath.Join(dir, "via")})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "via", "link.json"), filepath.Join(dir, "via", "real", "a.json")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestExpandInputsUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	writeInput(t, locked, "a.json", fixtureDoc(t, "sso_delete_trail.json"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if _, err := expandInputs([]string{dir}); err == nil || !strings.Contains(err.Error(), "reading directory") {
		t.Fatalf("err = %v, want a reading directory error", err)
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
