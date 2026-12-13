package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withStdin runs fn with --in - reading b.
func withStdin(t *testing.T, b []byte, fn func()) {
	t.Helper()
	old := stdin
	stdin = bytes.NewReader(b)
	defer func() { stdin = old }()
	fn()
}

// fixtureRecords returns every fixture record compacted to one line each.
func fixtureRecords(t *testing.T) [][]byte {
	t.Helper()
	var recs [][]byte
	args := fixtureInputs(t)
	for i := 1; i < len(args); i += 2 {
		raw, err := os.ReadFile(args[i])
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, buf.Bytes())
	}
	return recs
}

// ingestExport ingests with the given --in arguments into a fresh state and
// returns the export.
func ingestExport(t *testing.T, in ...string) string {
	t.Helper()
	state := filepath.Join(t.TempDir(), "state.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off"}, in...)
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest %v: %d %s", in, r.code, r.stderr)
	}
	r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off")
	if r.code != 0 {
		t.Fatalf("export: %d %s", r.code, r.stderr)
	}
	return r.stdout
}

// A pipe gives the same timeline as the same bytes in a file: JSON lines,
// gzipped JSON lines (detected, no flag) and one CloudTrail document.
func TestIngestStdin(t *testing.T) {
	recs := fixtureRecords(t)
	jsonl := append(bytes.Join(recs, []byte("\n")), '\n')
	file := filepath.Join(t.TempDir(), "all.jsonl")
	if err := os.WriteFile(file, jsonl, 0o644); err != nil {
		t.Fatal(err)
	}
	want := ingestExport(t, "--in", file)
	if strings.Count(want, "\n") < 10 {
		t.Fatalf("too few rows to compare: %q", want)
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(jsonl); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	doc := append(append([]byte(`{"Records":[`), bytes.Join(recs, []byte(","))...), ']', '}')

	for _, c := range []struct {
		name  string
		input []byte
		flags []string
	}{
		{"jsonl", jsonl, nil},
		{"gzip jsonl", gz.Bytes(), nil},
		{"json document", doc, []string{"--stdin-format", "json"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			withStdin(t, c.input, func() {
				if got := ingestExport(t, append([]string{"--in", "-"}, c.flags...)...); got != want {
					t.Errorf("stdin export differs from file export\n--- stdin ---\n%s\n--- file ---\n%s", got, want)
				}
			})
		})
	}
}

func TestIngestStdinErrors(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.jsonl")
	base := []string{"timeline", "ingest", "--state", state, "--telemetry", "off"}
	withStdin(t, nil, func() {
		if r := sc(t, append(base, "--in", "-", "--in", "-")...); r.code != 2 || !strings.Contains(r.stderr, "only once") {
			t.Errorf("stdin twice: %d %s", r.code, r.stderr)
		}
		if r := sc(t, append(base, "--in", "-", "--stdin-format", "xml")...); r.code != 2 || !strings.Contains(r.stderr, "--stdin-format") {
			t.Errorf("bad format: %d %s", r.code, r.stderr)
		}
	})
	// A truncated gzip stream fails and saves nothing.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = io.WriteString(zw, strings.Repeat(`{"eventVersion":"1.11"}`+"\n", 50))
	_ = zw.Close()
	withStdin(t, gz.Bytes()[:gz.Len()/2], func() {
		if r := sc(t, append(base, "--in", "-")...); r.code == 0 {
			t.Errorf("truncated gzip accepted: %s", r.stderr)
		}
	})
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("state written after a failed ingest: %v", err)
	}
	// Empty stdin is an empty input, not an error.
	withStdin(t, nil, func() {
		if r := sc(t, append(base, "--in", "-")...); r.code != 0 {
			t.Errorf("empty stdin: %d %s", r.code, r.stderr)
		}
	})
}
