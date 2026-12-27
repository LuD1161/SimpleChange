package cli

import (
	"os"
	"path/filepath"
	"testing"
)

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
