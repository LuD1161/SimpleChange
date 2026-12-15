package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed docs match what the code generates. CI also checks this with
// go generate and git diff; the test gives the same answer locally.
func TestDocsUpToDate(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cli.md", "aws-cloudtrail-rules.md", "telemetry.md", "attribution-rules.md", "config.md"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", "docs", name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("docs/%s is stale: run go generate ./...", name)
		}
		if !strings.HasPrefix(string(got), "<!-- Generated") {
			t.Errorf("%s lacks the generated header", name)
		}
	}
	if err := run(filepath.Join(dir, "missing")); err == nil {
		t.Error("writing into a missing directory succeeded")
	}
}
