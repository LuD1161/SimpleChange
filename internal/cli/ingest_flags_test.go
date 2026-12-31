package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// Ingest refuses out-of-range and unknown flag values before it opens the
// state, with a usage error naming the flag.
func TestIngestFlagValidation(t *testing.T) {
	dir := t.TempDir()
	base := []string{"timeline", "ingest", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off",
		"--in", fixtureInputs(t)[1]}
	for _, tc := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"negative checkpoint", []string{"--checkpoint=-1s"}, "--checkpoint"},
		{"negative workers", []string{"--workers", "-1"}, "--workers"},
		{"bad progress", []string{"--progress", "sometimes"}, "--progress"},
		{"bad mode", []string{"--mode", "sideways"}, "--mode"},
		{"bad batch size", []string{"--batch-size", "0"}, "--batch-size"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, base...), tc.extra...)
			if r := sc(t, args...); r.code != 2 || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("code %d, stderr %q; want code 2 and %q", r.code, r.stderr, tc.want)
			}
		})
	}
}
