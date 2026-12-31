package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

func TestCheckMergeKeysRefusesDifferentFingerprintKeys(t *testing.T) {
	t.Setenv(secret.EnvKey, "")
	dstDir, srcDir := t.TempDir(), t.TempDir()
	mustKey(t, dstDir)
	mustKey(t, srcDir)
	o := &dbMergeOpts{
		common:    common{state: filepath.Join(dstDir, "timeline.jsonl")},
		from:      multi{"sqlite:///part.db"},
		fromState: multi{filepath.Join(srcDir, "timeline.jsonl")},
	}
	if err := checkMergeKeys(o); err == nil || !strings.Contains(err.Error(), "fingerprint.key") {
		t.Fatalf("different fingerprint keys: %v", err)
	}

	// The same key in both state directories is accepted.
	dstKey, err := os.ReadFile(filepath.Join(dstDir, secret.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, secret.KeyFile), dstKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkMergeKeys(o); err != nil {
		t.Fatalf("matching fingerprint keys: %v", err)
	}
}
