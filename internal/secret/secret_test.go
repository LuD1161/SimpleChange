package secret

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var defaults = &Policy{EdgesMinLen: 20, LastMinLen: 12, Chars: 4}

func TestHintTiers(t *testing.T) {
	h := NewHinter([]byte("0123456789abcdef-test-key"))
	cases := []struct {
		in, hint string
		n        int
	}{
		{"ghp_EXAMPLEexample0000a1b2", "ghp_…a1b2", 26}, // long: first and last 4
		{"EXAMPLE12345678901x", "…901x", 19},            // 12..19: last 4 only
		{"EXAMPLE12345", "…2345", 12},                   // the lower edge of that tier
		{"hunter2pass", "", 11},                         // short: length only
		{"", "", 0},                                     // empty
		{"pässwörd-EXAMPLE-ünïcødé", "päss…cødé", 24},   // characters, not bytes
	}
	for _, c := range cases {
		got := h.Hint(c.in, defaults)
		if !got.Secret || got.Len != c.n || got.Hint != c.hint || !strings.HasPrefix(got.FP, FPPrefix) || len(got.FP) != len(FPPrefix)+16 {
			t.Errorf("%q: got %+v, want len %d hint %q", c.in, got, c.n, c.hint)
		}
	}
	// No tier configured: length and fingerprint only.
	if got := h.Hint("ghp_EXAMPLEexample0000a1b2", &Policy{}); got.Hint != "" {
		t.Errorf("empty policy showed %q", got.Hint)
	}
}

func TestFingerprintKeyed(t *testing.T) {
	a, b := NewHinter([]byte("key-one-0123456789")), NewHinter([]byte("key-two-0123456789"))
	if a.Fingerprint("EXAMPLE-SECRET") != NewHinter([]byte("key-one-0123456789")).Fingerprint("EXAMPLE-SECRET") {
		t.Error("same value, same key: different fingerprints")
	}
	if a.Fingerprint("EXAMPLE-SECRET") == a.Fingerprint("EXAMPLE-SECRET2") {
		t.Error("different values share a fingerprint")
	}
	if a.Fingerprint("EXAMPLE-SECRET") == b.Fingerprint("EXAMPLE-SECRET") {
		t.Error("the fingerprint does not depend on the key")
	}
	for _, s := range []string{a.String(), a.GoString()} {
		if strings.Contains(s, "key-one") {
			t.Errorf("the hinter prints its key: %s", s)
		}
	}
}

func TestPolicyValidate(t *testing.T) {
	for _, ok := range []Policy{*defaults, {}, {EdgesMinLen: 0, LastMinLen: 8, Chars: 4}} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []Policy{
		{EdgesMinLen: -1},
		{EdgesMinLen: 20},                           // no chars
		{EdgesMinLen: 12, Chars: 4},                 // shows 8 of 12
		{LastMinLen: 6, Chars: 4},                   // shows 4 of 6
		{EdgesMinLen: 20, LastMinLen: 24, Chars: 4}, // tiers out of order
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	p := Policy{NotInLog: []string{"HIDDEN_DUE_TO_SECURITY_REASONS"}}
	if !p.Withheld("HIDDEN_DUE_TO_SECURITY_REASONS") || p.Withheld("x") {
		t.Error("withheld markers")
	}
}

func TestLoadKey(t *testing.T) {
	noEnv := func(string) string { return "" }
	// From the environment: no file is made.
	dir := t.TempDir()
	k, err := LoadKey(dir, func(n string) string {
		if n == EnvKey {
			return "env-key-0123456789abcdef"
		}
		return ""
	})
	if err != nil || string(k) != "env-key-0123456789abcdef" {
		t.Fatalf("env key: %q %v", k, err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); err == nil {
		t.Error("a key file was written although the environment holds the key")
	}
	if _, err := LoadKey(dir, func(string) string { return "short" }); err == nil {
		t.Error("a short environment key was accepted")
	}
	// Generated once, mode 0600, read back the same.
	dir = filepath.Join(t.TempDir(), "state")
	k1, err := LoadKey(dir, noEnv)
	if err != nil || len(k1) != 32 {
		t.Fatalf("generate: %d bytes, %v", len(k1), err)
	}
	st, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %#o, want 0600", st.Mode().Perm())
	}
	k2, err := LoadKey(dir, noEnv)
	if err != nil || string(k1) != string(k2) {
		t.Errorf("reload gave another key: %v", err)
	}
	// Concurrent first runs agree on one key.
	dir = t.TempDir()
	var wg sync.WaitGroup
	keys := make([][]byte, 8)
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys[i], _ = LoadKey(dir, noEnv)
		}()
	}
	wg.Wait()
	for _, k := range keys[1:] {
		if string(k) != string(keys[0]) || len(k) == 0 {
			t.Error("concurrent first runs made different keys")
		}
	}
	// A key file others can read, or one that is not a key, is refused.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(dir, KeyFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKey(dir, noEnv); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("a world-readable key was used: %v", err)
		}
	}
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte("not hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir, noEnv); err == nil || strings.Contains(err.Error(), "not hex") {
		t.Errorf("a bad key file: %v (the error must not echo its content)", err)
	}
	// A key path that cannot be read, and a directory that cannot be written.
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, KeyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir, noEnv); err == nil {
		t.Error("a directory was read as the key")
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		dir = t.TempDir()
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKey(dir, noEnv); err == nil {
			t.Error("a key was made in a read-only directory")
		}
		_ = os.Chmod(dir, 0o700)
	}
	// A directory that cannot be made.
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(filepath.Join(file, "sub"), noEnv); err == nil {
		t.Error("a key under a file was made")
	}
}

func TestReadKeyDoesNotCreateAndReadsExistingKey(t *testing.T) {
	dir := t.TempDir()
	noEnv := func(string) string { return "" }
	if key, found, err := ReadKey(dir, noEnv); err != nil || found || len(key) != 0 {
		t.Fatalf("missing key: found=%v len=%d err=%v", found, len(key), err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); !os.IsNotExist(err) {
		t.Fatalf("read created fingerprint key: %v", err)
	}
	wantHex := "0123456789abcdef0123456789abcdef"
	want, err := hex.DecodeString(wantHex)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte(wantHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, found, err := ReadKey(dir, noEnv)
	if err != nil || !found || string(key) != string(want) {
		t.Fatalf("existing key: found=%v key=%q err=%v", found, key, err)
	}
	envKey, found, err := ReadKey(dir, func(name string) string {
		if name == EnvKey {
			return "abcdef0123456789abcdef0123456789"
		}
		return ""
	})
	if err != nil || !found || string(envKey) != "abcdef0123456789abcdef0123456789" {
		t.Fatalf("environment key: found=%v key=%q err=%v", found, envKey, err)
	}
}

func TestVerbatimHinter(t *testing.T) {
	if (*Hinter)(nil).Verbatim() {
		t.Error("a nil hinter reports verbatim")
	}
	h := NewVerbatim([]byte("0123456789abcdef0123456789abcdef"))
	if !h.Verbatim() {
		t.Error("NewVerbatim hinter does not report verbatim")
	}
	if NewHinter([]byte("0123456789abcdef0123456789abcdef")).Verbatim() {
		t.Error("NewHinter hinter reports verbatim")
	}
}

func TestReadKeyRejectsBadKeys(t *testing.T) {
	noEnv := func(string) string { return "" }
	shortEnv := func(name string) string {
		if name == EnvKey {
			return "short"
		}
		return ""
	}
	if _, found, err := ReadKey(t.TempDir(), shortEnv); err == nil || found {
		t.Errorf("short environment key: found=%v err=%v", found, err)
	}
	for name, content := range map[string]string{"bad hex": "xyz\n", "too short": "0123456789abcdef\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, found, err := ReadKey(dir, noEnv); err == nil || found {
			t.Errorf("%s key file: found=%v err=%v", name, found, err)
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		dir := t.TempDir()
		path := filepath.Join(dir, KeyFile)
		if err := os.WriteFile(path, []byte("0123456789abcdef0123456789abcdef\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, found, err := ReadKey(dir, noEnv); err == nil || found || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("world-readable key file: found=%v err=%v", found, err)
		}
	}
}
