// Package secret turns a secret value into a hint that is safe to store:
// its length, a few edge characters when the value is long enough that they
// leak little, and a keyed fingerprint. The same value gives the same
// fingerprint within one install, so a user can find every row where a
// secret appeared without the secret ever being written down.
//
// The fingerprint is an HMAC-SHA256 with a per-install key, not a plain
// hash: a plain SHA-256 of a short secret (a password, a PIN) can be
// reversed by trying every candidate. The key comes from the environment
// (EnvKey) or from a file next to the state (KeyFile, mode 0600). It is
// never written to the state, the telemetry or a log line.
package secret

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// EnvKey names the environment variable that holds the fingerprint key.
// When it is set, no key file is read or written.
const EnvKey = "SIMPLE_CHANGE_FP_KEY"

// KeyFile is the key file's name inside the state directory.
const KeyFile = "fingerprint.key"

// minEnvKey is the shortest key accepted from the environment.
const minEnvKey = 16

// FPPrefix starts every fingerprint, so a search term is recognisable.
const FPPrefix = "fp:"

// fpHex is how many hex characters of the HMAC a fingerprint keeps (64
// bits): enough that two different secrets of one install do not collide
// in practice, short enough to type.
const fpHex = 16

// Policy says how many characters of a secret a hint may show. It is part
// of the rule set (config, not code). A value of at least EdgesMinLen
// characters shows its first and last Chars; one of at least LastMinLen
// shows its last Chars; a shorter one shows its length only. Zero turns a
// tier off.
type Policy struct {
	EdgesMinLen int `json:"edges_min_len"`
	LastMinLen  int `json:"last_only_min_len"`
	Chars       int `json:"chars"`
	// NotInLog lists placeholders a source writes in place of a secret it
	// withheld itself (CloudTrail's HIDDEN_DUE_TO_SECURITY_REASONS). Such a
	// value is not the secret: the row records the value as not in the log.
	NotInLog []string `json:"not_in_log_markers,omitempty"`
}

// Validate rejects a policy whose hints would show most of a value.
func (p *Policy) Validate() error {
	if p.EdgesMinLen < 0 || p.LastMinLen < 0 || p.Chars < 0 {
		return errors.New("secret_hint: lengths may not be negative")
	}
	if (p.EdgesMinLen > 0 || p.LastMinLen > 0) && p.Chars == 0 {
		return errors.New("secret_hint: chars is required when a tier shows characters")
	}
	if p.EdgesMinLen > 0 && p.EdgesMinLen < 4*p.Chars {
		return fmt.Errorf("secret_hint: edges_min_len %d would show more than half of a value (chars %d on each side)", p.EdgesMinLen, p.Chars)
	}
	if p.LastMinLen > 0 && p.LastMinLen < 2*p.Chars {
		return fmt.Errorf("secret_hint: last_only_min_len %d would show more than half of a value (chars %d)", p.LastMinLen, p.Chars)
	}
	if p.EdgesMinLen > 0 && p.LastMinLen > p.EdgesMinLen {
		return errors.New("secret_hint: last_only_min_len may not exceed edges_min_len")
	}
	return nil
}

// Withheld reports whether a value is a source's own placeholder.
func (p *Policy) Withheld(v string) bool {
	for _, m := range p.NotInLog {
		if v == m {
			return true
		}
	}
	return false
}

// Hint is what a row stores in place of a secret value.
type Hint struct {
	Secret bool   `json:"secret"`         // always true: marks the value as a hint
	Len    int    `json:"len"`            // the value's length in characters
	Hint   string `json:"hint,omitempty"` // edge characters, "…" for the hidden part; empty for a short value
	FP     string `json:"fp"`             // "fp:" and 16 hex characters of HMAC-SHA256(key, value)
}

// Hinter makes hints with one install's key.
type Hinter struct {
	key []byte
	// verbatim switches redaction off: values are stored as the record
	// carries them (Verbatim).
	verbatim bool
}

// NewHinter returns a hinter for a key. The key is kept, never printed.
func NewHinter(key []byte) *Hinter { return &Hinter{key: append([]byte(nil), key...)} }

// NewVerbatim returns a hinter that switches redaction off: every value a
// row or a record's stored copy would hint, mark or scrub is stored as the
// record carries it. It is for an explicit opt-in (ingest --no-redact),
// where the store is meant to hold secrets, such as a search for leaked
// credentials or a full audit copy. Rows and copies made with it are
// marked unredacted.
func NewVerbatim(key []byte) *Hinter {
	h := NewHinter(key)
	h.verbatim = true
	return h
}

// Verbatim reports whether h stores values unredacted. A nil hinter
// redacts.
func (h *Hinter) Verbatim() bool { return h != nil && h.verbatim }

// String keeps the key out of any formatted output.
func (h *Hinter) String() string { return "secret.Hinter{key withheld}" }

// GoString keeps the key out of %#v.
func (h *Hinter) GoString() string { return h.String() }

// Fingerprint is the keyed fingerprint of a value.
func (h *Hinter) Fingerprint(v string) string {
	m := hmac.New(sha256.New, h.key)
	m.Write([]byte(v))
	return FPPrefix + hex.EncodeToString(m.Sum(nil))[:fpHex]
}

// Hint is the stored form of a secret value under a policy.
func (h *Hinter) Hint(v string, p *Policy) Hint {
	r := []rune(v)
	n := len(r)
	out := Hint{Secret: true, Len: n, FP: h.Fingerprint(v)}
	switch c := p.Chars; {
	case p.EdgesMinLen > 0 && n >= p.EdgesMinLen:
		out.Hint = string(r[:c]) + "…" + string(r[n-c:])
	case p.LastMinLen > 0 && n >= p.LastMinLen:
		out.Hint = "…" + string(r[n-c:])
	}
	return out
}

// LoadKey returns the install's fingerprint key: the environment variable
// EnvKey when set, else the key file in dir, created with a new random key
// (mode 0600) when there is none. getenv is os.Getenv outside tests.
func LoadKey(dir string, getenv func(string) string) ([]byte, error) {
	if k := getenv(EnvKey); k != "" {
		if len(k) < minEnvKey {
			return nil, fmt.Errorf("%s is shorter than %d bytes", EnvKey, minEnvKey)
		}
		return []byte(k), nil
	}
	path := filepath.Join(dir, KeyFile)
	if k, err := readKey(path); !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key) // since Go 1.24 it never returns an error: it crashes instead
	// Write the key to a private temporary file, then link it into place:
	// the link fails if another run made the key first, and no run ever
	// reads a half-written key.
	f, err := os.CreateTemp(dir, ".fingerprint-*.tmp") // mode 0600
	if err != nil {
		return nil, fmt.Errorf("fingerprint key: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.WriteString(hex.EncodeToString(key) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Link(f.Name(), path)
	}
	if errors.Is(err, fs.ErrExist) {
		return readKey(path) // another run made it first
	}
	if err != nil {
		return nil, fmt.Errorf("fingerprint key %s: %w", path, err)
	}
	return key, nil
}

// ReadKey returns the effective key already present for dir without creating
// a key file. found is false only when neither the environment override nor
// fingerprint.key exists; callers that compare stores must not silently
// create a new installation key just to inspect them.
func ReadKey(dir string, getenv func(string) string) (key []byte, found bool, err error) {
	if k := getenv(EnvKey); k != "" {
		if len(k) < minEnvKey {
			return nil, false, fmt.Errorf("%s is shorter than %d bytes", EnvKey, minEnvKey)
		}
		return []byte(k), true, nil
	}
	k, err := readKey(filepath.Join(dir, KeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return k, true, nil
}

// readKey reads a key file. It refuses one that others can read, as ssh
// does: a leaked key lets anyone test guesses against the fingerprints.
func readKey(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("fingerprint key %s is readable by others (mode %#o): run chmod 600 on it", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) < minEnvKey {
		return nil, fmt.Errorf("fingerprint key %s is not a hex key of at least %d bytes", path, minEnvKey)
	}
	return key, nil
}
