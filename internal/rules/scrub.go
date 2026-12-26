package rules

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

// normKey is a field name as redaction compares it: lower case, with "_"
// and "-" removed, so client_secret, client-secret and clientSecret are the
// same name.
func normKey(k string) string {
	if strings.IndexByte(k, '_') < 0 && strings.IndexByte(k, '-') < 0 {
		return strings.ToLower(k)
	}
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range k {
		if r == '_' || r == '-' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// ScrubbedText replaces the part of a string value that the value scan
// found to be a secret; the rest of the string is kept.
const ScrubbedText = "[simplechange-redacted]"

// maxNestedJSON is how many strings-holding-JSON deep the redactor looks.
const maxNestedJSON = 4

// valueScans are the shapes of secrets found by their value, wherever they
// are and whatever the field is named. Each pattern's last group is the part
// replaced. An access key id (AKIA...) is not a secret and is not here.
var valueScans = []*regexp.Regexp{
	// NAME=value, where NAME names a secret: shell exports, connection
	// strings, query strings (X-Amz-Security-Token=...).
	regexp.MustCompile(`(?i)([a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|apikey|api_key|api-key|accesskey|access_key|privatekey|private_key|credential)[a-z0-9_.\-]*["']?\s*=\s*)("[^"]*"|'[^']*'|[^\s&;,"']+)`),
	// "name": "value" where name names a secret: JSON text that could not
	// be parsed as a whole (cut off, or not quite JSON).
	regexp.MustCompile(`(?i)("[a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|apikey|api_key|api-key|accesskey|access_key|privatekey|private_key|credential)[a-z0-9_.\-]*"\s*:\s*")((?:[^"\\]|\\.)*)`),
	// A password in a URL: scheme://user:password@host.
	regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:)([^/\s@]+)@`),
	// A PEM private key block.
	regexp.MustCompile(`()(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$))`),
	// GitHub, Slack, Stripe and Google API tokens.
	regexp.MustCompile(`()\b((?:gh[pousr]_[A-Za-z0-9]{20,})|(?:github_pat_[A-Za-z0-9_]{20,})|(?:xox[abprs]-[A-Za-z0-9-]{10,})|(?:[sr]k_live_[A-Za-z0-9]{16,})|(?:AIza[0-9A-Za-z_\-]{35}))`),
	// A JSON Web Token: three base64url parts, the first two JSON objects.
	regexp.MustCompile(`()\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)`),
}

// Each value scan pattern runs only when a one-pass look at the string finds
// its markers; most strings in a record have none, so the patterns rarely
// run (the scan is on ingest's path for every kept record).
const (
	scanAssign  = 1 << iota // NAME=value
	scanJSONKey             // "name": "value"
	scanURL                 // scheme://user:password@host
	scanPEM                 // -----BEGIN ... PRIVATE KEY-----
	scanToken               // GitHub, Slack, Stripe, Google tokens
	scanJWT                 // eyJ...eyJ...
)

// secretWords are the words the NAME=value and "name": "value" patterns
// look for, in lower case; a string with none of them skips both.
var secretWords = []string{"password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key", "accesskey", "access_key", "privatekey", "private_key", "credential"}

// scanMarkers is which value scan patterns may match s.
func scanMarkers(s string) int {
	var m int
	at := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '=':
			m |= scanAssign
		case ':':
			j := i - 1
			for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
				j--
			}
			if j >= 0 && s[j] == '"' {
				m |= scanJSONKey
			}
			if i+2 < len(s) && s[i+1] == '/' && s[i+2] == '/' {
				m |= scanURL
			}
		case '@':
			at = true
		case '-':
			if strings.HasPrefix(s[i:], "-----BEGIN") {
				m |= scanPEM
			}
		case 'g':
			if (i+3 < len(s) && s[i+1] == 'h' && s[i+3] == '_') || strings.HasPrefix(s[i:], "github_pat_") {
				m |= scanToken
			}
		case 'x':
			if strings.HasPrefix(s[i:], "xox") {
				m |= scanToken
			}
		case '_':
			if strings.HasPrefix(s[i:], "_live_") {
				m |= scanToken
			}
		case 'A':
			if strings.HasPrefix(s[i:], "AIza") {
				m |= scanToken
			}
		case 'e':
			if strings.HasPrefix(s[i:], "eyJ") {
				m |= scanJWT
			}
		}
	}
	if !at {
		m &^= scanURL
	}
	if m&(scanAssign|scanJSONKey) != 0 && !hasSecretWord(s) {
		m &^= scanAssign | scanJSONKey
	}
	return m
}

// hasSecretWord reports whether s holds one of secretWords in any letter
// case, without allocating.
func hasSecretWord(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20 // ASCII lower case; harmless for other bytes
		for _, w := range secretWords {
			if c == w[0] && len(s)-i >= len(w) && strings.EqualFold(s[i:i+len(w)], w) {
				return true
			}
		}
	}
	return false
}

// scanFlags is the marker each of valueScans needs, in the same order.
var scanFlags = []int{scanAssign, scanJSONKey, scanURL, scanPEM, scanToken, scanJWT}

// scanValue returns s with every secret the value scan finds replaced by
// ScrubbedText, and whether it replaced anything.
func scanValue(s string) (string, bool) {
	m := scanMarkers(s)
	if m == 0 {
		return s, false
	}
	hit := false
	for k, re := range valueScans {
		if m&scanFlags[k] == 0 {
			continue
		}
		idx := re.FindAllStringSubmatchIndex(s, -1)
		if idx == nil {
			continue
		}
		var b strings.Builder
		prev := 0
		for _, mt := range idx {
			a, e := mt[len(mt)-2], mt[len(mt)-1] // the last group: the secret
			if a < 0 || a == e || s[a:e] == ScrubbedText {
				continue
			}
			b.WriteString(s[prev:a])
			b.WriteString(ScrubbedText)
			prev, hit = e, true
		}
		b.WriteString(s[prev:])
		s = b.String()
	}
	return s, hit
}

// RedactValue applies the record redaction (the same one a raw copy gets)
// to one JSON value read from a record, such as a change's after value, and
// returns the redacted JSON and whether anything was replaced. A value with
// nothing to redact comes back as given.
func (s *Set) RedactValue(v json.RawMessage, h *secret.Hinter) (json.RawMessage, bool) {
	if s.RawPolicy == nil || s.RawPolicy.kinds == nil || h.Verbatim() {
		return v, false
	}
	var out bytes.Buffer
	out.Grow(len(v))
	w := redactor{set: s, h: h, data: v, out: &out}
	if err := w.value(); err != nil {
		return v, false
	}
	if w.ws(); w.pos != len(v) || w.redacted == 0 {
		return v, false
	}
	return out.Bytes(), true
}

// nested redacts a string's text that is itself JSON (a Step Functions
// input, a policy document), and returns the redacted JSON and whether
// anything in it was replaced.
func (w *redactor) nested(text []byte) ([]byte, bool) {
	t := bytes.TrimSpace(text)
	if w.nest >= maxNestedJSON || len(t) < 2 || (t[0] != '{' && t[0] != '[') {
		return nil, false
	}
	var out bytes.Buffer
	out.Grow(len(t))
	in := redactor{set: w.set, h: w.h, data: t, out: &out, nest: w.nest + 1}
	if in.value() != nil {
		return nil, false
	}
	if in.ws(); in.pos != len(t) || in.redacted == 0 {
		return nil, false
	}
	w.redacted += in.redacted
	w.scrubbed += in.scrubbed
	return out.Bytes(), true
}

// valueStr copies a string that is a value (not a key): a string holding
// JSON is redacted inside, and the value scan replaces any secret it finds.
func (w *redactor) valueStr(raw []byte, safe, escaped bool) error {
	if w.h.Verbatim() {
		return w.writeStr(raw, safe)
	}
	text := raw[1 : len(raw)-1]
	if escaped {
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		text = []byte(v)
	}
	if red, ok := w.nested(text); ok {
		w.scrubbed++
		writeString(w.out, string(red))
		return nil
	}
	if s, ok := scanValue(string(text)); ok {
		w.redacted++
		w.scrubbed++
		writeString(w.out, s)
		return nil
	}
	return w.writeStr(raw, safe)
}
