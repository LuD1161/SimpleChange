package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

// DefaultRawMaxBytes caps a kept record's copy when the rule set gives no
// cap. CloudTrail itself caps a record at 256 KB.
const DefaultRawMaxBytes = 256 << 10

// minRawMaxBytes is the smallest cap a rule set may give: a truncated copy
// still needs room for the record's ids.
const minRawMaxBytes = 4 << 10

// RawRecordPolicy is how the copy of a record kept beside its rows is
// redacted and capped. It is part of the rule set (config, not code).
type RawRecordPolicy struct {
	// MaxBytes caps the redacted copy; a longer one keeps only its small
	// top-level fields (RawCopy.Truncated). 0 means DefaultRawMaxBytes.
	MaxBytes int `json:"max_bytes,omitempty"`
	// RedactFields are field names (any depth, any letter case, "_" and
	// "-" ignored) whose
	// values are replaced by a marker whatever they hold: they may carry
	// credentials under names that do not look secret (Lambda environment
	// variables, EC2 user data).
	RedactFields []string `json:"redact_fields,omitempty"`
	// RedactKeyContains makes a field a secret field when its name contains
	// one of these, in any letter case and with "_" and "-" ignored in both
	// (dbPassword, db_password, client-secret).
	RedactKeyContains []string `json:"redact_key_contains,omitempty"`
	// PairNameKeys and PairValueKeys describe name/value pairs, such as a
	// stack parameter {"parameterKey": "DbPassword", "parameterValue": ...}:
	// when an object's name key holds a secret field's name, its value keys
	// are secret fields (any letter case).
	PairNameKeys  []string `json:"pair_name_keys,omitempty"`
	PairValueKeys []string `json:"pair_value_keys,omitempty"`
	// EventFields are fields of one call that are secret in its records
	// whatever they are named (a parameter's value).
	EventFields []RawEventFields `json:"event_fields,omitempty"`
	Why         string           `json:"why,omitempty"`

	byEvent             map[[2]string][][]string
	replaceByEvent      map[[2]string][][]string
	redactFields        []string // normalized (normKey)
	redactContains      []string // normalized (normKey)
	pairName, pairValue [][]byte
	kinds               *kindCache
}

// RawEventFields names record fields (paths such as
// requestParameters.value; a list step, key[], matches every element) that
// are secret fields in the records of one call.
type RawEventFields struct {
	EventSource string   `json:"event_source"`
	EventName   string   `json:"event_name"`
	Fields      []string `json:"fields"`
	// Replace stores the fields as RedactedMarker whatever they hold,
	// instead of a hint: for a field that holds a whole document or script
	// (a workflow's input, a command's parameters).
	Replace bool   `json:"replace,omitempty"`
	Why     string `json:"why,omitempty"`
}

func (p *RawRecordPolicy) validate() error {
	if p.MaxBytes == 0 {
		p.MaxBytes = DefaultRawMaxBytes
	}
	if p.MaxBytes < minRawMaxBytes {
		return fmt.Errorf("raw_record.max_bytes %d: want at least %d", p.MaxBytes, minRawMaxBytes)
	}
	for _, l := range [][]string{p.RedactFields, p.RedactKeyContains, p.PairNameKeys, p.PairValueKeys} {
		for _, f := range l {
			if strings.TrimSpace(f) == "" {
				return errors.New("raw_record: an empty field name would match nothing or everything")
			}
		}
	}
	if (len(p.PairNameKeys) == 0) != (len(p.PairValueKeys) == 0) {
		return errors.New("raw_record: give both pair_name_keys and pair_value_keys, or neither")
	}
	p.kinds = &kindCache{m: map[string]redactField{}}
	p.redactFields, p.redactContains = nil, nil
	for _, f := range p.RedactFields {
		p.redactFields = append(p.redactFields, normKey(f))
	}
	for _, f := range p.RedactKeyContains {
		p.redactContains = append(p.redactContains, normKey(f))
	}
	p.pairName, p.pairValue = nil, nil
	for _, k := range p.PairNameKeys {
		p.pairName = append(p.pairName, []byte(k))
	}
	for _, k := range p.PairValueKeys {
		p.pairValue = append(p.pairValue, []byte(k))
	}
	p.byEvent = map[[2]string][][]string{}
	p.replaceByEvent = map[[2]string][][]string{}
	for _, e := range p.EventFields {
		if e.EventSource == "" || e.EventName == "" || len(e.Fields) == 0 {
			return errors.New("raw_record.event_fields: each entry needs event_source, event_name and fields")
		}
		k := [2]string{e.EventSource, e.EventName}
		for _, f := range e.Fields {
			if _, err := ParsePath(f); err != nil {
				return fmt.Errorf("raw_record.event_fields %s %s: %w", e.EventSource, e.EventName, err)
			}
			if e.Replace {
				p.replaceByEvent[k] = append(p.replaceByEvent[k], pathKeys(f))
			} else {
				p.byEvent[k] = append(p.byEvent[k], pathKeys(f))
			}
		}
	}
	return nil
}

// pathKeys is a field path as the object keys it walks.
func pathKeys(path string) []string {
	var keys []string
	for _, k := range strings.Split(path, ".") {
		keys = append(keys, strings.TrimSuffix(k, "[]"))
	}
	return keys
}

// RedactedMarker replaces a value the copy does not keep and has no hint
// for: a redact_fields value, a secret field holding an object or a list,
// or any secret when there is no hinter.
var RedactedMarker = json.RawMessage(`{"simplechange_redacted":"value not stored"}`)

// RawCopy is the redacted copy of one record.
type RawCopy struct {
	Record json.RawMessage
	// Bytes is the redacted copy's size before any truncation.
	Bytes int
	// Truncated marks a copy that kept only its small top-level fields.
	Truncated bool
	// Scrubbed counts string values redacted by what they hold rather than
	// by their field's name: a secret found by the value scan, or a secret
	// inside a string that holds JSON.
	Scrubbed int
	// Unredacted marks a copy made with redaction off (a verbatim hinter,
	// secret.NewVerbatim): it holds the record's values as logged,
	// secrets included.
	Unredacted bool
}

// RawRecord returns the copy of a record's JSON that may be stored: every
// secret field's value replaced by the hint a row would store (or
// RedactedMarker), every redact_fields value by RedactedMarker, keys kept in
// their order, and the whole capped at the policy's MaxBytes. A placeholder
// the source wrote in place of a secret (HIDDEN_DUE_TO_SECURITY_REASONS) is
// kept: it is not the secret. With a nil h no hint is made. Characters that
// are not printable are written as \u escapes, so the copy is safe to
// print on a terminal.
//
// eventSource and eventName name the record's call. A field its rule's
// changes mark secret ("secret": true on a change whose after names it) is
// a secret field in this record too, so the copy never keeps a value its
// rows only hint, and so are the call's raw_record.event_fields.
func (s *Set) RawRecord(raw []byte, eventSource, eventName string, h *secret.Hinter) (RawCopy, error) {
	var out bytes.Buffer
	out.Grow(len(raw))
	paths := s.Lookup(eventSource, eventName).secretPaths()
	paths = append(paths, s.RawPolicy.byEvent[[2]string{eventSource, eventName}]...)
	markers := s.RawPolicy.replaceByEvent[[2]string{eventSource, eventName}]
	w := redactor{set: s, h: h, secretPaths: paths, markerPaths: markers, data: raw, out: &out}
	if len(markers) > 0 && w.secretPaths == nil {
		w.secretPaths = [][]string{} // track the key stack for the marker paths
	}
	if err := w.value(); err != nil {
		return RawCopy{}, fmt.Errorf("rules: raw record: %w", err)
	}
	if w.ws(); w.pos != len(raw) {
		return RawCopy{}, errors.New("rules: raw record: more than one JSON value")
	}
	c := RawCopy{Record: out.Bytes(), Bytes: out.Len(), Scrubbed: w.scrubbed, Unredacted: h.Verbatim()}
	if c.Bytes > s.RawPolicy.MaxBytes {
		c.Record, c.Truncated = truncateRaw(c.Record, s.RawPolicy.MaxBytes), true
	}
	return c, nil
}

// secretPaths are the record fields the event's changes mark secret, as
// key lists (a list step, key[], matches every element).
func (e *Event) secretPaths() [][]string {
	if e == nil {
		return nil
	}
	var out [][]string
	for _, r := range e.Rows {
		for _, c := range r.Changes {
			if !c.Secret || c.After == "" {
				continue
			}
			out = append(out, pathKeys(c.After))
		}
	}
	return out
}

// redactField says how one key's value is kept.
type redactField int

const (
	keepField   redactField = iota
	secretField             // hinted when a string or number, else the marker
	markerField             // always the marker
)

// keyKind is how a field name alone is treated, wherever it is.
func (s *Set) keyKind(key string) redactField {
	if s.RawPolicy == nil { // a set not loaded through validate
		if s.NamesSecret(key) {
			return secretField
		}
		return keepField
	}
	nk := normKey(key)
	for _, f := range s.RawPolicy.redactFields {
		if nk == f {
			return markerField
		}
	}
	if s.NamesSecret(key) {
		return secretField
	}
	for _, f := range s.RawPolicy.redactContains {
		if strings.Contains(nk, f) {
			return secretField
		}
	}
	return keepField
}

// kindCache remembers keyKind per field name: records repeat the same few
// hundred names, and keyKind splits and compares each. It stops growing at
// kindCacheMax names, so odd input cannot make it grow without bound.
type kindCache struct {
	mu sync.RWMutex
	m  map[string]redactField
}

const kindCacheMax = 8192

func (s *Set) cachedKind(key []byte) redactField {
	c := s.RawPolicy.kinds
	c.mu.RLock()
	k, ok := c.m[string(key)]
	c.mu.RUnlock()
	if ok {
		return k
	}
	ks := string(key)
	k = s.keyKind(ks)
	c.mu.Lock()
	if len(c.m) < kindCacheMax {
		c.m[ks] = k
	}
	c.mu.Unlock()
	return k
}

func foldIn(l [][]byte, k []byte) bool {
	for _, f := range l {
		if bytes.EqualFold(f, k) {
			return true
		}
	}
	return false
}

// redactor copies one record in a single pass over its bytes, keeping the
// object keys above the value being copied (lists are transparent) when
// the call has secret paths to match.
type redactor struct {
	set         *Set
	h           *secret.Hinter
	secretPaths [][]string
	markerPaths [][]string
	stack       []string
	data        []byte
	pos         int
	out         *bytes.Buffer
	// nest is how many strings-holding-JSON deep this copy is.
	nest int
	// redacted counts the values replaced; scrubbed those of them found
	// by what they hold (RawCopy.Scrubbed).
	redacted, scrubbed int
}

var errSyntax = errors.New("not valid JSON")

func (w *redactor) fieldKind(key []byte, pairSecret bool) redactField {
	if w.h.Verbatim() {
		return keepField
	}
	if k := w.set.cachedKind(key); k != keepField {
		return k
	}
	if pairSecret && foldIn(w.set.RawPolicy.pairValue, key) {
		return secretField
	}
	for _, p := range w.markerPaths {
		if len(p) == len(w.stack)+1 && p[len(p)-1] == string(key) && slices.Equal(p[:len(w.stack)], w.stack) {
			return markerField
		}
	}
	for _, p := range w.secretPaths {
		if len(p) == len(w.stack)+1 && p[len(p)-1] == string(key) && slices.Equal(p[:len(w.stack)], w.stack) {
			return secretField
		}
	}
	return keepField
}

func (w *redactor) ws() {
	for w.pos < len(w.data) {
		switch w.data[w.pos] {
		case ' ', '\t', '\n', '\r':
			w.pos++
		default:
			return
		}
	}
}

// str scans the string at pos and returns its bytes, quotes included, and
// whether it can be copied as written: no character in it that is not
// printable (escapes are text, so \u001b is fine; a raw U+202E is not).
func (w *redactor) str() (raw []byte, safe, escaped bool, err error) {
	start := w.pos
	if w.pos >= len(w.data) || w.data[w.pos] != '"' {
		return nil, false, false, errSyntax
	}
	w.pos++
	safe = true
	for w.pos < len(w.data) {
		c := w.data[w.pos]
		switch {
		case c == '"':
			w.pos++
			return w.data[start:w.pos], safe, escaped, nil
		case c == '\\':
			escaped = true
			if w.pos+1 >= len(w.data) {
				return nil, false, false, errSyntax
			}
			switch w.data[w.pos+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				w.pos += 2
			case 'u':
				if w.pos+6 > len(w.data) || !isHex4(w.data[w.pos+2:w.pos+6]) {
					return nil, false, false, errSyntax
				}
				w.pos += 6
			default:
				return nil, false, false, errSyntax
			}
		case c < 0x20:
			return nil, false, false, errSyntax
		case c < utf8.RuneSelf:
			w.pos++
		default:
			r, n := utf8.DecodeRune(w.data[w.pos:])
			if r == utf8.RuneError || !unicode.IsPrint(r) {
				safe = false
			}
			w.pos += n
		}
	}
	return nil, false, false, errSyntax
}

func isHex4(b []byte) bool {
	for _, c := range b {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// writeStr copies a scanned string, re-escaping it only when it holds a
// character that is not printable.
func (w *redactor) writeStr(raw []byte, safe bool) error {
	if safe {
		w.out.Write(raw)
		return nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	writeString(w.out, v)
	return nil
}

// keyOf is a scanned key's text.
func keyOf(raw []byte, escaped bool) ([]byte, error) {
	if !escaped {
		return raw[1 : len(raw)-1], nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return []byte(v), nil
}

// skip passes over the value at pos and returns its bytes.
func (w *redactor) skip() ([]byte, error) {
	start := w.pos
	var open []byte // the brackets still open, innermost last
	for {
		w.ws()
		if w.pos >= len(w.data) {
			return nil, errSyntax
		}
		switch c := w.data[w.pos]; c {
		case '{', '[':
			open = append(open, c)
			w.pos++
			continue
		case '}', ']':
			if len(open) == 0 || open[len(open)-1] != c-2 { // '{'+2 == '}', '['+2 == ']'
				return nil, errSyntax
			}
			open = open[:len(open)-1]
			w.pos++
		case ',', ':':
			if len(open) == 0 {
				return nil, errSyntax
			}
			w.pos++
			continue
		case '"':
			if _, _, _, err := w.str(); err != nil {
				return nil, err
			}
		default:
			if err := w.literal(false); err != nil {
				return nil, err
			}
		}
		if len(open) == 0 {
			return w.data[start:w.pos], nil
		}
	}
}

// literal scans a number, true, false or null, copying it when emit.
func (w *redactor) literal(emit bool) error {
	start := w.pos
	for w.pos < len(w.data) {
		c := w.data[w.pos]
		if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ':' {
			break
		}
		w.pos++
	}
	lit := w.data[start:w.pos]
	switch string(lit) {
	case "true", "false", "null":
	default:
		if !isNumber(lit) {
			return errSyntax
		}
	}
	if emit {
		w.out.Write(lit)
	}
	return nil
}

// isNumber is JSON's number grammar.
func isNumber(b []byte) bool {
	i := 0
	if i < len(b) && b[i] == '-' {
		i++
	}
	switch {
	case i < len(b) && b[i] == '0':
		i++
	case i < len(b) && '1' <= b[i] && b[i] <= '9':
		for i < len(b) && '0' <= b[i] && b[i] <= '9' {
			i++
		}
	default:
		return false
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return false
		}
		for i < len(b) && '0' <= b[i] && b[i] <= '9' {
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return false
		}
		for i < len(b) && '0' <= b[i] && b[i] <= '9' {
			i++
		}
	}
	return i == len(b)
}

// value copies the value at pos, redacting the values of secret and
// redacted fields at any depth.
func (w *redactor) value() error {
	w.ws()
	if w.pos >= len(w.data) {
		return errSyntax
	}
	switch w.data[w.pos] {
	case '{':
		return w.object(false)
	case '[':
		w.pos++
		w.out.WriteByte('[')
		w.ws()
		if w.pos < len(w.data) && w.data[w.pos] == ']' {
			w.pos++
			w.out.WriteByte(']')
			return nil
		}
		for {
			if err := w.value(); err != nil {
				return err
			}
			w.ws()
			if w.pos >= len(w.data) {
				return errSyntax
			}
			c := w.data[w.pos]
			w.pos++
			w.out.WriteByte(c)
			if c == ']' {
				return nil
			}
			if c != ',' {
				return errSyntax
			}
		}
	case '"':
		raw, safe, escaped, err := w.str()
		if err != nil {
			return err
		}
		return w.valueStr(raw, safe, escaped)
	default:
		return w.literal(true)
	}
}

// object copies the object at pos. pair says its name/value pair is
// already known to be secret. When a pair's secret name comes after one of
// its value keys was copied, the object is copied again with pair set.
func (w *redactor) object(pair bool) error {
	outStart, posStart, depth := w.out.Len(), w.pos, len(w.stack)
	policy := w.set.RawPolicy
	w.pos++
	w.out.WriteByte('{')
	w.ws()
	if w.pos < len(w.data) && w.data[w.pos] == '}' {
		w.pos++
		w.out.WriteByte('}')
		return nil
	}
	copiedValueKey := false
	for {
		w.ws()
		raw, safe, escaped, err := w.str()
		if err != nil {
			return err
		}
		key, err := keyOf(raw, escaped)
		if err != nil {
			return err
		}
		if err := w.writeStr(raw, safe); err != nil {
			return err
		}
		w.ws()
		if w.pos >= len(w.data) || w.data[w.pos] != ':' {
			return errSyntax
		}
		w.pos++
		w.out.WriteByte(':')
		w.ws()
		if !pair && len(policy.pairName) > 0 && w.pos < len(w.data) && w.data[w.pos] == '"' && foldIn(policy.pairName, key) {
			save := w.pos
			nraw, _, nesc, err := w.str()
			if err != nil {
				return err
			}
			w.pos = save
			name, err := keyOf(nraw, nesc)
			if err != nil {
				return err
			}
			if len(name) > 0 && w.set.cachedKind(name) == secretField {
				if copiedValueKey {
					w.out.Truncate(outStart)
					w.pos, w.stack = posStart, w.stack[:depth]
					return w.object(true)
				}
				pair = true
			}
		}
		switch kind := w.fieldKind(key, pair); kind {
		case keepField:
			if !pair && foldIn(policy.pairValue, key) {
				copiedValueKey = true
			}
			if w.secretPaths != nil {
				w.stack = append(w.stack, string(key))
			}
			err := w.value()
			if w.secretPaths != nil {
				w.stack = w.stack[:len(w.stack)-1]
			}
			if err != nil {
				return err
			}
		default:
			v, err := w.skip()
			if err != nil {
				return err
			}
			w.redacted++
			w.out.Write(w.set.replacement(v, kind == markerField, w.h))
		}
		w.ws()
		if w.pos >= len(w.data) {
			return errSyntax
		}
		c := w.data[w.pos]
		w.pos++
		w.out.WriteByte(c)
		if c == '}' {
			return nil
		}
		if c != ',' {
			return errSyntax
		}
	}
}

// replacement is what a secret or redacted field's value becomes. null
// stays null (there is nothing to hide), and so does a source's own
// placeholder.
func (s *Set) replacement(v json.RawMessage, marker bool, h *secret.Hinter) json.RawMessage {
	t := bytes.TrimSpace(v)
	if bytes.Equal(t, []byte("null")) {
		return json.RawMessage("null")
	}
	var str string
	if json.Unmarshal(t, &str) == nil && s.SecretHint.Withheld(str) {
		var b bytes.Buffer
		writeString(&b, str)
		return b.Bytes()
	}
	if marker || len(t) == 0 || t[0] == '{' || t[0] == '[' {
		// A whole object or list is never hinted: a hint of its JSON could
		// show a nested secret's edge characters.
		return RedactedMarker
	}
	if b := hint(t, s.SecretHint, h); b != nil {
		return b
	}
	return RedactedMarker
}

// writeString writes v as a JSON string, escaping every character that is
// not printable (controls, format characters such as bidirectional
// overrides, C1 controls) so no terminal or page acts on it.
func writeString(out *bytes.Buffer, v string) {
	out.WriteByte('"')
	for _, r := range v {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == ' ' || (unicode.IsPrint(r) && r != utf8.RuneError):
			out.WriteRune(r)
		case r > 0xFFFF:
			r1, r2 := utf16Pair(r)
			out.WriteString(`\u` + hex4(r1) + `\u` + hex4(r2))
		default:
			out.WriteString(`\u` + hex4(r))
		}
	}
	out.WriteByte('"')
}

func utf16Pair(r rune) (rune, rune) {
	r -= 0x10000
	return 0xD800 + (r>>10)&0x3FF, 0xDC00 + r&0x3FF
}

func hex4(r rune) string {
	s := strconv.FormatInt(int64(r), 16)
	return strings.Repeat("0", 4-len(s)) + s
}

// truncateRaw keeps a too-long copy's top-level fields that are small, in
// their order, and adds simplechange_truncated naming the bytes and the
// fields left out. A copy that is not an object, or whose small fields
// still do not fit, keeps the marker alone.
func truncateRaw(rec json.RawMessage, maxBytes int) json.RawMessage {
	const smallField = 2 << 10
	type field struct {
		k string
		v json.RawMessage
	}
	var fields []field
	dec := json.NewDecoder(bytes.NewReader(rec))
	ok := func() bool {
		if t, err := dec.Token(); err != nil || t != json.Delim('{') {
			return false
		}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return false
			}
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				return false
			}
			fields = append(fields, field{kt.(string), v})
		}
		return true
	}()
	var kept []field
	var left []string
	if ok {
		for _, f := range fields {
			if len(f.v) <= smallField {
				kept = append(kept, f)
			} else {
				left = append(left, f.k)
			}
		}
	}
	note := map[string]any{"bytes": len(rec), "max_bytes": maxBytes, "fields_left_out": left}
	if left == nil {
		note["fields_left_out"] = []string{}
	}
	nb, _ := json.Marshal(note)
	var out bytes.Buffer
	out.WriteByte('{')
	for _, f := range kept {
		writeString(&out, f.k)
		out.WriteByte(':')
		out.Write(f.v)
		out.WriteByte(',')
	}
	out.WriteString(`"simplechange_truncated":`)
	out.Write(nb)
	out.WriteByte('}')
	if !ok || out.Len() > maxBytes {
		nb, _ = json.Marshal(map[string]any{"bytes": len(rec), "max_bytes": maxBytes, "fields_left_out": []string{"*"}})
		return json.RawMessage(`{"simplechange_truncated":` + string(nb) + `}`)
	}
	return out.Bytes()
}
