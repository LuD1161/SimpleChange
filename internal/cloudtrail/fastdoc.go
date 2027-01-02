package cloudtrail

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
)

// Byte-scanning fast path for the common CloudTrail log file, the top-level
// object {"Records":[...]} when a SkipFunc filters records. The generic JSON
// decoder walks every record to find its end and decodes a json.RawMessage for
// each, even though most records are dropped by the read-only filter. This path
// finds each record's bytes with a quote- and escape-aware brace scan, extracts
// the few top-level fields the SkipFunc and coverage need directly from those
// bytes, and runs the JSON decoder only on records that pass the filter.
//
// Anything outside the standard shape before a record is emitted (another
// top-level key before Records, Events, a non-object element, malformed JSON)
// rewinds the bytes read and falls back to readObjectDoc, so the caller sees
// the decoder's exact behavior. Once the array passes maxArrayBuffer and
// records have streamed to fn, a later non-standard part of the document
// (a non-object element, another top-level key, trailing data) is handed to a
// JSON decoder that continues from there, and malformed JSON is a read error,
// as it is in readObjectDoc. Every record is checked as valid JSON before it
// is emitted, so a damaged record never becomes a covered skip.

// scanReader reads buffered chunks so the scanner can work on slices, and keeps
// every byte read while recording so a fallback can replay it into the decoder.
type scanReader struct {
	r         io.Reader
	buf       []byte
	pos, end  int
	pend      error // error returned with the current chunk, after its bytes
	err       error // sticky read error
	readErr   error // the first non-EOF read error, replayed on a fallback
	replay    bytes.Buffer
	recording bool
	streaming bool
}

// scanReadError marks an error that came from the input reader (not from the
// caller's callback or a structural check), so a read error before streaming
// can take the decoder fallback and one after streaming can be wrapped.
type scanReadError struct{ err error }

func (e *scanReadError) Error() string { return e.err.Error() }
func (e *scanReadError) Unwrap() error { return e.err }

func isReadFailure(err error) bool {
	var re *scanReadError
	return errors.As(err, &re)
}

func newScanReader(r io.Reader) *scanReader {
	return &scanReader{r: r, buf: make([]byte, 64<<10), recording: true}
}

// failRead records and marks an input read error. EOF and the document size
// cap keep their identity so callers handle them as before.
func (s *scanReader) failRead(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, errCapExceeded) {
		return err
	}
	if s.readErr == nil {
		s.readErr = err
	}
	return &scanReadError{err: err}
}

func (s *scanReader) fill() error {
	if s.pos < s.end {
		return nil
	}
	if s.err != nil {
		return s.failRead(s.err)
	}
	if s.pend != nil {
		s.err = s.pend
		s.pend = nil
		return s.failRead(s.err)
	}
	for {
		n, err := s.r.Read(s.buf)
		if n > 0 {
			s.pos, s.end = 0, n
			if s.recording {
				s.replay.Write(s.buf[:n])
			}
			if err != nil {
				s.pend = err
			}
			return nil
		}
		if err != nil {
			s.err = err
			return s.failRead(err)
		}
	}
}

// stopRecording drops the replay buffer once streaming starts: after that a
// fallback is not possible and the memory is no longer needed.
func (s *scanReader) stopRecording() {
	s.recording = false
	s.replay = bytes.Buffer{}
}

// onceErrReader yields one error, then EOF.
type onceErrReader struct{ err error }

func (r *onceErrReader) Read([]byte) (int, error) {
	err := r.err
	r.err = nil
	if err == nil {
		err = io.EOF
	}
	return 0, err
}

// remainingFrom returns a reader over the bytes not consumed yet, starting at
// the current position, followed by the rest of the input (or by a read error
// that was already returned with the current chunk).
func (s *scanReader) remainingFrom() io.Reader {
	var parts []io.Reader
	if s.pos < s.end {
		parts = append(parts, bytes.NewReader(s.buf[s.pos:s.end]))
	}
	switch {
	case s.pend != nil:
		parts = append(parts, &onceErrReader{err: s.pend})
	case s.err != nil:
		if !errors.Is(s.err, io.EOF) {
			parts = append(parts, &onceErrReader{err: s.err})
		}
	default:
		parts = append(parts, s.r)
	}
	return io.MultiReader(parts...)
}

func (s *scanReader) peek() (byte, bool, error) {
	if err := s.fill(); err != nil {
		return 0, false, err
	}
	return s.buf[s.pos], true, nil
}

func (s *scanReader) readByte() (byte, error) {
	if err := s.fill(); err != nil {
		return 0, err
	}
	c := s.buf[s.pos]
	s.pos++
	return c, nil
}

func (s *scanReader) skipSpace() error {
	for {
		c, ok, err := s.peek()
		if err != nil {
			return err
		}
		if !ok {
			return io.EOF
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return nil
		}
		s.pos++
	}
}

// expect reads one literal byte range, returning false (not an error) when the
// bytes do not match, so the caller can take the decoder fallback.
func (s *scanReader) expect(lit string) (bool, error) {
	for i := 0; i < len(lit); i++ {
		c, err := s.readByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		if c != lit[i] {
			return false, nil
		}
	}
	return true, nil
}

// scanObject reads one JSON object whose opening '{' is the next byte, and
// returns its raw bytes, matching strings and escapes so braces inside strings
// are ignored. A record that lies within the current read chunk is returned as
// a slice of it (owned=false). One that crosses a chunk boundary is assembled
// into a fresh buffer (owned=true).
func (s *scanReader) scanObject() (out []byte, owned, closed bool, err error) {
	if err := s.fill(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, false, false, nil
		}
		return nil, false, false, err
	}
	if s.buf[s.pos] != '{' {
		return nil, false, false, nil
	}
	recordStart := s.pos
	depth, inStr, esc := 0, false, false
	for {
		chunk := s.buf[s.pos:s.end]
		i := 0
		for i < len(chunk) {
			if !inStr {
				if j := indexStructByte(chunk[i:]); j < 0 {
					i = len(chunk)
				} else {
					pos := i + j
					c := chunk[pos]
					i = pos + 1
					switch c {
					case '"':
						inStr = true
					case '{':
						depth++
					case '}':
						depth--
						if depth == 0 {
							end := s.pos + i
							if out == nil && s.pos == recordStart {
								rec := s.buf[recordStart:end]
								s.pos = end
								return rec, false, true, nil
							}
							out = append(out, s.buf[s.pos:end]...)
							s.pos = end
							return out, true, true, nil
						}
					}
				}
			} else {
				for i < len(chunk) {
					c := chunk[i]
					if esc {
						esc = false
						i++
						continue
					}
					if c == '\\' {
						esc = true
						i++
						continue
					}
					if c == '"' {
						inStr = false
						i++
						break
					}
					i++
				}
			}
		}
		// The chunk ended inside the object: keep its bytes and continue.
		if out == nil {
			out = append(out, s.buf[recordStart:s.end]...)
		} else {
			out = append(out, chunk...)
		}
		s.pos = s.end
		if err := s.fill(); err != nil {
			if errors.Is(err, io.EOF) {
				return out, true, false, io.ErrUnexpectedEOF
			}
			return out, true, false, err
		}
	}
}

// indexStructByte returns the first index of a quote or brace in b, or -1.
// (bytes.IndexAny rebuilds its character set on every call, which showed up in
// this hot loop.)
func indexStructByte(b []byte) int {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"', '{', '}':
			return i
		}
	}
	return -1
}

// readRecordsDocScan is the byte-scanning entry point from readDocument. It
// returns handled=true with the document's result when it took the input. When
// the input is not the standard {"Records":[...]} shape, it returns handled=false
// and a reader that replays every consumed byte followed by the unread input.
func readRecordsDocScan(br *bufio.Reader, skip SkipFunc, fn func(Item) error) (handled bool, next *bufio.Reader, err error) {
	s := newScanReader(br)
	ok, err := scanRecordsDoc(s, skip, fn)
	if ok {
		switch {
		case errors.Is(err, errCapExceeded):
			return true, nil, tooLargeErr()
		case err == nil:
			return true, nil, nil
		case isReadFailure(err):
			var re *scanReadError
			errors.As(err, &re)
			if s.streaming {
				return true, nil, fmt.Errorf("cloudtrail: %w", re.err)
			}
		default:
			return true, nil, err
		}
	}
	if err != nil && errors.Is(err, errCapExceeded) {
		return true, nil, tooLargeErr()
	}
	// Rewind: the scanner read whole chunks from br into its replay buffer; any
	// bytes it did not consume are in that buffer too, so the replay has them.
	var rest io.Reader
	if s.readErr != nil {
		rest = io.MultiReader(bytes.NewReader(s.replay.Bytes()), &onceErrReader{err: s.readErr})
	} else {
		rest = io.MultiReader(bytes.NewReader(s.replay.Bytes()), br)
	}
	return false, bufio.NewReaderSize(rest, 64<<10), nil
}

// strCache reuses the string for a field that repeats across records (event
// source, event name, account, region) without converting the bytes again.
type strCache struct {
	b []byte
	s string
}

func (c *strCache) get(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if len(data) == len(c.b) && bytes.Equal(data, c.b) {
		return c.s
	}
	c.b = append(c.b[:0], data...)
	c.s = string(c.b)
	return c.s
}

type scanCaches struct {
	source, name, account, region strCache
}

// fastScan holds the top-level fields a SkipFunc and coverage need, as slices
// of the record bytes (no strings allocated). fastScanRecord fills it.
type fastScan struct {
	readOnlySet, readOnly bool
	mgmtSet, mgmt         bool
	eventSource           []byte
	eventName             []byte
	eventID               []byte
	eventTime             []byte
	account               []byte
	region                []byte
	category              []byte
}

// resumeStreamingDoc parses the rest of a top-level object with the JSON
// decoder once a streaming scan has already emitted records. dec must be
// positioned at the opening '{' of a document whose Records array holds the
// remaining records from the current position on. It mirrors the streaming
// branch of readObjectDoc: Records elements emit as read, Events elements
// buffer and emit after the object, other keys are discarded, and any damage is
// a read error because records were already emitted.
func resumeStreamingDoc(dec *json.Decoder, idx int, skip SkipFunc, fn func(Item) error) error {
	fail := func(err error) error {
		if errors.Is(err, errCapExceeded) {
			return tooLargeErr()
		}
		return fmt.Errorf("cloudtrail: %w", err)
	}
	emitEl := func(el []byte) error {
		idx++
		return emitItem(bytes.TrimSpace(el), idx, skip, fn)
	}
	if _, err := dec.Token(); err != nil { // consume '{'
		return fail(err)
	}
	var evts [][]byte
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fail(err)
		}
		key, _ := keyTok.(string)
		isRecs, isEvts := strings.EqualFold(key, "Records"), strings.EqualFold(key, "Events")
		if isRecs || isEvts {
			vt, err := dec.Token() // the value's first token
			if err != nil {
				return fail(err)
			}
			d, isArray := vt.(json.Delim)
			if !isArray || d != '[' {
				if vt != nil {
					return fail(&json.UnmarshalTypeError{Value: jsonKind(vt), Field: key, Type: reflect.TypeOf([]json.RawMessage{})})
				}
				continue
			}
			for dec.More() {
				var el json.RawMessage
				if err := dec.Decode(&el); err != nil {
					return fail(err)
				}
				if isRecs {
					if err := emitEl(el); err != nil {
						return err
					}
					continue
				}
				evts = append(evts, bytes.TrimSpace(el))
			}
			if _, err := dec.Token(); err != nil { // consume ']'
				return fail(err)
			}
			continue
		}
		var discard json.RawMessage // another key: skip its value
		if err := dec.Decode(&discard); err != nil {
			return fail(err)
		}
	}
	if _, err := dec.Token(); err != nil { // consume '}'
		return fail(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if errors.Is(err, errCapExceeded) {
			return tooLargeErr()
		}
		if err == nil {
			err = errTrailingData
		}
		return fail(err)
	}
	for _, el := range evts {
		if err := emitEl(el); err != nil {
			return err
		}
	}
	return nil
}

// scanRecordsDoc scans the document. ok is true when it handled the document
// (either returning a result or a real read error); ok false means the caller
// must fall back to readObjectDoc with the replayed input.
func scanRecordsDoc(s *scanReader, skip SkipFunc, fn func(Item) error) (ok bool, err error) {
	if err := s.skipSpace(); err != nil {
		return false, nil
	}
	if matched, err := s.expect("{"); err != nil {
		return true, err
	} else if !matched {
		return false, nil
	}
	if err := s.skipSpace(); err != nil {
		if errors.Is(err, io.EOF) || isReadFailure(err) {
			return false, nil
		}
		return true, err
	}
	if matched, err := s.expect(`"Records"`); err != nil {
		return true, err
	} else if !matched {
		return false, nil
	}
	if err := s.skipSpace(); err != nil {
		if errors.Is(err, io.EOF) || isReadFailure(err) {
			return false, nil
		}
		return true, err
	}
	if matched, err := s.expect(":"); err != nil {
		return true, err
	} else if !matched {
		return false, nil
	}
	if err := s.skipSpace(); err != nil {
		if errors.Is(err, io.EOF) || isReadFailure(err) {
			return false, nil
		}
		return true, err
	}
	if matched, err := s.expect("["); err != nil {
		return true, err
	} else if !matched {
		return false, nil
	}

	var (
		buffered  []scannedRec
		bufBytes  int
		streaming bool
		caches    scanCaches
		idx       int
	)
	emit := func(r scannedRec) error {
		idx++
		return emitScanned(r, idx, skip, fn, &caches)
	}
	flush := func() error {
		streaming = true
		s.streaming = true
		s.stopRecording()
		for _, r := range buffered {
			if err := emit(r); err != nil {
				return err
			}
		}
		buffered, bufBytes = nil, 0
		return nil
	}
	// resume hands the rest of the document to the JSON decoder once records
	// have streamed. The synthetic prefix puts the decoder in the same state
	// as readObjectDoc's streaming branch at this point.
	resume := func() (bool, error) {
		r := io.MultiReader(strings.NewReader(`{"Records":[`), s.remainingFrom())
		dec := json.NewDecoder(r)
		return true, resumeStreamingDoc(dec, idx, skip, fn)
	}

	first := true
	for {
		if err := s.skipSpace(); err != nil {
			if errors.Is(err, io.EOF) && !streaming {
				return false, nil
			}
			if isReadFailure(err) && !streaming {
				return false, nil
			}
			return true, err
		}
		c, ok, err := s.peek()
		if err != nil {
			if errors.Is(err, io.EOF) && !streaming {
				return false, nil
			}
			if isReadFailure(err) && !streaming {
				return false, nil
			}
			return true, err
		}
		if !ok {
			return true, err
		}
		if c == ']' {
			if first && !streaming {
				// Empty Records array: the object itself is the single item in
				// the decoder path; let it handle this rare shape.
				return false, nil
			}
			if streaming {
				// Leave the ']' in the stream: the synthetic prefix opens the
				// Records array, so the decoder sees an empty one plus the rest.
				return resume()
			}
			s.pos++
			break
		}
		if !first {
			if c != ',' {
				if !streaming {
					return false, nil
				}
				return true, fmt.Errorf("cloudtrail: expected ',' or ']' in Records array")
			}
			s.pos++
			if err := s.skipSpace(); err != nil {
				if !streaming && (errors.Is(err, io.EOF) || isReadFailure(err)) {
					return false, nil
				}
				return true, err
			}
			c, ok, err = s.peek()
			if err != nil || !ok {
				if !streaming {
					return false, nil
				}
				return true, err
			}
			if c == ']' { // trailing comma is invalid JSON
				if !streaming {
					return false, nil
				}
				return true, fmt.Errorf("cloudtrail: trailing comma in Records array")
			}
		}
		first = false
		if c != '{' {
			// Only object records take the scan path. While buffering, leave
			// other shapes to the decoder; once streaming, the decoder takes
			// over from this element onwards.
			if !streaming {
				return false, nil
			}
			return resume()
		}
		el, owned, closed, err := s.scanObject()
		if err != nil {
			if errors.Is(err, errCapExceeded) {
				return true, err
			}
			if !streaming && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isReadFailure(err)) {
				return false, nil
			}
			// A structural break after streaming started, or a read error.
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return true, fmt.Errorf("cloudtrail: unexpected end of Records array")
			}
			return true, err
		}
		if !closed {
			if !streaming {
				return false, nil
			}
			return true, fmt.Errorf("cloudtrail: unexpected end of Records array")
		}
		if !streaming && !owned {
			// The record must outlive the scanner's read buffer; a record
			// assembled across chunks is already its own allocation.
			el = append([]byte(nil), el...)
			owned = true
		}
		rec, valid := prepareScanned(el, owned)
		if !valid {
			if !streaming {
				return false, nil
			}
			return true, fmt.Errorf("cloudtrail: malformed JSON in Records array")
		}
		if streaming {
			if err := emit(rec); err != nil {
				return true, err
			}
		} else {
			buffered = append(buffered, rec)
			bufBytes += len(rec.raw)
			if bufBytes > maxArrayBuffer {
				if err := flush(); err != nil {
					return true, err
				}
			}
		}
	}

	// Not streaming: after the Records array only the object's closing brace
	// and whitespace may follow. Anything else goes to the decoder.
	if err := s.skipSpace(); err != nil {
		if errors.Is(err, io.EOF) || isReadFailure(err) {
			return false, nil
		}
		return true, err
	}
	if matched, err := s.expect("}"); err != nil {
		return true, err
	} else if !matched {
		return false, nil
	}
	if err := s.skipSpace(); err != nil && !errors.Is(err, io.EOF) {
		if errors.Is(err, errCapExceeded) {
			return true, tooLargeErr()
		}
		if !isReadFailure(err) {
			return true, err
		}
		return false, nil
	}
	// Anything after whitespace is trailing data.
	if _, ok, err := s.peek(); err != nil {
		if !errors.Is(err, io.EOF) {
			if isReadFailure(err) {
				return false, nil
			}
			return true, err
		}
	} else if ok {
		return false, nil
	}

	if len(buffered) == 0 {
		return false, nil
	}
	for _, r := range buffered {
		if err := emit(r); err != nil {
			return true, err
		}
	}
	return true, nil
}

// scannedRec is one record's raw bytes plus the quick top-level extraction.
type scannedRec struct {
	raw    []byte
	owned  bool // raw is its own allocation and can be handed on without a copy
	fast   fastScan
	fastOK bool
}

// prepareScanned classifies one raw record for the scan path. Every record
// must be valid JSON: a damaged record is rejected here, so it goes through
// the decoder path (and its error) rather than becoming a covered skip.
func prepareScanned(data []byte, owned bool) (scannedRec, bool) {
	rec := scannedRec{raw: data, owned: owned}
	if fs, ok := fastScanRecord(data); ok {
		rec.fast, rec.fastOK = fs, true
		return rec, true
	}
	// fastScanRecord only takes the simple ASCII shape and validates JSON as
	// it scans; anything else is checked here and left to the decoder.
	if !json.Valid(data) || recordNestingTooDeep(data) {
		return rec, false
	}
	return rec, true
}

// jsonMaxNesting is encoding/json's nesting limit for a document. A Records
// element is parsed inside the document's outer object and array, so its own
// nesting gets two levels less than a record decoded on its own.
const jsonMaxNesting = 10000

// recordNestingTooDeep reports whether a valid JSON record would pass
// encoding/json's nesting limit only when decoded on its own, not as an
// element of the {"Records":[...]} document the decoder path parses it in.
func recordNestingTooDeep(data []byte) bool {
	depth := 2 // the document's top-level object and its Records array
	inStr, esc := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > jsonMaxNesting {
				return true
			}
		case '}', ']':
			depth--
		}
	}
	return false
}

// hasWrapperMarker reports whether data carries one of the nested-record
// wrapper markers anywhere. Such a record may wrap the real event under a
// read-only outer object, so the quick filter must not drop it. It scans the
// record once for a quote that starts either marker; bytes.Contains on each
// marker costs two scans and a call per record.
func hasWrapperMarker(data []byte) bool {
	for i := 0; i+1 < len(data); i++ {
		if data[i] != '"' {
			continue
		}
		switch data[i+1] {
		case 'C':
			if bytes.HasPrefix(data[i:], markerLookup) {
				return true
			}
		case 'd':
			if bytes.HasPrefix(data[i:], markerEventBridge) {
				return true
			}
		}
	}
	return false
}

// emitScanned handles one prepared record from the scan path. When the quick
// extract and the SkipFunc agree to drop it, it emits KindSkipped without
// decoding the record; every other case goes through emitItem (and the JSON
// decoder) exactly as before.
func emitScanned(rec scannedRec, idx int, skip SkipFunc, fn func(Item) error, caches *scanCaches) error {
	if skip != nil && rec.fastOK && !hasWrapperMarker(rec.raw) {
		fs := &rec.fast
		// mirror preParse.skipInfo: the fields must be present, eventTime must
		// parse, and only then is the SkipFunc asked.
		if len(fs.eventID) > 0 && len(fs.eventSource) > 0 && len(fs.eventName) > 0 {
			if t, err := time.Parse(time.RFC3339, string(fs.eventTime)); err == nil {
				class := "management"
				if string(fs.category) == "Data" || (fs.mgmtSet && !fs.mgmt && string(fs.category) != "Management") {
					class = "data"
				}
				info := SkippedInfo{
					EventTime:  t.UTC(),
					AccountID:  caches.account.get(fs.account),
					Region:     caches.region.get(fs.region),
					EventClass: class,
				}
				ro := fs.readOnlySet && fs.readOnly
				if skip(ro, caches.source.get(fs.eventSource), caches.name.get(fs.eventName)) {
					return fn(Item{Kind: KindSkipped, Index: idx, Skipped: info})
				}
			}
		}
	}
	raw := rec.raw
	if !rec.owned {
		// A streaming record may be a slice of the scanner's read buffer.
		raw = append([]byte(nil), raw...)
	}
	return emitItem(raw, idx, skip, fn)
}

// fastScanRecord reads the preParse fields directly from the record's top-level
// object without decoding nested values. It returns ok=false for anything it
// does not handle (non-ASCII key or field bytes, escapes in keys or read
// strings, a wrong value type, a malformed top-level shape); emitScanned then
// uses the decoder path.
func fastScanRecord(data []byte) (fs fastScan, ok bool) {
	i := skipJSONSpace(data, 0)
	if i >= len(data) || data[i] != '{' {
		return fs, false
	}
	i++
	i = skipJSONSpace(data, i)
	if i < len(data) && data[i] == '}' {
		i = skipJSONSpace(data, i+1)
		return fs, i == len(data)
	}
	for {
		i = skipJSONSpace(data, i)
		k0, k1, next, ok := simpleJSONString(data, i)
		if !ok {
			return fs, false
		}
		key := data[k0:k1]
		i = skipJSONSpace(data, next)
		if i >= len(data) || data[i] != ':' {
			return fs, false
		}
		i = skipJSONSpace(data, i+1)
		if i >= len(data) {
			return fs, false
		}
		switch {
		case foldEqual(key, "readOnly"):
			v, set, ni, ok := boolOrNull(data, i)
			if !ok {
				return fs, false
			}
			fs.readOnlySet, fs.readOnly = set, v
			i = ni
		case foldEqual(key, "managementEvent"):
			v, set, ni, ok := boolOrNull(data, i)
			if !ok {
				return fs, false
			}
			fs.mgmtSet, fs.mgmt = set, v
			i = ni
		case foldEqual(key, "eventSource"), foldEqual(key, "eventName"), foldEqual(key, "eventID"),
			foldEqual(key, "eventTime"), foldEqual(key, "recipientAccountId"), foldEqual(key, "awsRegion"),
			foldEqual(key, "eventCategory"):
			var val []byte
			ni, null := nullValue(data, i)
			if null {
				i = ni
			} else {
				s0, s1, next, ok := simpleJSONString(data, i)
				if !ok {
					return fs, false
				}
				val = data[s0:s1]
				i = next
			}
			switch {
			case foldEqual(key, "eventSource"):
				fs.eventSource = val
			case foldEqual(key, "eventName"):
				fs.eventName = val
			case foldEqual(key, "eventID"):
				fs.eventID = val
			case foldEqual(key, "eventTime"):
				fs.eventTime = val
			case foldEqual(key, "recipientAccountId"):
				fs.account = val
			case foldEqual(key, "awsRegion"):
				fs.region = val
			case foldEqual(key, "eventCategory"):
				fs.category = val
			}
		default:
			ni, ok := skipJSONValue(data, i)
			if !ok {
				return fs, false
			}
			i = ni
		}
		i = skipJSONSpace(data, i)
		if i >= len(data) {
			return fs, false
		}
		switch data[i] {
		case ',':
			i++
			i = skipJSONSpace(data, i)
			if i < len(data) && data[i] == '}' { // trailing comma
				return fs, false
			}
		case '}':
			i = skipJSONSpace(data, i+1)
			return fs, i == len(data)
		default:
			return fs, false
		}
	}
}

func skipJSONSpace(data []byte, i int) int {
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func foldEqual(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c, d := b[i], s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if 'A' <= d && d <= 'Z' {
			d += 'a' - 'A'
		}
		if c != d {
			return false
		}
	}
	return true
}

// simpleJSONString scans a JSON string at data[i] (which must be '"') and
// returns the content bounds and the index after the closing quote. It refuses
// escape sequences, control bytes and non-ASCII bytes so the caller can fall
// back to the decoder for those (encoding/json matches field names with full
// Unicode case folding, and replaces invalid UTF-8).
func simpleJSONString(data []byte, i int) (s0, s1, next int, ok bool) {
	if i >= len(data) || data[i] != '"' {
		return 0, 0, 0, false
	}
	s0 = i + 1
	for j := s0; j < len(data); j++ {
		c := data[j]
		switch {
		case c == '"':
			return s0, j, j + 1, true
		case c == '\\':
			return 0, 0, 0, false
		case c < 0x20:
			return 0, 0, 0, false
		case c >= 0x80:
			return 0, 0, 0, false
		}
	}
	return 0, 0, 0, false
}

// boolOrNull reads true, false or null. set is false for null.
func boolOrNull(data []byte, i int) (v, set bool, next int, ok bool) {
	if ni, ok := literalAt(data, i, "true"); ok {
		return true, true, ni, true
	}
	if ni, ok := literalAt(data, i, "false"); ok {
		return false, true, ni, true
	}
	if ni, ok := literalAt(data, i, "null"); ok {
		return false, false, ni, true
	}
	return false, false, 0, false
}

func nullValue(data []byte, i int) (int, bool) {
	if ni, ok := literalAt(data, i, "null"); ok {
		return ni, true
	}
	return i, false
}

func literalAt(data []byte, i int, lit string) (int, bool) {
	if i+len(lit) > len(data) || string(data[i:i+len(lit)]) != lit {
		return 0, false
	}
	j := i + len(lit)
	if j < len(data) {
		switch data[j] {
		case ' ', '\t', '\n', '\r', ',', '}', ']':
		default:
			return 0, false
		}
	}
	return j, true
}

// skipJSONValue validates one JSON value and returns the index after it.
// It enforces JSON syntax (strings, escapes, numbers, literals, container
// punctuation and nesting) so a record fastScanRecord accepts is valid JSON;
// anything it refuses goes to the decoder, which reports it.
func skipJSONValue(data []byte, i int) (int, bool) {
	return jsonValueEnd(data, i, 0)
}

// jsonValueEnd is skipJSONValue with a nesting guard.
func jsonValueEnd(data []byte, i, depth int) (int, bool) {
	i = skipJSONSpace(data, i)
	if i >= len(data) {
		return 0, false
	}
	switch data[i] {
	case '"':
		return jsonStringStrict(data, i)
	case '{', '[':
		// An outer object and Records array plus the record object add three
		// levels before this value's container; keep the document within
		// encoding/json's nesting limit as the decoder path parses it.
		if depth+4 > jsonMaxNesting {
			return 0, false
		}
	}
	switch data[i] {
	case '{':
		i = skipJSONSpace(data, i+1)
		if i < len(data) && data[i] == '}' {
			return i + 1, true
		}
		for {
			if i >= len(data) || data[i] != '"' {
				return 0, false
			}
			end, ok := jsonStringStrict(data, i)
			if !ok {
				return 0, false
			}
			i = skipJSONSpace(data, end)
			if i >= len(data) || data[i] != ':' {
				return 0, false
			}
			end, ok = jsonValueEnd(data, i+1, depth+1)
			if !ok {
				return 0, false
			}
			i = skipJSONSpace(data, end)
			if i >= len(data) {
				return 0, false
			}
			switch data[i] {
			case '}':
				return i + 1, true
			case ',':
				i = skipJSONSpace(data, i+1)
			default:
				return 0, false
			}
		}
	case '[':
		i = skipJSONSpace(data, i+1)
		if i < len(data) && data[i] == ']' {
			return i + 1, true
		}
		for {
			end, ok := jsonValueEnd(data, i, depth+1)
			if !ok {
				return 0, false
			}
			i = skipJSONSpace(data, end)
			if i >= len(data) {
				return 0, false
			}
			switch data[i] {
			case ']':
				return i + 1, true
			case ',':
				i++
			default:
				return 0, false
			}
		}
	case 't':
		if bytes.HasPrefix(data[i:], []byte("true")) {
			return i + 4, true
		}
		return 0, false
	case 'f':
		if bytes.HasPrefix(data[i:], []byte("false")) {
			return i + 5, true
		}
		return 0, false
	case 'n':
		if bytes.HasPrefix(data[i:], []byte("null")) {
			return i + 4, true
		}
		return 0, false
	default:
		return jsonNumberEnd(data, i)
	}
}

// jsonStringStrict returns the index after a JSON string that opens at data[i],
// refusing invalid escapes and control bytes. Bytes above ASCII are allowed
// (encoding/json accepts them and replaces invalid UTF-8 on decode).
func jsonStringStrict(data []byte, i int) (int, bool) {
	if i >= len(data) || data[i] != '"' {
		return 0, false
	}
	for j := i + 1; j < len(data); j++ {
		c := data[j]
		switch {
		case c == '"':
			return j + 1, true
		case c == '\\':
			j++
			if j >= len(data) {
				return 0, false
			}
			switch data[j] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if j+4 >= len(data) {
					return 0, false
				}
				for k := 1; k <= 4; k++ {
					if !isHexDigit(data[j+k]) {
						return 0, false
					}
				}
				j += 4
			default:
				return 0, false
			}
		case c < 0x20:
			return 0, false
		}
	}
	return 0, false
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// jsonNumberEnd validates a JSON number at data[i] and returns the index after
// it.
func jsonNumberEnd(data []byte, i int) (int, bool) {
	j := i
	if j < len(data) && data[j] == '-' {
		j++
	}
	if j >= len(data) {
		return 0, false
	}
	switch {
	case data[j] == '0':
		j++
	case '1' <= data[j] && data[j] <= '9':
		j++
		for j < len(data) && '0' <= data[j] && data[j] <= '9' {
			j++
		}
	default:
		return 0, false
	}
	if j < len(data) && data[j] == '.' {
		j++
		if j >= len(data) || data[j] < '0' || data[j] > '9' {
			return 0, false
		}
		for j < len(data) && '0' <= data[j] && data[j] <= '9' {
			j++
		}
	}
	if j < len(data) && (data[j] == 'e' || data[j] == 'E') {
		j++
		if j < len(data) && (data[j] == '+' || data[j] == '-') {
			j++
		}
		if j >= len(data) || data[j] < '0' || data[j] > '9' {
			return 0, false
		}
		for j < len(data) && '0' <= data[j] && data[j] <= '9' {
			j++
		}
	}
	return j, true
}
