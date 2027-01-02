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

// Kind says what one input item was.
type Kind int

// Item kinds.
const (
	KindRecord    Kind = iota // a CloudTrail record
	KindNotRecord             // valid JSON that is not a CloudTrail record (another source)
	KindMalformed             // not valid JSON, or a CloudTrail record that cannot be read
	// KindSkipped is a record the caller's SkipFunc chose to drop before the
	// expensive full parse. It carries only an Index: the record was never
	// decoded, so it has no Record and no Err.
	KindSkipped
)

// probe finds which of the three shapes an object is, without decoding any
// record field: the raw record (S3 trail files, SimpleEvents --format raw),
// the EventBridge envelope ("detail"), or a LookupEvents item, whose record
// is a JSON string in "CloudTrailEvent".
//
// Every field is a json.RawMessage on purpose. encoding/json matches names
// case-insensitively, so a LookupEvents item's own top-level fields
// ("ReadOnly":"false", "EventTime": epoch seconds) would otherwise land on
// record fields of another type and fail the whole item. Only the chosen
// payload is decoded into a Record.
type probe struct {
	CloudTrailEvent json.RawMessage `json:"CloudTrailEvent"`
	DetailType      json.RawMessage `json:"detail-type"`
	Detail          json.RawMessage `json:"detail"`
	EventSource     json.RawMessage `json:"eventSource"`
	EventVersion    json.RawMessage `json:"eventVersion"`
}

// ErrNotRecord is returned by Parse for valid JSON that is not a CloudTrail
// record.
var ErrNotRecord = errors.New("not a CloudTrail record")

// Markers of the two wrapped shapes. An object that contains neither
// anywhere can only be a raw record, or not a record at all.
var (
	markerLookup      = []byte(`"CloudTrailEvent"`)
	markerEventBridge = []byte(`"detail-type"`)
)

// Parse reads one JSON object in any of the accepted shapes.
//
// A raw record is by far the most common input, and it is parsed in a single
// pass: an object with neither wrapper key is decoded straight into a Record.
// The wrapped shapes carry their record nested (a LookupEvents item's record
// is a JSON string, an EventBridge envelope's is "detail"), so they inherently
// need a second decode of that nested payload; the LookupEvents shape also
// carries top-level fields that collide by name with Record fields of another
// type, which is why it is routed to the RawMessage probe rather than decoded
// directly. See parseProbed for the wrapped shapes.
func Parse(data []byte) (*Record, error) {
	hasLookup := bytes.Contains(data, markerLookup)
	if !hasLookup {
		if !bytes.Contains(data, markerEventBridge) {
			// No wrapper key appears anywhere: data is the record itself (or
			// not a record at all). One decode is the whole parse.
			var r Record
			if json.Unmarshal(data, &r) == nil && (r.EventSource != "" || r.EventVersion != "") {
				r.Raw = data
				return check(&r)
			}
			return parseProbed(data)
		}
		// "detail-type" appears: an EventBridge envelope, or a raw record that
		// merely mentions those bytes inside one of its values. One decode into
		// a Record alongside the wrapper keys tells them apart. For the raw
		// record this single decode is the whole parse; for the envelope the
		// nested "detail" is decoded next. The LookupEvents collision cannot
		// occur here (its marker is absent), so decoding into Record is safe.
		var p struct {
			Record
			CloudTrailEvent json.RawMessage `json:"CloudTrailEvent"`
			DetailType      json.RawMessage `json:"detail-type"`
			Detail          json.RawMessage `json:"detail"`
		}
		if json.Unmarshal(data, &p) == nil {
			switch {
			case len(p.DetailType) > 0 && len(p.Detail) > 0 && p.Detail[0] == '{':
				return decodeRecord(p.Detail)
			case len(p.CloudTrailEvent) == 0 && (p.EventSource != "" || p.EventVersion != ""):
				p.Raw = data
				return check(&p.Record)
			}
		}
	}
	return parseProbed(data)
}

// parseProbed classifies and reads an object through the RawMessage probe. It
// is the path for the LookupEvents shape and for anything the single-pass fast
// path in Parse could not resolve.
func parseProbed(data []byte) (*Record, error) {
	var p probe
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("cloudtrail: %w", err)
	}
	switch {
	case len(p.CloudTrailEvent) > 0 && p.CloudTrailEvent[0] == '"':
		var s string
		if err := json.Unmarshal(p.CloudTrailEvent, &s); err != nil {
			return nil, fmt.Errorf("cloudtrail: LookupEvents CloudTrailEvent: %w", err)
		}
		return decodeRecord([]byte(s))
	case len(p.DetailType) > 0 && len(p.Detail) > 0 && p.Detail[0] == '{':
		return decodeRecord(p.Detail)
	case len(p.EventSource) > 0 || len(p.EventVersion) > 0:
		// A raw record that reached the probe only because a wrapper marker
		// appears inside one of its values. data is the record.
		return decodeRecord(data)
	default:
		return nil, ErrNotRecord
	}
}

// decodeRecord decodes one record payload and validates it. The payload is the
// record's own JSON: data for a raw record, the inner CloudTrailEvent string
// for a LookupEvents item, or the "detail" object for an EventBridge envelope.
func decodeRecord(payload []byte) (*Record, error) {
	var r Record
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("cloudtrail: %w", err)
	}
	r.Raw = payload
	return check(&r)
}

// check requires the fields every timeline row depends on.
func check(r *Record) (*Record, error) {
	if r.EventID == "" || r.EventSource == "" || r.EventName == "" || r.EventTime.IsZero() {
		return nil, fmt.Errorf("cloudtrail: record lacks eventID, eventSource, eventName or eventTime")
	}
	return r, nil
}

// SkipFunc decides, from three cheaply extracted fields of a record, whether to
// drop it before the expensive full parse. It is called with readOnly (false
// when the record has no readOnly field), the record's eventSource and its
// eventName. Returning true drops the record: the reader emits a KindSkipped
// item and never builds the record's nested bodies. The policy is the caller's;
// this package only provides the mechanism.
type SkipFunc func(readOnly bool, eventSource, eventName string) bool

// preParse carries the fields a SkipFunc sees plus the ones coverage needs
// when a record is skipped. Decoding into it skips the record's nested bodies
// (requestParameters, responseElements, userIdentity, ...), so a skipped
// record costs a shallow field scan instead of the full map allocation a
// complete parse would do.
type preParse struct {
	ReadOnly           *bool  `json:"readOnly"`
	EventSource        string `json:"eventSource"`
	EventName          string `json:"eventName"`
	EventID            string `json:"eventID"`
	EventTime          string `json:"eventTime"`
	RecipientAccountID string `json:"recipientAccountId"`
	AWSRegion          string `json:"awsRegion"`
	EventCategory      string `json:"eventCategory"`
	ManagementEvent    *bool  `json:"managementEvent"`
}

// SkippedInfo is what coverage needs from a record a SkipFunc dropped before a
// full parse: its event time, account, region and event class. The fields
// mirror the Record ones the coverage claim reads.
type SkippedInfo struct {
	EventTime  time.Time
	AccountID  string
	Region     string
	EventClass string
}

// eventClass mirrors (*Record).EventClass for a skipped record's two fields.
func eventClass(eventCategory string, managementEvent *bool) string {
	if eventCategory == "Data" || (managementEvent != nil && !*managementEvent && eventCategory != "Management") {
		return "data"
	}
	return "management"
}

// cheapExtract pulls the SkipFunc fields and the coverage fields from a raw
// record without the full parse. It reports ok only for the raw-record shape:
// a wrapped shape (LookupEvents, EventBridge) carries its record nested, so
// its top-level fields are not the record's, and such items are never skipped
// (ok is false) and fall through to the full parse.
func cheapExtract(data []byte) (p preParse, ok bool) {
	if bytes.Contains(data, markerLookup) || bytes.Contains(data, markerEventBridge) {
		return preParse{}, false
	}
	if json.Unmarshal(data, &p) != nil {
		return preParse{}, false
	}
	return p, true
}

// skipInfo returns the coverage fields of p when a full parse of the same
// record would be a valid record (the check Parse applies): required fields
// present and eventTime an RFC 3339 time. Otherwise ok is false and the record
// must go through the full parse so it is classified as malformed as before.
func (p preParse) skipInfo() (info SkippedInfo, readOnly bool, ok bool) {
	if p.EventID == "" || p.EventSource == "" || p.EventName == "" {
		return SkippedInfo{}, false, false
	}
	t, err := time.Parse(time.RFC3339, p.EventTime)
	if err != nil {
		return SkippedInfo{}, false, false
	}
	return SkippedInfo{EventTime: t.UTC(), AccountID: p.RecipientAccountID, Region: p.AWSRegion,
		EventClass: eventClass(p.EventCategory, p.ManagementEvent)}, p.ReadOnly != nil && *p.ReadOnly, true
}

// Item is one decoded input item.
type Item struct {
	Kind   Kind
	Record *Record
	Err    error
	// Index is the 1-based line (JSONL) or array position (JSON document).
	Index int
	// Skipped is set on a KindSkipped item: the coverage fields of the record
	// the SkipFunc dropped before a full parse.
	Skipped SkippedInfo
}

// emitItem classifies one raw record and hands the resulting item to fn, unless
// a non-nil skip chooses to drop it first (a KindSkipped item, no full parse).
func emitItem(data []byte, idx int, skip SkipFunc, fn func(Item) error) error {
	if skip != nil {
		if p, ok := cheapExtract(data); ok {
			if info, ro, valid := p.skipInfo(); valid && skip(ro, p.EventSource, p.EventName) {
				return fn(Item{Kind: KindSkipped, Index: idx, Skipped: info})
			}
		}
	}
	return fn(classify(data, idx))
}

// maxLine bounds one JSONL line. CloudTrail caps a record well below this
// (256 KB per event); a longer line is skipped and reported as malformed,
// never read into memory whole and never fatal to the run.
const maxLine = 16 << 20

// errLineTooLong is the error of a skipped over-long line.
var errLineTooLong = fmt.Errorf("%w: line over %d bytes", ErrTooLarge, maxLine)

// ReadJSONL calls fn for every non-empty line of r. It never stops on a bad
// line: each one is reported as KindMalformed or KindNotRecord, so one
// poison record cannot hide the rest of a file. Only a read error or an
// error from fn stops it.
func ReadJSONL(r io.Reader, fn func(Item) error) error {
	return readJSONL(r, nil, fn)
}

// ReadJSONLFiltered is ReadJSONL with a pre-parse skip hook. For each line it
// cheaply extracts the SkipFunc's three fields; when skip reports true the line
// is emitted as KindSkipped without a full parse. With skip nil it is identical
// to ReadJSONL.
func ReadJSONLFiltered(r io.Reader, skip SkipFunc, fn func(Item) error) error {
	return readJSONL(r, skip, fn)
}

func readJSONL(r io.Reader, skip SkipFunc, fn func(Item) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	line, tooLong := 0, false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > maxLine {
				tooLong, buf = true, buf[:0]
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // the line goes on
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("cloudtrail: reading line %d: %w", line+1, err)
		}
		if len(chunk) > 0 || len(buf) > 0 || tooLong {
			line++
			switch b := bytes.TrimSpace(buf); {
			case tooLong:
				if ferr := fn(Item{Kind: KindMalformed, Err: errLineTooLong, Index: line}); ferr != nil {
					return ferr
				}
			case len(b) == 0:
				// blank line: nothing to emit
			default:
				if ferr := emitItem(b, line, skip, fn); ferr != nil {
					return ferr
				}
			}
		}
		buf, tooLong = buf[:0], false
		if err != nil {
			return nil // io.EOF
		}
	}
}

// MaxDocument caps the decompressed size of one JSON document input (.json,
// .json.gz). A document is decoded whole, so the cap bounds memory: an
// oversized or decompression-bomb input fails with ErrTooLarge instead of
// being read. CloudTrail delivers S3 log files far below it; use JSONL for
// larger inputs, which streams.
var MaxDocument int64 = 256 << 20

// ErrTooLarge is returned for an input over a size cap.
var ErrTooLarge = errors.New("cloudtrail: input over the size cap")

// ReadDocument reads one JSON document: a single record, an array of
// records, a CloudTrail log file ({"Records": [...]}) or a LookupEvents
// response ({"Events": [...]}).
func ReadDocument(r io.Reader, fn func(Item) error) error {
	return readDocument(r, nil, fn)
}

// ReadDocumentFiltered is ReadDocument with a pre-parse skip hook, applied to
// each record exactly as in ReadJSONLFiltered: a record the SkipFunc drops is
// emitted as KindSkipped without a full parse. With skip nil it is identical to
// ReadDocument.
func ReadDocumentFiltered(r io.Reader, skip SkipFunc, fn func(Item) error) error {
	return readDocument(r, skip, fn)
}

// readDocument reads one JSON document. A top-level object — the
// {"Records":[...]} CloudTrail log file and the {"Events":[...]} LookupEvents
// response, the shapes that can be large — is read with a streaming decoder
// that emits each array record as it is read, so one worker never holds the
// whole decompressed file (a backfill parses several files at once). A top-level
// array or scalar document keeps the whole-document decode: those shapes are
// small, and reading them whole preserves their all-or-nothing error on a
// malformed document. The decompressed size is still capped at MaxDocument.
func readDocument(r io.Reader, skip SkipFunc, fn func(Item) error) error {
	cr := &capReader{r: r, max: MaxDocument}
	br := bufio.NewReaderSize(cr, 64<<10)
	b, err := firstByte(br)
	if err != nil {
		if errors.Is(err, errCapExceeded) {
			return tooLargeErr()
		}
		if errors.Is(err, io.EOF) {
			// An empty or whitespace-only document is one malformed item, as
			// the whole-document decode reported it.
			return emitBuffered(nil, skip, fn)
		}
		return fmt.Errorf("cloudtrail: %w", err)
	}
	if b == '{' {
		if skip != nil {
			handled, next, err := readRecordsDocScan(br, skip, fn)
			if handled {
				return err
			}
			br = next
		}
		return readObjectDoc(br, skip, fn)
	}
	data, err := io.ReadAll(br)
	if err != nil {
		if errors.Is(err, errCapExceeded) {
			return tooLargeErr()
		}
		return fmt.Errorf("cloudtrail: %w", err)
	}
	return emitBuffered(bytes.TrimSpace(data), skip, fn)
}

// capReader fails with errCapExceeded once more than max bytes have been read,
// so a document over MaxDocument (including a decompression bomb) stops instead
// of being read whole. It replaces the old io.ReadAll(LimitReader) size check on
// the streaming path and guards the buffered path too.
type capReader struct {
	r   io.Reader
	max int64
	n   int64
}

var errCapExceeded = errors.New("cloudtrail: document size cap exceeded")

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		return n, errCapExceeded
	}
	return n, err
}

func tooLargeErr() error {
	return fmt.Errorf("%w: a JSON document over %d bytes", ErrTooLarge, MaxDocument)
}

// firstByte returns the first non-whitespace byte, leaving it unread so the
// chosen path reads the whole value. It reports io.EOF for an empty or
// whitespace-only input.
func firstByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		return b, br.UnreadByte()
	}
}

// emitBuffered is the whole-document path for an array or scalar document (and
// for an empty one): it decodes the document whole and emits its items, with a
// malformed document reported as a single malformed item exactly as before.
func emitBuffered(data []byte, skip SkipFunc, fn func(Item) error) error {
	var items []json.RawMessage
	switch {
	case len(data) > 0 && data[0] == '[':
		if err := json.Unmarshal(data, &items); err != nil {
			return fn(Item{Kind: KindMalformed, Err: fmt.Errorf("cloudtrail: %w", err), Index: 1})
		}
	default:
		var c struct {
			Records []json.RawMessage `json:"Records"`
			Events  []json.RawMessage `json:"Events"`
		}
		if err := json.Unmarshal(data, &c); err != nil {
			return fn(Item{Kind: KindMalformed, Err: fmt.Errorf("cloudtrail: %w", err), Index: 1})
		}
		items = append(append(items, c.Records...), c.Events...)
		if items == nil {
			items = []json.RawMessage{data}
		}
	}
	for i, it := range items {
		if err := emitItem(it, i+1, skip, fn); err != nil {
			return err
		}
	}
	return nil
}

// captureWriter keeps the first bytes the document decoder reads, so a
// single-record object (one with no Records or Events array) can be emitted with
// its exact original bytes — what the stored raw-record copy must match — after
// the decoder has walked its keys. It stops and frees its buffer the moment the
// reader commits to streaming an array, so a large {"Records":[...]} file is
// never held whole, and it never grows past max.
type captureWriter struct {
	buf       bytes.Buffer
	capturing bool
	max       int64
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if w.capturing {
		if room := w.max - int64(w.buf.Len()); room > 0 {
			if room < int64(len(p)) {
				w.buf.Write(p[:room])
			} else {
				w.buf.Write(p)
			}
		}
	}
	return len(p), nil
}

func (w *captureWriter) stopCapture() {
	w.capturing = false
	w.buf = bytes.Buffer{}
}

// prefix returns the first off bytes captured, or nil when the object ran past
// the capture cap (an oversized single record).
func (w *captureWriter) prefix(off int64) []byte {
	if off < 0 || int64(w.buf.Len()) < off {
		return nil
	}
	return w.buf.Bytes()[:off]
}

// maxArrayBuffer bounds the Records records held in memory before the object
// reader switches from buffering to streaming. A document whose Records arrays
// fit within it is read exactly as the whole-document reader did — element
// order, last-wins on a duplicate key, Records-before-Events, and an atomic
// malformed/trailing-data error all preserved. A larger one streams its
// Records out as they are read, so one worker never holds the whole decompressed
// file (a backfill parses several files at once). 4 MiB keeps eight workers'
// live heap low enough that with the ingest GC target and SQLite's 256 MiB page
// cache the process stays under about 1 GB. It is a var only so a test can lower
// it to exercise the streaming path on a small input.
var maxArrayBuffer = 4 << 20

// readObjectDoc reads a top-level JSON object positioned at its opening '{': the
// {"Records":[...]} log file and {"Events":[...]} LookupEvents response.
// Records, the array that grows with a log file, is streamed once its records
// pass maxArrayBuffer; Events stays buffered (LookupEvents pages are small) so
// Records-before-Events order is kept. Inside the buffer the records of both
// arrays are kept whole and emitted exactly as the whole-document reader did.
// An object with no Records/Events array is itself one record. A malformed
// object, or data after it, with nothing emitted yet is one malformed item, as
// the whole-document decode reported it; a corruption after a record has
// already been streamed is a read error, keeping the valid prefix and telling
// the caller the file was damaged.
func readObjectDoc(br *bufio.Reader, skip SkipFunc, fn func(Item) error) error {
	cw := &captureWriter{capturing: true, max: MaxDocument}
	dec := json.NewDecoder(io.TeeReader(br, cw))
	var recs, evts [][]byte // buffered Records / Events elements (last-wins)
	var recsBytes, evtsBytes int
	streaming := false // past maxArrayBuffer: Records records emit as read
	idx := 0
	emitEl := func(el []byte) error {
		idx++
		return emitItem(el, idx, skip, fn)
	}
	// fail reports a decode error. With nothing emitted yet it is one malformed
	// item, as the whole-document decode reported a malformed document; once a
	// record has been streamed it is a read error (the valid prefix is kept).
	fail := func(err error) error {
		if errors.Is(err, errCapExceeded) {
			return tooLargeErr()
		}
		if idx == 0 && !streaming {
			return fn(Item{Kind: KindMalformed, Err: fmt.Errorf("cloudtrail: %w", err), Index: 1})
		}
		return fmt.Errorf("cloudtrail: %w", err)
	}
	// flushToStream emits what is buffered (Records first, the whole-document
	// concatenation order) and switches to streaming, freeing the buffers and the
	// single-record capture.
	flushToStream := func() error {
		streaming = true
		cw.stopCapture()
		for _, el := range recs {
			if err := emitEl(el); err != nil {
				return err
			}
		}
		recs, recsBytes = nil, 0
		return nil
	}

	if _, err := dec.Token(); err != nil { // consume '{'
		return fail(err)
	}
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
				// A null value contributes no records, as the whole-document
				// slice decode left it nil. Any other non-array value is the
				// type error the whole-document decode reported.
				if vt != nil {
					return fail(&json.UnmarshalTypeError{Value: jsonKind(vt), Field: key, Type: reflect.TypeOf([]json.RawMessage{})})
				}
				continue
			}
			// last-wins: a second array for this name replaces the first, as the
			// struct decode kept only the last — unless it has already streamed.
			if !streaming {
				if isRecs {
					recs, recsBytes = nil, 0
				} else {
					evts, evtsBytes = nil, 0
				}
			}
			for dec.More() {
				var el json.RawMessage
				if err := dec.Decode(&el); err != nil {
					return fail(err)
				}
				if streaming && isRecs {
					if err := emitEl(bytes.TrimSpace(el)); err != nil {
						return err
					}
					continue
				}
				c := bytes.TrimSpace(el)
				if isRecs {
					recs, recsBytes = append(recs, c), recsBytes+len(c)
				} else {
					evts, evtsBytes = append(evts, c), evtsBytes+len(c)
				}
				if !streaming && recsBytes+evtsBytes > maxArrayBuffer {
					if err := flushToStream(); err != nil {
						return err
					}
				}
			}
			if _, err := dec.Token(); err != nil { // consume ']'
				return fail(err)
			}
			continue
		}
		var discard json.RawMessage // another key (NextToken, ...): skip its value
		if err := dec.Decode(&discard); err != nil {
			return fail(err)
		}
	}
	if _, err := dec.Token(); err != nil { // consume '}'
		return fail(err)
	}
	// Data after the object makes the whole document malformed, as the
	// whole-document decode reported it, unless records have already streamed.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if errors.Is(err, errCapExceeded) {
			return tooLargeErr()
		}
		if err == nil {
			err = errTrailingData
		}
		return fail(err)
	}
	if streaming {
		for _, el := range evts {
			if err := emitEl(el); err != nil {
				return err
			}
		}
		return nil
	}
	if len(recs) == 0 && len(evts) == 0 {
		// No array produced a record: the object itself is the single record,
		// emitted with its exact bytes, as the whole-document reader did.
		data := cw.prefix(dec.InputOffset())
		if data == nil {
			return tooLargeErr()
		}
		return emitItem(bytes.TrimSpace(data), 1, skip, fn)
	}
	for _, el := range recs {
		if err := emitEl(el); err != nil {
			return err
		}
	}
	for _, el := range evts {
		if err := emitEl(el); err != nil {
			return err
		}
	}
	return nil
}

// errTrailingData marks a document with content after its top-level value, which
// the whole-document decode rejected as malformed.
var errTrailingData = errors.New("cloudtrail: trailing data after document")

// jsonKind names a decoded JSON token's type as encoding/json's type errors do.
func jsonKind(tok json.Token) string {
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			return "object"
		}
		return "array"
	case string:
		return "string"
	case bool:
		return "bool"
	case float64:
		return "number"
	default:
		return "value"
	}
}

func classify(b []byte, idx int) Item {
	rec, err := Parse(b)
	switch {
	case err == nil:
		return Item{Kind: KindRecord, Record: rec, Index: idx}
	case errors.Is(err, ErrNotRecord):
		return Item{Kind: KindNotRecord, Err: err, Index: idx}
	default:
		return Item{Kind: KindMalformed, Err: err, Index: idx}
	}
}
