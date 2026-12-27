package cloudtrail

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// preParse carries only the three fields a SkipFunc sees. Decoding into it
// skips the record's nested bodies (requestParameters, responseElements,
// userIdentity, ...), so a skipped record costs a shallow field scan instead of
// the full map allocation a complete parse would do.
type preParse struct {
	ReadOnly    *bool  `json:"readOnly"`
	EventSource string `json:"eventSource"`
	EventName   string `json:"eventName"`
}

// cheapExtract pulls the three SkipFunc fields from a raw record without the
// full parse. It reports ok only for the raw-record shape: a wrapped shape
// (LookupEvents, EventBridge) carries its record nested, so its top-level
// fields are not the record's, and such items are never skipped (ok is false)
// and fall through to the full parse.
func cheapExtract(data []byte) (readOnly bool, eventSource, eventName string, ok bool) {
	if bytes.Contains(data, markerLookup) || bytes.Contains(data, markerEventBridge) {
		return false, "", "", false
	}
	var p preParse
	if json.Unmarshal(data, &p) != nil {
		return false, "", "", false
	}
	return p.ReadOnly != nil && *p.ReadOnly, p.EventSource, p.EventName, true
}

// Item is one decoded input item.
type Item struct {
	Kind   Kind
	Record *Record
	Err    error
	// Index is the 1-based line (JSONL) or array position (JSON document).
	Index int
}

// emitItem classifies one raw record and hands the resulting item to fn, unless
// a non-nil skip chooses to drop it first (a KindSkipped item, no full parse).
func emitItem(data []byte, idx int, skip SkipFunc, fn func(Item) error) error {
	if skip != nil {
		if ro, src, name, ok := cheapExtract(data); ok && skip(ro, src, name) {
			return fn(Item{Kind: KindSkipped, Index: idx})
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
// ReadDocument. The document is still read whole (the streaming of large
// documents is tracked separately); only the per-record parse is skipped.
func ReadDocumentFiltered(r io.Reader, skip SkipFunc, fn func(Item) error) error {
	return readDocument(r, skip, fn)
}

func readDocument(r io.Reader, skip SkipFunc, fn func(Item) error) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxDocument+1))
	if err != nil {
		return fmt.Errorf("cloudtrail: %w", err)
	}
	if int64(len(data)) > MaxDocument {
		return fmt.Errorf("%w: a JSON document over %d bytes", ErrTooLarge, MaxDocument)
	}
	data = bytes.TrimSpace(data)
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
