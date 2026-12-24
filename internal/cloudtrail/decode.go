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
// Raw records, by far the most common input, are decoded once: an object
// with neither wrapper key cannot be a wrapped record. Anything else, or a
// raw decode that fails, goes through the probe, which decodes twice.
func Parse(data []byte) (*Record, error) {
	if !bytes.Contains(data, markerLookup) && !bytes.Contains(data, markerEventBridge) {
		var r Record
		if json.Unmarshal(data, &r) == nil && (r.EventSource != "" || r.EventVersion != "") {
			r.Raw = data
			return check(&r)
		}
	}
	return parseProbed(data)
}

func parseProbed(data []byte) (*Record, error) {
	var p probe
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("cloudtrail: %w", err)
	}
	var payload []byte
	switch {
	case len(p.CloudTrailEvent) > 0 && p.CloudTrailEvent[0] == '"':
		var s string
		if err := json.Unmarshal(p.CloudTrailEvent, &s); err != nil {
			return nil, fmt.Errorf("cloudtrail: LookupEvents CloudTrailEvent: %w", err)
		}
		payload = []byte(s)
	case len(p.DetailType) > 0 && len(p.Detail) > 0 && p.Detail[0] == '{':
		payload = p.Detail
	case len(p.EventSource) > 0 || len(p.EventVersion) > 0:
		payload = data
	default:
		return nil, ErrNotRecord
	}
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

// Item is one decoded input item.
type Item struct {
	Kind   Kind
	Record *Record
	Err    error
	// Index is the 1-based line (JSONL) or array position (JSON document).
	Index int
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
			var it Item
			switch b := bytes.TrimSpace(buf); {
			case tooLong:
				it = Item{Kind: KindMalformed, Err: errLineTooLong, Index: line}
			case len(b) == 0:
				it.Kind = -1
			default:
				it = classify(b, line)
			}
			if it.Kind >= 0 {
				if ferr := fn(it); ferr != nil {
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
		if err := fn(classify(it, i+1)); err != nil {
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
