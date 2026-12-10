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

// wire accepts the three shapes a CloudTrail record arrives in, in one
// decode: the raw record (S3 trail files, SimpleEvents --format raw), the
// EventBridge envelope ("detail"), and a LookupEvents item, whose record is
// a JSON string in "CloudTrailEvent".
type wire struct {
	Record
	Detail          *Record `json:"detail"`
	DetailType      string  `json:"detail-type"`
	CloudTrailEvent string  `json:"CloudTrailEvent"`
}

// ErrNotRecord is returned by Parse for valid JSON that is not a CloudTrail
// record.
var ErrNotRecord = errors.New("not a CloudTrail record")

// Parse reads one JSON object in any of the accepted shapes.
func Parse(data []byte) (*Record, error) {
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("cloudtrail: %w", err)
	}
	switch {
	case w.CloudTrailEvent != "":
		var r Record
		if err := json.Unmarshal([]byte(w.CloudTrailEvent), &r); err != nil {
			return nil, fmt.Errorf("cloudtrail: LookupEvents CloudTrailEvent: %w", err)
		}
		return check(&r)
	case w.Detail != nil && w.DetailType != "":
		return check(w.Detail)
	case w.EventSource != "" || w.EventVersion != "":
		r := w.Record
		return check(&r)
	}
	return nil, ErrNotRecord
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

// maxLine bounds one JSONL line. CloudTrail records are capped well below
// this; a longer line is reported as malformed rather than read into memory.
const maxLine = 16 << 20

// ReadJSONL calls fn for every non-empty line of r. It never stops on a bad
// line: each one is reported as KindMalformed or KindNotRecord, so one
// poison record cannot hide the rest of a file.
func ReadJSONL(r io.Reader, fn func(Item) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		if err := fn(classify(b, line)); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("cloudtrail: reading line %d: %w", line+1, err)
	}
	return nil
}

// ReadDocument reads one JSON document: a single record, an array of
// records, a CloudTrail log file ({"Records": [...]}) or a LookupEvents
// response ({"Events": [...]}).
func ReadDocument(r io.Reader, fn func(Item) error) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("cloudtrail: %w", err)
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
