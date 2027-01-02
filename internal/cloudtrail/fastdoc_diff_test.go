package cloudtrail

// Differential tests between the byte-scan path (ReadDocumentFiltered with a
// skip hook) and the decoder path (the same read through readObjectDoc),
// with a SkipFunc shaped like ingest's: drop read-only records except STS and
// SSO (which issue credentials and sessions).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func diffSkip(ro bool, src, _ string) bool {
	return ro && src != "sts.amazonaws.com" && src != "sso.amazonaws.com"
}

func diffRead(r io.Reader, scan bool) ([]Item, error) {
	var out []Item
	fn := func(it Item) error { out = append(out, it); return nil }
	if scan {
		return out, ReadDocumentFiltered(r, diffSkip, fn)
	}
	cr := &capReader{r: r, max: MaxDocument}
	br := bufio.NewReaderSize(cr, 64<<10)
	b, ferr := firstByte(br)
	var err error
	switch {
	case errors.Is(ferr, io.EOF):
		err = emitBuffered(nil, diffSkip, fn)
	case ferr != nil:
		err = fmt.Errorf("cloudtrail: %w", ferr)
	case b == '{':
		err = readObjectDoc(br, diffSkip, fn)
	default:
		data, rerr := io.ReadAll(br)
		if rerr != nil {
			err = rerr
		} else {
			err = emitBuffered(bytes.TrimSpace(data), diffSkip, fn)
		}
	}
	return out, err
}

func diffDesc(it Item) string {
	s := fmt.Sprintf("k=%d i=%d", it.Kind, it.Index)
	switch it.Kind {
	case KindRecord:
		s += fmt.Sprintf(" id=%q src=%q raw=%q", it.Record.EventID, it.Record.EventSource, it.Record.Raw)
	case KindSkipped:
		s += fmt.Sprintf(" sk=%+v", it.Skipped)
	default:
		s += fmt.Sprintf(" err=%v", it.Err != nil)
	}
	return s
}

func diffCompare(data []byte, mk func([]byte) io.Reader) string {
	want, werr := diffRead(mk(data), false)
	got, gerr := diffRead(mk(data), true)
	if (werr == nil) != (gerr == nil) {
		return fmt.Sprintf("err mismatch: decoder=%v scan=%v (items %d vs %d)", werr, gerr, len(want), len(got))
	}
	if len(want) != len(got) {
		return fmt.Sprintf("count mismatch: decoder=%d scan=%d", len(want), len(got))
	}
	for i := range want {
		if a, b := diffDesc(want[i]), diffDesc(got[i]); a != b {
			return fmt.Sprintf("item %d mismatch:\n dec=%s\n scan=%s", i, a, b)
		}
	}
	return ""
}

func diffPlain(b []byte) io.Reader { return bytes.NewReader(b) }

const diffTime = `"eventTime":"2026-10-25T00:43:33Z","recipientAccountId":"111111111111","awsRegion":"us-east-1"`

func diffRec(id, src, ro, extra string) string {
	return `{"eventVersion":"1.10","eventID":"` + id + `",` + diffTime + `,"eventSource":"` + src + `","eventName":"GetObject","readOnly":` + ro + extra + `}`
}

func diffSeeds() []string {
	return []string{
		`{"Records":[` + diffRec("a", "s3.amazonaws.com", "true", "") + `,` + diffRec("b", "s3.amazonaws.com", "false", "") + `]}`,
		`{"Records":[` + diffRec("a", "s3.amazonaws.com", "true", `,"x":{"y":["}",{"z":"\\"}]},"q":"\"{["`) + `]}`,
		`{"Records":[` + diffRec("a", "sts.amazonaws.com", "true", `,"n":null,"t":true,"f":-1.5e3`) + `]}`,
		`{ "Records" : [ ` + diffRec("a", "s3.amazonaws.com", "true", "") + ` ] } `,
	}
}

// The fast path and the decoder path must emit the same items, indices, record
// bytes, skip info and error/no-error result for hostile and wrapped inputs,
// both while the document is small (buffered) and once it streams.
func TestReadDocumentFilteredMatchesDecoderHostile(t *testing.T) {
	base := `"eventID":"e1",` + diffTime + `,"eventName":"GetObject","readOnly":true`
	s3 := `,"eventSource":"s3.amazonaws.com"`
	cases := map[string]string{
		"lowercase-key":       `{"records":[{` + base + s3 + `}]}`,
		"unicode-fold-key":    `{"Records":[{` + base + s3 + `,"eventſource":"sts.amazonaws.com"}]}`,
		"kelvin-fold-key":     `{"Records":[{` + base + s3 + `,"event\u212aey":"v"}]}`,
		"detail-type-marker":  `{"Records":[{` + base + s3 + `,"detail-type":"AWS API Call via CloudTrail","detail":{"eventVersion":"1.10","eventID":"inner",` + diffTime + `,"eventSource":"iam.amazonaws.com","eventName":"CreateUser","readOnly":false}}]}`,
		"lookup-marker":       `{"Records":[{` + base + s3 + `,"CloudTrailEvent":"{\"eventVersion\":\"1.10\",\"eventID\":\"inner\",\"eventTime\":\"2026-10-25T00:43:33Z\",\"eventSource\":\"iam.amazonaws.com\",\"eventName\":\"CreateUser\"}"}]}`,
		"marker-in-value":     `{"Records":[{` + base + s3 + `,"note":"mentions \"detail-type\" in text"}]}`,
		"mismatched-brackets": `{"Records":[{` + base + s3 + `,"x":{1],"y":[2}}]}`,
		"bad-literal":         `{"Records":[{` + base + s3 + `,"x":tru}]}`,
		"bad-number":          `{"Records":[{` + base + s3 + `,"x":1.2.3}]}`,
		"bad-nested-literal":  `{"Records":[{` + base + s3 + `,"x":[nope,{"a":}]}]}`,
		"ctrl-in-nested-str":  "{\"Records\":[{" + base + s3 + ",\"x\":\"a\x01b\"}]}",
		"bad-escape-nested":   `{"Records":[{` + base + s3 + `,"x":"\q"}]}`,
		"dup-null":            `{"Records":[{` + base + s3 + `,"eventSource":null}]}`,
		"case-key":            `{"Records":[{` + base + `,"EVENTSOURCE":"s3.amazonaws.com"}]}`,
		"bom":                 "\ufeff" + `{"Records":[{` + base + s3 + `}]}`,
		"empty":               `{"Records":[]}`,
		"records-lower":       `{"records":[{` + base + s3 + `}]}`,
		"trailing":            `{"Records":[{` + base + s3 + `}]}x`,
		"two-docs":            `{"Records":[{` + base + s3 + `}]}{}`,
		"extra-key-after":     `{"Records":[{` + base + s3 + `}],"Events":[]}`,
		"extra-key-before":    `{"Other":1,"Records":[{` + base + s3 + `}]}`,
		"truncated":           `{"Records":[{` + base + s3 + `},`,
		"nonobject-el":        `{"Records":[{` + base + s3 + `},1]}`,
		"nonobject-first":     `{"Records":[1,{` + base + s3 + `}]}`,
		"array-el":            `{"Records":[{` + base + s3 + `},[1,2]]}`,
		"invalid-utf8":        "{\"Records\":[{" + base + s3 + ",\"x\":\"\xff\xfe\"}]}",
		"invalid-utf8-key":    "{\"Records\":[{\"event\u00ffource\":\"s3.amazonaws.com\"," + base + s3 + "}]}",
		"readOnly-string":     `{"Records":[{` + base + s3 + `,"readOnly":"false"}]}`,
		"time-offset":         `{"Records":[{"eventID":"e1","eventTime":"2026-10-25T00:43:33+05:30","eventName":"GetObject","readOnly":true` + s3 + `}]}`,
		"mgmt-false":          `{"Records":[{` + base + s3 + `,"managementEvent":false}]}`,
		"duplicate-records":   `{"Records":[{` + base + s3 + `}],"Records":[{` + base + s3 + `}]}`,
		"events-before":       `{"Events":[],"Records":[{` + base + s3 + `}]}`,
	}
	for name, doc := range cases {
		if d := diffCompare([]byte(doc), diffPlain); d != "" {
			t.Errorf("%s: %s", name, d)
		}
		old := maxArrayBuffer
		maxArrayBuffer = 1
		if d := diffCompare([]byte(doc), diffPlain); d != "" {
			t.Errorf("%s [streaming]: %s", name, d)
		}
		maxArrayBuffer = old
	}
}

// Records nested near encoding/json's nesting limit (counted from the
// document root, where the record sits inside the object and Records array)
// must match the decoder path: decoded on its own vs inside the document.
func TestReadDocumentFilteredMatchesDecoderDepthLimit(t *testing.T) {
	for _, n := range []int{9990, 9996, 9997, 9998, 9999, 10000, 10001, 10002, 20000} {
		v := strings.Repeat("[", n) + strings.Repeat("]", n)
		for _, stream := range []bool{false, true} {
			old := maxArrayBuffer
			pre := `{"Records":[`
			if stream {
				maxArrayBuffer = 1
				pre += diffRec("a", "s3.amazonaws.com", "true", "") + `,`
			}
			doc := pre + `{"eventID":"e1",` + diffTime + `,"eventName":"GetObject","readOnly":true,"eventSource":"s3.amazonaws.com","x":` + v + `}]}`
			if d := diffCompare([]byte(doc), diffPlain); d != "" {
				t.Errorf("depth %d stream=%v: %s", n, stream, d)
			}
			maxArrayBuffer = old
		}
	}
}

// A truncated gzip stream returns a bare error somewhere inside the scanner;
// the decoder path reports it as before. Every cut offset must match.
func TestReadDocumentFilteredMatchesDecoderTruncatedGzip(t *testing.T) {
	var parts []string
	for i := 0; i < 50; i++ {
		parts = append(parts, diffRec(fmt.Sprintf("a%d", i), "s3.amazonaws.com", "true", ""))
	}
	full := `{"Records":[` + strings.Join(parts, ",") + `]}`
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write([]byte(full))
	_ = w.Close()
	comp := gz.Bytes()
	fails := 0
	for cut := 1; cut <= len(comp); cut++ {
		mk := func(b []byte) io.Reader {
			zr, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return strings.NewReader("")
			}
			return zr
		}
		if d := diffCompare(comp[:cut], mk); d != "" {
			fails++
			if fails <= 5 {
				t.Errorf("gzip cut %d/%d: %s", cut, len(comp), d)
			}
		}
	}
	if fails > 5 {
		t.Errorf("gzip: %d cut offsets diverge", fails)
	}
}

// FuzzReadDocumentFilteredMatchesDecoder varies any document bytes and checks
// the scan path against the decoder path, both buffered and streaming. Seeds
// include the hostile cases from the round-7 review.
func FuzzReadDocumentFilteredMatchesDecoder(f *testing.F) {
	for _, s := range diffSeeds() {
		f.Add([]byte(s))
	}
	f.Add([]byte(`{"Records":[{"eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","readOnly":true,"x":{1]}]}`))
	f.Add([]byte(`{"Records":[{"eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","readOnly":true}],"Events":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, ok := fastScanRecord(data); ok && !json.Valid(data) {
			t.Fatalf("fastScanRecord accepted invalid JSON: %q", data)
		}
		if d := diffCompare(data, diffPlain); d != "" {
			t.Fatalf("buffered %q: %s", data, d)
		}
		old := maxArrayBuffer
		maxArrayBuffer = 1
		defer func() { maxArrayBuffer = old }()
		if d := diffCompare(data, diffPlain); d != "" {
			t.Fatalf("streaming %q: %s", data, d)
		}
	})
}
