package cloudtrail

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fastRec(eventID string, readOnly bool) string {
	return `{"eventVersion":"1.10","eventID":"` + eventID + `","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":` + map[bool]string{true: "true", false: "false"}[readOnly] + `}`
}

func readAllItems(read func(func(Item) error) error) ([]Item, error) {
	var out []Item
	err := read(func(it Item) error { out = append(out, it); return nil })
	return out, err
}

// decoderFiltered reads through the JSON decoder path with the same skip hook,
// as the reference behavior for the scan path.
func decoderFiltered(in string, skip SkipFunc) ([]Item, error) {
	return readAllItems(func(fn func(Item) error) error {
		return readObjectDoc(bufio.NewReader(strings.NewReader(in)), skip, fn)
	})
}

func scanFiltered(in string, skip SkipFunc) ([]Item, error) {
	return readAllItems(func(fn func(Item) error) error {
		return ReadDocumentFiltered(strings.NewReader(in), skip, fn)
	})
}

// The scan path emits exactly what the decoder path emits for a standard log
// file: the same kinds, order, indices, skipped coverage info and record bytes.
func TestReadRecordsDocScanMatchesDecoder(t *testing.T) {
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	docs := []string{
		`{"Records":[` + fastRec("e1", true) + `,` + fastRec("e2", false) + `,` + fastRec("e3", true) + `]}`,
		`{"Records":[` + fastRec("e1", false) + `]}`,
		`{"Records":[` + strings.Replace(fastRec("e1", true), `"eventName":"GetObject"`, `"eventName":"GetObject","note":"a } \"quoted\" { string"`, 1) + `,` + fastRec("e2", false) + `]}`,
		`{"Records":[` + strings.Replace(fastRec("e1", false), `"userIdentity":{"type":"x"}`, `"userIdentity":{"type":"x","readOnly":true}`, 1) + `]}`,
		// readOnly after a large nested body
		`{"Records":[{"eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","recipientAccountId":"111111111111","nested":{"deep":[{"a":"}"}]},"readOnly":true}]}`,
		// duplicate readOnly: last wins
		`{"Records":[{"readOnly":true,"eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","recipientAccountId":"111111111111","readOnly":false}]}`,
		// escaped value in a field the quick extract reads: falls to the decoder
		`{"Records":[{"readOnly":true,"eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"Get\"Object","recipientAccountId":"111111111111"}]}`,
		// Events before Records and duplicate Records: left to the decoder
		`{"Events":[],"Records":[` + fastRec("e1", false) + `]}`,
		`{"Records":[` + fastRec("e1", false) + `],"Records":[` + fastRec("e2", true) + `]}`,
		// Records not an array, empty, single record
		`{"Records":[]}`,
		`{"Records":{}}`,
		fastRec("e1", false),
	}
	for _, doc := range docs {
		want, wantErr := decoderFiltered(doc, skip)
		got, gotErr := scanFiltered(doc, skip)
		if (wantErr == nil) != (gotErr == nil) {
			t.Errorf("doc %.80s: decoder err %v, scan err %v", doc, wantErr, gotErr)
			continue
		}
		if len(want) != len(got) {
			t.Errorf("doc %.80s: decoder %d items, scan %d", doc, len(want), len(got))
			continue
		}
		for i := range want {
			if !sameItem(want[i], got[i]) {
				t.Errorf("doc %.80s item %d: decoder %+v, scan %+v", doc, i, want[i], got[i])
			}
		}
	}
}

func sameItem(a, b Item) bool {
	if a.Kind != b.Kind || a.Index != b.Index {
		return false
	}
	if a.Kind == KindRecord {
		return a.Record.EventID == b.Record.EventID && string(a.Record.Raw) == string(b.Record.Raw)
	}
	if a.Kind == KindSkipped {
		return a.Skipped == b.Skipped
	}
	return (a.Err == nil) == (b.Err == nil)
}

// A malformed record in a small document falls back to the decoder and gets
// the decoder's result; after streaming starts it is a read error with the
// valid prefix kept.
func TestReadRecordsDocScanMalformedFallback(t *testing.T) {
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	docs := []string{
		`{"Records":[` + fastRec("e1", true) + `,{"bad":}]}`,
		`{"Records":[` + fastRec("e1", true),
		`{"Records":[` + fastRec("e1", true) + `]} trailing`,
		`{"Records":[` + fastRec("e1", true) + `,{"eventID":"e2","eventTime":"not-a-time","eventSource":"s3.amazonaws.com","eventName":"X"}]}`,
	}
	for _, doc := range docs {
		want, wantErr := decoderFiltered(doc, skip)
		got, gotErr := scanFiltered(doc, skip)
		if (wantErr == nil) != (gotErr == nil) {
			t.Errorf("doc %.80s: decoder err %v, scan err %v", doc, wantErr, gotErr)
		}
		if len(want) != len(got) {
			t.Errorf("doc %.80s: decoder %d items, scan %d", doc, len(want), len(got))
			continue
		}
		for i := range want {
			if !sameItem(want[i], got[i]) {
				t.Errorf("doc %.80s item %d: decoder %+v, scan %+v", doc, i, want[i], got[i])
			}
		}
	}
}

// Lowering maxArrayBuffer forces the streaming path; the scan and decoder emit
// the same prefix before a malformed break and the same records for a valid
// large document.
func TestReadRecordsDocScanStreams(t *testing.T) {
	defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
	maxArrayBuffer = 64
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	var recs []string
	for i := 0; i < 40; i++ {
		recs = append(recs, fastRec("e"+string(rune('A'+i)), i%2 == 0))
	}
	doc := `{"Records":[` + strings.Join(recs, ",") + `]}`
	want, wantErr := decoderFiltered(doc, skip)
	got, gotErr := scanFiltered(doc, skip)
	if (wantErr == nil) != (gotErr == nil) || len(want) != len(got) {
		t.Fatalf("valid streamed doc: decoder %d/%v, scan %d/%v", len(want), wantErr, len(got), gotErr)
	}
	for i := range want {
		if !sameItem(want[i], got[i]) {
			t.Fatalf("streamed item %d: decoder %+v, scan %+v", i, want[i], got[i])
		}
	}

	truncated := doc[:len(doc)-2]
	want, wantErr = decoderFiltered(truncated, skip)
	got, gotErr = scanFiltered(truncated, skip)
	if wantErr == nil || gotErr == nil {
		t.Fatalf("truncated streamed doc: decoder err %v, scan err %v", wantErr, gotErr)
	}
	if len(want) != len(got) {
		t.Fatalf("truncated streamed doc: decoder %d items, scan %d", len(want), len(got))
	}
}

func TestFastPreParseFields(t *testing.T) {
	rec := []byte(`{"eventVersion":"1.10","eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"GetBucketPolicy","awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":true,"eventCategory":"Data","managementEvent":false,"userIdentity":{"readOnly":false}}`)
	p, ok := fastScanRecord(rec)
	if !ok {
		t.Fatal("fastScanRecord failed on a plain record")
	}
	if !p.readOnlySet || !p.readOnly || !p.mgmtSet || p.mgmt {
		t.Fatalf("booleans: %+v", p)
	}
	if string(p.eventSource) != "s3.amazonaws.com" || string(p.eventName) != "GetBucketPolicy" || string(p.eventID) != "e1" ||
		string(p.region) != "us-east-1" || string(p.account) != "111111111111" || string(p.category) != "Data" {
		t.Fatalf("fields %+v", p)
	}
	// Case-insensitive keys match encoding/json, and nested readOnly is not top-level.
	p, ok = fastScanRecord([]byte(`{"EVENTID":"e2","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"X","userIdentity":{"readOnly":true}}`))
	if !ok || p.readOnlySet || string(p.eventID) != "e2" {
		t.Fatalf("case/nested: ok=%v p=%+v", ok, p)
	}
	for _, bad := range []string{
		`{bad}`, `{"readOnly":"true"}`, `{"eventSource":"a",}`, `{"eventSource":"a" "b":1}`, `{"eventSource":`,
		`{"x":{1]}`, `{"x":tru}`, `{"x":1.2.3}`, `{"x":"\q"}`, `{"x":[nope,{"a":}]}`, `{"x":[1,]}`, `{"x":{"a":1,}}`,
		`{"x":01}`, `{"x":1.}`, `{"x":1e}`, `{"x":+1}`, `{"x":"a` + "\x01" + `b"}`, `{"eventſource":"sts.amazonaws.com"}`,
		`{"eventSource":"s3.amazonaws.com","x":"` + "\x01" + `"}`,
	} {
		if _, ok := fastScanRecord([]byte(bad)); ok {
			t.Errorf("fastScanRecord accepted malformed %q", bad)
		}
	}
	// Nested values with escapes, unicode escapes and non-ASCII string bytes
	// are valid JSON and accepted; JSON validity holds for every accepted input.
	good := []string{
		`{"x":{"y":[true,false,null,-1.5e+3,"a\"b","\u00e9","rawé"]}}`,
		`{"x":[]}`, `{"x":{}}`, `{"x":0}`, `{"x":-0.25E-2}`,
	}
	for _, g := range good {
		if _, ok := fastScanRecord([]byte(g)); !ok {
			t.Errorf("fastScanRecord rejected valid nested JSON %q", g)
		}
		if !json.Valid([]byte(g)) {
			t.Errorf("test case is not valid JSON: %q", g)
		}
	}
}

// A record whose skipped coverage info needs the decoder (escaped event name)
// still produces the same skipped item as the decoder path.
func TestReadRecordsDocScanEscapedFieldFallsBack(t *testing.T) {
	skip := func(readOnly bool, _, eventName string) bool {
		return readOnly && strings.HasPrefix(eventName, "Get\"")
	}
	doc := `{"Records":[{"readOnly":true,"eventID":"e1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"Get\"Object","recipientAccountId":"111111111111"}]}`
	got, err := scanFiltered(doc, skip)
	if err != nil || len(got) != 1 || got[0].Kind != KindSkipped {
		t.Fatalf("items %+v err %v", got, err)
	}
	want, _ := decoderFiltered(doc, skip)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("decoder %+v, scan %+v", want, got)
	}
}

// Skipped read-only items carry the same coverage info as decoding the full
// record; the quick extraction must not mark records that fail the required
// fields or have invalid eventTime as skipped.
func TestReadRecordsDocScanSkipsOnlyValidRecords(t *testing.T) {
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	doc := `{"Records":[` +
		`{"readOnly":true,"eventSource":"s3.amazonaws.com","eventName":"GetBucketPolicy","eventTime":"2026-10-25T00:00:00Z"},` + // no eventID
		`{"readOnly":true,"eventID":"e2","eventTime":"not-a-time","eventSource":"s3.amazonaws.com","eventName":"GetBucketPolicy"},` +
		fastRec("e3", true) + `]}`
	got, err := scanFiltered(doc, skip)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("%d items, want 3", len(got))
	}
	if got[0].Kind == KindSkipped || got[1].Kind == KindSkipped {
		t.Fatalf("invalid records were skipped: %+v", got)
	}
	if got[2].Kind != KindSkipped || !got[2].Skipped.EventTime.Equal(mustTime(t, "2026-10-25T00:43:33Z")) {
		t.Fatalf("valid read-only record: %+v", got[2])
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func BenchmarkReadDocumentFilteredSkipHeavy(b *testing.B) {
	recs := make([]string, 30000)
	for i := range recs {
		recs[i] = synthRecord(i, i%50 != 0) // 98% readOnly
	}
	doc := []byte(`{"Records":[` + strings.Join(recs, ",") + `]}`)
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	b.SetBytes(int64(len(doc)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n := 0
		if err := ReadDocumentFiltered(bytes.NewReader(doc), skip, func(Item) error { n++; return nil }); err != nil {
			b.Fatal(err)
		}
		if n != len(recs) {
			b.Fatalf("got %d items", n)
		}
	}
}

func TestReadRecordsDocScanSizeCap(t *testing.T) {
	defer func(n int64) { MaxDocument = n }(MaxDocument)
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	var recs []string
	for i := 0; i < 20; i++ {
		recs = append(recs, fastRec("e"+string(rune('A'+i)), i%2 == 0))
	}
	MaxDocument = 1500
	if _, err := scanFiltered(`{"Records":[`+strings.Join(recs, ",")+`]}`, skip); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("scan err=%v, want ErrTooLarge", err)
	}
	MaxDocument = 100
	if _, err := scanFiltered(`{"Records":[`+recs[0]+`]}`, skip); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("single record scan err=%v, want ErrTooLarge", err)
	}
}
