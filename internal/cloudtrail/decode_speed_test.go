package cloudtrail

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// readDocumentOriginal is a verbatim copy of the pre-change ReadDocument (the
// whole-load reader). It is the reference that ReadDocument, after document
// streaming was deferred, must still match item for item on every input.
func readDocumentOriginal(r io.Reader, fn func(Item) error) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxDocument+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > MaxDocument {
		return ErrTooLarge
	}
	data = bytes.TrimSpace(data)
	var items []json.RawMessage
	switch {
	case len(data) > 0 && data[0] == '[':
		if err := json.Unmarshal(data, &items); err != nil {
			return fn(Item{Kind: KindMalformed, Err: err, Index: 1})
		}
	default:
		var c struct {
			Records []json.RawMessage `json:"Records"`
			Events  []json.RawMessage `json:"Events"`
		}
		if err := json.Unmarshal(data, &c); err != nil {
			return fn(Item{Kind: KindMalformed, Err: err, Index: 1})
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

// fixtureRecords loads every raw record under fixtures/cloudtrail.
func fixtureRecords(t *testing.T) map[string]string {
	t.Helper()
	dir := filepath.Join("..", "..", "fixtures", "cloudtrail")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("fixtures unavailable: %v", err)
	}
	out := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".expected.json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = string(b)
	}
	if len(out) == 0 {
		t.Fatal("no fixtures found")
	}
	return out
}

// TestSinglePassMatchesProbe proves the single-pass fast path yields the same
// Record as the probe (double-decode) path on every fixture, plus a variant
// that hides a wrapper marker inside a value to force the combined-decode
// branch. If the two paths ever disagreed, the fast path would be unsafe.
func TestSinglePassMatchesProbe(t *testing.T) {
	inputs := map[string]string{}
	for name, rec := range fixtureRecords(t) {
		inputs[name] = rec
		inputs[name+"+marker"] = strings.Replace(rec, `"eventSource"`, `"note":"detail-type CloudTrailEvent","eventSource"`, 1)
	}
	for name, in := range inputs {
		fast, errFast := Parse([]byte(in))
		probed, errProbed := parseProbed([]byte(in))
		if (errFast == nil) != (errProbed == nil) {
			t.Errorf("%s: fast err %v, probed err %v", name, errFast, errProbed)
			continue
		}
		if errFast != nil {
			continue
		}
		if !recordsEqual(fast, probed) {
			t.Errorf("%s: fast and probed records differ", name)
		}
		if !bytes.Equal(fast.Raw, []byte(in)) {
			t.Errorf("%s: fast Raw not the original bytes", name)
		}
	}
}

func recordsEqual(a, b *Record) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(ab, bb)
}

// itemKey is a comparable summary of an Item for differential tests.
type itemKey struct {
	kind    Kind
	index   int
	eventID string
	raw     string
	hasErr  bool
}

func summarize(it Item) itemKey {
	k := itemKey{kind: it.Kind, index: it.Index, hasErr: it.Err != nil}
	if it.Record != nil {
		k.eventID = it.Record.EventID
		k.raw = string(it.Record.Raw)
	}
	return k
}

func collectItems(read func(func(Item) error) error) ([]itemKey, error) {
	var got []itemKey
	err := read(func(it Item) error { got = append(got, summarize(it)); return nil })
	return got, err
}

// TestReadDocumentMatchesOriginal proves ReadDocument, and ReadDocumentFiltered
// with a nil SkipFunc, are byte-identical (same items, order, 1-based index and
// record bytes) to the original whole-load reader for every input, including
// the edge cases a streaming reader could not reproduce: Events-before-Records
// ordering, duplicate wrapper keys, and malformed/partial documents.
func TestReadDocumentMatchesOriginal(t *testing.T) {
	fixtures := fixtureRecords(t)
	var someRec, prettyRec string
	for _, v := range fixtures {
		someRec = compact(t, v)
		prettyRec = v
		break
	}
	lookup, err := os.ReadFile("testdata/lookup_events_response.json")
	if err != nil {
		t.Fatal(err)
	}
	okta := `{"eventType":"user.lifecycle.create","uuid":"x"}`

	corpus := map[string]string{
		"single":           someRec,
		"single-pretty":    prettyRec,
		"array2":           "[" + someRec + "," + someRec + "]",
		"array-mixed":      "[" + someRec + "," + okta + "]",
		"records":          `{"Records":[` + someRec + "," + someRec + `]}`,
		"records-empty":    `{"Records":[]}`,
		"records-null":     `{"Records":null}`,
		"records-token":    `{"NextToken":"abc","Records":[` + someRec + `]}`,
		"events":           string(lookup),
		"events-b4-recs":   `{"Events":[` + strings.Replace(someRec, "e-", "ev-", 1) + `],"Records":[` + someRec + `]}`,
		"dup-records":      `{"Records":[` + strings.Replace(someRec, "e-", "first-", 1) + `],"Records":[` + strings.Replace(someRec, "e-", "last-", 1) + `]}`,
		"notrecord":        okta,
		"emptyobj":         `{}`,
		"badobj":           `{nope`,
		"badarr":           `[1,`,
		"badarr-prefixed":  "[" + someRec + ",{bad",
		"scalar":           `5`,
		"trailing-garbage": someRec + "garbage",
	}
	for name, rec := range fixtures {
		corpus["fix:"+name] = rec
	}

	for name, in := range corpus {
		want, errWant := collectItems(func(fn func(Item) error) error { return readDocumentOriginal(strings.NewReader(in), fn) })
		for _, variant := range []struct {
			label string
			read  func(func(Item) error) error
		}{
			{"ReadDocument", func(fn func(Item) error) error { return ReadDocument(strings.NewReader(in), fn) }},
			{"ReadDocumentFiltered(nil)", func(fn func(Item) error) error { return ReadDocumentFiltered(strings.NewReader(in), nil, fn) }},
		} {
			got, errGot := collectItems(variant.read)
			if (errWant == nil) != (errGot == nil) {
				t.Errorf("%s/%s: original err %v, got err %v", name, variant.label, errWant, errGot)
				continue
			}
			if len(want) != len(got) {
				t.Errorf("%s/%s: original %d items, got %d", name, variant.label, len(want), len(got))
				continue
			}
			for i := range want {
				if want[i] != got[i] {
					t.Errorf("%s/%s item %d: original %+v, got %+v", name, variant.label, i, want[i], got[i])
				}
			}
		}
	}
}

func compact(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// TestFilteredNilMatchesUnfiltered proves the filtered readers with skip=nil are
// identical to the unfiltered readers.
func TestFilteredNilMatchesUnfiltered(t *testing.T) {
	fixtures := fixtureRecords(t)
	var recs []string
	for _, v := range fixtures {
		recs = append(recs, compact(t, v))
	}
	jsonl := strings.Join(recs, "\n") + "\n"
	doc := `{"Records":[` + strings.Join(recs, ",") + `]}`

	for _, tc := range []struct {
		name            string
		plain, filtered func(func(Item) error) error
	}{
		{"jsonl",
			func(fn func(Item) error) error { return ReadJSONL(strings.NewReader(jsonl), fn) },
			func(fn func(Item) error) error { return ReadJSONLFiltered(strings.NewReader(jsonl), nil, fn) }},
		{"doc",
			func(fn func(Item) error) error { return ReadDocument(strings.NewReader(doc), fn) },
			func(fn func(Item) error) error { return ReadDocumentFiltered(strings.NewReader(doc), nil, fn) }},
	} {
		want, _ := collectItems(tc.plain)
		got, _ := collectItems(tc.filtered)
		if len(want) != len(got) {
			t.Fatalf("%s: plain %d, filtered %d", tc.name, len(want), len(got))
		}
		for i := range want {
			if want[i] != got[i] {
				t.Errorf("%s item %d: plain %+v, filtered %+v", tc.name, i, want[i], got[i])
			}
		}
	}
}

// TestFilteredSkipDropsMatching proves a skip predicate drops exactly the
// matching records (as KindSkipped) and parses the rest identically to the
// unfiltered reader.
func TestFilteredSkipDropsMatching(t *testing.T) {
	fixtures := fixtureRecords(t)
	var recs []string
	for _, v := range fixtures {
		recs = append(recs, compact(t, v))
	}
	jsonl := strings.Join(recs, "\n") + "\n"
	doc := `{"Records":[` + strings.Join(recs, ",") + `]}`

	// Skip every read-only record.
	skip := func(readOnly bool, _, _ string) bool { return readOnly }

	for _, tc := range []struct {
		name   string
		unfilt func(func(Item) error) error
		filt   func(func(Item) error) error
	}{
		{"jsonl",
			func(fn func(Item) error) error { return ReadJSONL(strings.NewReader(jsonl), fn) },
			func(fn func(Item) error) error { return ReadJSONLFiltered(strings.NewReader(jsonl), skip, fn) }},
		{"doc",
			func(fn func(Item) error) error { return ReadDocument(strings.NewReader(doc), fn) },
			func(fn func(Item) error) error { return ReadDocumentFiltered(strings.NewReader(doc), skip, fn) }},
	} {
		var base []Item
		if err := tc.unfilt(func(it Item) error { base = append(base, it); return nil }); err != nil {
			t.Fatal(err)
		}
		var got []Item
		if err := tc.filt(func(it Item) error { got = append(got, it); return nil }); err != nil {
			t.Fatal(err)
		}
		if len(base) != len(got) {
			t.Fatalf("%s: %d vs %d items", tc.name, len(base), len(got))
		}
		skipped := 0
		for i := range base {
			b, g := base[i], got[i]
			if g.Index != b.Index {
				t.Errorf("%s item %d: index %d vs %d", tc.name, i, b.Index, g.Index)
			}
			wantSkip := b.Kind == KindRecord && b.Record.IsReadOnly()
			if wantSkip {
				if g.Kind != KindSkipped {
					t.Errorf("%s item %d: want KindSkipped, got %v", tc.name, i, g.Kind)
				}
				skipped++
				continue
			}
			if g.Kind != b.Kind {
				t.Errorf("%s item %d: kind %v vs %v", tc.name, i, b.Kind, g.Kind)
			}
			if b.Kind == KindRecord && g.Record.EventID != b.Record.EventID {
				t.Errorf("%s item %d: eventID differs", tc.name, i)
			}
		}
		if skipped == 0 {
			t.Errorf("%s: no records skipped; predicate exercised nothing", tc.name)
		}
	}
}

// ---- Benchmarks (synthetic inputs only) ----

// synthRecord builds one synthetic raw CloudTrail record with nested bodies, so
// a full parse pays for the requestParameters/responseElements maps that a
// skip or a cheap extract avoids.
func synthRecord(i int, readOnly bool) string {
	return `{"eventVersion":"1.10","eventID":"e-` + strconv.Itoa(i) +
		`","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"` +
		eventNameFor(readOnly) + `","awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":` +
		strconv.FormatBool(readOnly) +
		`,"userIdentity":{"type":"AssumedRole","principalId":"AROAEXAMPLE:sess","arn":"arn:aws:sts::111111111111:assumed-role/r/s","accountId":"111111111111","accessKeyId":"ASIAEXAMPLE","sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111111111111:role/r","userName":"r"},"attributes":{"creationDate":"2026-10-25T00:00:00Z","mfaAuthenticated":"true"}}},` +
		`"requestParameters":{"bucketName":"b-` + strconv.Itoa(i) + `","Host":"b.s3.amazonaws.com","policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::b/*"}]}},` +
		`"responseElements":{"x-amz-request-id":"REQ` + strconv.Itoa(i) + `","ETag":"\"abc123\""},` +
		`"additionalEventData":{"SignatureVersion":"SigV4","CipherSuite":"TLS_AES_128_GCM_SHA256","bytesTransferredIn":593,"bytesTransferredOut":0},` +
		`"requestID":"REQ` + strconv.Itoa(i) + `","eventType":"AwsApiCall","managementEvent":true,"eventCategory":"Management"}`
}

func eventNameFor(readOnly bool) string {
	if readOnly {
		return "GetBucketPolicy"
	}
	return "PutBucketPolicy"
}

// BenchmarkParsePlainRaw is the common case: a raw record with no wrapper
// marker. It takes the single-decode fast path on both the old and new code and
// is here to show the fast path is not regressed.
func BenchmarkParsePlainRaw(b *testing.B) {
	data := []byte(synthRecord(1, false))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(data); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkParseMarkerInValue is a raw record that mentions a wrapper marker
// inside one of its values. Before the change this fell to the probe and was
// decoded twice; the single-pass fast path now decodes it once. The same
// benchmark on the base commit measures the old double-decode.
func BenchmarkParseMarkerInValue(b *testing.B) {
	rec := synthRecord(1, false)
	rec = strings.Replace(rec, `"Host":"b.s3.amazonaws.com"`, `"Host":"b.s3.amazonaws.com","note":"detail-type"`, 1)
	data := []byte(rec)
	if _, err := Parse(data); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(data); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReadJSONLNoSkip parses every line fully (skip nil).
func BenchmarkReadJSONLNoSkip(b *testing.B) {
	data := synthJSONL(2000, 3) // two of every three records are read-only
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ReadJSONLFiltered(bytes.NewReader(data), nil, func(Item) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReadJSONLSkipHeavy drops the read-only records before the full
// parse; only one in three records pays for the nested-body maps.
func BenchmarkReadJSONLSkipHeavy(b *testing.B) {
	data := synthJSONL(2000, 3)
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ReadJSONLFiltered(bytes.NewReader(data), skip, func(Item) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func synthJSONL(n, readOnlyEvery int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		b.WriteString(synthRecord(i, i%readOnlyEvery != 0))
		b.WriteByte('\n')
	}
	return b.Bytes()
}
