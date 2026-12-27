package cloudtrail

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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
		"records-object":   `{"Records":{"nested":[1,2]},"eventID":"z"}`,
		"events-number":    `{"Events":42,"eventID":"z"}`,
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

// A skipped read-only item carries the coverage fields of the record the
// unfiltered reader would have parsed, and a record the full parse would
// reject (no eventID or an unparsable eventTime) is not skipped.
func TestFilteredSkipCarriesCoverageFields(t *testing.T) {
	fixtures := fixtureRecords(t)
	var recs []string
	for _, v := range fixtures {
		recs = append(recs, compact(t, v))
	}
	jsonl := strings.Join(recs, "\n") + "\n"
	skip := func(readOnly bool, _, _ string) bool { return readOnly }
	var base, got []Item
	if err := ReadJSONL(strings.NewReader(jsonl), func(it Item) error { base = append(base, it); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := ReadJSONLFiltered(strings.NewReader(jsonl), skip, func(it Item) error { got = append(got, it); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(base) != len(got) {
		t.Fatalf("%d vs %d items", len(base), len(got))
	}
	skipped := 0
	for i := range base {
		if got[i].Kind != KindSkipped {
			continue
		}
		skipped++
		rec := base[i].Record
		sk := got[i].Skipped
		if !sk.EventTime.Equal(rec.EventTime) || sk.AccountID != rec.RecipientAccountID || sk.Region != rec.AWSRegion || sk.EventClass != rec.EventClass() {
			t.Errorf("item %d skipped info %+v does not match record time=%v account=%q region=%q class=%q",
				i, sk, rec.EventTime, rec.RecipientAccountID, rec.AWSRegion, rec.EventClass())
		}
	}
	if skipped == 0 {
		t.Fatal("no fixture record was skipped; coverage check is vacuous")
	}
	for _, bad := range []string{
		`{"readOnly":true,"eventSource":"s3.amazonaws.com","eventName":"GetBucketPolicy","eventTime":"2026-10-25T00:00:00Z"}`,
		`{"readOnly":true,"eventSource":"s3.amazonaws.com","eventName":"GetBucketPolicy","eventID":"e-1","eventTime":"not-a-time"}`,
	} {
		var items []Item
		if err := ReadJSONLFiltered(strings.NewReader(bad), skip, func(it Item) error { items = append(items, it); return nil }); err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 || items[0].Kind == KindSkipped {
			t.Errorf("malformed read-only record %s was skipped instead of classified: %+v", bad, items)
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

// With the array buffer lowered so a multi-record document must stream, the
// streaming path emits exactly what the whole-document reader does: the same
// records, in Records-then-Events order, with the same bytes — proving the
// switch from buffering to streaming is invisible to a well-formed log file.
func TestReadDocumentStreamsLargeArray(t *testing.T) {
	defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
	maxArrayBuffer = 64 // far below one record, so the arrays stream

	var recs, evts []string
	for i := range 200 {
		recs = append(recs, synthRecord(i, i%3 == 0))
	}
	// Events hold raw records too (as a LookupEvents mix does), written before
	// Records in the document so the Records-before-Events emit order is tested.
	for i := range 5 {
		evts = append(evts, synthRecord(1000+i, false))
	}
	doc := `{"Events":[` + strings.Join(evts, ",") + `],"Records":[` + strings.Join(recs, ",") + `]}`

	want, errWant := collectItems(func(fn func(Item) error) error { return readDocumentOriginal(strings.NewReader(doc), fn) })
	got, errGot := collectItems(func(fn func(Item) error) error { return ReadDocument(strings.NewReader(doc), fn) })
	if (errWant == nil) != (errGot == nil) {
		t.Fatalf("original err %v, streamed err %v", errWant, errGot)
	}
	if len(got) != len(recs)+len(evts) {
		t.Fatalf("streamed %d items, want %d", len(got), len(recs)+len(evts))
	}
	if len(want) != len(got) {
		t.Fatalf("original %d items, streamed %d", len(want), len(got))
	}
	for i := range want {
		if want[i] != got[i] {
			t.Fatalf("item %d: original %+v, streamed %+v", i, want[i], got[i])
		}
	}
}

// A document whose Records array is truncated mid-stream (a damaged file) emits
// the records it read before the break, then returns a read error — so the
// valid prefix is ingested and the caller learns the file was damaged, matching
// the JSONL reader. (The whole-document path rejects such a document atomically;
// this behaviour applies only once the array is large enough to stream.)
func TestReadDocumentStreamTruncated(t *testing.T) {
	defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
	maxArrayBuffer = 64

	var recs []string
	for i := range 50 {
		recs = append(recs, synthRecord(i, false))
	}
	full := `{"Records":[` + strings.Join(recs, ",")
	truncated := full[:len(full)-20] // cut inside the last record, no closing ] or }

	var kinds []Kind
	err := ReadDocument(strings.NewReader(truncated), func(it Item) error { kinds = append(kinds, it.Kind); return nil })
	if err == nil {
		t.Fatal("a truncated streamed document returned no error")
	}
	if len(kinds) < 10 {
		t.Fatalf("only %d records emitted before the break; the valid prefix was not kept", len(kinds))
	}
	for i, k := range kinds {
		if k != KindRecord {
			t.Errorf("item %d kind %v, want a record from the valid prefix", i, k)
		}
	}
}

// BenchmarkReadDocumentMemory measures the peak resident heap while reading one
// large {"Records":[...]} document, streamed (array buffer below the file) against
// buffered (array buffer above it, the pre-change whole-load behaviour). It reports
// a peak-MB custom metric alongside the usual bytes/op. The buffered reader must
// hold the whole decompressed file and every record live at once (io.ReadAll plus
// the element slice); the streamed reader retains only the array buffer and one
// record, the rest being reclaimable garbage — so a worker's peak is lower and,
// unlike buffered, does not grow with file size as live memory. This is a
// single-worker micro-benchmark; end-to-end peak RSS at 8 workers is measured
// with the ingest CLI (see CHANGELOG).
func BenchmarkReadDocumentMemory(b *testing.B) {
	var recs []string
	for i := range 20000 {
		recs = append(recs, synthRecord(i, i%2 == 0))
	}
	doc := []byte(`{"Records":[` + strings.Join(recs, ",") + `]}`)
	b.Logf("document is %d bytes, %d records", len(doc), len(recs))
	run := func(b *testing.B) {
		b.ReportAllocs()
		var peak uint64
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			var m runtime.MemStats
			for {
				select {
				case <-stop:
					return
				default:
				}
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak {
					peak = m.HeapInuse
				}
				time.Sleep(200 * time.Microsecond)
			}
		}()
		for b.Loop() {
			runtime.GC() // measure one document's peak, not heap accumulated across iterations
			n := 0
			if err := ReadDocument(bytes.NewReader(doc), func(Item) error { n++; return nil }); err != nil {
				b.Fatal(err)
			}
			if n != len(recs) {
				b.Fatalf("read %d records, want %d", n, len(recs))
			}
		}
		close(stop)
		wg.Wait()
		b.ReportMetric(float64(peak)/1e6, "peakMB")
	}
	b.Run("streamed", func(b *testing.B) {
		defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
		maxArrayBuffer = 1 << 20
		run(b)
	})
	b.Run("buffered", func(b *testing.B) {
		defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
		maxArrayBuffer = 1 << 30
		run(b)
	})
}

// TestReadObjectDocEdges covers the streaming reader's less-travelled branches so
// the behaviour they encode is pinned: a Records/Events value that is not an array,
// a single-record object, an empty input, a bare top-level array, trailing data
// after a streamed array, and the two size-cap stops.
func TestReadObjectDocEdges(t *testing.T) {
	rec := synthRecord(1, false)
	count := func(doc string) (int, error) {
		n := 0
		err := ReadDocument(strings.NewReader(doc), func(Item) error { n++; return nil })
		return n, err
	}

	t.Run("records-object-value", func(t *testing.T) {
		// Records whose value is an object (not an array) contributes no records;
		// skipValue drains it and the object itself is the single record.
		n, err := count(`{"Records":{"nested":[1,2],"k":{"x":"y"}},"eventID":"z"}`)
		if err != nil || n != 1 {
			t.Fatalf("n=%d err=%v, want 1 record", n, err)
		}
	})
	t.Run("events-array-of-scalars-value-skipped", func(t *testing.T) {
		// Events as an array still iterates; a non-array Events value is skipped.
		n, err := count(`{"Events":42,"eventID":"z"}`)
		if err != nil || n != 1 {
			t.Fatalf("n=%d err=%v, want 1 record", n, err)
		}
	})
	t.Run("single-record-object", func(t *testing.T) {
		n, err := count(rec)
		if err != nil || n != 1 {
			t.Fatalf("n=%d err=%v, want 1 record", n, err)
		}
	})
	t.Run("empty-input", func(t *testing.T) {
		// firstByte reports EOF; an empty document is one malformed item.
		var kind Kind
		n := 0
		err := ReadDocument(strings.NewReader("   \n\t "), func(it Item) error { kind = it.Kind; n++; return nil })
		if err != nil || n != 1 || kind != KindMalformed {
			t.Fatalf("n=%d kind=%v err=%v, want one malformed item", n, kind, err)
		}
	})
	t.Run("bare-top-level-array", func(t *testing.T) {
		n, err := count(`[` + rec + `,` + rec + `]`)
		if err != nil || n != 2 {
			t.Fatalf("n=%d err=%v, want 2 records", n, err)
		}
	})
	t.Run("malformed-bare-array", func(t *testing.T) {
		// A broken top-level array is one malformed item, not a read error.
		var kind Kind
		n := 0
		err := ReadDocument(strings.NewReader(`[`+rec+`,`), func(it Item) error { kind = it.Kind; n++; return nil })
		if err != nil || n != 1 || kind != KindMalformed {
			t.Fatalf("n=%d kind=%v err=%v, want one malformed item", n, kind, err)
		}
	})
	t.Run("trailing-data-after-streamed-array", func(t *testing.T) {
		defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
		maxArrayBuffer = 64 // force streaming so the trailing-data-after-stream path runs
		n := 0
		err := ReadDocument(strings.NewReader(`{"Records":[`+rec+`,`+rec+`]} trailing`), func(Item) error { n++; return nil })
		if err == nil {
			t.Fatal("trailing data after a streamed array returned no error")
		}
		if n != 2 {
			t.Fatalf("emitted %d records before the trailing data, want 2", n)
		}
	})
	t.Run("oversized-single-record", func(t *testing.T) {
		defer func(n int64) { MaxDocument = n }(MaxDocument)
		MaxDocument = 256 // smaller than the record, so the capture cap is reached
		_, err := count(rec)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err=%v, want ErrTooLarge for a single record over the cap", err)
		}
	})
	t.Run("cap-exceeded-mid-stream", func(t *testing.T) {
		defer func(n int64) { MaxDocument = n }(MaxDocument)
		defer func(n int) { maxArrayBuffer = n }(maxArrayBuffer)
		MaxDocument = 1500      // a few records in, the reader passes the cap
		maxArrayBuffer = 1 << 9 // stream before the cap, so capReader is what stops it
		var recs []string
		for i := range 20 {
			recs = append(recs, synthRecord(i, false))
		}
		_, err := count(`{"Records":[` + strings.Join(recs, ",") + `]}`)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("err=%v, want ErrTooLarge once the document passes the cap", err)
		}
	})
}
