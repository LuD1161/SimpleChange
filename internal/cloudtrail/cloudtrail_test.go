package cloudtrail

import (
	"errors"
	"os"
	"strings"
	"testing"
)

const raw = `{"eventVersion":"1.10","eventID":"e-1","eventTime":"2026-10-25T00:43:33Z","eventSource":"s3.amazonaws.com","eventName":"CreateBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":false,"userIdentity":{"type":"AssumedRole","arn":"arn:aws-us-gov:sts::111111111111:assumed-role/r/s"},"requestParameters":{"bucketName":"b"}}`

func TestParseShapes(t *testing.T) {
	lookup := `{"EventId":"e-1","EventName":"CreateBucket","CloudTrailEvent":` + quote(raw) + `}`
	bridge := `{"version":"0","detail-type":"AWS API Call via CloudTrail","source":"aws.s3","detail":` + raw + `}`
	for name, in := range map[string]string{"raw": raw, "lookup": lookup, "eventbridge": bridge} {
		r, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.EventID != "e-1" || r.EventName != "CreateBucket" || r.RequestParameters["bucketName"] != "b" {
			t.Errorf("%s: got %+v", name, r)
		}
		if r.Partition() != "aws-us-gov" || r.IsReadOnly() || r.EventClass() != "management" {
			t.Errorf("%s: partition %q readOnly %v class %q", name, r.Partition(), r.IsReadOnly(), r.EventClass())
		}
	}
}

func quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse([]byte(`{"eventType":"user.lifecycle.create","uuid":"x"}`)); !errors.Is(err, ErrNotRecord) {
		t.Errorf("Okta record: %v, want ErrNotRecord", err)
	}
	for _, in := range []string{`{`, `{"eventVersion":"1.10","eventSource":"s3.amazonaws.com"}`, `{"CloudTrailEvent":"{nope"}`, `{"eventSource":"s3.amazonaws.com","eventTime":5}`} {
		if _, err := Parse([]byte(in)); err == nil || errors.Is(err, ErrNotRecord) {
			t.Errorf("Parse(%s) = %v, want a malformed error", in, err)
		}
	}
}

func TestPartitionAndClass(t *testing.T) {
	r := &Record{}
	if r.Partition() != "aws" {
		t.Errorf("default partition %q", r.Partition())
	}
	r.UserIdentity.SessionContext = &SessionContext{SessionIssuer: &SessionIssuer{ARN: "arn:aws-cn:iam::111111111111:role/x"}}
	if r.Partition() != "aws-cn" || r.IssuerARN() == "" {
		t.Errorf("issuer partition %q", r.Partition())
	}
	f := false
	r.ManagementEvent = &f
	if r.EventClass() != "data" {
		t.Errorf("managementEvent false: %q", r.EventClass())
	}
	r = &Record{EventCategory: "Data"}
	if r.EventClass() != "data" {
		t.Errorf("eventCategory Data: %q", r.EventClass())
	}
}

func collect(t *testing.T, read func(func(Item) error) error) map[Kind]int {
	t.Helper()
	got := map[Kind]int{}
	if err := read(func(it Item) error { got[it.Kind]++; return nil }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestReadJSONL(t *testing.T) {
	in := raw + "\n\n{bad\n" + `{"uuid":"okta"}` + "\n" + raw + "\n"
	got := collect(t, func(fn func(Item) error) error { return ReadJSONL(strings.NewReader(in), fn) })
	if got[KindRecord] != 2 || got[KindMalformed] != 1 || got[KindNotRecord] != 1 {
		t.Errorf("kinds %v", got)
	}
	stop := errors.New("stop")
	if err := ReadJSONL(strings.NewReader(raw), func(Item) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("callback error not returned: %v", err)
	}
	if err := ReadJSONL(errReader{}, func(Item) error { return nil }); err == nil {
		t.Error("read error not returned")
	}
}

func TestReadDocument(t *testing.T) {
	for name, tc := range map[string]struct {
		in   string
		want map[Kind]int
	}{
		"single":  {raw, map[Kind]int{KindRecord: 1}},
		"array":   {"[" + raw + "," + raw + "]", map[Kind]int{KindRecord: 2}},
		"records": {`{"Records":[` + raw + `]}`, map[Kind]int{KindRecord: 1}},
		"events":  {`{"Events":[{"CloudTrailEvent":` + quote(raw) + `}]}`, map[Kind]int{KindRecord: 1}},
		"bad":     {`{nope`, map[Kind]int{KindMalformed: 1}},
		"badarr":  {`[1,`, map[Kind]int{KindMalformed: 1}},
	} {
		got := collect(t, func(fn func(Item) error) error { return ReadDocument(strings.NewReader(tc.in), fn) })
		for k, v := range tc.want {
			if got[k] != v {
				t.Errorf("%s: kinds %v, want %v", name, got, tc.want)
			}
		}
	}
	stop := errors.New("stop")
	if err := ReadDocument(strings.NewReader(raw), func(Item) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("callback error not returned: %v", err)
	}
	if err := ReadDocument(errReader{}, func(Item) error { return nil }); err == nil {
		t.Error("read error not returned")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// A real LookupEvents item carries top-level fields whose names match record
// fields case-insensitively but whose types differ ("ReadOnly":"false",
// EventTime in epoch seconds). Parsing must read only CloudTrailEvent.
func TestLookupEventsFullItem(t *testing.T) {
	f, err := os.Open("testdata/lookup_events_response.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var got []Item
	if err := ReadDocument(f, func(it Item) error { got = append(got, it); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != KindRecord {
		t.Fatalf("items %+v", got)
	}
	r := got[0].Record
	if r.EventName != "PutBucketPolicy" || r.RequestParameters["bucketName"] != "example-lookup-bucket" || r.IsReadOnly() || r.EventTime.Unix() != 1792889073 {
		t.Errorf("record %+v", r)
	}
}

// A line over the cap is skipped and counted as malformed; the lines after
// it are still read.
func TestOverlongLineIsSkipped(t *testing.T) {
	in := raw + "\n" + strings.Repeat("x", maxLine+10) + "\n" + raw + "\n"
	got := collect(t, func(fn func(Item) error) error { return ReadJSONL(strings.NewReader(in), fn) })
	if got[KindRecord] != 2 || got[KindMalformed] != 1 {
		t.Errorf("kinds %v, want 2 records and 1 malformed", got)
	}
	// Same at end of input, without a trailing newline.
	got = collect(t, func(fn func(Item) error) error {
		return ReadJSONL(strings.NewReader(raw+"\n"+strings.Repeat("y", maxLine+1)), fn)
	})
	if got[KindRecord] != 1 || got[KindMalformed] != 1 {
		t.Errorf("trailing long line: kinds %v", got)
	}
}

// A JSON document over MaxDocument is refused without reading it whole, so a
// gzip bomb cannot exhaust memory.
func TestDocumentCap(t *testing.T) {
	saved := MaxDocument
	defer func() { MaxDocument = saved }()
	MaxDocument = 64
	err := ReadDocument(strings.NewReader("["+strings.Repeat(raw+",", 10)+raw+"]"), func(Item) error { return nil })
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("err %v, want ErrTooLarge", err)
	}
}

// The raw fast path and the probe agree on every shape, including a raw
// record that mentions a wrapper key inside a value.
func TestParsePathsAgree(t *testing.T) {
	nested := strings.Replace(raw, `"requestParameters":{`, `"requestParameters":{"note":"\"CloudTrailEvent\"",`, 1)
	for _, in := range []string{raw, nested, `{"eventSource":""}`, `{"other":1}`, `{"eventSource":"s3.amazonaws.com","eventTime":5}`} {
		a, errA := Parse([]byte(in))
		b, errB := parseProbed([]byte(in))
		if (errA == nil) != (errB == nil) || (a != nil && b != nil && a.EventID != b.EventID) {
			t.Errorf("%s: fast %v %v, probed %v %v", in, a, errA, b, errB)
		}
	}
}
