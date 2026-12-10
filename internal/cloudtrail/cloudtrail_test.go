package cloudtrail

import (
	"errors"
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
	for _, in := range []string{`{`, `{"eventVersion":"1.10","eventSource":"s3.amazonaws.com"}`, `{"CloudTrailEvent":"{nope"}`, `{"eventTime":5}`} {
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
	long := strings.Repeat("x", maxLine+1)
	if err := ReadJSONL(strings.NewReader(long), func(Item) error { return nil }); err == nil {
		t.Error("an over-long line was accepted")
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
