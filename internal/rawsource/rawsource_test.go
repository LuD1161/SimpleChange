package rawsource

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

func record(id, account string) string {
	return `{"eventVersion":"1.11","eventID":"` + id + `","eventTime":"2026-10-25T00:00:00Z","awsRegion":"us-east-1","eventSource":"rds.amazonaws.com","eventName":"ModifyDBInstance",` +
		`"recipientAccountId":"` + account + `","userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"},"requestParameters":{"dBInstanceIdentifier":"db-` + id + `","masterUserPassword":"plain-secret"}}`
}

func write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func summary(ref string) store.RawRecord {
	r := store.RawRecord{RawRef: ref, Record: []byte(`{"sourceIPAddress":"192.0.2.1"}`), Summary: true}
	r.Key.EventID, r.Key.Tenant = "e2", "111111111111"
	return r
}

func TestFullFromFiles(t *testing.T) {
	lines := record("e1", "111111111111") + "\n" + record("e2", "111111111111") + "\n"
	doc := `{"Records":[` + record("e1", "111111111111") + `,` + record("e2", "111111111111") + `]}`
	tel := &telemetry.RawReads{}
	rd := &Reader{Rules: rules.MustDefault(), Tel: tel}
	for name, ref := range map[string]string{
		"lines":          write(t, "in.jsonl", []byte(lines)) + "#L2",
		"document":       write(t, "in.json", []byte(doc)) + "#2",
		"gzip document":  write(t, "in.json.gz", gz(doc)) + "#2",
		"position moved": write(t, "in.jsonl", []byte(lines)) + "#L77",
	} {
		got, err := rd.Full(t.Context(), summary(ref))
		if err != nil || got.Summary || !strings.Contains(string(got.Record), `"db-e2"`) || got.RawRef != ref {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if strings.Contains(string(got.Record), "plain-secret") {
			t.Errorf("%s: secret shown: %s", name, got.Record)
		}
	}
	if s := tel.Snapshot(); s["ok"] != 4 || len(s) != 1 {
		t.Errorf("telemetry %v", s)
	}
}

func TestFullFailures(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := write(t, "in.jsonl", []byte(record("e2", "111111111111")))
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		ref  string
		want error
		out  string
	}{
		"piped":            {"stdin#L3", ErrNoPointer, "no_pointer"},
		"no ref":           {"", ErrNoPointer, "no_pointer"},
		"lookup events":    {"lookupevents:us-east-1#3", ErrNoPointer, "no_pointer"},
		"shell pipe":       {"/dev/fd/63#L1", ErrNoPointer, "no_pointer"},
		"named pipe":       {fifo + "#L1", ErrNoPointer, "no_pointer"},
		"gone":             {filepath.Join(dir, "gone.json") + "#1", ErrGone, "gone"},
		"relative":         {"logs/in.json#1", ErrGone, "gone"},
		"other events":     {write(t, "in.jsonl", []byte(record("e1", "111111111111"))) + "#L1", ErrNotInFile, "not_in_file"},
		"another account":  {write(t, "in.jsonl", []byte(record("e2", "222222222222"))) + "#L1", ErrNotInFile, "not_in_file"},
		"cut-off document": {write(t, "in.json", []byte(`{"Records":[`)) + "#1", ErrNotInFile, "not_in_file"},
		"broken gzip":      {write(t, "in.json.gz", []byte("nope")) + "#1", ErrUnavailable, "unavailable"},
	}
	if os.Geteuid() != 0 {
		cases["no permission"] = struct {
			ref  string
			want error
			out  string
		}{unreadable + "#L1", ErrDenied, "denied"}
	}
	for name, c := range cases {
		rd := &Reader{Rules: rules.MustDefault()}
		got, err := rd.Full(t.Context(), summary(c.ref))
		if !errors.Is(err, c.want) || Outcome(err) != c.out || Reason(err) != c.want.Error() || !got.Summary || string(got.Record) != `{"sourceIPAddress":"192.0.2.1"}` {
			t.Errorf("%s: %v, outcome %s, %+v", name, err, Outcome(err), got)
		}
	}
}

func TestFullStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rd := &Reader{Rules: rules.MustDefault()}
	if _, err := rd.Full(ctx, summary(write(t, "in.jsonl", []byte(record("e1", "111111111111")+"\n"))+"#L1")); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

// bucket answers GetObject as a bucket in region eu-west-1 would.
type bucket struct {
	body   []byte
	status int
	calls  int
}

func (b *bucket) GetObject(_ context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	b.calls++
	var o s3.Options
	for _, f := range opts {
		f(&o)
	}
	status, head := b.status, http.Header{}
	if status == 0 && o.Region != "eu-west-1" {
		status = http.StatusMovedPermanently
		head.Set("X-Amz-Bucket-Region", "eu-west-1")
	}
	if status != 0 {
		return nil, &smithy.OperationError{Err: &smithyhttp.ResponseError{Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status, Header: head}}, Err: errors.New("s3 says no")}}
	}
	if *in.Bucket != "example-bucket" || *in.Key != "AWSLogs/f.json.gz" {
		return nil, errors.New("wrong object " + *in.Key)
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b.body))}, nil
}

func TestFullFromS3(t *testing.T) {
	ref := "s3://example-bucket/AWSLogs/f.json.gz#1"
	body := gz(`{"Records":[` + record("e2", "111111111111") + `]}`)
	for name, c := range map[string]struct {
		b    *bucket
		want error
	}{
		"another region": {&bucket{body: body}, nil},
		"gone":           {&bucket{status: http.StatusNotFound}, ErrGone},
		"denied":         {&bucket{status: http.StatusForbidden}, ErrDenied},
		"down":           {&bucket{status: http.StatusServiceUnavailable}, ErrUnavailable},
	} {
		built := 0
		rd := &Reader{Rules: rules.MustDefault(), S3: func(context.Context) (S3Getter, error) { built++; return c.b, nil }}
		for range 2 {
			got, err := rd.Full(t.Context(), summary(ref))
			if !errors.Is(err, c.want) || (c.want == nil) != !got.Summary {
				t.Errorf("%s: %+v %v", name, got, err)
			}
		}
		if built != 1 {
			t.Errorf("%s: %d clients built", name, built)
		}
	}
	rd := &Reader{Rules: rules.MustDefault(), S3: func(context.Context) (S3Getter, error) { return nil, errors.New("no credentials") }}
	if _, err := rd.Full(t.Context(), summary(ref)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no client: %v", err)
	}
}
