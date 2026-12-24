package ingest

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// write is a synthetic successful management write in account 111111111111.
func write(id, source, name, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return fmt.Sprintf(`{"eventVersion":"1.10","eventID":%q,"eventTime":"2026-10-25T00:00:%02dZ","awsRegion":"us-east-1","recipientAccountId":"111111111111",`+
		`"eventSource":%q,"eventName":%q,"readOnly":false,"eventType":"AwsApiCall","eventCategory":"Management",`+
		`"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}%s}`, id, len(id), source, name, extra)
}

// docs/adr/0012: every write that makes no row is stored once, with its
// reason, so the Unexplained page can show it; ignored noise, data events
// and reads are not.
func TestDroppedWritesStored(t *testing.T) {
	lines := []string{
		write("d-failed-1", "ec2.amazonaws.com", "AttachVerifiedAccessTrustProvider", `"errorCode":"AccessDenied"`),
		write("d-failed-22", "ec2.amazonaws.com", "AttachVerifiedAccessTrustProvider", `"errorCode":"AccessDenied"`),
		strings.Replace(write("d-noflag", "example.amazonaws.com", "SetThing", ""), `"readOnly":false,`, "", 1),
		strings.Replace(write("d-svc", "example.amazonaws.com", "RotateThing", ""), `"AwsApiCall"`, `"AwsServiceEvent"`, 1),
		write("kept-norule", "example.amazonaws.com", "SetThing", ""),
		write("ignored", "ssm.amazonaws.com", "UpdateInstanceInformation", ""),
		strings.Replace(write("data", "s3.amazonaws.com", "PutObject", `"errorCode":"AccessDenied"`), `"Management"`, `"Data"`, 1),
		strings.Replace(write("read", "ec2.amazonaws.com", "DescribeInstances", ""), `"readOnly":false`, `"readOnly":true`, 1),
	}
	in := strings.Join(lines, "\n") + "\n"
	tel := telemetry.NewIngest(now)
	r, m := newRun(t, tel, Options{})
	for range 2 { // read twice: stored once
		if err := r.Stream(ctx, bytes.NewReader([]byte(in)), "stdin", false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := m.DroppedWrites(ctx, "o", -1)
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 4 || s.Reasons[normalize.DropFailed] != 2 || s.Reasons[normalize.DropReadOnlyUnknown] != 1 ||
		s.Reasons[normalize.DropServiceEvent] != 1 || s.CallNames != 3 ||
		s.Calls[0].EventName != "AttachVerifiedAccessTrustProvider" || s.Calls[0].Count != 2 {
		t.Errorf("dropped writes %+v", s)
	}
	if got := tel.EventsDropped.Load(); got != 8 { // 4 per read
		t.Errorf("events_dropped %d, want 8", got)
	}
	if subs, _ := m.Subjects(ctx, "o"); len(subs) != 1 || !strings.Contains(subs[0], "no-rule/example.amazonaws.com/SetThing") {
		t.Errorf("subjects %v", subs)
	}
}
