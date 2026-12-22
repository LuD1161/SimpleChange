package awsstub

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// clients returns the real STS and CloudTrail clients for us-east-1, both
// pointed at the stub and signed with a synthetic caller key.
func clients(t *testing.T, s *Server) (*sts.Client, *cloudtrail.Client) {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	cfg := aws.Config{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIASTUBCALLER000009", "stub-caller-secret", ""),
		BaseEndpoint: aws.String(srv.URL),
		HTTPClient:   srv.Client(),
		Retryer:      func() aws.Retryer { return aws.NopRetryer{} },
	}
	return sts.NewFromConfig(cfg), cloudtrail.NewFromConfig(cfg)
}

func lookup(ct *cloudtrail.Client, key cttypes.LookupAttributeKey, val string, start, end time.Time, max int32, tok *string) (*cloudtrail.LookupEventsOutput, error) {
	return ct.LookupEvents(context.Background(), &cloudtrail.LookupEventsInput{
		LookupAttributes: []cttypes.LookupAttribute{{AttributeKey: key, AttributeValue: aws.String(val)}},
		StartTime:        aws.Time(start), EndTime: aws.Time(end), MaxResults: aws.Int32(max), NextToken: tok,
	})
}

func apiCode(err error) string {
	// smithy.APIError, matched by method so the test needs no extra import.
	var ae interface{ ErrorCode() string }
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func TestAssumeRole(t *testing.T) {
	s := New()
	s.ExternalID = "stub-external-id"
	st, _ := clients(t, s)
	out, err := st.AssumeRole(context.Background(), &sts.AssumeRoleInput{
		RoleArn: aws.String("arn:aws:iam::111111111111:role/Reader"), RoleSessionName: aws.String("sess"), ExternalId: aws.String("stub-external-id"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if aws.ToString(out.Credentials.AccessKeyId) != DefaultAssumedKey ||
		aws.ToString(out.AssumedRoleUser.Arn) != "arn:aws:sts::111111111111:assumed-role/Reader/sess" {
		t.Fatalf("AssumeRole = %+v %+v", out.Credentials, out.AssumedRoleUser)
	}
	// The wrong external ID is refused, as the role's trust policy would.
	_, err = st.AssumeRole(context.Background(), &sts.AssumeRoleInput{
		RoleArn: aws.String("arn:aws:iam::111111111111:role/Reader"), RoleSessionName: aws.String("sess"), ExternalId: aws.String("wrong"),
	})
	if apiCode(err) != "AccessDenied" {
		t.Fatalf("wrong external ID: %v", err)
	}
	if a := s.Assumes(); len(a) != 2 || a[0].Get("ExternalId") != "stub-external-id" {
		t.Fatalf("assumes = %v", a)
	}
	// Another STS action is not served.
	if _, err := st.GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{}); err == nil {
		t.Fatal("GetCallerIdentity answered")
	}
	// A custom key, and a role ARN the stub cannot split, still answer.
	s2 := New()
	s2.AssumedKey = "ASIASTUBOTHER0000001"
	st2, _ := clients(t, s2)
	out, err = st2.AssumeRole(context.Background(), &sts.AssumeRoleInput{RoleArn: aws.String("not-an-arn-but-long-enough"), RoleSessionName: aws.String("s")})
	if err != nil || aws.ToString(out.Credentials.AccessKeyId) != "ASIASTUBOTHER0000001" {
		t.Fatalf("custom key: %v %+v", err, out)
	}
}

func TestLookupFiltersPagesAndWindows(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s := New()
	s.Now = func() time.Time { return now }
	for i := range 5 {
		s.Add(Synthetic("w"+string(rune('0'+i)), "us-east-1", "PutObject", now.Add(-time.Duration(i)*time.Minute)))
	}
	s.Add(Synthetic("sts0", "us-east-1", "AssumeRole", now),
		Synthetic("west", "us-west-2", "PutObject", now),
		Synthetic("old", "us-east-1", "PutObject", now.AddDate(0, 0, -100)))
	rec, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cloudtrail", "iam_user_key_create_user.json"))
	if err != nil {
		t.Fatal(err)
	}
	fx, err := FromRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if fx.ReadOnly || fx.Name != "CreateUser" || fx.Source != "iam.amazonaws.com" || fx.Region != "us-east-1" || fx.Username == "" {
		t.Fatalf("FromRecord = %+v", fx)
	}
	fx.Time = now.Add(-30 * time.Second) // inside the window below
	s.Add(fx)
	_, ct := clients(t, s)
	start, end := now.AddDate(0, 0, -90), now

	// ReadOnly=false: the region's writes in the window, newest first, paged.
	var ids []string
	var tok *string
	pages := 0
	for {
		out, err := lookup(ct, cttypes.LookupAttributeKeyReadOnly, "false", start, end, 4, tok)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, e := range out.Events {
			ids = append(ids, aws.ToString(e.EventId))
			if aws.ToString(e.CloudTrailEvent) == "" || e.EventTime == nil {
				t.Fatalf("event %+v lacks its record or time", e)
			}
		}
		if tok = out.NextToken; tok == nil {
			break
		}
	}
	if got := strings.Join(ids, ","); got != "w0,"+fx.ID+",w1,w2,w3,w4" || pages != 2 {
		t.Fatalf("ReadOnly=false ids = %s in %d pages", got, pages)
	}
	for _, c := range []struct {
		key  cttypes.LookupAttributeKey
		val  string
		want int
	}{
		{cttypes.LookupAttributeKeyReadOnly, "true", 1},
		{cttypes.LookupAttributeKeyEventName, "AssumeRole", 1},
		{cttypes.LookupAttributeKeyEventSource, "iam.amazonaws.com", 1},
		{cttypes.LookupAttributeKeyEventId, "w3", 1},
		{cttypes.LookupAttributeKeyUsername, "dev@example.com", 6},
	} {
		out, err := lookup(ct, c.key, c.val, start, end, 0, nil)
		if err != nil || len(out.Events) != c.want {
			t.Errorf("%s=%s: %v, %d events, want %d", c.key, c.val, err, len(out.Events), c.want)
		}
	}
	// Unsupported attribute, bad token.
	if _, err := lookup(ct, cttypes.LookupAttributeKeyResourceType, "AWS::S3::Bucket", start, end, 0, nil); apiCode(err) != "InvalidLookupAttributesException" {
		t.Errorf("unsupported attribute: %v", err)
	}
	if _, err := lookup(ct, cttypes.LookupAttributeKeyReadOnly, "false", start, end, 0, aws.String("nope")); apiCode(err) != "InvalidNextTokenException" {
		t.Errorf("bad token: %v", err)
	}
	// No attribute at all is refused.
	if _, err := ct.LookupEvents(context.Background(), &cloudtrail.LookupEventsInput{}); apiCode(err) != "InvalidLookupAttributesException" {
		t.Errorf("no attribute: %v", err)
	}
	calls := s.Calls()
	if len(calls) == 0 || calls[0].AccessKey != "AKIASTUBCALLER000009" || calls[0].Region != "us-east-1" || !calls[0].At.Equal(now) || calls[0].Outcome != "ok" {
		t.Fatalf("first call = %+v", calls[0])
	}
}

func TestLookupInjectedFailures(t *testing.T) {
	s := New()
	now := time.Now()
	s.Add(Synthetic("a", "us-east-1", "PutObject", now.Add(-time.Minute)))
	s.Throttle(Key("us-east-1", "false", ""), 1)
	s.Unavailable(Key("us-east-1", "false", ""), 1)
	var seen []int
	s.BeforeLookup(func(n int) { seen = append(seen, n) })
	_, ct := clients(t, s)
	start := now.Add(-time.Hour)
	var te *cttypes.ThrottlingException
	if _, err := lookup(ct, cttypes.LookupAttributeKeyReadOnly, "false", start, now, 0, nil); !errors.As(err, &te) {
		t.Fatalf("first: %v, want a ThrottlingException", err)
	}
	var re interface{ HTTPStatusCode() int }
	if _, err := lookup(ct, cttypes.LookupAttributeKeyReadOnly, "false", start, now, 0, nil); !errors.As(err, &re) || re.HTTPStatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("second: %v, want a 503", err)
	}
	s.BeforeLookup(nil)
	out, err := lookup(ct, cttypes.LookupAttributeKeyReadOnly, "false", start, now, 0, nil)
	if err != nil || len(out.Events) != 1 {
		t.Fatalf("third: %v %+v", err, out)
	}
	var outcomes []string
	for _, c := range s.Calls() {
		outcomes = append(outcomes, c.Outcome)
	}
	if strings.Join(outcomes, ",") != "throttle,unavailable,ok" || len(seen) != 2 || seen[1] != 2 {
		t.Fatalf("outcomes %v, hook saw %v", outcomes, seen)
	}
}

func TestStubRejectsMalformed(t *testing.T) {
	srv := httptest.NewServer(New())
	t.Cleanup(srv.Close)
	for _, c := range []struct{ target, body string }{
		{"", "Action=GetCallerIdentity"},
		{"", "%zz"},
		{"CloudTrail_20131101.LookupEvents", "{"},
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(c.body))
		if c.target != "" {
			req.Header.Set("X-Amz-Target", c.target)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: status %d", c.body, resp.StatusCode)
		}
	}
	if k, r := SigV4("no credential here"); k != "" || r != "" {
		t.Error("SigV4 parsed a header without a credential")
	}
	if k, r := SigV4("AWS4-HMAC-SHA256 Credential=AKIA/20260601"); k != "" || r != "" {
		t.Error("SigV4 parsed a short credential")
	}
	for _, raw := range []string{"{", `{"eventID":"x"}`} {
		if _, err := FromRecord([]byte(raw)); err == nil {
			t.Errorf("FromRecord(%s) accepted", raw)
		}
	}
}

// A request body that cannot be read is refused.
type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestStubUnreadableBody(t *testing.T) {
	w := httptest.NewRecorder()
	New().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", failingBody{}))
	if w.Code != http.StatusBadRequest {
		t.Errorf("status %d", w.Code)
	}
}
