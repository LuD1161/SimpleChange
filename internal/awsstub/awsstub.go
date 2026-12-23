// Package awsstub is a local stand-in for the AWS APIs `backfill` calls:
// STS AssumeRole (the query protocol), CloudTrail LookupEvents and
// DescribeTrails (the JSON 1.1 protocol), and S3 ListObjectsV2 and GetObject
// (REST, path-style) for reading a trail's log files (trail.go). Tests point the real AWS SDK clients at it through the endpoint
// override (aws.Config.BaseEndpoint, or AWS_ENDPOINT_URL for the binary), so
// the wire path is exercised without any real AWS endpoint.
//
// It serves the events it is given the way LookupEvents does: only the
// signing region's events, only those matching the single lookup attribute,
// only inside [StartTime, EndTime], newest first, paged by MaxResults with a
// NextToken. It records every request, so a test can check which role was
// assumed, with which external ID, and that each LookupEvents call was signed
// with the assumed role's key. Throttling and 503 responses can be injected
// per page.
//
// It is test tooling: nothing in the product imports it.
package awsstub

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultAssumedKey is the access key id AssumeRole hands out unless
// Server.AssumedKey says otherwise.
const DefaultAssumedKey = "ASIASTUBASSUMED00001"

// ThrottleMessage is the message of an injected ThrottlingException.
const ThrottleMessage = "Rate exceeded"

// Event is one CloudTrail event the stub can serve. The fields LookupEvents
// filters and reports on are kept beside the raw record, which is returned
// verbatim as CloudTrailEvent.
type Event struct {
	ID       string
	Time     time.Time
	Region   string
	Name     string // eventName
	Source   string // eventSource
	ReadOnly bool
	Username string
	Raw      string
}

// FromRecord builds an Event from one raw CloudTrail record, reading the
// fields LookupEvents filters on from the record itself.
func FromRecord(raw []byte) (Event, error) {
	var r struct {
		EventID      string    `json:"eventID"`
		EventTime    time.Time `json:"eventTime"`
		EventName    string    `json:"eventName"`
		EventSource  string    `json:"eventSource"`
		AWSRegion    string    `json:"awsRegion"`
		ReadOnly     *bool     `json:"readOnly"`
		UserIdentity struct {
			UserName string `json:"userName"`
		} `json:"userIdentity"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Event{}, fmt.Errorf("awsstub: record: %w", err)
	}
	if r.EventID == "" || r.EventTime.IsZero() || r.AWSRegion == "" {
		return Event{}, fmt.Errorf("awsstub: record lacks eventID, eventTime or awsRegion")
	}
	return Event{
		ID: r.EventID, Time: r.EventTime.UTC(), Region: r.AWSRegion, Name: r.EventName, Source: r.EventSource,
		ReadOnly: r.ReadOnly != nil && *r.ReadOnly, Username: r.UserIdentity.UserName, Raw: string(raw),
	}, nil
}

// Synthetic returns a minimal synthetic event: an S3 PutObject management
// write when name is "PutObject", otherwise a read-only STS call of that name.
func Synthetic(id, region, name string, t time.Time) Event {
	src, ro := "s3.amazonaws.com", false
	if name != "PutObject" {
		src, ro = "sts.amazonaws.com", true
	}
	raw := fmt.Sprintf(`{"eventVersion":"1.09","eventID":%q,"eventTime":%q,"eventSource":%q,"eventName":%q,"awsRegion":%q,"recipientAccountId":"111111111111","readOnly":%t,"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/Deployer/dev@example.com","accountId":"111111111111"}}`,
		id, t.UTC().Format(time.RFC3339), src, name, region, ro)
	return Event{ID: id, Time: t.UTC(), Region: region, Name: name, Source: src, ReadOnly: ro, Username: "dev@example.com", Raw: raw}
}

// Call is one LookupEvents request as the stub saw it.
type Call struct {
	Region, AttrKey, AttrVal, Token string
	Start, End                      time.Time
	At                              time.Time // Server.Now when the request arrived
	AccessKey                       string    // from the SigV4 Authorization header
	Outcome                         string    // "ok", "throttle" or "unavailable"
}

// Server serves STS AssumeRole and CloudTrail LookupEvents. Set its exported
// fields before the first request; use the methods while requests are served.
type Server struct {
	// AssumedKey is the access key id AssumeRole returns; DefaultAssumedKey
	// when empty.
	AssumedKey string
	// ExternalID, when set, is the only external ID AssumeRole accepts;
	// any other is refused with AccessDenied, as the role's trust policy would.
	ExternalID string
	// Now stamps each Call; time.Now when nil.
	Now func() time.Time

	mu     sync.Mutex
	events []Event
	// throttle and unavailable map Key(region, attrVal, token) to how many
	// ThrottlingException (400) or 503 responses to return before serving.
	throttle     map[string]int
	unavailable  map[string]int
	beforeLookup func(n int)
	calls        []Call
	assumes      []url.Values
	trails       []Trail
	buckets      map[string]*bucket
	s3calls      []S3Call
}

// New returns an empty stub.
func New() *Server {
	return &Server{throttle: map[string]int{}, unavailable: map[string]int{}}
}

// Key names one page of one stream: the signing region, the lookup
// attribute's value, and the NextToken ("" for the first page).
func Key(region, attrVal, token string) string { return region + "|" + attrVal + "|" + token }

// Add registers events.
func (s *Server) Add(evs ...Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, evs...)
}

// Throttle makes the next n requests for the page at key fail with a
// ThrottlingException.
func (s *Server) Throttle(key string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.throttle[key] = n
}

// Unavailable makes the next n requests for the page at key fail with a 503,
// after any injected throttles for it are used up.
func (s *Server) Unavailable(key string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unavailable[key] = n
}

// BeforeLookup sets a hook run before each LookupEvents is answered, with the
// number of LookupEvents requests seen so far (this one included). nil clears it.
func (s *Server) BeforeLookup(f func(n int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeLookup = f
}

// Calls returns every LookupEvents request so far, in arrival order.
func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

// Assumes returns the form of every AssumeRole request so far.
func (s *Server) Assumes() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.assumes...)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if isS3(r) {
		s.s3(w, r)
		return
	}
	// awsJson1_1: the operation travels in X-Amz-Target as <service>.<operation>.
	if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".DescribeTrails") {
		s.describeTrails(w)
		return
	}
	if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".LookupEvents") {
		s.lookup(w, r, body)
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("Action") != "AssumeRole" {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	s.assume(w, form)
}

func (s *Server) assume(w http.ResponseWriter, form url.Values) {
	s.mu.Lock()
	s.assumes = append(s.assumes, form)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/xml")
	if s.ExternalID != "" && form.Get("ExternalId") != s.ExternalID {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized to perform sts:AssumeRole</Message></Error><RequestId>00000000-0000-4000-8000-000000000002</RequestId></ErrorResponse>`)
		return
	}
	key := s.AssumedKey
	if key == "" {
		key = DefaultAssumedKey
	}
	// arn:aws:iam::<account>:role/<name> -> arn:aws:sts::<account>:assumed-role/<name>/<session>
	account, role := "111111111111", "role"
	if p := strings.SplitN(form.Get("RoleArn"), ":", 6); len(p) == 6 {
		account, role = p[4], strings.TrimPrefix(p[5], "role/")
	}
	session := form.Get("RoleSessionName")
	// The SDK's credentials cache checks expiry on the real clock.
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>%s</AccessKeyId>
      <SecretAccessKey>stub-assumed-secret</SecretAccessKey>
      <SessionToken>stub-session-token</SessionToken>
      <Expiration>%s</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <AssumedRoleId>AROASTUBROLE00000001:%s</AssumedRoleId>
      <Arn>arn:aws:sts::%s:assumed-role/%s/%s</Arn>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>00000000-0000-4000-8000-000000000001</RequestId></ResponseMetadata>
</AssumeRoleResponse>`, key, exp, session, account, role, session)
}

// SigV4 returns the access key and region from a SigV4 Authorization header:
// "... Credential=<key>/<date>/<region>/<service>/aws4_request, ...".
func SigV4(h string) (key, region string) {
	i := strings.Index(h, "Credential=")
	if i < 0 {
		return "", ""
	}
	cred := h[i+len("Credential="):]
	if j := strings.IndexByte(cred, ','); j >= 0 {
		cred = cred[:j]
	}
	parts := strings.Split(cred, "/")
	if len(parts) < 3 {
		return "", ""
	}
	return parts[0], parts[2]
}

func epoch(f float64) time.Time {
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC()
}

// matches reports whether e matches the lookup attribute. ok is false for an
// attribute key the stub does not support.
func matches(e *Event, key, val string) (match, ok bool) {
	switch key {
	case "ReadOnly":
		return (val == "true") == e.ReadOnly, true
	case "EventName":
		return e.Name == val, true
	case "EventSource":
		return e.Source == val, true
	case "EventId":
		return e.ID == val, true
	case "Username":
		return e.Username == val, true
	}
	return false, false
}

// badRequest writes a CloudTrail client error (HTTP 400) of type typ.
func badRequest(w http.ResponseWriter, typ, msg string) {
	w.Header().Set("X-Amzn-ErrorType", typ)
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `{"__type":%q,"message":%q}`, typ, msg)
}

func (s *Server) lookup(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		StartTime        float64
		EndTime          float64
		LookupAttributes []struct{ AttributeKey, AttributeValue string }
		MaxResults       int
		NextToken        string
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if err := json.Unmarshal(body, &in); err != nil || len(in.LookupAttributes) != 1 {
		badRequest(w, "InvalidLookupAttributesException", "exactly one lookup attribute is supported")
		return
	}
	key, region := SigV4(r.Header.Get("Authorization"))
	call := Call{
		Region: region, AttrKey: in.LookupAttributes[0].AttributeKey, AttrVal: in.LookupAttributes[0].AttributeValue,
		Token: in.NextToken, Start: epoch(in.StartTime), End: epoch(in.EndTime), At: s.now(), AccessKey: key,
	}

	s.mu.Lock()
	n := len(s.calls) + 1
	hook := s.beforeLookup
	s.mu.Unlock()
	if hook != nil {
		hook(n)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	fk := Key(region, call.AttrVal, call.Token)
	if s.throttle[fk] > 0 {
		s.throttle[fk]--
		call.Outcome = "throttle"
		s.calls = append(s.calls, call)
		badRequest(w, "ThrottlingException", ThrottleMessage)
		return
	}
	if s.unavailable[fk] > 0 {
		s.unavailable[fk]--
		call.Outcome = "unavailable"
		s.calls = append(s.calls, call)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, `{"__type":"ServiceUnavailableException","message":"try again"}`)
		return
	}

	var window []Event
	for i := range s.events {
		e := &s.events[i]
		m, ok := matches(e, call.AttrKey, call.AttrVal)
		if !ok {
			badRequest(w, "InvalidLookupAttributesException", "unsupported attribute key "+call.AttrKey)
			return
		}
		if m && e.Region == region && !e.Time.Before(call.Start) && !e.Time.After(call.End) {
			window = append(window, *e)
		}
	}
	sort.SliceStable(window, func(i, j int) bool { return window[i].Time.After(window[j].Time) })
	off := 0
	if call.Token != "" {
		if _, err := fmt.Sscanf(call.Token, "tok:%d", &off); err != nil || off < 0 || off > len(window) {
			badRequest(w, "InvalidNextTokenException", "bad token")
			return
		}
	}
	call.Outcome = "ok"
	s.calls = append(s.calls, call)

	size := in.MaxResults
	if size <= 0 {
		size = 50
	}
	end := min(off+size, len(window))
	type outEvent struct {
		EventId, EventName, EventSource, ReadOnly, Username, CloudTrailEvent string
		EventTime                                                            float64
	}
	out := struct {
		Events    []outEvent
		NextToken *string `json:",omitempty"`
	}{Events: []outEvent{}}
	for _, e := range window[off:end] {
		out.Events = append(out.Events, outEvent{
			EventId: e.ID, EventName: e.Name, EventSource: e.Source, ReadOnly: fmt.Sprint(e.ReadOnly), Username: e.Username,
			CloudTrailEvent: e.Raw, EventTime: float64(e.Time.Unix()),
		})
	}
	if end < len(window) {
		tok := fmt.Sprintf("tok:%d", end)
		out.NextToken = &tok
	}
	_ = json.NewEncoder(w).Encode(out)
}
