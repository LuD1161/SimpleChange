package rules

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

func summarize(t *testing.T, body string) (RawCopy, Request) {
	t.Helper()
	c, err := MustDefault().RawSummary([]byte(body), "rds.amazonaws.com", "ModifyDBInstance", secret.NewHinter([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(c.Record) || len(c.Record) > SummaryMaxBytes {
		t.Fatalf("%d bytes: %s", len(c.Record), c.Record)
	}
	q, _ := RequestOf(c.Record)
	return c, q
}

func TestRawSummary(t *testing.T) {
	c, q := summarize(t, `{"eventID":"e1","sourceIPAddress":"192.0.2.1","userAgent":"aws-cli/2","requestParameters":{"dBInstanceIdentifier":"db","masterUserPassword":"plain-secret"},"responseElements":{"x":1}}`)
	if c.Truncated || q.SourceIP != "192.0.2.1" || q.UserAgent != "aws-cli/2" || !strings.Contains(string(q.Parameters), `"dBInstanceIdentifier":"db"`) {
		t.Errorf("%s", c.Record)
	}
	if s := string(c.Record); strings.Contains(s, "plain-secret") || strings.Contains(s, "responseElements") || strings.Contains(s, "eventID") {
		t.Errorf("summary holds too much: %s", s)
	}
}

// A long field is left out and named; the short ones around it stay.
func TestRawSummaryLongRequest(t *testing.T) {
	c, q := summarize(t, `{"sourceIPAddress":"192.0.2.1","userAgent":"`+strings.Repeat("ü", 400)+`","requestParameters":{"first":"a","policyDocument":"`+strings.Repeat("p", 5000)+`","last":"z"}}`)
	if !c.Truncated || string(q.Parameters) != `{"first":"a","last":"z"}` || len(q.LeftOut) != 1 || q.LeftOut[0] != "policyDocument" {
		t.Errorf("%s", c.Record)
	}
	if q.SourceIP == "" || len(q.UserAgent) > summaryAgentMax+8 {
		t.Errorf("ip %q, user agent of %d bytes", q.SourceIP, len(q.UserAgent))
	}
	var many []string
	for i := range 500 {
		many = append(many, fmt.Sprintf(`"parameterWithALongName%d":"value %d"`, i, i))
	}
	c, q = summarize(t, `{"sourceIPAddress":"192.0.2.1","requestParameters":{`+strings.Join(many, ",")+`}}`)
	if !c.Truncated || q.Parameters == nil || len(q.LeftOut) == 0 {
		t.Errorf("%s", c.Record)
	}
}

func TestRawSummaryOddRequests(t *testing.T) {
	for _, body := range []string{`{}`, `{"requestParameters":null,"sourceIPAddress":null}`} {
		if c, q := summarize(t, body); q.SourceIP != "" || q.Parameters != nil || c.Truncated {
			t.Errorf("%s: %s", body, c.Record)
		}
	}
	if c, q := summarize(t, `{"requestParameters":"`+strings.Repeat("x", 3000)+`"}`); !c.Truncated || q.Parameters != nil || len(q.LeftOut) != 1 {
		t.Errorf("text request: %s", c.Record)
	}
	if _, err := MustDefault().RawSummary([]byte(`[`), "", "", nil); err == nil {
		t.Error("broken JSON summarized")
	}
}

// RequestOf reads a full copy the same way, shortened for display.
func TestRequestOfCopy(t *testing.T) {
	q, ok := RequestOf(json.RawMessage(`{"eventID":"e","sourceIPAddress":"192.0.2.9","requestParameters":{"a":"b","big":"` + strings.Repeat("x", 4000) + `"}}`))
	if !ok || q.SourceIP != "192.0.2.9" || string(q.Parameters) != `{"a":"b"}` || len(q.LeftOut) != 1 {
		t.Errorf("%+v %v", q, ok)
	}
	for _, rec := range []string{`{"eventID":"e"}`, `nope`} {
		if q, ok := RequestOf(json.RawMessage(rec)); ok {
			t.Errorf("%s: %+v", rec, q)
		}
	}
}

// A secret that crosses the user agent's cut is redacted whole, not halved.
func TestRawSummaryCutsAfterRedacting(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	c, _ := summarize(t, `{"userAgent":"`+strings.Repeat("x", summaryAgentMax-12)+` `+token+`"}`)
	if strings.Contains(string(c.Record), "ghp_") || c.Scrubbed == 0 {
		t.Errorf("part of a token kept: %s", c.Record)
	}
}

// A user agent can be long as JSON text and short once decoded or redacted.
func TestRawSummaryShortAfterDecoding(t *testing.T) {
	_, q := summarize(t, `{"userAgent":"`+strings.Repeat(`\u00e9`, 60)+`"}`)
	if q.UserAgent != strings.Repeat("é", 60) {
		t.Errorf("%q", q.UserAgent)
	}
	c, q := summarize(t, `{"userAgent":"agent ghp_`+strings.Repeat("a1B2", 80)+`"}`)
	if !strings.HasPrefix(q.UserAgent, "agent ") || strings.Contains(string(c.Record), "a1B2") {
		t.Errorf("%s", c.Record)
	}
}
