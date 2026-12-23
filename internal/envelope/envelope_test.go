package envelope

import (
	"encoding/json"
	"strings"
	"testing"
)

func valid() Envelope {
	return Envelope{
		ID:            "00000000-0000-7000-8000-000000000001",
		OrgID:         "org_example",
		SourceContext: SourceContext{AccountID: "111111111111", Region: "us-east-1"},
		Source:        "aws.cloudtrail",
		SourceEventID: "ea1042d4-dc16-43e1-84c0-b1baa3828db8",
		Type:          "ocsf.api_activity",
		SchemaVersion: "1.0.0",
		EntityKey:     "aws:arn:aws:iam::111111111111:user/example",
		OccurredAt:    "2026-10-25T17:53:05Z",
		ObservedAt:    "2026-11-02T00:00:00Z",
		CorrelationID: "00000000-0000-7000-8000-000000000001",
		Hops:          0,
		Payload:       json.RawMessage(`{"class_uid":6003}`),
	}
}

func TestValidateAccepts(t *testing.T) {
	e := valid()
	if err := e.Validate(); err != nil {
		t.Fatalf("a well-formed envelope was rejected: %v", err)
	}
}

func TestValidateAcceptsTenantContext(t *testing.T) {
	e := valid()
	e.SourceContext = SourceContext{TenantDomain: "example.okta.com"}
	e.Source = "okta"
	e.EntityKey = "okta:00u1example"
	if err := e.Validate(); err != nil {
		t.Fatalf("tenant source context was rejected: %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Envelope){
		"missing org_id":     func(e *Envelope) { e.OrgID = "" },
		"bad entity prefix":  func(e *Envelope) { e.EntityKey = "elephant:123" },
		"non-v7 id":          func(e *Envelope) { e.ID = "not-a-uuid" },
		"bad schema_version": func(e *Envelope) { e.SchemaVersion = "v1" },
		"empty source":       func(e *Envelope) { e.Source = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := valid()
			mutate(&e)
			if err := e.Validate(); err == nil {
				t.Errorf("%s: want a schema error, got nil", name)
			} else if !strings.Contains(err.Error(), "schema") {
				t.Errorf("%s: want a schema error, got %v", name, err)
			}
		})
	}
}
