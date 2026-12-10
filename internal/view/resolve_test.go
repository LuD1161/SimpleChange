package view

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const store1 = "arn:aws:identitystore::111111111111:identitystore/d-1111111111"

func TestResolve(t *testing.T) {
	sso := "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0a1b"
	cases := map[string]struct {
		a          timeline.Actor
		kind, conf string
		person     bool
	}{
		"identity center proof": {timeline.Actor{Type: "AssumedRole", AssertedIdentity: "kwame@example.com", IssuerARN: sso, OnBehalfOfUserID: "u-1", IdentityStoreARN: store1}, "person", ConfidenceHigh, true},
		// A role named AWSReservedSSO_ without the onBehalfOf proof is only a suggestion.
		"sso name only":  {timeline.Actor{Type: "AssumedRole", AssertedIdentity: "kwame@example.com", IssuerARN: sso}, "person_suggestion", ConfidenceLow, false},
		"half the proof": {timeline.Actor{Type: "AssumedRole", AssertedIdentity: "kwame@example.com", OnBehalfOfUserID: "u-1"}, "person_suggestion", ConfidenceLow, false},
		"self-asserted":  {timeline.Actor{Type: "AssumedRole", AssertedIdentity: "hana@example.com", IssuerARN: "arn:aws:iam::111111111111:role/support-ops"}, "person_suggestion", ConfidenceLow, false},
		"root":           {timeline.Actor{Type: "Root"}, "root", ConfidenceNone, false},
		"service":        {timeline.Actor{Type: "AWSService"}, "aws_service", ConfidenceNone, false},
		"service role":   {timeline.Actor{Type: "AssumedRole", AssertedIdentity: "x", IssuerARN: "arn:aws:iam::111111111111:role/aws-service-role/a/b"}, "aws_service", ConfidenceNone, false},
		"iam user":       {timeline.Actor{Type: "IAMUser"}, "iam_user", ConfidenceNone, false},
		"nothing":        {timeline.Actor{}, "unknown", ConfidenceNone, false},
	}
	for name, c := range cases {
		r := Resolve(&c.a)
		if r.Kind != c.kind || r.Confidence != c.conf || (r.PersonKey != "") != c.person {
			t.Errorf("%s: %+v", name, r)
		}
		if name == "sso name only" && !strings.Contains(r.Reason, "not proof") {
			t.Errorf("sso name only: reason %q does not say why", r.Reason)
		}
	}
}

func TestPersonKey(t *testing.T) {
	a, err := PersonKey(store1, "u-1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := PersonKey(store1, "u-1")
	c, _ := PersonKey("arn:aws:identitystore::222222222222:identitystore/d-2222222222", "u-1")
	d, _ := PersonKey(store1, "u-2")
	if a != b || a == c || a == d || !strings.HasPrefix(a, "person:") || a[len("person:")+14] != '8' {
		t.Errorf("keys %s %s %s %s", a, b, c, d)
	}
}
