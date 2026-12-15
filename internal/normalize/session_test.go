package normalize

import (
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestSessionOf(t *testing.T) {
	at := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	creds := func(exp string) map[string]any {
		return map[string]any{"accessKeyId": "ASIAEXAMPLEKEY", "expiration": exp, "sessionToken": "EXAMPLETOKEN"}
	}
	cases := []struct {
		name string
		rec  cloudtrail.Record
		want timeline.Session
		ok   bool
	}{
		{"assume role", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "AssumeRole", EventID: "e1", EventTime: at, RecipientAccountID: "111111111111",
			UserIdentity:      cloudtrail.UserIdentity{Type: "IAMUser", ARN: "arn:aws:iam::111111111111:user/u", AccessKeyID: "AKIAEXAMPLE"},
			RequestParameters: map[string]any{"roleArn": "arn:aws:iam::111111111111:role/r", "roleSessionName": "s"},
			ResponseElements:  map[string]any{"credentials": creds("2026-10-25T01:00:00Z"), "assumedRoleUser": map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/r/s"}}},
			timeline.Session{Tenant: "111111111111", EventID: "e1", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAEXAMPLEKEY", IssuedAt: at,
				Expires: at.Add(time.Hour), RoleARN: "arn:aws:iam::111111111111:role/r", SessionName: "s", SessionARN: "arn:aws:sts::111111111111:assumed-role/r/s"}, true},
		{"web identity, old expiration form", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "AssumeRoleWithWebIdentity", EventID: "e2", EventTime: at,
			UserIdentity:     cloudtrail.UserIdentity{Type: "WebIdentityUser", UserName: "repo:o/r:ref:refs/heads/main", IdentityProvider: "token.actions.githubusercontent.com"},
			ResponseElements: map[string]any{"credentials": creds("Oct 25, 2026, 1:00:00 AM")}},
			timeline.Session{EventID: "e2", Kind: timeline.SessionWebIdentity, AccessKeyID: "ASIAEXAMPLEKEY", IssuedAt: at, Expires: at.Add(time.Hour),
				Provider: "token.actions.githubusercontent.com", Subject: "repo:o/r:ref:refs/heads/main"}, true},
		{"saml", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "AssumeRoleWithSAML", EventID: "e3", EventTime: at,
			ResponseElements: map[string]any{"credentials": creds("bad"), "issuer": "https://idp.example.com", "subject": "a@example.com"}},
			timeline.Session{EventID: "e3", Kind: timeline.SessionSAML, AccessKeyID: "ASIAEXAMPLEKEY", IssuedAt: at, Provider: "https://idp.example.com", Subject: "a@example.com"}, true},
		{"federation token", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "GetFederationToken", EventID: "e4", EventTime: at,
			RequestParameters: map[string]any{"name": "portal"},
			ResponseElements:  map[string]any{"credentials": creds(""), "federatedUser": map[string]any{"arn": "arn:aws:sts::111111111111:federated-user/portal"}}},
			timeline.Session{EventID: "e4", Kind: timeline.SessionFederationToken, AccessKeyID: "ASIAEXAMPLEKEY", IssuedAt: at, SessionName: "portal",
				SessionARN: "arn:aws:sts::111111111111:federated-user/portal"}, true},
		{"failed", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "AssumeRole", ErrorCode: "AccessDenied"}, timeline.Session{}, false},
		{"no credentials", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "GetSessionToken", ResponseElements: map[string]any{"credentials": "x"}}, timeline.Session{}, false},
		{"not sts", cloudtrail.Record{EventSource: "iam.amazonaws.com", EventName: "AssumeRole"}, timeline.Session{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := SessionOf(&c.rec)
			if ok != c.ok {
				t.Fatalf("ok = %v", ok)
			}
			got.Caller = timeline.Actor{}
			if got.Tenant != c.want.Tenant || got.EventID != c.want.EventID || got.Kind != c.want.Kind || got.AccessKeyID != c.want.AccessKeyID ||
				!got.IssuedAt.Equal(c.want.IssuedAt) || !got.Expires.Equal(c.want.Expires) || got.RoleARN != c.want.RoleARN ||
				got.SessionName != c.want.SessionName || got.SessionARN != c.want.SessionARN || got.Provider != c.want.Provider || got.Subject != c.want.Subject {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func TestConsoleSignal(t *testing.T) {
	cases := []struct {
		version, flag, ua, want string
	}{
		{"1.11", "true", "aws-cli/2", timeline.ConsoleSessionCredential},
		{"1.11", "", "Mozilla/5.0", ""}, // 1.08+: absence of the field means not a console session
		{"1.05", "", "console.amazonaws.com", timeline.ConsoleUserAgent},
		{"1.05", "", "console.ec2.amazonaws.com", timeline.ConsoleUserAgent},
		{"1.05", "", "signin.amazonaws.com", timeline.ConsoleUserAgent},
		{"1.05", "", "AWS Internal", timeline.ConsoleUserAgent},
		{"1.05", "", "Mozilla/5.0 (X11)", timeline.ConsoleUserAgent},
		{"1.05", "", "aws-cli/2.17", ""},
		{"", "", "console.amazonaws.com", timeline.ConsoleUserAgent},
		{"x.y", "", "console.amazonaws.com", timeline.ConsoleUserAgent},
		{"2.0", "", "console.amazonaws.com", ""},
	}
	for _, c := range cases {
		rec := cloudtrail.Record{EventVersion: c.version, SessionCredentialFromConsole: c.flag, UserAgent: c.ua}
		if got := ConsoleSignal(&rec); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
	rec := cloudtrail.Record{UserIdentity: cloudtrail.UserIdentity{Type: "AssumedRole", AccessKeyID: "ASIAEXAMPLE",
		SessionContext: &cloudtrail.SessionContext{WebIDFederationData: &cloudtrail.WebIDFederationData{FederatedProvider: "p"}}}}
	if a, _ := ActorOf(&rec); a.IdentityProvider != "p" || a.AccessKeyID != "ASIAEXAMPLE" {
		t.Errorf("actor %+v", a)
	}
}
