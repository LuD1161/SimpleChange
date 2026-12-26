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
		{"no expiration: requested duration", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "AssumeRole", EventID: "e5", EventTime: at,
			RequestParameters: map[string]any{"roleArn": "arn:aws:iam::111111111111:role/r", "roleSessionName": "s", "durationSeconds": float64(900)},
			ResponseElements:  map[string]any{"credentials": creds(""), "assumedRoleUser": map[string]any{"arn": "arn:aws:sts::111111111111:assumed-role/r/s"}}},
			timeline.Session{EventID: "e5", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAEXAMPLEKEY", IssuedAt: at, Expires: at.Add(15 * time.Minute),
				RoleARN: "arn:aws:iam::111111111111:role/r", SessionName: "s", SessionARN: "arn:aws:sts::111111111111:assumed-role/r/s"}, true},
		{"no expiration, duration out of range", cloudtrail.Record{EventSource: "sts.amazonaws.com", EventName: "AssumeRole", EventID: "e6", EventTime: at,
			RequestParameters: map[string]any{"durationSeconds": float64(1e9)}, ResponseElements: map[string]any{"credentials": creds("")}},
			timeline.Session{EventID: "e6", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAEXAMPLEKEY", IssuedAt: at}, true},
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

// TestSSOSignInOf: a management-account Federate or GetRoleCredentials is
// stored as a sign-in under SSOSignInKey; anything incomplete is not.
func TestSSOSignInOf(t *testing.T) {
	at := time.Date(2026, 12, 15, 8, 0, 1, 0, time.UTC)
	ob := &cloudtrail.OnBehalfOf{UserID: "u-1", IdentityStoreArn: "arn:aws:identitystore::222222222222:identitystore/d-2222222222"}
	rec := func(name string, details, params map[string]any) cloudtrail.Record {
		return cloudtrail.Record{EventSource: "sso.amazonaws.com", EventName: name, EventID: "e-" + name, EventTime: at, RecipientAccountID: "222222222222",
			UserIdentity: cloudtrail.UserIdentity{Type: "Unknown", OnBehalfOf: ob}, ServiceEventDetails: details, RequestParameters: params}
	}
	details := map[string]any{"account_id": "111111111111", "role_name": "ExampleProbe"}
	key := timeline.SSOSignInKey("111111111111", "ExampleProbe", "u-1")
	cases := []struct {
		name string
		rec  cloudtrail.Record
		kind string
	}{
		{"federate", rec("Federate", details, nil), timeline.SessionSSOFederate},
		{"get role credentials", rec("GetRoleCredentials", details, nil), timeline.SessionSSORoleCredentials},
		{"request parameters only", rec("GetRoleCredentials", nil, map[string]any{"accountId": "111111111111", "roleName": "ExampleProbe"}), timeline.SessionSSORoleCredentials},
		{"full role name", rec("Federate", map[string]any{"account_id": "111111111111", "role_name": "AWSReservedSSO_ExampleProbe_0123456789abcdef"}, nil), timeline.SessionSSOFederate},
		{"no account", rec("Federate", map[string]any{"role_name": "ExampleProbe"}, nil), ""},
		{"other call", rec("CreateToken", details, nil), ""},
	}
	failed := rec("Federate", details, nil)
	failed.ErrorCode = "AccessDenied"
	noUser := rec("Federate", details, nil)
	noUser.UserIdentity.OnBehalfOf = nil
	otherSource := rec("Federate", details, nil)
	otherSource.EventSource = "signin.amazonaws.com"
	cases = append(cases, struct {
		name string
		rec  cloudtrail.Record
		kind string
	}{"failed", failed, ""}, struct {
		name string
		rec  cloudtrail.Record
		kind string
	}{"no onBehalfOf", noUser, ""}, struct {
		name string
		rec  cloudtrail.Record
		kind string
	}{"not sso", otherSource, ""})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := SessionOf(&c.rec)
			if ok != (c.kind != "") {
				t.Fatalf("ok = %v", ok)
			}
			if !ok {
				return
			}
			if got.Kind != c.kind || got.AccessKeyID != key || got.Tenant != "222222222222" || !got.IssuedAt.Equal(at) || got.Subject != "u-1" ||
				got.Provider != ob.IdentityStoreArn || got.EventID != c.rec.EventID || got.RoleARN != "" {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// TestSessionCreatedAt: only an Identity Center session keeps its creation
// time, and only when it parses.
func TestSessionCreatedAt(t *testing.T) {
	sc := func(created string) *cloudtrail.SessionContext {
		return &cloudtrail.SessionContext{Attributes: cloudtrail.SessionAttributes{CreationDate: created}}
	}
	ob := &cloudtrail.OnBehalfOf{UserID: "u-1", IdentityStoreArn: "arn:aws:identitystore::222222222222:identitystore/d-2222222222"}
	for _, c := range []struct {
		name string
		ui   cloudtrail.UserIdentity
		want time.Time
	}{
		{"identity center", cloudtrail.UserIdentity{Type: "AssumedRole", OnBehalfOf: ob, SessionContext: sc("2026-12-15T08:00:02Z")}, time.Date(2026, 12, 15, 8, 0, 2, 0, time.UTC)},
		{"unparseable", cloudtrail.UserIdentity{Type: "AssumedRole", OnBehalfOf: ob, SessionContext: sc("yesterday")}, time.Time{}},
		{"no session context", cloudtrail.UserIdentity{Type: "AssumedRole", OnBehalfOf: ob}, time.Time{}},
		{"other role session", cloudtrail.UserIdentity{Type: "AssumedRole", SessionContext: sc("2026-12-15T08:00:02Z")}, time.Time{}},
	} {
		a, _ := ActorOf(&cloudtrail.Record{UserIdentity: c.ui})
		if !a.SessionCreatedAt.Equal(c.want) {
			t.Errorf("%s: %v, want %v", c.name, a.SessionCreatedAt, c.want)
		}
	}
}

// From eventVersion 1.08, a record without sessionCredentialFromConsole is
// read as a console call only when an IAM Identity Center session calls
// from a browser with no invokedBy (ConsoleBrowserSSO). Cognito calls never
// count on a user agent. Records are synthetic.
func TestConsoleSignalBrowserSSO(t *testing.T) {
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"
	reserved := &cloudtrail.SessionContext{SessionIssuer: &cloudtrail.SessionIssuer{
		ARN: "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef"}}
	regional := &cloudtrail.SessionContext{SessionIssuer: &cloudtrail.SessionIssuer{
		ARN: "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/us-east-1/AWSReservedSSO_Admin_0123456789abcdef"}}
	lookalike := &cloudtrail.SessionContext{SessionIssuer: &cloudtrail.SessionIssuer{
		ARN: "arn:aws:iam::111111111111:role/AWSReservedSSO_Admin_0123456789abcdef"}}
	onBehalf := &cloudtrail.OnBehalfOf{UserID: "u-1", IdentityStoreArn: "arn:aws:identitystore::111111111111:identitystore/d-1111111111"}
	cases := []struct {
		name, source, version, flag, ua, invokedBy string
		ctx                                        *cloudtrail.SessionContext
		obo                                        *cloudtrail.OnBehalfOf
		want                                       string
	}{
		{"reserved SSO role, browser", "iam.amazonaws.com", "1.11", "", browser, "", reserved, nil, timeline.ConsoleBrowserSSO},
		{"regional reserved SSO role, browser", "iam.amazonaws.com", "1.11", "", browser, "", regional, nil, timeline.ConsoleBrowserSSO},
		{"onBehalfOf, browser", "ec2.amazonaws.com", "1.08", "", browser, "", nil, onBehalf, timeline.ConsoleBrowserSSO},
		{"flag wins", "iam.amazonaws.com", "1.11", "true", browser, "", reserved, nil, timeline.ConsoleSessionCredential},
		{"cli agent", "iam.amazonaws.com", "1.11", "", "aws-cli/2.22.0", "", reserved, nil, ""},
		{"invoked by a service", "iam.amazonaws.com", "1.11", "", browser, "cloudformation.amazonaws.com", reserved, nil, ""},
		{"role outside the reserved path", "iam.amazonaws.com", "1.11", "", browser, "", lookalike, nil, ""},
		{"no session", "iam.amazonaws.com", "1.11", "", browser, "", nil, nil, ""},
		{"cognito user pool", "cognito-idp.amazonaws.com", "1.11", "", browser, "", reserved, nil, ""},
		{"cognito identity pool, old record", "cognito-identity.amazonaws.com", "1.05", "", browser, "", nil, nil, ""},
		{"cognito with the flag", "cognito-idp.amazonaws.com", "1.11", "true", browser, "", reserved, nil, timeline.ConsoleSessionCredential},
	}
	for _, c := range cases {
		rec := cloudtrail.Record{EventSource: c.source, EventVersion: c.version, SessionCredentialFromConsole: c.flag, UserAgent: c.ua,
			UserIdentity: cloudtrail.UserIdentity{Type: "AssumedRole", InvokedBy: c.invokedBy, SessionContext: c.ctx, OnBehalfOf: c.obo}}
		if got := ConsoleSignal(&rec); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
