package normalize

import (
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// sessionKinds maps the STS calls that issue temporary credentials to their
// session kind.
var sessionKinds = map[string]string{
	"AssumeRole":                timeline.SessionAssumeRole,
	"AssumeRoleWithWebIdentity": timeline.SessionWebIdentity,
	"AssumeRoleWithSAML":        timeline.SessionSAML,
	"GetFederationToken":        timeline.SessionFederationToken,
	"GetSessionToken":           timeline.SessionToken,
}

// expirationLayouts are the forms CloudTrail writes credentials.expiration
// in: RFC 3339, and the older "Jan 2, 2006, 3:04:05 PM" form.
var expirationLayouts = []string{time.RFC3339, "Jan 2, 2006, 3:04:05 PM", "Jan 2, 2006 3:04:05 PM"}

// SessionOf returns the session a successful STS credentials call issued.
// It keeps the access key id that later calls carry and who asked for the
// credentials; the session token and secret key are never read.
//
// It also returns, as a session of kind SessionSSOFederate or
// SessionSSORoleCredentials, an IAM Identity Center sign-in from the
// management account's trail (SSOSignInOf).
func SessionOf(rec *cloudtrail.Record) (timeline.Session, bool) {
	if s, ok := SSOSignInOf(rec); ok {
		return s, true
	}
	kind, ok := sessionKinds[rec.EventName]
	if !ok || rec.EventSource != "sts.amazonaws.com" || rec.ErrorCode != "" {
		return timeline.Session{}, false
	}
	key := str(rec.ResponseElements, "credentials", "accessKeyId")
	if key == "" {
		return timeline.Session{}, false
	}
	actor, _ := ActorOf(rec)
	s := timeline.Session{
		Tenant: rec.RecipientAccountID, EventID: rec.EventID, Kind: kind, AccessKeyID: key,
		IssuedAt: rec.EventTime.UTC(), Caller: actor,
		RoleARN:     str(rec.RequestParameters, "roleArn"),
		SessionName: firstNonEmpty(str(rec.RequestParameters, "roleSessionName"), str(rec.RequestParameters, "name")),
		SessionARN:  firstNonEmpty(str(rec.ResponseElements, "assumedRoleUser", "arn"), str(rec.ResponseElements, "federatedUser", "arn")),
	}
	if exp := str(rec.ResponseElements, "credentials", "expiration"); exp != "" {
		for _, l := range expirationLayouts {
			if t, err := time.Parse(l, exp); err == nil {
				s.Expires = t.UTC()
				break
			}
		}
	}
	if s.Expires.IsZero() {
		// No expiration in the response: the requested duration gives it.
		// Without either the expiry stays unknown, and a session-ARN join
		// (internal/attrib) never uses the session.
		if d, ok := rec.RequestParameters["durationSeconds"].(float64); ok && d > 0 && d <= store.MaxSessionLifetime.Seconds() {
			s.Expires = s.IssuedAt.Add(time.Duration(d) * time.Second)
		}
	}
	switch kind {
	case timeline.SessionWebIdentity:
		s.Provider = firstNonEmpty(str(rec.ResponseElements, "provider"), rec.UserIdentity.IdentityProvider)
		s.Subject = firstNonEmpty(str(rec.ResponseElements, "subjectFromWebIdentityToken"), rec.UserIdentity.UserName)
	case timeline.SessionSAML:
		s.Provider = firstNonEmpty(str(rec.ResponseElements, "issuer"), str(rec.RequestParameters, "principalArn"))
		s.Subject = firstNonEmpty(str(rec.ResponseElements, "subject"), rec.UserIdentity.UserName)
	}
	return s, true
}

// ssoSignInKinds maps the Identity Center calls that start a session in a
// member account to their kind: Federate opens the console, and
// GetRoleCredentials (after CreateToken) hands credentials to the CLI or an
// SDK.
var ssoSignInKinds = map[string]string{
	"Federate":           timeline.SessionSSOFederate,
	"GetRoleCredentials": timeline.SessionSSORoleCredentials,
}

// SSOSignInOf returns the sign-in a successful Federate or
// GetRoleCredentials record of sso.amazonaws.com describes: who
// (userIdentity.onBehalfOf.userId), which account and permission set
// (serviceEventDetails.account_id and role_name; requestParameters.accountId
// and roleName as a fallback) and when. The record must name all three.
func SSOSignInOf(rec *cloudtrail.Record) (timeline.Session, bool) {
	kind, ok := ssoSignInKinds[rec.EventName]
	if !ok || rec.EventSource != "sso.amazonaws.com" || rec.ErrorCode != "" || rec.UserIdentity.OnBehalfOf == nil {
		return timeline.Session{}, false
	}
	user := rec.UserIdentity.OnBehalfOf.UserID
	account := firstNonEmpty(str(rec.ServiceEventDetails, "account_id"), str(rec.RequestParameters, "accountId"))
	role := firstNonEmpty(str(rec.ServiceEventDetails, "role_name"), str(rec.RequestParameters, "roleName"))
	if user == "" || account == "" || role == "" || rec.EventID == "" {
		return timeline.Session{}, false
	}
	ps := timeline.SSOPermissionSet(role)
	actor, _ := ActorOf(rec)
	return timeline.Session{
		Tenant: rec.RecipientAccountID, EventID: rec.EventID, Kind: kind,
		AccessKeyID: timeline.SSOSignInKey(account, ps, user), IssuedAt: rec.EventTime.UTC(), Caller: actor,
		SessionName: role, Provider: rec.UserIdentity.OnBehalfOf.IdentityStoreArn, Subject: user,
	}, true
}

// str reads a string at a path of nested JSON objects, or "".
func str(m map[string]any, path ...string) string {
	var cur any = m
	for _, p := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = obj[p]
	}
	s, _ := cur.(string)
	return s
}
