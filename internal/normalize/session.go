package normalize

import (
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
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
func SessionOf(rec *cloudtrail.Record) (timeline.Session, bool) {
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
