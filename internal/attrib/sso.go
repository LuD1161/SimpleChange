package attrib

import (
	"fmt"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// SSOSignInWindow is how far an Identity Center sign-in in the management
// account (Federate or GetRoleCredentials) may sit from the member-account
// session's creation time (sessionContext.attributes.creationDate, the
// eventTime of its AssumeRoleWithSAML) and still be joined to it. The two
// records come from different services, so their whole-second times are
// never compared for equality.
const SSOSignInWindow = 5 * time.Second

// signIn is what the management account's trail says about one Identity
// Center session: kind is SessionSSOFederate (console),
// SessionSSORoleCredentials (CLI or SDK) or empty (not joined), and evidence
// is the sentence the result gets, if any.
type signIn struct {
	kind     string
	evidence string
}

// signInCacheKey names one member-account Identity Center session.
type signInCacheKey struct {
	key     string // timeline.SSOSignInKey
	created time.Time
}

// SSO session join outcomes, as counted in telemetry.
const (
	ssoJoinedFederate        = "joined_federate"
	ssoJoinedRoleCredentials = "joined_get_role_credentials"
	ssoUnjoined              = "unjoined"
	ssoAmbiguous             = "ambiguous"
)

// ssoSignIn joins the actor's Identity Center session to the sign-in that
// started it: the management account's Federate or GetRoleCredentials for
// the same identity-store user, member account and permission set, within
// SSOSignInWindow of the session's creation. The nearest sign-in wins; if
// sign-ins of both kinds are in the window the session is not joined, so
// the record's own console signal decides, exactly as without the
// management account's trail. Each session is looked up once per engine.
func (e *Engine) ssoSignIn(a *timeline.Actor) signIn {
	key := timeline.SSOSignInKeyOf(a)
	if key == "" {
		return signIn{}
	}
	// Recorded here as well as in the lookup: a cached session costs no
	// lookup but still read the sign-in.
	e.link(store.LinkAccessKey, key)
	account, ps := accountOf(a.IssuerARN), timeline.SSOPermissionSet(roleName(a.IssuerARN))
	ck := signInCacheKey{key: key, created: a.SessionCreatedAt}
	e.signInMu.Lock()
	si, ok := e.signIns[ck]
	e.signInMu.Unlock()
	if ok {
		return si
	}
	cands := e.lookupSessions(ck.key, ck.created.Add(-SSOSignInWindow), ck.created.Add(SSOSignInWindow), false)
	si, outcome := joinSignIn(cands, ck.created, account, ps)
	e.signInMu.Lock()
	if prev, raced := e.signIns[ck]; raced {
		si, outcome = prev, ""
	} else {
		e.signIns[ck] = si
	}
	e.signInMu.Unlock()
	e.tel.ssoSession(outcome)
	return si
}

// joinSignIn picks the sign-in of a session created at created from the
// candidates the lookup returned, and says which outcome it was.
func joinSignIn(cands []timeline.Session, created time.Time, account, ps string) (signIn, string) {
	var best *timeline.Session
	var bestGap time.Duration
	kinds := map[string]bool{}
	for i := range cands {
		c := &cands[i]
		if c.Kind != timeline.SessionSSOFederate && c.Kind != timeline.SessionSSORoleCredentials {
			continue
		}
		gap := c.IssuedAt.Sub(created).Abs()
		if gap > SSOSignInWindow {
			continue
		}
		kinds[c.Kind] = true
		if best == nil || gap < bestGap {
			best, bestGap = c, gap
		}
	}
	switch {
	case best == nil:
		return signIn{}, ssoUnjoined
	case len(kinds) > 1:
		return signIn{evidence: fmt.Sprintf("the management account logged both Federate and GetRoleCredentials for this user, account %s and permission set %s within %s of the session's creation, so the sign-in does not say console or CLI; the record's own signals decide",
			account, ps, SSOSignInWindow)}, ssoAmbiguous
	}
	when := fmt.Sprintf("event %s in account %s, %s, %s from the session's creation", best.EventID, best.Tenant, best.IssuedAt.UTC().Format(time.RFC3339), bestGap)
	if best.Kind == timeline.SessionSSOFederate {
		return signIn{kind: best.Kind, evidence: fmt.Sprintf("IAM Identity Center logged Federate, a console sign-in, for this user to account %s with permission set %s (%s): a console session",
			account, ps, when)}, ssoJoinedFederate
	}
	return signIn{kind: best.Kind, evidence: fmt.Sprintf("IAM Identity Center logged GetRoleCredentials, credentials for the CLI or an SDK, for this user to account %s with permission set %s (%s): not a console sign-in",
		account, ps, when)}, ssoJoinedRoleCredentials
}
