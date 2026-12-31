package attrib

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Input is one event to attribute.
type Input struct {
	Tenant     string
	OccurredAt time.Time
	Actor      timeline.Actor
	// Write is true for a successful change; ClickOps and PlannedInCode
	// apply only to writes.
	Write bool
	// Subjects are the resources the event changed.
	Subjects []string
	// Key names the event, so an engine reading stored answers
	// (UseStored) can find its answer; InputOf sets it.
	Key timeline.EventKey
}

// InputOf builds the input of one event from its rows (all rows of one
// event share the actor).
func InputOf(rows []timeline.Row) Input {
	if len(rows) == 0 {
		return Input{}
	}
	in := Input{Tenant: rows[0].SourceTenant, OccurredAt: rows[0].OccurredAt, Actor: rows[0].Actor, Key: rows[0].EventKey()}
	for i := range rows {
		in.Subjects = append(in.Subjects, rows[i].Subject)
		in.Write = in.Write || rows[i].Succeeded()
	}
	return in
}

// Managed is what a Terraform state index knows about one resource.
type Managed struct {
	Known   bool   // the index covers the resource's account
	InCode  bool   // the resource is in state
	Address string // its Terraform address, such as module.x.aws_s3_bucket.y
}

// ManagedIndex answers whether a resource is managed in code. The Terraform
// state index (internal/tfstate) implements it; NoState stands in when no
// state is configured. account is the account the change was made in (the
// row's source tenant): an ARN without an account, such as an S3 bucket's,
// is judged against it.
type ManagedIndex interface {
	Lookup(account, arn string) Managed
}

// NoState is the index used when no Terraform state was read: every answer
// is unknown.
type NoState struct{}

// Lookup implements ManagedIndex.
func (NoState) Lookup(string, string) Managed { return Managed{} }

// Owners maps IAM users to the person their tags name.
type Owners interface {
	// Owner returns the person an IAM user's tags name, and the tag key.
	Owner(userARN string) (person, tag string, ok bool)
}

// Engine attributes events. Build one per read (NewForStore looks sessions
// up in the store per access key; New over a slice of sessions is for
// tests and small inputs); it is safe for concurrent use once built.
type Engine struct {
	managed  ManagedIndex
	owners   Owners
	platform map[string]bool
	lookup   SessionLookup
	// byARN looks sessions up by session ARN, for the fallback join when
	// no session issued a call's access key (sessionByARN).
	byARN   SessionLookup
	ciRoles map[string]bool
	// podRoles are the roles a web identity other than GitHub Actions assumed.
	podRoles map[string]bool
	tel      *Telemetry
	// signIns caches the Identity Center sign-in each SSO session was
	// joined to, so a session's many calls cost one lookup (one entry per
	// distinct session).
	signInMu sync.Mutex
	signIns  map[signInCacheKey]signIn
	// err is the first session lookup error; see Err.
	errMu sync.Mutex
	err   error
	// links, when set, collects every stored input the Attribute call in
	// progress reads (ADR-0022 section 3); see AttributeStored. An engine
	// that records links is used by one goroutine at a time.
	links map[store.Link]struct{}
	// manual is the manual actor rows applied to every answer (SetManual);
	// stored, when set, serves answers from the store (UseStored).
	manual *ManualRows
	stored *storedAnswers
}

// SetManual makes every answer the engine gives apply m (ADR-0022 section
// 5). Call it before the engine is used.
func (e *Engine) SetManual(m *ManualRows) { e.manual = m }

// link records one stored input the answer in progress read, or looked
// for and did not find.
func (e *Engine) link(kind store.LinkKind, v string) {
	if e.links != nil && v != "" {
		e.links[store.Link{Kind: kind, Value: v}] = struct{}{}
	}
}

// SessionLookup returns the sessions that issued an access key and were
// issued in [from, to] (a zero from: no lower bound), sorted by issue time,
// then event id, then tenant, as store.Store.SessionsByKey does.
type SessionLookup func(accessKeyID string, from, to time.Time) ([]timeline.Session, error)

// sliceLookup is the SessionLookup over sessions held in memory: an index
// by the field field returns (the access key id, or the session ARN; ties
// in the given order), so the slice is held once, not copied into a map.
// The slice is read, never modified. An empty value matches nothing.
func sliceLookup(sessions []timeline.Session, field func(*timeline.Session) string) SessionLookup {
	byKey := make([]int32, len(sessions))
	for i := range sessions {
		byKey[i] = int32(i)
	}
	slices.SortStableFunc(byKey, func(a, b int32) int {
		return strings.Compare(field(&sessions[a]), field(&sessions[b]))
	})
	return func(key string, from, to time.Time) ([]timeline.Session, error) {
		if key == "" {
			return nil, nil
		}
		var out []timeline.Session
		i, _ := slices.BinarySearchFunc(byKey, key, func(j int32, k string) int { return strings.Compare(field(&sessions[j]), k) })
		for ; i < len(byKey) && field(&sessions[byKey[i]]) == key; i++ {
			s := &sessions[byKey[i]]
			if s.IssuedAt.After(to) || (!from.IsZero() && s.IssuedAt.Before(from)) {
				continue
			}
			out = append(out, *s)
		}
		return out, nil
	}
}

// Err returns the first error a session lookup returned, or nil. An access
// key whose lookup failed is attributed as if no session issued it, so a
// caller must check Err after attributing and discard the results if it is
// set.
func (e *Engine) Err() error {
	e.errMu.Lock()
	defer e.errMu.Unlock()
	return e.err
}

func (e *Engine) setErr(err error) {
	e.errMu.Lock()
	if e.err == nil {
		e.err = err
	}
	e.errMu.Unlock()
}

// Options configures an Engine.
type Options struct {
	// Sessions are read, never modified, for as long as the engine is used.
	Sessions []timeline.Session
	Managed  ManagedIndex // nil means NoState
	Owners   Owners       // nil means no IAM user has an owner
	// PlatformRoleARNs are the registered ARNs of the roles your own
	// remediation automation uses, so it never alerts on its own fixes:
	// arn:aws:iam::<account>:role/<path><name>, one per account. A session
	// matches only when its issuer is one of these ARNs; a role of the same
	// name in another account, or under another path, does not match.
	// Use PlatformRoleKey to check one.
	PlatformRoleARNs []string
	Tel              *Telemetry // nil switches telemetry off
}

// New builds an engine.
func New(o Options) *Engine {
	e := &Engine{managed: o.Managed, owners: o.Owners, platform: map[string]bool{}, lookup: sliceLookup(o.Sessions, accessKeyOf), byARN: sliceLookup(o.Sessions, sessionARNOf),
		ciRoles: map[string]bool{}, podRoles: map[string]bool{}, tel: o.Tel, signIns: map[signInCacheKey]signIn{}}
	if e.managed == nil {
		e.managed = NoState{}
	}
	if e.owners == nil {
		e.owners = OwnerMap(nil)
	}
	for _, arn := range o.PlatformRoleARNs {
		if k, err := PlatformRoleKey(arn); err == nil {
			e.platform[k] = true
		}
	}
	for i := range o.Sessions {
		s := &o.Sessions[i]
		if s.Kind == timeline.SessionWebIdentity {
			e.addWebRole(s.RoleARN, s.Provider)
		}
	}
	return e
}

func accessKeyOf(s *timeline.Session) string  { return s.AccessKeyID }
func sessionARNOf(s *timeline.Session) string { return s.SessionARN }

// addWebRole records a role a web identity assumed: a CI role when GitHub
// Actions OIDC did, else one a pod may have (ServiceAccount).
func (e *Engine) addWebRole(role, provider string) {
	switch {
	case role == "":
	case isGitHub(provider):
		e.ciRoles[role] = true
	default:
		e.podRoles[role] = true
	}
}

// maxHops bounds the session chain the engine walks.
const maxHops = 5

// sessionSkew is how far a call may sit outside its session's lifetime
// and still be joined to it: CloudTrail times are whole seconds from
// different services.
const sessionSkew = 5 * time.Minute

// Attribute attributes one event.
func (e *Engine) Attribute(in Input) Result {
	if e.stored != nil && in.Key != (timeline.EventKey{}) {
		if r, si, ok := e.stored.get(e, &in); ok {
			return e.finishManual(r, &in, si, e.manual)
		}
	}
	r, si := e.actorPart(&in)
	return e.finishManual(r, &in, si, e.manual)
}

// actorPart is the part of an event's result that depends only on its
// actor and time, the stored inputs and the configuration (ADR-0022
// section 2): the same for every row of the event, so it can be stored
// once per event.
func (e *Engine) actorPart(in *Input) (Result, signIn) {
	r := e.actor(&in.Actor, in.OccurredAt, 0)
	if r.Evidence == nil {
		r.Evidence = []string{}
	}
	viaService(&r, &in.Actor)
	if e.tel != nil {
		// Only the walk behind the answer: candidates agreeingSessions
		// resolved and set aside are not counted. Counted where the walk
		// runs, so a stored answer read later adds none.
		w := r.walk
		e.tel.ChainHops.Add(uint64(w.hops))
		e.tel.SessionJoins.Add(uint64(w.joins))
		e.tel.SessionMisses.Add(uint64(w.misses))
		e.tel.SessionRoleMismatches.Add(uint64(w.roleMismatches))
		e.tel.SessionARNJoins.Add(uint64(w.arnJoins))
		e.tel.SessionARNAgreed.Add(uint64(w.arnAgreed))
		e.tel.SessionARNAmbiguous.Add(uint64(w.arnAmbiguous))
	}
	return r, e.ssoSignIn(&in.Actor)
}

// finish works out the flags of an actor part for one input, as read, and
// counts the result.
func (e *Engine) finish(r Result, in *Input, si signIn) Result {
	e.flags(&r, in, &si)
	e.tel.count(&r)
	return r
}

// nameOnlyIAM is an IAM user ARN without its path, as the timeline keys IAM
// users; any other value is returned as it is.
func nameOnlyIAM(arn string) string {
	if n, _, ok := entitykey.SplitIAMPath(arn); ok {
		return n
	}
	return arn
}

func (e *Engine) flags(r *Result, in *Input, si *signIn) {
	// A session joined to Identity Center's Federate is a console session,
	// whatever service the call went to. Otherwise the record's own signal
	// decides, as it does when the management account's trail was not
	// read: a GetRoleCredentials join never removes it.
	console := in.Actor.ConsoleSignal != "" || si.kind == timeline.SessionSSOFederate
	if si.evidence != "" {
		r.Evidence = append(r.Evidence, si.evidence)
	}
	switch {
	case console:
		r.Path = PathConsole
	case r.Rule == RuleAWSService:
		r.Path = PathAWSService
	case r.ActorKind == KindRepo || r.Rule == RuleCIRole:
		r.Path = PathCI
	case r.InvokedBy != "":
		// The service, not the caller's own client, sent the call.
		r.Path = PathAWSService
	default:
		r.Path = PathAPI
	}
	switch in.Actor.ConsoleSignal {
	case timeline.ConsoleSessionCredential:
		r.Evidence = append(r.Evidence, "the record says the credentials came from a console session (sessionCredentialFromConsole)")
	case timeline.ConsoleReferrer:
		r.Evidence = append(r.Evidence, "an S3 call whose additionalEventData.referrer is the AWS console (S3 records carry no sessionCredentialFromConsole)")
	case timeline.ConsoleUserAgent:
		r.Evidence = append(r.Evidence, "console user agent on a record without sessionCredentialFromConsole (older than eventVersion 1.08, or an S3 call)")
	case timeline.ConsoleBrowserSSO:
		r.Evidence = append(r.Evidence, "an IAM Identity Center session calling from a browser (Mozilla/ user agent, no invokedBy) on a record without sessionCredentialFromConsole: some console calls are logged without the flag, so this is read as a console call at medium confidence")
	}
	r.ClickOps = in.Write && console
	if r.ClickOps {
		r.ClickOpsConfidence = High
		if in.Actor.ConsoleSignal == timeline.ConsoleBrowserSSO && si.kind != timeline.SessionSSOFederate {
			r.ClickOpsConfidence = Medium
		}
	}
	if !in.Write && console {
		// ClickOps is a console change; a failed call changed nothing.
		r.Evidence = append(r.Evidence, "the call failed, so it changed nothing: path console, but not ClickOps")
	}
	r.ManagedInCode = No
	if len(in.Subjects) == 0 {
		r.ManagedInCode = Unknown
	}
	for _, s := range in.Subjects {
		m := e.managed.Lookup(in.Tenant, s)
		switch {
		case m.Known && m.InCode:
			r.ManagedInCode, r.CodeAddress = Yes, m.Address
		case !m.Known && r.ManagedInCode == No:
			r.ManagedInCode = Unknown
		}
		if r.ManagedInCode == Yes {
			break
		}
	}
	ci := r.ActorKind == KindRepo || r.Rule == RuleCIRole
	switch {
	case !in.Write || !ci || r.ManagedInCode == No:
		r.PlannedInCode = No
	case r.ManagedInCode == Yes:
		r.PlannedInCode = Yes
		r.Evidence = append(r.Evidence, "CI changed a resource Terraform state manages ("+r.CodeAddress+"): planned in code")
	default:
		r.PlannedInCode = Unknown
	}
	if r.ClickOps && r.ManagedInCode == Yes {
		r.Evidence = append(r.Evidence, "a console change to a resource Terraform state manages ("+r.CodeAddress+"): ClickOps on code")
	}
}

// actor runs the ordered rules on one identity at time at; depth counts
// the session hops walked so far.
func (e *Engine) actor(a *timeline.Actor, at time.Time, depth int) Result {
	switch {
	case a.Type == "AWSService" || strings.Contains(a.IssuerARN, ":role/aws-service-role/"):
		return e.awsService(a)
	case a.Type == "Root":
		acct := accountOf(a.SourceIdentity)
		return Result{ActorKind: KindRoot, ActorID: acct, Confidence: High, Rule: RuleRoot,
			Evidence: []string{"the account root user of " + acct + " made the call; root is a shared credential, so the person is not known"}}
	case e.isPlatform(a.IssuerARN):
		return Result{ActorKind: KindPlatform, ActorID: roleName(a.IssuerARN), Confidence: High, Rule: RulePlatformRole, ActorIsPlatform: true,
			Evidence: []string{"a session of " + a.IssuerARN + ", the registered ARN of your own remediation automation's role"}}
	}
	if r, ok := ssoSession(a); ok {
		return r
	}
	switch a.Type {
	case "WebIdentityUser":
		return webIdentity(a.IdentityProvider, a.UserName, "the call was made with a web identity token from "+a.IdentityProvider)
	case "SAMLUser":
		return saml(a.IdentityProvider, a.UserName, "the call was made with a SAML assertion from "+a.IdentityProvider)
	case "IAMUser":
		return e.iamUser(firstNonEmpty(a.SourceIdentity, a.IssuerARN), "")
	}
	s, ok, other := e.session(a.AccessKeyID, a.IssuerARN, at)
	if ok {
		r := e.fromSession(a, s, depth)
		r.walk.joins++
		if n := lateNote(&s, at); n != "" {
			r.Evidence = append(r.Evidence, n)
		}
		return r
	}
	r := e.noSession(a)
	if a.AccessKeyID != "" {
		r.walk.misses++
	}
	if !r.Attributed() && a.Type == "AssumedRole" && strings.Contains(a.SourceIdentity, ":assumed-role/") {
		r = e.sessionByARN(a, at, depth, r)
	}
	if other != nil {
		r = otherRoleNote(r, a, other)
	}
	return r
}

// otherRoleNote explains, on the result for a call whose access key was
// issued only to sessions of another role, why the key was not joined. The
// miss wording the other rules use ("no session ... was read") is narrowed
// to the call's role, since a session for the key was read.
func otherRoleNote(r Result, a *timeline.Actor, s *timeline.Session) Result {
	r.walk.roleMismatches++
	ev := make([]string, 0, len(r.Evidence)+1)
	ev = append(ev, fmt.Sprintf("access key %s was also issued by %s (event %s, %s) for the role %s, but the call was made by the role %s; "+
		"an access key ID can appear again on a later, unrelated session, so the call is not joined to that session",
		s.AccessKeyID, stsCall[s.Kind], s.EventID, s.IssuedAt.UTC().Format(time.RFC3339), s.RoleARN, a.IssuerARN))
	for _, x := range r.Evidence {
		x = strings.Replace(x, "no session that issued access key "+a.AccessKeyID+" was read", "no session of the call's role that issued access key "+a.AccessKeyID+" was read", 1)
		x = strings.Replace(x, "no AssumeRole record for access key "+a.AccessKeyID+" was read", "no AssumeRole record of the call's role for access key "+a.AccessKeyID+" was read", 1)
		ev = append(ev, x)
	}
	r.Evidence = ev
	return r
}

// noSession runs the rules for an identity whose access key no stored
// session issued.
func (e *Engine) noSession(a *timeline.Actor) Result {
	e.link(store.LinkRole, RoleLinkValue(a.IssuerARN))
	if isGitHub(a.IdentityProvider) || e.ciRoles[a.IssuerARN] {
		return ciRole(a)
	}
	switch a.Type {
	case "FederatedUser":
		return e.iamUser(a.IssuerARN, "federated user "+a.SourceIdentity+" was issued by "+a.IssuerARN)
	case "AWSAccount":
		return awsAccount(a)
	case "AssumedRole":
		if a.AssertedIdentity != "" {
			ev := []string{fmt.Sprintf("role session name %q was chosen by whoever assumed %s; it is not evidence of who that was", a.AssertedIdentity, a.IssuerARN)}
			if a.AccessKeyID != "" {
				ev = append(ev, "no AssumeRole record for access key "+a.AccessKeyID+" was read, so the caller cannot be walked back")
			}
			return unattributed(ReasonSelfAssertedSession, ev...)
		}
	case "":
		return unattributed(ReasonNoIdentity, "the record carries no identity type")
	}
	return unattributed(ReasonNoRule, "no rule covers identity type "+a.Type+" ("+a.SourceIdentity+")")
}

// awsAccount is the result for identity type AWSAccount. With invokedBy
// naming an AWS service, the service made the call for the account (a
// StackSet operation assuming its execution role); otherwise another
// account did. Either way the record does not say who started it.
func awsAccount(a *timeline.Actor) Result {
	acct := firstNonEmpty(a.AccountID, accountOfPrincipal(a.SourceIdentity))
	if svc := a.InvokedBy; awsServicePrincipal(svc) {
		forWhom := "an account the record does not name"
		if acct != "" {
			forWhom = "account " + acct
		}
		return unattributed(ReasonServiceForAccount,
			fmt.Sprintf("the AWS service %s made the call for %s (identity type AWSAccount, userIdentity.invokedBy %s)", ServiceName(svc), forWhom, svc),
			"the record names only the service and the account, so who started the "+ServiceName(svc)+" operation is not known")
	}
	if acct == "" {
		return unattributed(ReasonCrossAccount, "another account ("+firstNonEmpty(a.SourceIdentity, "unnamed")+") made the call; the record names only that account")
	}
	return unattributed(ReasonCrossAccount, "another account ("+acct+") made the call; the record names only that account",
		"account "+acct+"'s own CloudTrail records would show who in that account made the call: load them to attribute it")
}

// accountOfPrincipal returns a principal id that is an account id (12
// digits), or "".
func accountOfPrincipal(p string) string {
	if len(p) == 12 && strings.Trim(p, "0123456789") == "" {
		return p
	}
	return ""
}

// viaService records, on a result, that an AWS service made the call with
// the caller's credentials (userIdentity.invokedBy). It adds a field and
// evidence only: the actor, rule, confidence and unattributed reason stay
// those of the identity, so a stack operation's change never names the
// service (or anyone else) as the person who started it.
func viaService(r *Result, a *timeline.Actor) {
	svc := a.InvokedBy
	if r.Rule == RuleAWSService || !awsServicePrincipal(svc) {
		return
	}
	r.InvokedBy = svc
	if a.Type == "AWSAccount" {
		// awsAccount's evidence already says the service called.
		return
	}
	who := firstNonEmpty(a.SourceIdentity, "the caller")
	ev := fmt.Sprintf("the call was made through %s (userIdentity.invokedBy is %s), with the credentials of %s", ServiceName(svc), svc, who)
	if r.Attributed() {
		ev += "; the actor is whose credentials the service used, not the service"
	} else {
		ev += "; who started the " + ServiceName(svc) + " operation is not in this record"
	}
	r.Evidence = append(r.Evidence, ev)
}

// awsServicePrincipal reports whether invokedBy names an AWS service: a
// service principal (cloudformation.amazonaws.com), or "AWS Internal".
// Anything else, such as a partner's name, is not read as one.
func awsServicePrincipal(s string) bool {
	return strings.HasSuffix(s, ".amazonaws.com") || strings.HasSuffix(s, ".amazonaws.com.cn") || s == "AWS Internal"
}

// serviceNames are the display names of the services that most often make
// calls for a caller; any other principal is shown as it is.
var serviceNames = map[string]string{
	"cloudformation.amazonaws.com": "CloudFormation",
	"servicecatalog.amazonaws.com": "Service Catalog",
	"ssm.amazonaws.com":            "Systems Manager",
	"config.amazonaws.com":         "AWS Config",
	"autoscaling.amazonaws.com":    "EC2 Auto Scaling",
	"lambda.amazonaws.com":         "Lambda",
	"AWS Internal":                 "an AWS internal service",
}

// ServiceName is the display name of an AWS service principal, such as
// CloudFormation for cloudformation.amazonaws.com; an unknown principal is
// returned as it is.
func ServiceName(principal string) string {
	if n, ok := serviceNames[principal]; ok {
		return n
	}
	return principal
}

// PlatformRoleKey checks that arn is an IAM role ARN and returns the key the
// engine matches session issuers on (the normalised ARN, path included).
func PlatformRoleKey(arn string) (string, error) {
	k, err := entitykey.AWS(arn)
	if err != nil {
		return "", fmt.Errorf("platform role %q: %w", arn, err)
	}
	if !strings.HasPrefix(k, "aws:arn:") || !strings.Contains(k, ":iam::") || !strings.Contains(k, ":role/") {
		return "", fmt.Errorf("platform role %q is not an IAM role ARN (arn:aws:iam::<account>:role/<name>)", arn)
	}
	return k, nil
}

// isPlatform reports whether a session's issuer is a registered platform
// role ARN.
func (e *Engine) isPlatform(issuer string) bool {
	// Recorded whether or not a platform role is configured, so a later
	// --platform-role change finds the answers it touches.
	e.link(store.LinkRole, RoleLinkValue(issuer))
	if issuer == "" || len(e.platform) == 0 {
		return false
	}
	k, err := entitykey.AWS(issuer)
	return err == nil && e.platform[k]
}

func (e *Engine) awsService(a *timeline.Actor) Result {
	svc := a.SourceIdentity
	ev := "identity type AWSService: " + svc + " called on its own behalf"
	if i := strings.Index(a.IssuerARN, ":role/aws-service-role/"); i >= 0 {
		rest := a.IssuerARN[i+len(":role/aws-service-role/"):]
		svc, _, _ = strings.Cut(rest, "/")
		ev = "a session of the service-linked role " + a.IssuerARN + ", which only " + svc + " can assume"
	}
	return Result{ActorKind: KindAutomation, ActorID: svc, Confidence: High, Rule: RuleAWSService, Evidence: []string{ev}}
}

// ssoReserved is the IAM path IAM Identity Center creates its roles under.
// IAM reserves /aws-reserved/ for AWS, so an account owner cannot create a role
// there; that, not the AWSReservedSSO_ name, is what makes the session name
// trustworthy (confirmed on a real trail; see docs/real-cloudtrail-shapes.md).
const ssoReserved = ":role/aws-reserved/sso.amazonaws.com/"

func ssoSession(a *timeline.Actor) (Result, bool) {
	reserved := strings.Contains(a.IssuerARN, ssoReserved) && strings.HasPrefix(roleName(a.IssuerARN), "AWSReservedSSO_")
	proven := a.OnBehalfOfUserID != "" && a.IdentityStoreARN != ""
	if !proven && (!reserved || a.AssertedIdentity == "") {
		return Result{}, false
	}
	r := Result{ActorKind: KindPerson, ActorID: firstNonEmpty(a.AssertedIdentity, a.OnBehalfOfUserID), Confidence: High, Rule: RuleSSOSession}
	if reserved {
		r.Evidence = append(r.Evidence,
			"IAM Identity Center session: the issuer "+a.IssuerARN+" is under /aws-reserved/sso.amazonaws.com/, where only Identity Center creates roles")
	}
	if a.AssertedIdentity != "" {
		r.Evidence = append(r.Evidence, fmt.Sprintf("Identity Center sets the role session name to the signed-in user: %q", a.AssertedIdentity))
	}
	if proven {
		if key, err := personKey(a.IdentityStoreARN, a.OnBehalfOfUserID); err == nil {
			r.PersonKey = key
		}
		r.Evidence = append(r.Evidence, "the record names the Identity Center user (onBehalfOf.userId "+a.OnBehalfOfUserID+" in "+a.IdentityStoreARN+")")
	}
	return r, true
}

func (e *Engine) iamUser(arn, via string) Result {
	user := nameOnlyIAM(arn)
	e.link(store.LinkIAMUser, user)
	var ev []string
	if via != "" {
		ev = append(ev, via)
	}
	if p, tag, ok := e.owners.Owner(arn); ok {
		return Result{ActorKind: KindPerson, ActorID: p, Confidence: Low, Rule: RuleIAMUserOwnerTag,
			Evidence: append(ev, fmt.Sprintf("IAM user %s has the tag %s=%s; tags are set by whoever administers the user, so the link is low confidence", arn, tag, p)),
			origin:   []string{user}}
	}
	r := unattributed(ReasonIAMUserNoOwner, append(ev, "IAM user "+arn+" has no owner or email tag that names a person")...)
	r.origin = []string{user}
	return r
}

// RoleLinkValue is the one form a role is stored under in the link index
// (ADR-0022 section 3): the ARN without its IAM path, lowercased, as
// sameRole compares roles. The recorder and every configuration diff use
// it, so a link written by one is found by the other.
func RoleLinkValue(arn string) string {
	if n, _, ok := entitykey.SplitIAMPath(arn); ok {
		arn = n
	}
	return strings.ToLower(arn)
}

// session returns the session that issued key for a call made by the role
// issuer at time at. The call must not precede the issue (beyond clock
// skew), and when several records claim the key the latest issued before
// the call wins.
//
// An AWS access key ID can appear again on a later, unrelated session, so
// the key alone does not name one session. A session that assumed a role
// other than issuer (the call's sessionIssuer) did not sign the call and is
// set aside before the latest is chosen; the newest one set aside is
// returned as other, for the evidence, when no session is left. Sessions
// that assume no role (GetSessionToken, GetFederationToken) and calls with
// no issuer are not checked. A call after its session's expiration by the
// same role is still joined, with a note in the evidence (lateNote): AWS
// refuses expired credentials, so such a record points at a clock or data
// problem.
//
// The lookup first asks for the sessions that could have signed the call
// (issued within MaxSessionLifetime plus skew before it); only when none of
// those is left does it ask again with no lower bound, to find an expired
// session. Any session in the first window is later than every session
// outside it, so the answer is the same as one unbounded lookup.
func (e *Engine) session(key, issuer string, at time.Time) (s timeline.Session, ok bool, other *timeline.Session) {
	if key == "" {
		return timeline.Session{}, false, nil
	}
	to := at.Add(sessionSkew)
	s, ok, other = latestOfRole(e.lookupSessions(key, at.Add(-store.MaxSessionLifetime-sessionSkew), to, false), issuer)
	if ok {
		return s, true, nil
	}
	s, ok, older := latestOfRole(e.lookupSessions(key, time.Time{}, to, true), issuer)
	if ok {
		return s, true, nil
	}
	if other == nil {
		other = older
	}
	return timeline.Session{}, false, other
}

// latestOfRole picks the latest session in cands that assumed issuer (see
// sameRole), and returns the latest of the others as other.
func latestOfRole(cands []timeline.Session, issuer string) (best timeline.Session, found bool, other *timeline.Session) {
	for i := range cands {
		c := &cands[i]
		if !sameRole(c.RoleARN, issuer) {
			if other == nil || c.IssuedAt.After(other.IssuedAt) {
				other = c
			}
			continue
		}
		if !found || c.IssuedAt.After(best.IssuedAt) {
			best, found = *c, true
		}
	}
	return best, found, other
}

// sameRole reports whether a session that assumed role could have signed a
// call whose sessionIssuer is issuer. Either side empty means there is
// nothing to compare (a session that assumes no role, or a record without
// a session issuer), so it is not a mismatch. Role names are unique within
// an account regardless of case, and an AssumeRole request may name the
// role without its path, so the account and the role name decide, without
// case or path.
func sameRole(role, issuer string) bool {
	if role == "" || issuer == "" || strings.EqualFold(role, issuer) {
		return true
	}
	r, _, okR := entitykey.SplitIAMPath(role)
	i, _, okI := entitykey.SplitIAMPath(issuer)
	return okR && okI && strings.EqualFold(r, i)
}

// serviceAccountSubject starts the token subject of a Kubernetes service
// account: system:serviceaccount:<namespace>:<name>.
const serviceAccountSubject = "system:serviceaccount:"

// ServiceAccount is the Kubernetes service account that made a call, as
// <cluster issuer>:system:serviceaccount:<namespace>:<name>, or "" when the
// records do not prove one. The proof is the call's own access key, issued by
// an AssumeRoleWithWebIdentity whose token subject, which the cluster signs,
// names the account. The issuer is part of the name because two clusters can
// each have the same namespace and account. A session found by its ARN, or a
// role the service account went on to assume, gives "": Attribute explains
// those at a lower confidence, and a link has no room for one. So does a call
// dated after its session expired, which AWS refuses: its record is wrong
// somewhere. Only calls by a role that a web identity assumed cost a session
// lookup.
func (e *Engine) ServiceAccount(a *timeline.Actor, at time.Time) string {
	if a.Type != "AssumedRole" || !e.podRoles[a.IssuerARN] {
		return ""
	}
	s, ok, _ := e.session(a.AccessKeyID, a.IssuerARN, at)
	if !ok || s.Kind != timeline.SessionWebIdentity || s.Provider == "" || lateNote(&s, at) != "" {
		return ""
	}
	ns, name, ok := strings.Cut(strings.TrimPrefix(s.Subject, serviceAccountSubject), ":")
	if !ok || ns == "" || name == "" || !strings.HasPrefix(s.Subject, serviceAccountSubject) {
		return ""
	}
	return webIdentity(s.Provider, s.Subject, "").ActorID
}

// lookupSessions runs one session lookup and counts it; an error is kept
// for Err and reads as no session.
func (e *Engine) lookupSessions(key string, from, to time.Time, unbounded bool) []timeline.Session {
	var start time.Time
	if e.tel != nil {
		start = time.Now()
	}
	e.link(store.LinkAccessKey, key)
	ss, err := e.lookup(key, from, to)
	if e.tel != nil {
		e.tel.lookup(time.Since(start), len(ss), unbounded, err != nil)
	}
	if err != nil {
		e.setErr(err)
		return nil
	}
	return ss
}

// sessionByARN is the fallback join for a role session whose access key no
// stored session issued: the session with the call's exact assumed-role
// ARN. One AWS operation can sign calls with several keys of the same
// session ARN (a StackSet operation's DeleteStack and DeleteRole), and only
// one of the AssumeRole records may have been read. A session name can be
// reused, though, so the join is made only when exactly one session with
// that ARN, issued before the call, was still valid at its time (by its
// recorded expiration); the result says the match is by ARN and is capped
// at low. With more than one candidate the call stays unattributed and the
// reason says the match is ambiguous. With none, without stays as it is.
func (e *Engine) sessionByARN(a *timeline.Actor, at time.Time, depth int, without Result) Result {
	cands := e.lookupByARN(a.SourceIdentity, at.Add(-store.MaxSessionLifetime-sessionSkew), at.Add(sessionSkew))
	var live, unknown []timeline.Session
	for _, s := range cands {
		switch {
		case s.Expires.IsZero():
			unknown = append(unknown, s)
		case !at.After(s.Expires.Add(sessionSkew)):
			live = append(live, s)
		}
	}
	switch {
	case len(live) == 1 && len(unknown) == 0:
		s := live[0]
		r := e.fromSession(a, s, depth)
		r.walk.add(without.walk)
		r.walk.arnJoins++
		weak := fmt.Sprintf("no session that issued access key %s was read; the call was joined instead to the only session with its exact ARN %s that was valid at its time: event %s, issued %s, expiring %s, access key %s. "+
			"A role session name can be reused, so this match is weaker than an access key join",
			firstNonEmpty(a.AccessKeyID, "(none in the record)"), a.SourceIdentity, s.EventID, s.IssuedAt.UTC().Format(time.RFC3339), s.Expires.UTC().Format(time.RFC3339), s.AccessKeyID)
		r.Evidence = append([]string{weak}, r.Evidence...)
		if r.Attributed() {
			r.Rule = RuleSessionARN
			r.Confidence = capAt(r.Confidence, Low)
			r.Evidence = append(r.Evidence, "joined by session ARN, not by access key, so at most low")
		}
		return r
	case len(live)+len(unknown) > 1:
		return e.agreeingSessions(a, append(live, unknown...), depth, without)
	case len(unknown) == 1:
		r := without
		r.Evidence = append(slices.Clone(r.Evidence), "one session with the call's exact ARN "+a.SourceIdentity+" was read (event "+unknown[0].EventID+
			"), but its record gives no expiration, so whether it was still valid is not known and it is not joined")
		return r
	}
	return without
}

// agreeingSessions decides a call that more than one session with its
// exact ARN could have signed. A role session name can be reused, so the
// call cannot be joined to one of them. But when every candidate is
// attributed to the same actor (the same identity kind and id, and for a
// repo the same ref and ids), the call came from that actor whichever
// session signed it: a pod that renewed its web identity session, for
// example, holds two valid sessions with one ARN, both from one service
// account. The call is then attributed under session_arn_agree, capped at
// low, and the evidence names the sessions. If any candidate leads
// elsewhere or to no actor, the call stays unattributed
// (ambiguous_session_arn) and the evidence lists what each could be.
func (e *Engine) agreeingSessions(a *timeline.Actor, cands []timeline.Session, depth int, without Result) Result {
	slices.SortStableFunc(cands, func(x, y timeline.Session) int { return y.IssuedAt.Compare(x.IssuedAt) })
	results := make([]Result, len(cands))
	agree := true
	for i := range cands {
		results[i] = e.fromSession(a, cands[i], depth)
		if !results[i].Attributed() || !sameActor(&results[0], &results[i]) {
			agree = false
		}
	}
	events := make([]string, len(cands))
	for i := range cands {
		events[i] = cands[i].EventID
	}
	if agree {
		r := results[0]
		r.walk.add(without.walk)
		r.walk.arnAgreed++
		r.Evidence = append([]string{fmt.Sprintf("no session that issued access key %s was read; %d sessions with the call's exact ARN %s could have been valid at its time (events %s), "+
			"and every one of them leads to the same actor, %s, so the call came from that actor whichever session signed it. The newest session's chain is shown",
			firstNonEmpty(a.AccessKeyID, "(none in the record)"), len(cands), a.SourceIdentity, strings.Join(events, ", "), r.Actor())}, r.Evidence...)
		r.Rule = RuleSessionARNAgree
		r.Confidence = capAt(r.Confidence, Low)
		r.Evidence = append(r.Evidence, fmt.Sprintf("found through %d sessions that share one session ARN and agree on the actor, not by access key, so at most low", len(cands)))
		return r
	}
	r := without
	r.walk.arnAmbiguous++
	r.Unattributed = ReasonAmbiguousSessionARN
	r.Evidence = append(slices.Clone(r.Evidence), fmt.Sprintf("%d sessions with the call's exact ARN %s could have been valid at its time; a role session name can be reused, and they do not all lead to the same actor, so the call is linked to none of them",
		len(cands), a.SourceIdentity))
	r.Evidence = append(r.Evidence, "the sessions could lead to: "+candidateActors(cands, results))
	return r
}

// maxCandidatesListed caps the possible actors an ambiguous result lists.
const maxCandidatesListed = 5

// candidateActors says, for the evidence, which actor each candidate
// session leads to.
func candidateActors(cands []timeline.Session, results []Result) string {
	parts := make([]string, 0, min(len(cands), maxCandidatesListed)+1)
	for i := range cands {
		if i == maxCandidatesListed {
			parts = append(parts, fmt.Sprintf("and %d more", len(cands)-maxCandidatesListed))
			break
		}
		who := "no actor (" + results[i].Unattributed + ")"
		if results[i].Attributed() {
			who = string(results[i].ActorKind) + " " + results[i].Actor()
		}
		parts = append(parts, "event "+cands[i].EventID+": "+who)
	}
	return strings.Join(parts, "; ")
}

// sameActor reports whether two attributed results name the same actor.
func sameActor(x, y *Result) bool {
	return x.ActorKind == y.ActorKind && x.ActorID == y.ActorID && x.Ref == y.Ref && x.OwnerID == y.OwnerID &&
		x.RepoID == y.RepoID && x.PersonKey == y.PersonKey && x.ActorIsPlatform == y.ActorIsPlatform
}

// lookupByARN runs one session lookup by session ARN, counted with the
// lookups by key; an error is kept for Err and reads as no session.
func (e *Engine) lookupByARN(arn string, from, to time.Time) []timeline.Session {
	e.link(store.LinkSessionARN, arn)
	if e.byARN == nil {
		return nil
	}
	var start time.Time
	if e.tel != nil {
		start = time.Now()
	}
	ss, err := e.byARN(arn, from, to)
	if e.tel != nil {
		e.tel.lookup(time.Since(start), len(ss), false, err != nil)
		e.tel.SessionARNLookups.Add(1)
	}
	if err != nil {
		e.setErr(err)
		return nil
	}
	return ss
}

// lateNote is the evidence for a call made after its session expired.
func lateNote(s *timeline.Session, at time.Time) string {
	if s.Expires.IsZero() || !at.After(s.Expires.Add(sessionSkew)) {
		return ""
	}
	return "the call is dated " + at.UTC().Format(time.RFC3339) + ", after the session expired at " + s.Expires.UTC().Format(time.RFC3339) + "; AWS refuses expired keys, so a clock or record problem is likely"
}

func (e *Engine) fromSession(a *timeline.Actor, s timeline.Session, depth int) Result {
	issued := fmt.Sprintf("access key %s was issued by %s (event %s, %s)", s.AccessKeyID, stsCall[s.Kind], s.EventID, s.IssuedAt.UTC().Format(time.RFC3339))
	switch s.Kind {
	case timeline.SessionWebIdentity:
		return webIdentity(s.Provider, s.Subject, issued)
	case timeline.SessionSAML:
		return saml(s.Provider, s.Subject, issued)
	}
	if depth >= maxHops {
		return unattributed(ReasonChainTooDeep, issued, fmt.Sprintf("the chain is longer than %d sessions", maxHops))
	}
	inner := e.actor(&s.Caller, s.IssuedAt, depth+1)
	inner.walk.hops++
	hop := firstNonEmpty(s.RoleARN, s.SessionARN, a.IssuerARN)
	if !inner.Attributed() {
		if inner.Unattributed != ReasonChainTooDeep {
			inner.Unattributed = ReasonChainUnattributed
		}
		inner.Evidence = append([]string{issued}, inner.Evidence...)
		return inner
	}
	inner.Via = append(inner.Via, hop)
	inner.Evidence = append(inner.Evidence, issued+", called by "+firstNonEmpty(s.Caller.SourceIdentity, s.Caller.Type))
	if inner.Rule == RuleAWSService && len(inner.Via) == 1 {
		inner.Evidence = append(inner.Evidence, "the AWS service "+inner.ActorID+" made the call as role "+hop+
			" (a role it assumed, such as a function's execution role): the role says which workload acted, and the service stays the actor")
	}
	if inner.Rule != RuleIAMUserOwnerTag || s.Kind == timeline.SessionAssumeRole {
		inner.Rule = RuleRoleChain
		inner.Confidence = capAt(inner.Confidence, Medium)
		inner.Evidence = append(inner.Evidence, "found by walking the session chain; sessionIssuer shows only the last role, so at most medium")
	}
	return inner
}

var stsCall = map[string]string{
	timeline.SessionAssumeRole: "AssumeRole", timeline.SessionWebIdentity: "AssumeRoleWithWebIdentity",
	timeline.SessionSAML: "AssumeRoleWithSAML", timeline.SessionFederationToken: "GetFederationToken",
	timeline.SessionToken: "GetSessionToken",
}

func isGitHub(provider string) bool {
	return strings.Contains(provider, "token.actions.githubusercontent.com")
}

// ghSubject is a parsed GitHub Actions token subject.
type ghSubject struct {
	Repo, Ref       string // owner/repo, without ids; the git ref when the subject names one
	OwnerID, RepoID string // set only by the immutable form
}

// githubSubject parses a GitHub Actions token subject in either form:
//
//	repo:<owner>/<repo>:ref:<ref>                          (plain)
//	repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref>     (immutable)
//
// The context after the repo may also be :environment:<name>,
// :pull_request, and so on. GitHub uses the immutable form for repos
// created, renamed or transferred after 2026-07-15, and for older repos
// that opt in. "@" cannot appear in owner or repo names, so a suffix of
// "@" and digits is the numeric id; any other "@" makes the subject
// unparseable.
func githubSubject(sub string) (ghSubject, bool) {
	rest, ok := strings.CutPrefix(sub, "repo:")
	if !ok {
		return ghSubject{}, false
	}
	path, ctx, _ := strings.Cut(rest, ":")
	owner, repo, ok := strings.Cut(path, "/")
	if !ok {
		return ghSubject{}, false
	}
	owner, ownerID, ok1 := splitGitHubID(owner)
	repo, repoID, ok2 := splitGitHubID(repo)
	if !ok1 || !ok2 || owner == "" || repo == "" {
		return ghSubject{}, false
	}
	s := ghSubject{Repo: owner + "/" + repo, OwnerID: ownerID, RepoID: repoID}
	if r, ok := strings.CutPrefix(ctx, "ref:"); ok {
		s.Ref = r
	}
	return s, true
}

// splitGitHubID splits "name@123" into "name" and "123". A name without
// "@" has no id. Anything else after "@" is not a GitHub id.
func splitGitHubID(part string) (name, id string, ok bool) {
	name, id, found := strings.Cut(part, "@")
	if !found {
		return part, "", true
	}
	if id == "" || strings.Trim(id, "0123456789") != "" {
		return "", "", false
	}
	return name, id, true
}

func webIdentity(provider, subject, how string) Result {
	if isGitHub(provider) {
		if s, ok := githubSubject(subject); ok {
			r := Result{ActorKind: KindRepo, ActorID: s.Repo, Ref: s.Ref, OwnerID: s.OwnerID, RepoID: s.RepoID, Confidence: High, Rule: RuleGitHubOIDC,
				Evidence: []string{how, fmt.Sprintf("GitHub signed the token subject %q, which names the repo", subject)}}
			if s.RepoID != "" || s.OwnerID != "" {
				r.Evidence = append(r.Evidence, fmt.Sprintf("immutable subject: owner id %s, repo id %s; GitHub never reuses these ids, so a deleted and re-created repo of the same name has a different id", firstNonEmpty(s.OwnerID, "not given"), firstNonEmpty(s.RepoID, "not given")))
			}
			if s.Ref == "" {
				r.Evidence = append(r.Evidence, "the subject names no git ref (an environment or pull request subject)")
			}
			r.Evidence = append(r.Evidence, "the commit is not in the token subject; set role-session-name gha@<owner>@<repo>@<sha> in the workflow to record it")
			return r
		}
	}
	if subject == "" {
		return unattributed(ReasonNoRule, how, "the web identity token subject is not in the record")
	}
	return Result{ActorKind: KindAutomation, ActorID: providerHost(provider) + ":" + subject, Confidence: Medium, Rule: RuleWebIdentity,
		Evidence: []string{how, fmt.Sprintf("token subject %q from %s; no rule says what that provider's subjects mean", subject, provider)}}
}

func saml(provider, subject, how string) Result {
	if subject == "" {
		return unattributed(ReasonNoRule, how, "the SAML subject is not in the record")
	}
	return Result{ActorKind: KindPerson, ActorID: subject, Confidence: High, Rule: RuleSAMLSession,
		Evidence: []string{how, fmt.Sprintf("the identity provider %s asserted the subject %q", provider, subject)}}
}

// sessionNameRE is the documented convention for a workflow's role session
// name: gha@<owner>@<repo>@<commit>. GitHub owner and repo names cannot
// contain @, so the parts split cleanly.
var sessionNameRE = regexp.MustCompile(`^gha@([A-Za-z0-9-]+)@([A-Za-z0-9._-]+)@([0-9a-f]{7,40})$`)

func ciRole(a *timeline.Actor) Result {
	via := "the session came from GitHub Actions OIDC (" + firstNonEmpty(a.IdentityProvider, "a role seen assumed through GitHub OIDC") + ")"
	miss := "the AssumeRoleWithWebIdentity record that issued access key " + a.AccessKeyID + " was not read, so the token subject (repo and ref) is not known"
	if m := sessionNameRE.FindStringSubmatch(a.AssertedIdentity); m != nil {
		return Result{ActorKind: KindRepo, ActorID: m[1] + "/" + m[2], Commit: m[3], Confidence: Medium, Rule: RuleGitHubSessionName,
			Evidence: []string{via, miss, fmt.Sprintf("role session name %q follows the gha@<owner>@<repo>@<commit> convention; the workflow chose it, so medium", a.AssertedIdentity)}}
	}
	return Result{ActorKind: KindAutomation, ActorID: a.IssuerARN, Confidence: Medium, Rule: RuleCIRole,
		Evidence: []string{via, miss, "only the CI role " + a.IssuerARN + " is known"}}
}

func unattributed(reason string, evidence ...string) Result {
	return Result{ActorKind: KindUnknown, Confidence: None, Rule: RuleUnattributed, Unattributed: reason, Evidence: slices.Clone(evidence)}
}

func roleName(arn string) string {
	if i := strings.LastIndexByte(arn, '/'); i >= 0 {
		return arn[i+1:]
	}
	return ""
}

func accountOf(arn string) string {
	if p := strings.Split(arn, ":"); len(p) >= 5 {
		return p[4]
	}
	return arn
}

func providerHost(provider string) string {
	if i := strings.Index(provider, "oidc-provider/"); i >= 0 {
		return provider[i+len("oidc-provider/"):]
	}
	return provider
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
