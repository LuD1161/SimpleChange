// Package attrib answers who made a change, through which path, and whether
// it was planned in code. It works on stored facts (timeline rows and STS
// sessions) when the timeline is read, so a record that arrives late, or
// before the call that issued its credentials, changes the answer on the
// next read without rewriting anything.
//
// The rules run in a fixed order and the first that matches decides
// (docs/attribution.md). Every result carries an explicit confidence and
// human-readable evidence. When no rule can name an actor the result is
// unattributed, with a reason: a first-class answer, never a guess.
package attrib

// ActorKind is what the actor is.
type ActorKind string

// Actor kinds.
const (
	KindPerson     ActorKind = "person"     // a human; ActorID is the user name or email the identity source gives
	KindRepo       ActorKind = "repo"       // a CI pipeline; ActorID is owner/name, Ref the git ref
	KindAutomation ActorKind = "automation" // an AWS service, another provider's web identity, or a CI role whose run is not known
	KindPlatform   ActorKind = "platform"   // your own remediation automation's role (ActorIsPlatform); ActorID is the role name
	KindRoot       ActorKind = "root"       // the account root user; ActorID is the account id
	KindUnknown    ActorKind = "unknown"    // unattributed: see Result.Unattributed
)

// Confidence is how sure the attribution is.
type Confidence string

// Confidences, most certain first.
const (
	High   Confidence = "high"
	Medium Confidence = "medium"
	Low    Confidence = "low"
	None   Confidence = "none"
)

var confRank = map[Confidence]int{High: 3, Medium: 2, Low: 1, None: 0}

// capAt returns the lower of two confidences.
func capAt(c, limit Confidence) Confidence {
	if confRank[c] > confRank[limit] {
		return limit
	}
	return c
}

// Paths: how the change reached AWS.
const (
	PathConsole    = "console"
	PathAPI        = "api"
	PathCI         = "ci"
	PathAWSService = "aws_service"
)

// Tri is a yes, no or unknown answer.
type Tri string

// Tri values.
const (
	Yes     Tri = "yes"
	No      Tri = "no"
	Unknown Tri = "unknown"
)

// Result is the attribution of one event. Its JSON form is the contract
// other components read (the unexplained-changes page among them): fields
// are only ever added.
type Result struct {
	ActorKind ActorKind `json:"actor_kind"`
	ActorID   string    `json:"actor_id,omitempty"`
	// Ref and Commit name the git ref and commit of a repo actor, when
	// known.
	Ref    string `json:"ref,omitempty"`
	Commit string `json:"commit,omitempty"`
	// OwnerID and RepoID are GitHub's numeric owner and repo ids, from an
	// immutable OIDC subject (repo:<owner>@<owner_id>/<repo>@<repo_id>).
	// Unlike names, they are never reused.
	OwnerID string `json:"owner_id,omitempty"`
	RepoID  string `json:"repo_id,omitempty"`
	// PersonKey is set only when the record proves the person in the sense
	// of docs/adr/0003-entity-change-timeline.md (an IAM Identity Center session carrying
	// onBehalfOf.userId and identityStoreArn): the key person timelines
	// may merge on. Attribution names people without it; merging needs it.
	PersonKey  string     `json:"person_key,omitempty"`
	Confidence Confidence `json:"confidence"`
	// Rule is the rule that decided (Rules), or "unattributed".
	Rule string `json:"rule"`
	// Path is how the change reached AWS: console, api, ci or aws_service.
	Path string `json:"path"`
	// Via lists the roles walked from the actor to the change, first hop
	// first, when the actor was found through a chain of sessions.
	Via []string `json:"via,omitempty"`
	// InvokedBy is the AWS service that made the call
	// (userIdentity.invokedBy, such as cloudformation.amazonaws.com), when
	// the record names one and the caller is not that service itself. It
	// says how the change was made. It is never the actor, and it never
	// raises the confidence: the actor, or the unattributed reason, is
	// still about the identity whose credentials the service used.
	InvokedBy string `json:"invoked_by,omitempty"`
	// Evidence says, in plain sentences, what the result rests on.
	Evidence []string `json:"evidence"`
	// Unattributed is why no actor could be named; set only when ActorKind
	// is unknown.
	Unattributed string `json:"unattributed_reason,omitempty"`
	// ClickOps: a successful change made from a console session
	// (sessionCredentialFromConsole; on S3, which never sets it, a console
	// additionalEventData.referrer or a bracketed browser user agent; or a
	// console user agent on records older than eventVersion 1.08; or an
	// Identity Center session joined to the management account's Federate;
	// or, at medium confidence, an Identity Center session calling from a
	// browser on a record without the console flag).
	ClickOps bool `json:"clickops"`
	// ClickOpsConfidence is how sure the ClickOps finding is, set only
	// when ClickOps is: high when the record or a joined Federate says
	// console, medium when the only sign is an Identity Center session
	// calling from a browser on a record without the console flag.
	ClickOpsConfidence Confidence `json:"clickops_confidence,omitempty"`
	// ManagedInCode says whether a resource the event changed is in
	// Terraform state; unknown without a state index.
	ManagedInCode Tri    `json:"managed_in_code"`
	CodeAddress   string `json:"code_address,omitempty"`
	// PlannedInCode: a change to a resource in Terraform state, made by CI.
	PlannedInCode Tri `json:"planned_in_code"`
	// ActorIsPlatform is set when the actor is your own remediation
	// automation's role: the caller's session was issued by a role ARN
	// registered with --platform-role. Detection ignores such changes by
	// default, so your remediation's own fixes never raise an alert.
	ActorIsPlatform bool `json:"actor_is_platform"`

	// walk counts what the engine found on the way to this result, for
	// telemetry; it is not part of the contract.
	walk walkCounts
	// origin is the IAM users the answer's walk ended at (name-only
	// ARNs): a manual row on such a user also covers role chains it
	// started. Stored with the answer.
	origin []string
}

// walkCounts are the outcome counters of one attribution walk. They ride
// on the result and reach telemetry once, for the result returned, so
// candidates resolved and set aside (agreeingSessions) are not counted.
type walkCounts struct {
	hops, joins, misses, roleMismatches, arnJoins, arnAgreed, arnAmbiguous int
}

func (w *walkCounts) add(o walkCounts) {
	w.hops += o.hops
	w.joins += o.joins
	w.misses += o.misses
	w.roleMismatches += o.roleMismatches
	w.arnJoins += o.arnJoins
	w.arnAgreed += o.arnAgreed
	w.arnAmbiguous += o.arnAmbiguous
}

// Attributed reports whether an actor was named.
func (r *Result) Attributed() bool { return r.ActorKind != KindUnknown }

// ClickOpsManaged is the headline finding: a console change to a resource
// managed in code.
func (r *Result) ClickOpsManaged() bool { return r.ClickOps && r.ManagedInCode == Yes }

// Actor is the actor as one string: repo@ref for a repo with a ref,
// otherwise ActorID.
func (r *Result) Actor() string {
	if r.ActorKind == KindRepo && r.Ref != "" {
		return r.ActorID + "@" + r.Ref
	}
	return r.ActorID
}

// Rule names, in the order the engine tries them. RuleUnattributed is the
// result when none matches.
const (
	RuleAWSService        = "aws_service"
	RuleRoot              = "root"
	RulePlatformRole      = "platform_role"
	RuleSSOSession        = "sso_session"
	RuleGitHubOIDC        = "github_oidc"
	RuleSAMLSession       = "saml_session"
	RuleWebIdentity       = "web_identity"
	RuleRoleChain         = "role_chain"
	RuleSessionARN        = "session_arn_match"
	RuleSessionARNAgree   = "session_arn_agree"
	RuleGitHubSessionName = "github_session_name"
	RuleCIRole            = "ci_role"
	RuleIAMUserOwnerTag   = "iam_user_owner_tag"
	RuleUnattributed      = "unattributed"
)

// Rules lists every rule name, in order, then RuleUnattributed.
var Rules = []string{RuleManual, RuleAWSService, RuleRoot, RulePlatformRole, RuleSSOSession, RuleGitHubOIDC, RuleSAMLSession,
	RuleWebIdentity, RuleRoleChain, RuleSessionARN, RuleSessionARNAgree, RuleGitHubSessionName, RuleCIRole, RuleIAMUserOwnerTag, RuleUnattributed}

// Reasons an event is unattributed.
const (
	ReasonSelfAssertedSession = "self_asserted_session_name" // a role session whose only identity is a name the caller chose
	ReasonIAMUserNoOwner      = "iam_user_no_owner"          // an IAM user (or a session it issued) with no owner tag
	ReasonCrossAccount        = "cross_account_caller"       // another account called; its records are not here
	ReasonServiceForAccount   = "aws_service_for_account"    // an AWS service called for an account; who started it is not in the record
	ReasonChainUnattributed   = "chain_origin_unattributed"  // the session chain leads to an unattributed caller
	ReasonChainTooDeep        = "chain_too_deep"             // more session hops than the engine walks
	ReasonAmbiguousSessionARN = "ambiguous_session_arn"      // no session issued the key, and several that share the call's session ARN disagree
	ReasonNoIdentity          = "no_identity"                // the record carries no usable identity
	ReasonNoRule              = "no_rule"                    // an identity no rule covers
)

// ReasonDocs says what each unattributed reason means, for
// docs/attribution-rules.md.
var ReasonDocs = map[string]string{
	ReasonSelfAssertedSession: "A role session whose only identity is the session name, which whoever assumed the role chose, and no AssumeRole record for its key was read. The name is shown as evidence, never as the actor.",
	ReasonIAMUserNoOwner:      "An IAM user, or a session it issued, with no owner or email tag. Display-name tags are not read as a person.",
	ReasonCrossAccount:        "Another AWS account made the call (identity type AWSAccount, no invokedBy); its own records are not in the data read. The evidence names the account whose CloudTrail would show who acted.",
	ReasonServiceForAccount:   "An AWS service made the call for an account (identity type AWSAccount with userIdentity.invokedBy naming the service, as CloudFormation StackSets do when they assume the execution role). The record names only the service and the account, so who started the service's operation is not known; the service is not shown as the actor.",
	ReasonChainUnattributed:   "The session chain was walked back to a caller that is itself unattributed.",
	ReasonChainTooDeep:        "More than 5 session hops, or a loop: the walk stops.",
	ReasonNoIdentity:          "The record carries no identity type.",
	ReasonAmbiguousSessionARN: "No stored session issued the call's access key, and more than one session with the call's exact assumed-role ARN could have been valid at its time, and they do not all lead to the same actor (session_arn_agree). Role session names can be reused, so the call is linked to none of them; the evidence lists the actor each candidate leads to.",
	ReasonNoRule:              "An identity no rule covers, or an assume call whose record lacks the token or SAML subject.",
}

// Reasons lists every unattributed reason.
var Reasons = []string{ReasonSelfAssertedSession, ReasonIAMUserNoOwner, ReasonCrossAccount, ReasonServiceForAccount, ReasonChainUnattributed,
	ReasonChainTooDeep, ReasonAmbiguousSessionARN, ReasonNoIdentity, ReasonNoRule}

// RuleDocs says what each rule matches and the confidence it gives, for
// docs/attribution.md.
var RuleDocs = map[string][2]string{
	RuleManual:            {"high", "A manual row (`simple-change actor set`) names who used the call's access key, session ARN, IAM user (or a role chain it started), role or account in the call's time range; it is applied when the answer is read, over whatever the records said, and the evidence keeps both. Most specific principal first: access key, session ARN, IAM user, role, account."},
	RuleAWSService:        {"high", "An AWS service: identity type AWSService, or a session of a service-linked role (issuer under /aws-service-role/). Actor: the service principal."},
	RuleRoot:              {"high", "The account root user. Actor: the account id. The person behind root is not known."},
	RulePlatformRole:      {"high", "A session whose issuer is a role ARN registered with --platform-role: your own remediation automation's role. Matched on the full ARN, so a role of the same name in another account does not match. Actor kind platform; sets actor_is_platform."},
	RuleSSOSession:        {"high", "An IAM Identity Center session: the issuer is an AWSReservedSSO_ role under the reserved path /aws-reserved/sso.amazonaws.com/, which only Identity Center can create, and the session name is the user name Identity Center set. Console and CLI alike; when the management account's trail is read, the session's Federate (console) or GetRoleCredentials (CLI) decides the path. A role merely named AWSReservedSSO_ elsewhere does not match."},
	RuleGitHubOIDC:        {"high", "A GitHub Actions OIDC session: the call's access key was issued by AssumeRoleWithWebIdentity from token.actions.githubusercontent.com, whose token subject repo:<owner>/<repo>:ref:<ref>, or the immutable repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref>, names the repo and ref (ids are stripped from the repo name and kept as owner_id and repo_id). The assume call itself matches too."},
	RuleSAMLSession:       {"high", "A SAML session: the access key was issued by AssumeRoleWithSAML, whose SAML subject (NameID) the identity provider asserted."},
	RuleWebIdentity:       {"medium", "A web identity session from a provider other than GitHub Actions. Actor: the provider and token subject."},
	RuleRoleChain:         {"capped at medium", "The access key was issued by AssumeRole (or GetFederationToken) called by another identity; the engine attributes that caller and walks on. Each hop is listed in via. Capped at medium: sessionIssuer shows only the last role."},
	RuleSessionARN:        {"capped at low", "No stored session issued the call's access key, but exactly one stored session has the call's exact assumed-role ARN and was valid at the call's time (issued before it, not yet expired by its recorded expiration, with 5 minutes of clock skew): the call is joined to that session and its caller is attributed as for an access key join. The evidence says the match is by ARN. Capped at low, because a role session name can be reused; with two or more candidates see session_arn_agree."},
	RuleSessionARNAgree:   {"capped at low", "No stored session issued the call's access key, and more than one stored session has the call's exact assumed-role ARN and could have been valid at its time, but every one of them is attributed to the same actor (same kind and id; for a repo also the same ref and ids; for a person the same person key): the call came from that actor whichever session signed it, as when a workload renews its web identity session under one session name. The evidence lists the sessions and shows the newest one's chain. Capped at low. If any candidate leads to another actor or to none, the call stays unattributed (ambiguous_session_arn)."},
	RuleGitHubSessionName: {"medium", "A GitHub OIDC session (webIdFederationData names GitHub) with no issuing record read, whose role session name follows the documented convention gha@<owner>@<repo>@<commit>. The workflow chose the name, so medium."},
	RuleCIRole:            {"medium", "A GitHub OIDC session with no issuing record read and no session-name convention: only the CI role is known. Actor: the role ARN."},
	RuleIAMUserOwnerTag:   {"low", "An IAM user, or a federated or MFA session it issued, whose owner or email tag names a person. Tags are set by whoever administers the user, so low."},
	RuleUnattributed:      {"none", "Nothing above matched. The result names the reason (Reasons) and the evidence that was there."},
}
