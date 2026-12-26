// Package timeline defines the stored facts of the entity change timeline
// (docs/adr/0003-entity-change-timeline.md): one Row per entity changed by one source event, and the
// coverage intervals that say which streams were read for which time span.
//
// A Row holds only what the source record says. Everything a later event can
// change (which person an identity belongs to, which lifetime of a reused name
// a row belongs to, the value before a change) is derived when reading, in
// package view, and is never stored here.
package timeline

import (
	"cmp"
	"encoding/json"
	"strings"
	"time"
)

// SourceCloudTrail is the source id of AWS CloudTrail rows.
const SourceCloudTrail = "aws.cloudtrail"

// Outcome says whether the source call succeeded. Only success rows are
// changes: failed rows are stored because a run of denied attempts is worth
// seeing, but they never move a value or start or end an incarnation.
type Outcome string

// Outcomes.
const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
)

// Mode is how a row reached us. Both modes share one write path; the mode is
// recorded only so the two paths can be measured separately.
type Mode string

// Ingest modes.
const (
	ModeBackfill Mode = "backfill"
	ModeLive     Mode = "live"
)

// Actions are the only verbs a row may carry (docs/adr/0003, "Actions"):
// create and delete start and end the subject's
// lifetime, and update is every other change, its paths saying what changed.
var Actions = []string{"create", "update", "delete"}

// Path ops. An absent op means OpSet.
const (
	OpSet    = "set"
	OpAdd    = "add"
	OpRemove = "remove"
)

// AnyPath is the path of a change whose record says only that something
// changed.
const AnyPath = "*"

// EventKey identifies one source event. Re-normalizing an event replaces all
// of its rows at once.
type EventKey struct {
	Org     string
	Source  string
	Tenant  string
	EventID string
}

// Key is the row key (docs/adr/0003): (org_id, source, source_tenant,
// source_event_id, subject). The tenant guards against two tenants of one
// source reusing an event id.
type Key struct {
	EventKey
	Subject string
}

// Changed is one changed path. There is no before value: it is derived when
// reading.
type Changed struct {
	Path string `json:"path"`
	// Op is set, add or remove; empty means set.
	Op string `json:"op,omitempty"`
	// After is the new value as the record carries it, when AfterKnown.
	// For a secret (Secret) it is never the value but its hint:
	// {"secret":true,"len":N,"hint":"abcd…wxyz","fp":"fp:<16 hex>"}
	// (package secret).
	After      json.RawMessage `json:"after,omitempty"`
	AfterKnown bool            `json:"after_known"`
	// Secret marks a path whose value is a secret: After holds a hint.
	Secret bool `json:"secret,omitempty"`
}

// Actor is who made the change, exactly as the record states it. No person
// key is stored: the person is resolved when reading.
type Actor struct {
	// SourceIdentity is the identity the record gives (userIdentity.arn for
	// CloudTrail, or the service or principal id when there is no ARN).
	SourceIdentity string `json:"source_identity"`
	// Type is the record's identity type (AssumedRole, IAMUser, Root, ...).
	Type string `json:"type,omitempty"`
	// AssertedIdentity is a name the caller chose, such as an AssumeRole
	// session name. Self-asserted: never proof of who the caller is.
	AssertedIdentity string `json:"asserted_identity,omitempty"`
	// IssuerARN is the role that issued the session, for role sessions.
	IssuerARN string `json:"issuer_arn,omitempty"`
	// OnBehalfOfUserID and IdentityStoreARN are the IAM Identity Center
	// fields that prove the person behind a session.
	OnBehalfOfUserID string `json:"on_behalf_of_user_id,omitempty"`
	IdentityStoreARN string `json:"identity_store_arn,omitempty"`
	// Evidence lists the record fields present that support a link.
	Evidence []string `json:"evidence,omitempty"`
	// AccessKeyID is the key that signed the call. Attribution joins it to
	// the STS call that issued it (Session).
	AccessKeyID string `json:"access_key_id,omitempty"`
	// UserName is userIdentity.userName where the record gives one: an IAM
	// user's name, or the token subject or SAML name of an STS assume call.
	UserName string `json:"user_name,omitempty"`
	// IdentityProvider is the web identity or SAML provider behind the
	// caller: userIdentity.identityProvider on an assume call, or
	// sessionContext.webIdFederationData.federatedProvider on the calls the
	// session makes.
	IdentityProvider string `json:"identity_provider,omitempty"`
	// ConsoleSignal says how the record shows a console session:
	// ConsoleSessionCredential (the top-level sessionCredentialFromConsole,
	// eventVersion 1.08 and later), ConsoleReferrer (an S3 record whose
	// additionalEventData.referrer is the console, since S3 records carry no
	// sessionCredentialFromConsole) or ConsoleUserAgent (a console or
	// sign-in user agent on an older record, or on an S3 record a bracketed
	// browser agent or the S3 console's own [S3Console/...]) or
	// ConsoleBrowserSSO (an Identity Center session calling from a browser
	// on a record without the flag, a medium-confidence signal). Empty when
	// none.
	ConsoleSignal string `json:"console_signal,omitempty"`
	// SessionCreatedAt is sessionContext.attributes.creationDate, kept only
	// for IAM Identity Center sessions (OnBehalfOfUserID set): attribution
	// joins such a session to the management account's sign-in record
	// (SessionSSOFederate or SessionSSORoleCredentials) by it.
	SessionCreatedAt time.Time `json:"session_created_at,omitzero"`
	// InvokedBy is userIdentity.invokedBy: the AWS service that made the
	// call (cloudformation.amazonaws.com when a stack operation did it),
	// kept for every identity type but AWSService, whose service is
	// already SourceIdentity. It says how the change was made, never who
	// started it.
	InvokedBy string `json:"invoked_by,omitempty"`
	// AccountID is userIdentity.accountId, kept only for identity type
	// AWSAccount (a call from another account, or an AWS service acting
	// for one), whose record names no ARN: it is the account whose own
	// records would show who acted.
	AccountID string `json:"account_id,omitempty"`
}

// SubjectFromErrorMessage is Row.SubjectFrom for a subject read from the
// record's errorMessage ("... is not authorized to perform: <action> on
// resource: <arn>").
const SubjectFromErrorMessage = "errorMessage"

// Console signals (Actor.ConsoleSignal).
const (
	ConsoleSessionCredential = "sessionCredentialFromConsole"
	ConsoleUserAgent         = "userAgent"
	ConsoleReferrer          = "console_referrer"
	// ConsoleBrowserSSO is a weaker signal: an IAM Identity Center session
	// calling from a browser (a Mozilla/ user agent) on a record that carries
	// no sessionCredentialFromConsole although its eventVersion has the
	// field. The console usually sets the field; some console calls do not.
	ConsoleBrowserSSO = "browser_sso"
)

// Session kinds: the STS call that issued a set of temporary credentials.
const (
	SessionAssumeRole      = "assume_role"
	SessionWebIdentity     = "web_identity"
	SessionSAML            = "saml"
	SessionFederationToken = "federation_token"
	SessionToken           = "session_token"
	// SessionSSOFederate and SessionSSORoleCredentials are not STS calls but
	// IAM Identity Center sign-ins, read from the management account's
	// trail: Federate when a user opens the AWS console for an account and
	// permission set, GetRoleCredentials when the CLI or an SDK gets
	// credentials for one. Their AccessKeyID is SSOSignInKey, not a key,
	// and their Subject is the identity-store user id.
	SessionSSOFederate        = "sso_federate"
	SessionSSORoleCredentials = "sso_role_credentials"
)

// SSOPermissionSet returns the permission set name in an IAM Identity
// Center role name, AWSReservedSSO_<permission set>_<suffix>; any other name
// is returned as is, since a sign-in record may give the bare permission set
// name, which can itself contain underscores.
func SSOPermissionSet(roleName string) string {
	rest, ok := strings.CutPrefix(roleName, "AWSReservedSSO_")
	if !ok {
		return roleName
	}
	if i := strings.LastIndexByte(rest, '_'); i > 0 {
		return rest[:i]
	}
	return rest
}

// SSOSignInKey is the AccessKeyID an Identity Center sign-in is stored and
// looked up under: the member account, the permission set name and the
// identity-store user id. A member-account session names all three
// (sessionIssuer and onBehalfOf), so it finds its sign-in by this key and a
// window around its creation time. No real access key has this form.
func SSOSignInKey(account, permissionSet, userID string) string {
	return "sso-sign-in:" + account + ":" + permissionSet + ":" + userID
}

// ssoReservedRole marks the IAM Identity Center roles in a member account
// (arn:aws:iam::<account>:role/aws-reserved/sso.amazonaws.com/...).
const ssoReservedRole = ":role/aws-reserved/sso.amazonaws.com/"

// SSOSignInKeyOf returns the SSOSignInKey an Identity Center session's calls
// look their sign-in up under, or "" when a is not such a session (no
// onBehalfOf user, no creation time, or an issuer that is not an Identity
// Center role). Attribution joins by it, and session pruning keeps the
// sign-ins it can reach, so both use this one definition.
func SSOSignInKeyOf(a *Actor) string {
	if a.OnBehalfOfUserID == "" || a.SessionCreatedAt.IsZero() || !strings.Contains(a.IssuerARN, ssoReservedRole) {
		return ""
	}
	account := ""
	if p := strings.Split(a.IssuerARN, ":"); len(p) >= 5 {
		account = p[4]
	}
	role := ""
	if i := strings.LastIndexByte(a.IssuerARN, '/'); i >= 0 {
		role = a.IssuerARN[i+1:]
	}
	ps := SSOPermissionSet(role)
	if account == "" || ps == "" {
		return ""
	}
	return SSOSignInKey(account, ps, a.OnBehalfOfUserID)
}

// Session is one successful STS call that issued temporary credentials: a
// stored fact, like a Row. Later calls signed with AccessKeyID belong to it,
// so attribution can walk from a change to whoever started the session, in
// whatever order the two records arrive. The session token itself is never
// stored.
type Session struct {
	Tenant      string    `json:"source_tenant"`
	EventID     string    `json:"source_event_id"`
	Kind        string    `json:"kind"`
	AccessKeyID string    `json:"access_key_id"`
	IssuedAt    time.Time `json:"issued_at"`
	Expires     time.Time `json:"expires,omitzero"`
	// RoleARN is the role assumed (requestParameters.roleArn).
	RoleARN string `json:"role_arn,omitempty"`
	// SessionName is the role session name or federated user name.
	SessionName string `json:"session_name,omitempty"`
	// SessionARN is the assumed-role or federated-user ARN the response gives.
	SessionARN string `json:"session_arn,omitempty"`
	// Caller is who made the STS call.
	Caller Actor `json:"caller"`
	// Provider is the web identity provider ARN or the SAML issuer.
	Provider string `json:"provider,omitempty"`
	// Subject is the web identity token's subject or the SAML NameID.
	Subject string `json:"subject,omitempty"`
}

// Row is one entity changed by one source event: the stored fact.
type Row struct {
	OrgID         string `json:"org_id"`
	Subject       string `json:"subject"`
	EntityKey     string `json:"entity_key"`
	EntityType    string `json:"entity_type"`
	Source        string `json:"source"`
	SourceTenant  string `json:"source_tenant"`
	SourceRegion  string `json:"source_region,omitempty"`
	SourceEventID string `json:"source_event_id"`
	// EventClass is the stream class the event belongs to (management or
	// data for CloudTrail); coverage is tracked per class.
	EventClass   string    `json:"event_class"`
	OccurredAt   time.Time `json:"occurred_at"`
	ObservedAt   time.Time `json:"observed_at"`
	Outcome      Outcome   `json:"outcome"`
	ErrorCode    string    `json:"error_code,omitempty"`
	Action       string    `json:"action"`
	SourceAction string    `json:"source_action"`
	Changed      []Changed `json:"changed,omitempty"`
	Actor        Actor     `json:"actor"`
	Related      []string  `json:"related,omitempty"`
	// SubjectPath is the IAM path of an IAM role, user or group as its create
	// response gives it ("/service/"). The subject itself stays name-only
	// (role/<name>), because later calls name only the role; the reader
	// gives each lifetime its full ARN from this.
	SubjectPath string `json:"subject_path,omitempty"`
	// SubjectFrom says where the subject came from when it is not the
	// request or response: SubjectFromErrorMessage for a failed call whose
	// record has no requestParameters, named by the resource ARN in its
	// standard authorization error. Empty otherwise.
	SubjectFrom string `json:"subject_from,omitempty"`
	CausationID string `json:"causation_id,omitempty"`
	RawRef      string `json:"raw_ref,omitempty"`
	// NormalizerVersion is the rule-set version that wrote the row.
	NormalizerVersion string `json:"normalizer_version"`
	IngestMode        Mode   `json:"ingest_mode"`
	// Unredacted marks a row written with redaction off (ingest
	// --no-redact): its changed values are as the record logged them,
	// secrets included, and none of them is a hint.
	Unredacted bool `json:"unredacted,omitempty"`
}

// Key returns the row key.
func (r *Row) Key() Key {
	return Key{EventKey: r.EventKey(), Subject: r.Subject}
}

// EventKey returns the key of the event the row came from.
func (r *Row) EventKey() EventKey {
	return EventKey{Org: r.OrgID, Source: r.Source, Tenant: r.SourceTenant, EventID: r.SourceEventID}
}

// Succeeded reports whether the row is a change.
func (r *Row) Succeeded() bool { return r.Outcome == OutcomeSuccess }

// Compare is the total order inside one source (docs/adr/0003, "Ordering"):
// (occurred_at, source, source_event_id), then tenant and subject so that
// the order is total even across tenants.
func Compare(a, b *Row) int {
	if c := a.OccurredAt.Compare(b.OccurredAt); c != 0 {
		return c
	}
	return cmp.Or(
		cmp.Compare(a.Source, b.Source),
		cmp.Compare(a.SourceEventID, b.SourceEventID),
		cmp.Compare(a.SourceTenant, b.SourceTenant),
		cmp.Compare(a.Subject, b.Subject),
	)
}

// CoverageStatus is the state of one coverage interval.
type CoverageStatus string

// Coverage statuses (docs/adr/0003, "Coverage").
const (
	CoverageBackfilled    CoverageStatus = "backfilled"
	CoverageNotBackfilled CoverageStatus = "not_backfilled"
	CoverageFailed        CoverageStatus = "failed"
	// CoverageEventsSeen marks a span in which the stream delivered events
	// of the account while one of its trails was stopped: evidence that the
	// trail the stream reads kept recording. It claims no coverage itself.
	CoverageEventsSeen CoverageStatus = "events_seen"
)

// Stream is one readable stream: a source, tenant, region and event class.
type Stream struct {
	Source     string `json:"source"`
	Tenant     string `json:"source_tenant"`
	Region     string `json:"region,omitempty"`
	EventClass string `json:"event_class"`
}

// Interval is a span of one stream with a status. From and To are inclusive.
type Interval struct {
	Stream
	From   time.Time      `json:"from"`
	To     time.Time      `json:"to"`
	Status CoverageStatus `json:"status"`
	Reason string         `json:"reason,omitempty"`
}
