// Package normalize turns CloudTrail records into timeline rows using the
// reviewed rule set. It writes facts only: the subject as the record names
// it, the actor's source identity and evidence, the new values the record
// carries. It never resolves a person, an incarnation or a before value.
package normalize

import (
	"strconv"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Result says what the normalizer made of one record.
type Result int

// Results.
const (
	Change       Result = iota // the rule set lists the call as a change; rows may be empty if no subject could be built
	ReadOnly                   // a read with no rule
	NotChange                  // the rule set lists the call as not a change
	Unclassified               // a write the rule set does not list, not written
	NoRule                     // a write the rule set does not list, kept as a no-rule row
	Ignored                    // a write on the rule set's reviewed ignore list
)

// Writes reports whether the result has rows to store.
func (r Result) Writes() bool { return r == Change || r == NoRule }

// Normalizer applies one rule set.
type Normalizer struct {
	Rules *rules.Set
	Org   string
	Mode  timeline.Mode
	Tel   *telemetry.Ingest // nil switches telemetry off
	// Hinter fingerprints secret values; nil records them as not in the log.
	Hinter *secret.Hinter
	// RawSummary keeps the short form of each change's record
	// (rules.Set.RawSummary) instead of a full copy.
	RawSummary bool
	// RawPointer turns a row's raw_ref into the place its record can be read
	// again from (an absolute path, the S3 object a local file is a copy
	// of); nil keeps raw_ref.
	RawPointer func(rawRef string) string
}

// ignored reports whether the call is on the ignore list, counting it by
// name when it is.
func (n *Normalizer) ignored(eventSource, eventName string) bool {
	i, ok := n.Rules.IgnoredIndex(eventSource, eventName)
	if ok {
		n.Tel.Ignored(i)
	}
	return ok
}

// Normalize returns the rows for one record. observedAt is when we ingested
// it; rawRef points at the raw record.
func (n *Normalizer) Normalize(rec *cloudtrail.Record, rawRef string, observedAt time.Time) ([]timeline.Row, Result) {
	tel := n.Tel
	rule := n.Rules.Lookup(rec.EventSource, rec.EventName)
	switch {
	case rule != nil && rule.Ignorable && n.ignored(rec.EventSource, rec.EventName):
		// The deployment's config left out a call whose rule allows it.
		return nil, Ignored
	case rule == nil && rec.IsReadOnly():
		if tel != nil {
			tel.EventsReadOnly.Add(1)
		}
		return nil, ReadOnly
	case rule == nil && rec.ReadOnly == nil && n.Rules.InferredRead(rec.EventName):
		// Older records lack readOnly; a Describe/Get/List name is a read.
		if tel != nil {
			tel.EventsReadOnly.Add(1)
			tel.EventsReadOnlyInferred.Add(1)
		}
		return nil, ReadOnly
	case rule == nil && n.Rules.ReadByName(rec.EventName):
		// A List or Describe call changes nothing, even when AWS logs it
		// with readOnly false.
		if tel != nil {
			tel.EventsReadOnly.Add(1)
			tel.EventsReadOnlyByName.Add(1)
		}
		return nil, ReadOnly
	case rule == nil && n.ignored(rec.EventSource, rec.EventName):
		return nil, Ignored
	case rule == nil:
		tel.Unclassified(rec.EventSource, rec.EventName, rec.ReadOnly == nil)
		if rows, evidence := n.noRule(rec, rawRef, observedAt); len(rows) > 0 {
			if tel != nil {
				tel.EventsNoRule.Add(1)
			}
			n.count(rows, timeline.OutcomeSuccess, "", nil, evidence)
			return rows, NoRule
		}
		return nil, Unclassified
	case !rule.Change:
		if tel != nil {
			tel.EventsNotChange.Add(1)
		}
		return nil, NotChange
	}
	if tel != nil {
		tel.EventsClassified.Add(1)
	}
	built, errs := rule.Build(rec, n.Hinter)
	actor, evidence := ActorOf(rec)
	outcome := timeline.OutcomeSuccess
	if rec.ErrorCode != "" {
		outcome = timeline.OutcomeFailure
	}
	subjectFrom := ""
	if outcome == timeline.OutcomeFailure && rec.RequestParameters == nil {
		// A denied call's record drops requestParameters; its standard
		// authorization error still names the resource. It wins over a
		// subject the rule built without them: a fallback such as
		// CreateAccessKey's "no userName means the caller" assumes a
		// request the record no longer shows.
		if arn, ok := DeniedResource(rec, rule.EventName); ok {
			if b := rule.BuildForResource(rec, arn, n.Hinter); len(b) > 0 {
				built, errs, subjectFrom = b, nil, timeline.SubjectFromErrorMessage
			}
		}
	}
	occurred := rec.EventTime.UTC()
	rows := make([]timeline.Row, 0, len(built))
	seen := make(map[string]bool, len(built))
	for _, b := range built {
		key, err := n.Rules.EntityKey(b.EntityType, b.Subject)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if seen[b.Subject] { // one row per subject per event
			continue
		}
		seen[b.Subject] = true
		changed := b.Changes
		if len(changed) == 0 && b.Action != "create" && b.Action != "delete" {
			// The log says only that something changed.
			changed = []timeline.Changed{{Path: timeline.AnyPath}}
		}
		rows = append(rows, timeline.Row{
			OrgID: n.Org, Subject: b.Subject, EntityKey: key, EntityType: b.EntityType,
			Source: timeline.SourceCloudTrail, SourceTenant: rec.RecipientAccountID, SourceRegion: rec.AWSRegion,
			SourceEventID: rec.EventID, EventClass: rec.EventClass(),
			OccurredAt: occurred, ObservedAt: observedAt.UTC(),
			Outcome: outcome, ErrorCode: rec.ErrorCode,
			Action: b.Action, SourceAction: rec.EventName,
			Changed: changed, Actor: actor, Related: b.Related, SubjectPath: b.IAMPath, SubjectFrom: subjectFrom,
			RawRef: rawRef, NormalizerVersion: n.Rules.NormalizerVersion, IngestMode: n.Mode, Unredacted: n.Hinter.Verbatim(),
		})
	}
	if len(rows) == 0 && len(errs) > 0 && outcome == timeline.OutcomeSuccess {
		// The rule could not name its subject from this record (a field
		// the rule reads is missing or has a shape it does not expect).
		// The write still happened: keep it as a no-rule row rather than
		// drop it.
		if nr, _ := n.noRule(rec, rawRef, observedAt); len(nr) > 0 {
			if tel != nil {
				tel.EventsSubjectError.Add(1)
				tel.EventsNoRule.Add(1)
			}
			n.count(nr, outcome, "", nil, evidence)
			return nr, NoRule
		}
	}
	n.count(rows, outcome, subjectFrom, errs, evidence)
	return rows, Change
}

// DeniedResource returns the resource a failed call's error message names,
// when the message has the standard authorization form
//
//	User: <caller ARN> is not authorized to perform: <service>:<action> on resource: <resource>
//
// optionally followed by " because ..." or " with ...", and <action> is the
// call's own (eventName, the rule's name for a versioned one). <resource>
// is an ARN, or, from IAM, IAM's short form "user <name>", "role <name>" or
// "group <name>", which is that IAM name in the record's account. An IAM
// role, user or group ARN is returned name-only, as subjects are. Any other
// message returns false: free text is never read.
func DeniedResource(rec *cloudtrail.Record, eventName string) (string, bool) {
	msg, ok := strings.CutPrefix(rec.ErrorMessage, "User")
	if !ok {
		return "", false
	}
	msg = strings.TrimPrefix(msg, ":")
	caller, msg, ok := strings.Cut(strings.TrimPrefix(msg, " "), " is not authorized to perform: ")
	if !ok || !strings.HasPrefix(caller, "arn:") || strings.ContainsAny(caller, " \t") {
		return "", false
	}
	action, msg, ok := strings.Cut(msg, " on resource: ")
	if !ok {
		return "", false
	}
	if _, name, ok := strings.Cut(action, ":"); !ok || name != eventName {
		return "", false
	}
	var res string
	if strings.HasPrefix(msg, "arn:") {
		res, msg, _ = strings.Cut(msg, " ")
	} else {
		kind, rest, ok := strings.Cut(msg, " ")
		if !ok || rec.EventSource != "iam.amazonaws.com" || (kind != "user" && kind != "role" && kind != "group") {
			return "", false
		}
		var name string
		name, msg, _ = strings.Cut(rest, " ")
		if !iamName(name) || rec.RecipientAccountID == "" {
			return "", false
		}
		res = "arn:" + rec.Partition() + ":iam::" + rec.RecipientAccountID + ":" + kind + "/" + name
	}
	if msg != "" && !strings.HasPrefix(msg, "because ") && !strings.HasPrefix(msg, "with ") {
		return "", false
	}
	if strings.Count(res, ":") < 5 {
		return "", false
	}
	if nameOnly, _, iam := entitykey.SplitIAMPath(res); iam {
		res = nameOnly
	}
	return res, true
}

// iamName reports whether s is a valid IAM user, role or group name: 1 to
// 128 of letters, digits and +=,.@_-.
func iamName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !isAlnum(string(r)) && !strings.ContainsRune("+=,.@_-", r) {
			return false
		}
	}
	return true
}

// ActorOf returns the actor facts of a record and its evidence kind.
func ActorOf(rec *cloudtrail.Record) (timeline.Actor, int) {
	ui := &rec.UserIdentity
	a := timeline.Actor{SourceIdentity: ui.ARN, Type: ui.Type, IssuerARN: rec.IssuerARN(),
		AccessKeyID: ui.AccessKeyID, UserName: ui.UserName, IdentityProvider: ui.IdentityProvider, ConsoleSignal: ConsoleSignal(rec)}
	if sc := ui.SessionContext; sc != nil && sc.WebIDFederationData != nil && a.IdentityProvider == "" {
		a.IdentityProvider = sc.WebIDFederationData.FederatedProvider
	}
	if a.SourceIdentity == "" {
		a.SourceIdentity = firstNonEmpty(ui.InvokedBy, ui.PrincipalID, ui.Type)
	}
	if ui.Type != "AWSService" {
		// An AWSService record's invokedBy is the caller itself
		// (SourceIdentity); on any other identity it is the service that
		// made the call with that identity's credentials.
		a.InvokedBy = ui.InvokedBy
	}
	if ui.Type == "AWSAccount" {
		a.AccountID = ui.AccountID
	}
	if ob := ui.OnBehalfOf; ob != nil {
		a.OnBehalfOfUserID, a.IdentityStoreARN = ob.UserID, ob.IdentityStoreArn
		if ob.UserID != "" {
			a.Evidence = append(a.Evidence, "userIdentity.onBehalfOf.userId")
		}
		if ob.IdentityStoreArn != "" {
			a.Evidence = append(a.Evidence, "userIdentity.onBehalfOf.identityStoreArn")
		}
	}
	if a.OnBehalfOfUserID != "" && ui.SessionContext != nil {
		// Only Identity Center sessions keep their creation time: it joins
		// them to the management account's sign-in (Federate or
		// GetRoleCredentials). A date that does not parse is left out.
		if t, err := time.Parse(time.RFC3339, ui.SessionContext.Attributes.CreationDate); err == nil {
			a.SessionCreatedAt = t.UTC()
		}
	}
	if a.IssuerARN != "" {
		a.Evidence = append(a.Evidence, "userIdentity.sessionContext.sessionIssuer.arn")
	}
	if rec.SessionCredentialFromConsole == "true" {
		a.Evidence = append(a.Evidence, "sessionCredentialFromConsole")
	}
	if ui.Type == "AssumedRole" {
		if i := strings.LastIndexByte(ui.ARN, '/'); i >= 0 && strings.Contains(ui.ARN, ":assumed-role/") {
			a.AssertedIdentity = ui.ARN[i+1:]
		}
	}
	switch {
	case a.OnBehalfOfUserID != "" && a.IdentityStoreARN != "":
		return a, telemetry.EvidenceIdentityCenter
	case ui.Type == "Root":
		return a, telemetry.EvidenceRoot
	case ui.Type == "AWSService" || ui.InvokedBy != "" || strings.Contains(a.IssuerARN, ":role/aws-service-role/"):
		return a, telemetry.EvidenceService
	case ui.Type == "IAMUser":
		return a, telemetry.EvidenceIAMUser
	case a.AssertedIdentity != "":
		return a, telemetry.EvidenceSessionName
	}
	return a, telemetry.EvidenceOther
}

// ConsoleSignal says how a record shows that the call came from a console
// session. The top-level sessionCredentialFromConsole decides from
// eventVersion 1.08 on, where its absence means false, except on S3: real
// S3 records from a console session never carry the field, while calls to
// other services from the same session do. An S3 record instead names the
// console in additionalEventData.referrer, and its user agent is the
// browser's in brackets (older S3 records: the S3 console's own agent,
// [S3Console/...]). Older records lack the field, so a console or sign-in
// user agent is read instead: a secondary signal, used only there.
//
// From 1.08 on, a record without the field can still come from the console:
// some console calls (IAM among them) are logged without it. So an IAM
// Identity Center session that calls from a browser (a Mozilla/ user agent,
// no invokedBy) is read as a console call too, as the weaker
// ConsoleBrowserSSO signal. Only Identity Center sessions count: their
// credentials are handed out for the console or the CLI, and a CLI or SDK
// never sends a browser's agent. Cognito calls never count on a user agent
// alone: an application's own web front end calls Cognito from a browser
// with no console in sight.
func ConsoleSignal(rec *cloudtrail.Record) string {
	switch {
	case rec.SessionCredentialFromConsole == "true":
		return timeline.ConsoleSessionCredential
	case cognitoSource(rec.EventSource):
		return ""
	case rec.EventSource == "s3.amazonaws.com" && consoleReferrer(rec.AdditionalEventData):
		return timeline.ConsoleReferrer
	case rec.EventSource == "s3.amazonaws.com" && (strings.HasPrefix(rec.UserAgent, "[Mozilla/") || serviceConsoleAgent(rec.UserAgent)):
		return timeline.ConsoleUserAgent
	case !hasConsoleField(rec.EventVersion) && ConsoleUserAgent(rec.UserAgent):
		return timeline.ConsoleUserAgent
	case hasConsoleField(rec.EventVersion) && rec.SessionCredentialFromConsole == "" &&
		strings.HasPrefix(rec.UserAgent, "Mozilla/") && rec.UserIdentity.InvokedBy == "" && identityCenterSession(&rec.UserIdentity):
		return timeline.ConsoleBrowserSSO
	}
	return ""
}

// cognitoSource reports whether a call went to Amazon Cognito (user pools
// or identity pools), whose browser traffic is an application's own.
func cognitoSource(src string) bool {
	return src == "cognito-idp.amazonaws.com" || src == "cognito-identity.amazonaws.com"
}

// ssoReservedPath is the IAM path IAM Identity Center creates its roles
// under; IAM reserves /aws-reserved/ for AWS.
const ssoReservedPath = ":role/aws-reserved/sso.amazonaws.com/"

// identityCenterSession reports whether the caller is an IAM Identity Center
// session: its issuer is an AWSReservedSSO_ role under the reserved path
// (directly, or under a region segment), or
// the record carries the identity-store user (onBehalfOf).
func identityCenterSession(ui *cloudtrail.UserIdentity) bool {
	if ui.OnBehalfOf != nil && ui.OnBehalfOf.UserID != "" && ui.OnBehalfOf.IdentityStoreArn != "" {
		return true
	}
	if ui.SessionContext == nil || ui.SessionContext.SessionIssuer == nil {
		return false
	}
	arn := ui.SessionContext.SessionIssuer.ARN
	_, rest, ok := strings.Cut(arn, ssoReservedPath)
	if !ok {
		return false
	}
	// The role sits directly under the path, or under a region segment
	// (.../sso.amazonaws.com/us-east-1/AWSReservedSSO_...).
	name := rest[strings.LastIndex(rest, "/")+1:]
	return strings.HasPrefix(name, "AWSReservedSSO_")
}

// consoleReferrer reports whether additionalEventData.referrer is an AWS
// console origin: https://console.aws.amazon.com/ or a regional
// https://<region>.console.aws.amazon.com/.
func consoleReferrer(extra map[string]any) bool {
	ref, _ := extra["referrer"].(string)
	host, ok := strings.CutPrefix(ref, "https://")
	if !ok {
		return false
	}
	host, _, _ = strings.Cut(host, "/")
	return host == "console.aws.amazon.com" || strings.HasSuffix(host, ".console.aws.amazon.com")
}

// hasConsoleField reports whether records of this eventVersion carry
// sessionCredentialFromConsole when it is true (1.08 and later).
func hasConsoleField(v string) bool {
	major, minor, ok := strings.Cut(v, ".")
	if !ok {
		return false
	}
	ma, err1 := strconv.Atoi(major)
	mi, err2 := strconv.Atoi(minor)
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > 1 || (ma == 1 && mi >= 8)
}

// ConsoleUserAgent reports whether a user agent is the AWS console's: the
// console and sign-in service names CloudTrail writes for console calls, a
// browser, or a service console's own agent (serviceConsoleAgent).
func ConsoleUserAgent(ua string) bool {
	switch {
	case ua == "signin.amazonaws.com", ua == "console.amazonaws.com", ua == "AWS Internal":
		return true
	case strings.HasPrefix(ua, "console.") && strings.HasSuffix(ua, ".amazonaws.com"):
		return true
	case strings.HasPrefix(ua, "Mozilla/"):
		return true
	}
	return serviceConsoleAgent(ua)
}

// serviceConsoleAgent reports whether a user agent names a service console
// as one of its product tokens. Older records show the S3 console as
// "[S3Console/0.4]", or with the SDK the console used inside the brackets
// ("[S3Console/0.4, aws-internal/3 aws-sdk-java/...]"), and other consoles
// as a token such as AWSLambdaConsole/... after aws-internal/3. Only the
// names S3Console and AWS<Service>Console count: an SDK or CLI agent
// (aws-sdk-java/..., aws-cli/..., Boto3/...) has neither, so free-form
// suffixes an application adds are not read as a console.
func serviceConsoleAgent(ua string) bool {
	ua = strings.TrimSuffix(strings.TrimPrefix(ua, "["), "]")
	for _, tok := range strings.FieldsFunc(ua, func(r rune) bool { return r == ' ' || r == ',' }) {
		name, _, ok := strings.Cut(tok, "/")
		if !ok {
			continue
		}
		base, ok := strings.CutSuffix(name, "Console")
		if !ok {
			continue
		}
		if base == "S3" {
			return true
		}
		if svc, ok := strings.CutPrefix(base, "AWS"); ok && svc != "" && isAlnum(svc) {
			return true
		}
	}
	return false
}

func isAlnum(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// count records one event's rows in telemetry.
func (n *Normalizer) count(rows []timeline.Row, outcome timeline.Outcome, subjectFrom string, errs []error, evidence int) {
	tel := n.Tel
	if tel == nil {
		return
	}
	switch {
	case len(rows) > 0 && subjectFrom != "":
		tel.EventsFailedSubjectFromError.Add(1)
	case len(rows) == 0 && outcome == timeline.OutcomeFailure:
		// A failed call that names its subject only in the response
		// (a failed create) leaves no row: nothing was created.
		tel.EventsFailedNoSubject.Add(1)
	case len(errs) > 0:
		tel.EventsSubjectError.Add(1)
	}
	for i := range rows {
		r := &rows[i]
		tel.Evidence(evidence)
		if r.IngestMode == timeline.ModeLive {
			// A backfill row's lag is the age of the file, not the
			// delay of the pipeline.
			tel.Lag(r.ObservedAt.Sub(r.OccurredAt))
		}
		if !r.Succeeded() {
			tel.RowsFailedOutcome.Add(1)
			continue
		}
		tel.RowsSuccess.Add(1)
		unknown := false
		for _, c := range r.Changed {
			unknown = unknown || !c.AfterKnown
			switch {
			case c.Secret && c.AfterKnown:
				tel.SecretsHinted.Add(1)
			case c.Secret:
				tel.SecretsNotInLog.Add(1)
			}
		}
		if unknown {
			tel.RowsAfterUnknown.Add(1)
		}
	}
}

// noRule builds the rows for a successful management write that has no rule
// (or whose rule could not name a subject): one per resource ARN in the
// record's resources list, or one account-scoped row when there is none.
// Each row is entity type rules.NoRuleEntityType, action update, and says
// only that something changed (timeline.AnyPath): the time, the caller and
// the call are facts, what changed is not in any rule. A failed call, a
// data event, an AWS service event or a record without an explicit
// readOnly=false gets no row: a failed call changed nothing, data events
// (object reads and writes, function invokes) are not configuration, and a
// record that does not say it is a write is not presumed to be one.
func (n *Normalizer) noRule(rec *cloudtrail.Record, rawRef string, observedAt time.Time) ([]timeline.Row, int) {
	if !n.Rules.KeepsNoRule() || rec.ErrorCode != "" || rec.ReadOnly == nil || *rec.ReadOnly ||
		rec.EventClass() != "management" || rec.EventType == "AwsServiceEvent" {
		return nil, 0
	}
	type subj struct{ arn, path string }
	var subjects []subj
	seen := map[string]bool{}
	for _, res := range rec.Resources {
		arn, path, _ := entitykey.SplitIAMPath(strings.TrimSpace(res.ARN))
		if path == "/" {
			path = ""
		}
		if arn == "" || seen[arn] {
			continue
		}
		if _, err := entitykey.AWS(arn); err != nil {
			continue
		}
		seen[arn] = true
		subjects = append(subjects, subj{arn, path})
	}
	if len(subjects) == 0 {
		subjects = append(subjects, subj{arn: "arn:" + rec.Partition() + ":" + rules.NoRuleNamespace + ":" + rec.AWSRegion + ":" +
			rec.RecipientAccountID + ":no-rule/" + rec.EventSource + "/" + rec.EventName})
	}
	actor, evidence := ActorOf(rec)
	occurred := rec.EventTime.UTC()
	rows := make([]timeline.Row, 0, len(subjects))
	for _, sb := range subjects {
		key, err := entitykey.AWS(sb.arn)
		if err != nil {
			continue
		}
		rows = append(rows, timeline.Row{
			OrgID: n.Org, Subject: sb.arn, EntityKey: key, EntityType: rules.NoRuleEntityType,
			Source: timeline.SourceCloudTrail, SourceTenant: rec.RecipientAccountID, SourceRegion: rec.AWSRegion,
			SourceEventID: rec.EventID, EventClass: rec.EventClass(),
			OccurredAt: occurred, ObservedAt: observedAt.UTC(), Outcome: timeline.OutcomeSuccess,
			Action: "update", SourceAction: rec.EventName,
			Changed: []timeline.Changed{{Path: timeline.AnyPath}}, Actor: actor, SubjectPath: sb.path,
			RawRef: rawRef, NormalizerVersion: n.Rules.NormalizerVersion, IngestMode: n.Mode, Unredacted: n.Hinter.Verbatim(),
		})
	}
	return rows, evidence
}
