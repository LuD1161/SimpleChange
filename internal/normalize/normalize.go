// Package normalize turns CloudTrail records into timeline rows using the
// reviewed rule set. It writes facts only: the subject as the record names
// it, the actor's source identity and evidence, the new values the record
// carries. It never resolves a person, an incarnation or a before value.
package normalize

import (
	"strconv"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/entitykey"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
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
	Unclassified               // a write the rule set does not list
)

// Normalizer applies one rule set.
type Normalizer struct {
	Rules *rules.Set
	Org   string
	Mode  timeline.Mode
	Tel   *telemetry.Ingest // nil switches telemetry off
	// Hinter fingerprints secret values; nil records them as not in the log.
	Hinter *secret.Hinter
}

// Normalize returns the rows for one record. observedAt is when we ingested
// it; rawRef points at the raw record.
func (n *Normalizer) Normalize(rec *cloudtrail.Record, rawRef string, observedAt time.Time) ([]timeline.Row, Result) {
	tel := n.Tel
	rule := n.Rules.Lookup(rec.EventSource, rec.EventName)
	switch {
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
	case rule == nil:
		tel.Unclassified(rec.EventSource, rec.EventName, rec.ReadOnly == nil)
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
	occurred := rec.EventTime.UTC()
	rows := make([]timeline.Row, 0, len(built))
	seen := make(map[string]bool, len(built))
	for _, b := range built {
		key, err := entitykey.AWS(b.Subject)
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
			Changed: changed, Actor: actor, Related: b.Related, SubjectPath: b.IAMPath,
			RawRef: rawRef, NormalizerVersion: n.Rules.NormalizerVersion, IngestMode: n.Mode,
		})
	}
	if tel != nil {
		switch {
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
	return rows, Change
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
	if ob := ui.OnBehalfOf; ob != nil {
		a.OnBehalfOfUserID, a.IdentityStoreARN = ob.UserID, ob.IdentityStoreArn
		if ob.UserID != "" {
			a.Evidence = append(a.Evidence, "userIdentity.onBehalfOf.userId")
		}
		if ob.IdentityStoreArn != "" {
			a.Evidence = append(a.Evidence, "userIdentity.onBehalfOf.identityStoreArn")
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
// browser's in brackets. Older records lack the field, so a console or
// sign-in user agent is read instead: a secondary signal, used only there.
func ConsoleSignal(rec *cloudtrail.Record) string {
	switch {
	case rec.SessionCredentialFromConsole == "true":
		return timeline.ConsoleSessionCredential
	case rec.EventSource == "s3.amazonaws.com" && consoleReferrer(rec.AdditionalEventData):
		return timeline.ConsoleReferrer
	case rec.EventSource == "s3.amazonaws.com" && strings.HasPrefix(rec.UserAgent, "[Mozilla/"):
		return timeline.ConsoleUserAgent
	case !hasConsoleField(rec.EventVersion) && ConsoleUserAgent(rec.UserAgent):
		return timeline.ConsoleUserAgent
	}
	return ""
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
// console and sign-in service names CloudTrail writes for console calls, or
// a browser.
func ConsoleUserAgent(ua string) bool {
	switch {
	case ua == "signin.amazonaws.com", ua == "console.amazonaws.com", ua == "AWS Internal":
		return true
	case strings.HasPrefix(ua, "console.") && strings.HasSuffix(ua, ".amazonaws.com"):
		return true
	}
	return strings.HasPrefix(ua, "Mozilla/")
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
