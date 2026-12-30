package attrib

import (
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/view"
)

var personKey = view.PersonKey

var (
	ruleIndex   = indexOf(Rules)
	reasonIndex = indexOf(Reasons)
	confs       = []Confidence{High, Medium, Low, None}
)

func indexOf(names []string) map[string]int {
	m := make(map[string]int, len(names))
	for i, n := range names {
		m[n] = i
	}
	return m
}

// Telemetry counts what the engine concluded. Each Attribute call does a
// few atomic adds and no I/O; the counters are written once, in the run's
// telemetry summary. A nil *Telemetry counts nothing.
type Telemetry struct {
	Events   atomic.Uint64 // events attributed
	Writes   atomic.Uint64 // of those, successful changes
	ClickOps atomic.Uint64 // writes from a console session
	// ClickOpsMedium counts the ClickOps writes whose only sign is an
	// Identity Center session calling from a browser (ClickOpsConfidence
	// medium).
	ClickOpsMedium atomic.Uint64
	ClickOpsOnCode atomic.Uint64 // of those, to a resource managed in code
	ManagedUnknown atomic.Uint64 // writes whose resources no Terraform state index covers
	PlannedInCode  atomic.Uint64 // writes by CI to resources managed in code
	SessionJoins   atomic.Uint64 // access keys joined to the STS call that issued them
	SessionMisses  atomic.Uint64 // access keys looked up with no issuing STS call read
	// SessionRoleMismatches counts calls whose access key was found only on
	// sessions of another role, which are not joined (see Engine.session).
	SessionRoleMismatches atomic.Uint64
	ChainHops             atomic.Uint64 // session hops walked back to an earlier caller
	// SessionARNLookups counts fallback lookups by session ARN (made when
	// no session issued a role session's access key and no other rule named
	// an actor); SessionARNJoins the calls joined to the one session with
	// their ARN; SessionARNAgreed the calls more than one session with
	// their ARN could have signed, all leading to one actor
	// (session_arn_agree); SessionARNAmbiguous the calls left unattributed
	// because such sessions disagree.
	SessionARNLookups   atomic.Uint64
	SessionARNJoins     atomic.Uint64
	SessionARNAgreed    atomic.Uint64
	SessionARNAmbiguous atomic.Uint64
	// SessionLookups counts session lookups by access key (store reads);
	// SessionLookupRows the sessions they returned; SessionLookupsUnbounded
	// the second lookups, with no lower time bound, made when the first
	// found no session that could have signed the call; and
	// SessionLookupErrors the lookups that failed.
	SessionLookups          atomic.Uint64
	SessionLookupRows       atomic.Uint64
	SessionLookupsUnbounded atomic.Uint64
	SessionLookupErrors     atomic.Uint64
	// SSO* count IAM Identity Center sessions (one per user, account,
	// permission set and creation time, each counted once per engine) by
	// how they joined the management account's sign-in records: to a
	// Federate (console), to a GetRoleCredentials (CLI or SDK), to nothing
	// (the management account's trail was not read, or not that far), or
	// to both kinds at once (ambiguous; the record's own signals decide).
	SSOJoinedFederate        atomic.Uint64
	SSOJoinedRoleCredentials atomic.Uint64
	SSOUnjoined              atomic.Uint64
	SSOAmbiguous             atomic.Uint64
	sessionLookupUS          atomic.Uint64
	sessionLookupLat         [telemetry.LatencyBuckets]atomic.Uint64
	rules                    [16]atomic.Uint64
	reasons                  [16]atomic.Uint64
	confidence               [4]atomic.Uint64
}

func (t *Telemetry) count(r *Result) {
	if t == nil {
		return
	}
	t.Events.Add(1)
	t.rules[ruleIndex[r.Rule]].Add(1)
	if !r.Attributed() {
		t.reasons[reasonIndex[r.Unattributed]].Add(1)
	}
	for i, c := range confs {
		if c == r.Confidence {
			t.confidence[i].Add(1)
		}
	}
}

// lookup counts one session lookup: a few atomic adds, no I/O.
func (t *Telemetry) lookup(d time.Duration, rows int, unbounded, failed bool) {
	t.SessionLookups.Add(1)
	t.SessionLookupRows.Add(uint64(rows))
	if unbounded {
		t.SessionLookupsUnbounded.Add(1)
	}
	if failed {
		t.SessionLookupErrors.Add(1)
	}
	if d > 0 {
		t.sessionLookupUS.Add(uint64(d / time.Microsecond))
	}
	t.sessionLookupLat[telemetry.LatencyBucket(d)].Add(1)
}

// ssoSession counts one Identity Center session's join outcome; an empty
// outcome counts nothing.
func (t *Telemetry) ssoSession(outcome string) {
	if t == nil {
		return
	}
	switch outcome {
	case ssoJoinedFederate:
		t.SSOJoinedFederate.Add(1)
	case ssoJoinedRoleCredentials:
		t.SSOJoinedRoleCredentials.Add(1)
	case ssoUnjoined:
		t.SSOUnjoined.Add(1)
	case ssoAmbiguous:
		t.SSOAmbiguous.Add(1)
	}
}

// CountWrite records the flags of a write's result. Attribute does not call
// it, because one event may be attributed more than once in a read; callers
// count each event once.
func (t *Telemetry) CountWrite(r *Result) {
	if t == nil {
		return
	}
	t.Writes.Add(1)
	if r.ClickOps {
		t.ClickOps.Add(1)
		if r.ClickOpsConfidence == Medium {
			t.ClickOpsMedium.Add(1)
		}
		if r.ManagedInCode == Yes {
			t.ClickOpsOnCode.Add(1)
		}
	}
	if r.ManagedInCode == Unknown {
		t.ManagedUnknown.Add(1)
	}
	if r.PlannedInCode == Yes {
		t.PlannedInCode.Add(1)
	}
}

// Snapshot returns the counters as the "attribution" object of the
// telemetry summary: totals, per rule, per confidence and per unattributed
// reason.
func (t *Telemetry) Snapshot() map[string]map[string]uint64 {
	if t == nil {
		return nil
	}
	out := map[string]map[string]uint64{
		"totals": {
			"events": t.Events.Load(), "writes": t.Writes.Load(), "clickops": t.ClickOps.Load(),
			"clickops_medium":  t.ClickOpsMedium.Load(),
			"clickops_on_code": t.ClickOpsOnCode.Load(), "managed_unknown": t.ManagedUnknown.Load(),
			"planned_in_code": t.PlannedInCode.Load(), "session_joins": t.SessionJoins.Load(),
			"session_misses": t.SessionMisses.Load(), "session_role_mismatches": t.SessionRoleMismatches.Load(), "chain_hops": t.ChainHops.Load(),
			"session_arn_lookups": t.SessionARNLookups.Load(), "session_arn_joins": t.SessionARNJoins.Load(),
			"session_arn_agreed": t.SessionARNAgreed.Load(), "session_arn_ambiguous": t.SessionARNAmbiguous.Load(),
			"session_lookups": t.SessionLookups.Load(), "session_lookup_rows": t.SessionLookupRows.Load(),
			"session_lookups_unbounded": t.SessionLookupsUnbounded.Load(), "session_lookup_errors": t.SessionLookupErrors.Load(),
			"session_lookup_us_sum":        t.sessionLookupUS.Load(),
			"sso_sessions_joined_federate": t.SSOJoinedFederate.Load(), "sso_sessions_joined_get_role_credentials": t.SSOJoinedRoleCredentials.Load(),
			"sso_sessions_unjoined": t.SSOUnjoined.Load(), "sso_sessions_ambiguous": t.SSOAmbiguous.Load(),
		},
		"rule": {}, "confidence": {}, "unattributed_reason": {}, "session_lookup_latency_us_histogram": {},
	}
	for i := range t.sessionLookupLat {
		if v := t.sessionLookupLat[i].Load(); v > 0 {
			out["session_lookup_latency_us_histogram"][telemetry.LatencyLabel(i)] = v
		}
	}
	for i, n := range Rules {
		out["rule"][n] = t.rules[i].Load()
	}
	for i, n := range Reasons {
		out["unattributed_reason"][n] = t.reasons[i].Load()
	}
	for i, c := range confs {
		out["confidence"][string(c)] = t.confidence[i].Load()
	}
	return out
}

// TelemetryFields documents the counters, for docs/telemetry.md.
func TelemetryFields() [][2]string {
	return [][2]string{
		{"attribution.totals.events", "Events attributed (each event once per run)."},
		{"attribution.totals.writes", "Of those, successful changes."},
		{"attribution.totals.clickops", "Writes made from a console session (sessionCredentialFromConsole; on S3, a console referrer or bracketed browser user agent; a console user agent before eventVersion 1.08; or an Identity Center session joined to the management account's Federate; or an Identity Center session calling from a browser on a record without the console flag)."},
		{"attribution.totals.clickops_medium", "Of those, writes whose only sign is an Identity Center session calling from a browser (Mozilla/ user agent, no invokedBy) on a record without sessionCredentialFromConsole: clickops_confidence medium."},
		{"attribution.totals.clickops_on_code", "Of those, writes to a resource in Terraform state: the headline finding."},
		{"attribution.totals.managed_unknown", "Writes whose resources no loaded Terraform state covers (all of them when no state is configured)."},
		{"attribution.totals.planned_in_code", "Writes by CI to resources in Terraform state."},
		{"attribution.totals.session_joins", "Access keys joined to the STS call that issued them."},
		{"attribution.totals.session_misses", "Access keys looked up whose issuing STS call was not read (outside the window, or not yet delivered)."},
		{"attribution.totals.session_role_mismatches", "Of session_misses, calls whose access key was found only on sessions that assumed a different role than the one that made the call. An access key ID can appear again on a later, unrelated session, so those sessions are not joined; the evidence names the one set aside."},
		{"attribution.totals.chain_hops", "Session hops walked back to an earlier caller (AssumeRole, GetFederationToken)."},
		{"attribution.totals.session_arn_lookups", "Fallback lookups by session ARN (store.SessionsByARN): made for a role session whose access key no stored session issued, when no other rule named an actor."},
		{"attribution.totals.session_arn_joins", "Of those, calls joined to the only session with their exact ARN valid at their time (rule session_arn_match, at most low)."},
		{"attribution.totals.session_arn_agreed", "Calls more than one session with their exact ARN could have signed, all attributed to the same actor: named under rule session_arn_agree, at most low."},
		{"attribution.totals.session_arn_ambiguous", "Calls left unattributed because more than one session with their ARN could have been valid and they do not all lead to the same actor (reason ambiguous_session_arn)."},
		{"attribution.totals.session_lookups", "Session lookups by access key and issue-time window (store.SessionsByKey): sessions are read per access key as events are attributed, never loaded whole. Includes one lookup per Identity Center session for its management-account sign-in."},
		{"attribution.totals.session_lookup_rows", "Sessions those lookups returned (about one per lookup that finds its session; an access key ID can appear again on a later, unrelated session, so sometimes more)."},
		{"attribution.totals.session_lookups_unbounded", "Of session_lookups, second lookups with no lower time bound, made when no session issued within 36 hours before the call was found (to join an expired session, or to confirm a miss)."},
		{"attribution.totals.session_lookup_errors", "Session lookups that failed; the command then fails."},
		{"attribution.totals.session_lookup_us_sum", "Total session lookup latency in microseconds (divide by session_lookups for the mean)."},
		{"attribution.totals.sso_sessions_joined_federate", "IAM Identity Center sessions joined to the management account's Federate (a console sign-in) for the same user, account and permission set, within 5 seconds of the session's creation: their writes are ClickOps."},
		{"attribution.totals.sso_sessions_joined_get_role_credentials", "Identity Center sessions joined to the management account's GetRoleCredentials (credentials for the CLI or an SDK): not console sessions."},
		{"attribution.totals.sso_sessions_unjoined", "Identity Center sessions with no sign-in found (the management account's trail was not read, or not for that time): the record's own console signals decide, as before."},
		{"attribution.totals.sso_sessions_ambiguous", "Identity Center sessions with both a Federate and a GetRoleCredentials in the window: not joined, the record's own console signals decide."},
		{"attribution.session_lookup_latency_us_histogram.<le>", "Session lookups by latency, in the power-of-two microsecond buckets serve uses (lt_1, lt_2, lt_4, ... ge_67108864)."},
		{"attribution.rule.<rule>", "Events each rule decided, unattributed included (docs/attribution.md lists the rules)."},
		{"attribution.confidence.<level>", "Events per confidence: high, medium, low, none."},
		{"attribution.unattributed_reason.<reason>", "Unattributed events per reason."},
	}
}
