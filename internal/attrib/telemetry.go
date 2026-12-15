package attrib

import (
	"sync/atomic"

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
	Events         atomic.Uint64 // events attributed
	Writes         atomic.Uint64 // of those, successful changes
	ClickOps       atomic.Uint64 // writes from a console session
	ClickOpsOnCode atomic.Uint64 // of those, to a resource managed in code
	ManagedUnknown atomic.Uint64 // writes whose resources no Terraform state index covers
	PlannedInCode  atomic.Uint64 // writes by CI to resources managed in code
	SessionJoins   atomic.Uint64 // access keys joined to the STS call that issued them
	SessionMisses  atomic.Uint64 // access keys looked up with no issuing STS call read
	ChainHops      atomic.Uint64 // session hops walked back to an earlier caller
	rules          [16]atomic.Uint64
	reasons        [16]atomic.Uint64
	confidence     [4]atomic.Uint64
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
			"clickops_on_code": t.ClickOpsOnCode.Load(), "managed_unknown": t.ManagedUnknown.Load(),
			"planned_in_code": t.PlannedInCode.Load(), "session_joins": t.SessionJoins.Load(),
			"session_misses": t.SessionMisses.Load(), "chain_hops": t.ChainHops.Load(),
		},
		"rule": {}, "confidence": {}, "unattributed_reason": {},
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
		{"attribution.totals.clickops", "Writes made from a console session (sessionCredentialFromConsole; on S3, a console referrer or bracketed browser user agent; a console user agent before eventVersion 1.08)."},
		{"attribution.totals.clickops_on_code", "Of those, writes to a resource in Terraform state: the headline finding."},
		{"attribution.totals.managed_unknown", "Writes whose resources no Terraform state index covers (all of them until the state index, board task T028, exists)."},
		{"attribution.totals.planned_in_code", "Writes by CI to resources in Terraform state."},
		{"attribution.totals.session_joins", "Access keys joined to the STS call that issued them."},
		{"attribution.totals.session_misses", "Access keys looked up whose issuing STS call was not read (outside the window, or not yet delivered)."},
		{"attribution.totals.chain_hops", "Session hops walked back to an earlier caller (AssumeRole, GetFederationToken)."},
		{"attribution.rule.<rule>", "Events each rule decided, unattributed included (docs/attribution.md lists the rules)."},
		{"attribution.confidence.<level>", "Events per confidence: high, medium, low, none."},
		{"attribution.unattributed_reason.<reason>", "Unattributed events per reason."},
	}
}
