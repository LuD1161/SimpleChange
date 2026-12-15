// Package unexplained finds the changes nobody can explain: changes with no
// attribution, attributed only below a confidence level, or made by hand in
// the AWS console (ClickOps). It is the read model behind the
// "Unexplained changes" API and page.
//
// The package consumes attribution through the small Attributor interface.
// The attribution engine (board task T030) plugs in there; until it lands,
// ReadTime stands in for it, using only what the stored row proves.
package unexplained

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// Actor kinds, as the attribution engine reports them.
const (
	ActorPerson     = "person"
	ActorRepo       = "repo"
	ActorAutomation = "automation"
	ActorRoot       = "root"
	ActorUnknown    = "unknown"
)

// Confidences, lowest first.
const (
	ConfidenceNone   = "none"
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

// confidenceRank orders confidences; an unknown value ranks as none.
func confidenceRank(c string) int {
	switch c {
	case ConfidenceLow:
		return 1
	case ConfidenceMedium:
		return 2
	case ConfidenceHigh:
		return 3
	}
	return 0
}

// ValidConfidence reports whether c is one of the four confidences.
func ValidConfidence(c string) bool {
	return c == ConfidenceNone || c == ConfidenceLow || c == ConfidenceMedium || c == ConfidenceHigh
}

// Tri-state answers for managed_in_code and planned_in_code. Unknown is the
// honest answer until a Terraform state index (board task T028) is loaded.
const (
	Yes     = "yes"
	No      = "no"
	Unknown = "unknown"
)

// ValidTri reports whether s is yes, no or unknown.
func ValidTri(s string) bool { return s == Yes || s == No || s == Unknown }

// Paths a change can come through.
const (
	PathConsole    = "console"
	PathAPI        = "api"
	PathCI         = "ci"
	PathAWSService = "aws_service"
)

// Attribution is who made one change and how sure we are. Its fields mirror
// the attribution engine's result type (attrib.Result, board task T030)
// field for field, so the engine plugs in through a one-line adapter: actor
// kind and id, repository ref and commit, person key, confidence, the rule
// that decided, the path, the role hops walked, human-readable evidence, why
// nothing could be attributed, the ClickOps flag (T029), and whether the
// resource is managed and the change planned in code (T028).
type Attribution struct {
	ActorKind          string   `json:"actor_kind"`
	ActorID            string   `json:"actor_id,omitempty"`
	Ref                string   `json:"ref,omitempty"`
	Commit             string   `json:"commit,omitempty"`
	PersonKey          string   `json:"person_key,omitempty"`
	Confidence         string   `json:"confidence"`
	Rule               string   `json:"rule,omitempty"`
	Path               string   `json:"path"`
	Via                []string `json:"via,omitempty"`
	Evidence           []string `json:"evidence"`
	UnattributedReason string   `json:"unattributed_reason,omitempty"`
	ClickOps           bool     `json:"clickops"`
	ManagedInCode      string   `json:"managed_in_code"`
	PlannedInCode      string   `json:"planned_in_code"`
	CodeAddress        string   `json:"code_address,omitempty"`
	// Engine names what produced this attribution, so a reader can tell the
	// stand-in from the real engine. It is not part of the engine's result.
	Engine string `json:"engine"`
}

// Attributor attributes one stored change. Implementations must be safe for
// concurrent use. The engine's entry point is
// Engine.Attribute(attrib.Input{Tenant, OccurredAt, Actor, Write, Subjects});
// its adapter fills Input from the row (SourceTenant, OccurredAt, Actor,
// Succeeded, Subject) and copies the Result into Attribution.
type Attributor interface {
	Attribute(ctx context.Context, r *timeline.Row) (Attribution, error)
}

// EvidenceConsole is the actor evidence the normalizer records when a
// CloudTrail record carries the top-level sessionCredentialFromConsole flag.
const EvidenceConsole = "sessionCredentialFromConsole"

// ReadTime is the stand-in Attributor used until the attribution engine
// lands. It links only what the stored row itself proves (view.Resolve: an
// IAM Identity Center session links a person at high confidence; a session
// name is a low, self-asserted suggestion), flags ClickOps from the console
// flag on a write, and reports managed_in_code and planned_in_code as unknown because no Terraform state
// is read yet.
type ReadTime struct{}

// EngineReadTime is ReadTime's Engine value.
const EngineReadTime = "read-time-stand-in"

// Attribute implements Attributor.
func (ReadTime) Attribute(_ context.Context, r *timeline.Row) (Attribution, error) {
	res := view.Resolve(&r.Actor)
	a := Attribution{Confidence: res.Confidence, Path: PathAPI, ManagedInCode: Unknown, PlannedInCode: Unknown,
		Engine: EngineReadTime, Rule: "read_time." + res.Kind}
	switch res.Kind {
	case "person":
		a.ActorKind, a.ActorID, a.PersonKey = ActorPerson, res.PersonKey, res.PersonKey
		if r.Actor.AssertedIdentity != "" {
			a.ActorID = r.Actor.AssertedIdentity
		}
		a.Evidence = append(a.Evidence, "IAM Identity Center vouches for the person: the record carries onBehalfOf.userId "+
			quote(r.Actor.OnBehalfOfUserID)+" in identity store "+quote(r.Actor.IdentityStoreARN)+".")
	case "person_suggestion":
		a.ActorKind, a.ActorID = ActorPerson, res.Suggestion
		a.Evidence = append(a.Evidence, "The session name "+quote(res.Suggestion)+" looks like a person, but the caller chose it: "+res.Reason+".")
	case "aws_service":
		// The record names the service itself, so who acted is certain (the
		// T005 sidecars label these high); the service acted for the account.
		a.ActorKind, a.ActorID, a.Confidence, a.Path = ActorAutomation, r.Actor.SourceIdentity, ConfidenceHigh, PathAWSService
		a.Evidence = append(a.Evidence, "The caller is "+res.Reason+": "+quote(r.Actor.SourceIdentity)+".")
	default:
		a.ActorKind, a.UnattributedReason = ActorUnknown, res.Reason
		a.Evidence = append(a.Evidence, "No person or repository could be linked: "+res.Reason+" ("+quote(r.Actor.SourceIdentity)+").")
	}
	if r.Actor.IssuerARN != "" {
		a.Evidence = append(a.Evidence, "The session was issued by role "+quote(r.Actor.IssuerARN)+".")
	}
	if slices.Contains(r.Actor.Evidence, EvidenceConsole) {
		a.ClickOps, a.Path = true, PathConsole
		a.Evidence = append(a.Evidence, `The record's sessionCredentialFromConsole is "true": the change was made in the AWS console.`)
	}
	return a, nil
}

func quote(s string) string {
	if s == "" {
		return `""`
	}
	return fmt.Sprintf("%q", s)
}

// Reason is why a change is unexplained.
type Reason string

// Reasons. A change is unexplained when it has at least one.
const (
	ReasonUnattributed  Reason = "unattributed"
	ReasonLowConfidence Reason = "low_confidence"
	ReasonClickOps      Reason = "clickops"
)

// Reasons lists every reason, in display order.
var Reasons = []Reason{ReasonClickOps, ReasonUnattributed, ReasonLowConfidence}

// ParseReason parses a reason name; "not-in-code" style dashes are accepted.
func ParseReason(s string) (Reason, bool) {
	r := Reason(strings.ReplaceAll(strings.TrimSpace(s), "-", "_"))
	return r, slices.Contains(Reasons, r)
}

// ReasonsOf returns why a change with attribution a is unexplained, given the
// lowest confidence that counts as explained. Empty means explained.
func ReasonsOf(a *Attribution, minConfidence string) []Reason {
	var out []Reason
	if a.ClickOps {
		out = append(out, ReasonClickOps)
	}
	switch {
	case a.ActorKind == ActorUnknown || confidenceRank(a.Confidence) == 0:
		out = append(out, ReasonUnattributed)
	case confidenceRank(a.Confidence) < confidenceRank(minConfidence):
		out = append(out, ReasonLowConfidence)
	}
	return out
}
