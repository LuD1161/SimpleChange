// Package unexplained finds the changes nobody can explain: changes with no
// attribution, attributed only below a confidence level, or made by hand in
// the AWS console (ClickOps). It is the read model behind the
// "Unexplained changes" API and page.
//
// The package consumes attribution through the small Attributor interface;
// Engine adapts the attribution engine (package attrib) to it.
package unexplained

import (
	"context"
	"slices"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Actor kinds, as the attribution engine reports them.
const (
	ActorPerson     = "person"
	ActorRepo       = "repo"
	ActorAutomation = "automation"
	ActorPlatform   = "platform"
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
// honest answer until a Terraform state index is loaded.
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
// the attribution engine's result type (attrib.Result) field
// for field, so the engine plugs in through a one-line adapter: actor kind
// and id, repository ref and commit, GitHub owner and repo ids, person key, confidence, the rule that
// decided, the path, the role hops walked, human-readable evidence, why
// nothing could be attributed, the ClickOps flag, and whether the resource
// is managed and the change planned in code.
type Attribution struct {
	ActorKind string `json:"actor_kind"`
	ActorID   string `json:"actor_id,omitempty"`
	Ref       string `json:"ref,omitempty"`
	Commit    string `json:"commit,omitempty"`
	// OwnerID and RepoID are GitHub's numeric owner and repo ids, set only
	// when the OIDC token used the immutable subject form. A deleted and
	// re-created repo keeps its name but gets a new repo id, so the ids tell
	// two repos of the same name apart.
	OwnerID    string   `json:"owner_id,omitempty"`
	RepoID     string   `json:"repo_id,omitempty"`
	PersonKey  string   `json:"person_key,omitempty"`
	Confidence string   `json:"confidence"`
	Rule       string   `json:"rule,omitempty"`
	Path       string   `json:"path"`
	Via        []string `json:"via,omitempty"`
	// InvokedBy is the AWS service that made the call with the caller's
	// credentials (userIdentity.invokedBy), such as
	// cloudformation.amazonaws.com. It says how the change was made, never
	// who started it.
	InvokedBy          string   `json:"invoked_by,omitempty"`
	Evidence           []string `json:"evidence"`
	UnattributedReason string   `json:"unattributed_reason,omitempty"`
	ClickOps           bool     `json:"clickops"`
	// ClickOpsConfidence is high or medium, set only when ClickOps is
	// (attrib.Result.ClickOpsConfidence).
	ClickOpsConfidence string `json:"clickops_confidence,omitempty"`
	ManagedInCode      string `json:"managed_in_code"`
	PlannedInCode      string `json:"planned_in_code"`
	CodeAddress        string `json:"code_address,omitempty"`
	ActorIsPlatform    bool   `json:"actor_is_platform"`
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
