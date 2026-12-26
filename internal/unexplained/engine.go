package unexplained

import (
	"context"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// EngineAttrib is the Engine value of attributions made by the attribution
// engine (package attrib).
const EngineAttrib = "attrib"

// Engine adapts the attribution engine to Attributor. One engine reads one
// org's STS sessions, so it is built per org (attrib.NewForStore).
type Engine struct{ E *attrib.Engine }

// Attribute implements Attributor: the row is one change of one event, as
// the engine's own timeline commands attribute it. A failed session lookup
// is returned as the error.
func (e Engine) Attribute(_ context.Context, r *timeline.Row) (Attribution, error) {
	res := e.E.Attribute(attrib.InputOf([]timeline.Row{*r}))
	if err := e.E.Err(); err != nil {
		return Attribution{}, err
	}
	return FromResult(&res), nil
}

// Name names the attributor in API responses.
func (Engine) Name() string { return EngineAttrib }

// FromResult converts the engine's result; the fields match one for one.
func FromResult(r *attrib.Result) Attribution {
	a := Attribution{
		ActorKind: string(r.ActorKind), ActorID: r.ActorID, Ref: r.Ref, Commit: r.Commit, OwnerID: r.OwnerID, RepoID: r.RepoID, PersonKey: r.PersonKey,
		Confidence: string(r.Confidence), Rule: r.Rule, Path: r.Path, Via: r.Via, InvokedBy: r.InvokedBy, Evidence: r.Evidence,
		UnattributedReason: r.Unattributed, ClickOps: r.ClickOps, ClickOpsConfidence: string(r.ClickOpsConfidence), ManagedInCode: string(r.ManagedInCode),
		PlannedInCode: string(r.PlannedInCode), CodeAddress: r.CodeAddress, ActorIsPlatform: r.ActorIsPlatform, Engine: EngineAttrib,
	}
	if a.Evidence == nil {
		a.Evidence = []string{}
	}
	return a
}
