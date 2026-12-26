package attrib

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/entitykey"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// EventSchema names the JSON form of Event.
const EventSchema = "simple-change.attribution.v1"

// Event is one stored source event with its attribution.
type Event struct {
	Schema        string    `json:"schema"`
	OrgID         string    `json:"org_id"`
	Source        string    `json:"source"`
	SourceTenant  string    `json:"source_tenant"`
	SourceEventID string    `json:"source_event_id"`
	OccurredAt    time.Time `json:"occurred_at"`
	SourceAction  string    `json:"source_action"`
	// Write is true when the event changed something (a success row).
	Write       bool     `json:"write"`
	Subjects    []string `json:"subjects"`
	SourceIdent string   `json:"source_identity"`
	Attribution Result   `json:"attribution"`
}

// NewForStore builds an engine over the sessions and IAM user owner tags
// stored for org. Sessions are not loaded: the engine looks them up in the
// store per access key as it attributes (store.Store.SessionsByKey, and
// SessionsByARN for the fallback join by session ARN), so its
// memory does not grow with the number of sessions. o.Sessions is ignored;
// owners from o.Owners, when it is an OwnerMap, are added under the ones
// the timeline shows. The engine reads st for as long as it is used.
func NewForStore(ctx context.Context, st store.Store, org string, o Options) (*Engine, error) {
	roles, err := st.SessionRoles(ctx, org, timeline.SessionWebIdentity)
	if err != nil {
		return nil, fmt.Errorf("attrib: sessions: %w", err)
	}
	owners, err := OwnersFromTimeline(ctx, st, org)
	if err != nil {
		return nil, err
	}
	if extra, ok := o.Owners.(OwnerMap); ok {
		for k, v := range extra {
			if _, seen := owners[k]; !seen {
				owners[k] = v
			}
		}
	}
	o.Sessions, o.Owners = nil, owners
	e := New(o)
	for _, r := range roles {
		e.addCIRole(r.RoleARN, r.Provider)
	}
	e.lookup = func(key string, from, to time.Time) ([]timeline.Session, error) {
		ss, err := st.SessionsByKey(ctx, org, key, from, to)
		if err != nil {
			return nil, fmt.Errorf("attrib: sessions of %s: %w", key, err)
		}
		return ss, nil
	}
	e.byARN = func(arn string, from, to time.Time) ([]timeline.Session, error) {
		ss, err := st.SessionsByARN(ctx, org, arn, from, to)
		if err != nil {
			return nil, fmt.Errorf("attrib: sessions with ARN %s: %w", arn, err)
		}
		return ss, nil
	}
	return e, nil
}

// AttributeStore attributes every stored event of org, oldest first (then
// by event id). Each event is counted once in the engine's telemetry.
func AttributeStore(ctx context.Context, st store.Timeline, org string, eng *Engine) ([]Event, error) {
	subjects, err := st.Subjects(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("attrib: %w", err)
	}
	byEvent := map[timeline.EventKey][]timeline.Row{}
	for _, s := range subjects {
		rows, err := st.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("attrib: %w", err)
		}
		if _, _, iam := entitykey.SplitIAMPath(s); iam {
			setLifetimeARNs(org, s, rows)
		}
		for i := range rows {
			k := rows[i].EventKey()
			byEvent[k] = append(byEvent[k], rows[i])
		}
	}
	out := make([]Event, 0, len(byEvent))
	for k, rows := range byEvent {
		slices.SortFunc(rows, func(a, b timeline.Row) int { return cmp.Compare(a.Subject, b.Subject) })
		in := InputOf(rows)
		r := eng.Attribute(in)
		if in.Write {
			eng.tel.CountWrite(&r)
		}
		out = append(out, Event{Schema: EventSchema, OrgID: k.Org, Source: k.Source, SourceTenant: k.Tenant, SourceEventID: k.EventID,
			OccurredAt: rows[0].OccurredAt, SourceAction: rows[0].SourceAction, Write: in.Write, Subjects: in.Subjects,
			SourceIdent: rows[0].Actor.SourceIdentity, Attribution: r})
	}
	if err := eng.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b Event) int {
		return cmp.Or(a.OccurredAt.Compare(b.OccurredAt), cmp.Compare(a.SourceEventID, b.SourceEventID), cmp.Compare(a.SourceTenant, b.SourceTenant))
	})
	return out, nil
}

// setLifetimeARNs gives each row of an IAM role, user or group the full ARN
// of the lifetime it falls in (role/<path>/<name>, from the create that
// started it), as timeline show and export name it. The rows are keyed by
// name; only the derived view knows the lifetimes.
func setLifetimeARNs(org, subject string, rows []timeline.Row) {
	ent := view.Build(org, subject, rows, view.NewCoverage(nil), nil, nil)
	arn := make(map[timeline.EventKey]string, len(ent.Rows))
	for i := range ent.Rows {
		rv := &ent.Rows[i]
		arn[rv.Row.EventKey()] = ent.ARNOf(rv.Incarnation)
	}
	for i := range rows {
		if a, ok := arn[rows[i].EventKey()]; ok {
			rows[i].Subject = a
		}
	}
}
