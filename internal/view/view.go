// Package view derives the interpretations of the timeline when it is read
// (ADR-0002 v3.1): incarnations of a reused name, the before value of each
// change, the order_ambiguous flag, and who the actor is. None of these is
// stored, so a late backfill page or a later identity link corrects the
// timeline without rewriting a row.
package view

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// UnknownStartPrefix starts the id of an incarnation whose create is not in
// the stream: unknown-start:<time of its first row>.
const UnknownStartPrefix = "unknown-start:"

// FlagOrderAmbiguous marks rows of one entity and source that share
// occurred_at but come from different actors: the log cannot order them.
const FlagOrderAmbiguous = "order_ambiguous"

// Before reasons.
const (
	BeforeKnown           = "known"
	BeforeNotInLog        = "not_in_log"     // no earlier row in this lifetime carried the value
	BeforeLifetimeStart   = "lifetime_start" // the lifetime began before our first row of it
	BeforeCoverageGap     = "coverage_gap"   // a stream was not covered between the two rows
	BeforeDisplayNotInLog = "changed, details not in the log"
)

// Before is the derived value before one change.
type Before struct {
	Known bool `json:"known"`
	// From is the source_event_id of the row whose value is the before value
	// (the create row when the path still has its initial value).
	From   string    `json:"from,omitempty"`
	FromAt time.Time `json:"from_at,omitzero"`
	Reason string    `json:"reason"`
}

// ChangedView is one changed path with its derived before.
type ChangedView struct {
	timeline.Changed
	// Before is nil on create and delete rows, on failed rows and on the
	// whole-entity path "*".
	Before *Before `json:"before,omitempty"`
}

// RowView is a stored row with everything derived for it.
type RowView struct {
	Row timeline.Row `json:"row"`
	// Incarnation is the id of the lifetime holding the row, or "" for a
	// failed call outside any lifetime. Ids can move when an earlier row is
	// backfilled: never store one as a reference (see Entity.IncarnationAt).
	Incarnation string        `json:"incarnation,omitempty"`
	Changes     []ChangedView `json:"changes,omitempty"`
	Flags       []string      `json:"flags,omitempty"`
	Actor       Resolution    `json:"actor_resolution"`
}

// Incarnation is one lifetime of a subject, from a create to a delete.
type Incarnation struct {
	ID string `json:"id"`
	// StartKnown is false when the create is not in the stream.
	StartKnown bool       `json:"start_known"`
	Start      time.Time  `json:"start"`
	Ended      *time.Time `json:"ended,omitempty"`
	// Rows are indexes into Entity.Rows.
	Rows []int `json:"rows"`
}

// Entity is one subject's timeline.
type Entity struct {
	Org          string        `json:"org_id"`
	Subject      string        `json:"subject"`
	EntityKey    string        `json:"entity_key"`
	EntityType   string        `json:"entity_type"`
	Rows         []RowView     `json:"rows"`
	Incarnations []Incarnation `json:"incarnations"`
	// CoveredFrom is the start of the earliest coverage of the entity's
	// streams; nothing before it was read.
	CoveredFrom *time.Time `json:"covered_from,omitempty"`
}

// FormatTime is the text form of incarnation ids: RFC 3339 UTC at the
// source's own precision.
func FormatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// Errors of IncarnationAt.
var (
	ErrNoRowAt          = errors.New("view: the subject has no row at that time")
	ErrAmbiguousRowTime = errors.New("view: rows at that time belong to different incarnations")
	ErrOutsideLifetime  = errors.New("view: the row at that time is a failed call outside any lifetime")
)

// IncarnationAt resolves a link to the incarnation that holds the row at
// occurredAt. Links point at (subject, occurred_at of a row), never at an
// incarnation id, because an unknown-start id moves when a backfill brings an
// earlier row (ADR-0002 v3.1).
func (e *Entity) IncarnationAt(occurredAt time.Time) (*Incarnation, error) {
	var id string
	found := false
	for i := range e.Rows {
		rv := &e.Rows[i]
		if !rv.Row.OccurredAt.Equal(occurredAt) {
			continue
		}
		if found && rv.Incarnation != id {
			return nil, ErrAmbiguousRowTime
		}
		id, found = rv.Incarnation, true
	}
	switch {
	case !found:
		return nil, ErrNoRowAt
	case id == "":
		return nil, ErrOutsideLifetime
	}
	for i := range e.Incarnations {
		if e.Incarnations[i].ID == id {
			return &e.Incarnations[i], nil
		}
	}
	return nil, ErrNoRowAt // unreachable: every assigned id has an incarnation
}

// Current returns the latest incarnation, or nil.
func (e *Entity) Current() *Incarnation {
	if len(e.Incarnations) == 0 {
		return nil
	}
	return &e.Incarnations[len(e.Incarnations)-1]
}

// Coverage answers whether a stream was read without a gap over a span.
type Coverage struct {
	byStream map[timeline.Stream][]timeline.Interval // backfilled only, sorted by From
}

// NewCoverage indexes coverage intervals.
func NewCoverage(ivs []timeline.Interval) *Coverage {
	c := &Coverage{byStream: map[timeline.Stream][]timeline.Interval{}}
	for _, iv := range ivs {
		if iv.Status == timeline.CoverageBackfilled {
			c.byStream[iv.Stream] = append(c.byStream[iv.Stream], iv)
		}
	}
	for s := range c.byStream {
		slices.SortFunc(c.byStream[s], func(a, b timeline.Interval) int { return a.From.Compare(b.From) })
	}
	return c
}

// joinSlack joins two intervals that meet within CloudTrail's one-second
// precision.
const joinSlack = time.Second

// Covered reports whether backfilled intervals of s cover [from, to] with no
// gap.
func (c *Coverage) Covered(s timeline.Stream, from, to time.Time) bool {
	reach := from
	for _, iv := range c.byStream[s] {
		if iv.To.Before(reach) {
			continue
		}
		if iv.From.After(reach.Add(joinSlack)) {
			return false // a gap before this interval
		}
		if iv.To.After(reach) {
			reach = iv.To
		}
		if !reach.Before(to) {
			return true
		}
	}
	return false
}

// earliest is the start of the earliest backfilled interval of s.
func (c *Coverage) earliest(s timeline.Stream) (time.Time, bool) {
	if ivs := c.byStream[s]; len(ivs) > 0 {
		return ivs[0].From, true
	}
	return time.Time{}, false
}

// pathState is what is known about one path at a point in a lifetime.
type pathState struct {
	known  bool
	from   string
	at     time.Time
	reason string
}

// Build derives one subject's timeline from its stored rows, which must be
// in timeline order (store.EntityRows returns them so).
func Build(org, subject string, rows []timeline.Row, cov *Coverage, rs *rules.Set, tel *telemetry.Read) *Entity {
	e := &Entity{Org: org, Subject: subject, Rows: make([]RowView, len(rows))}
	if len(rows) > 0 {
		e.EntityKey, e.EntityType = rows[0].EntityKey, rows[0].EntityType
	}
	streams := streamsOf(rows, rs)
	for _, s := range streams {
		if t, ok := cov.earliest(s); ok && (e.CoveredFrom == nil || t.Before(*e.CoveredFrom)) {
			e.CoveredFrom = &t
		}
	}
	covered := func(from, to time.Time) bool {
		for _, s := range streams {
			if !cov.Covered(s, from, to) {
				return false
			}
		}
		return true
	}

	var states map[string]pathState
	var initial pathState
	open := false
	for i := range rows {
		r := &rows[i]
		rv := &e.Rows[i]
		rv.Row = *r
		rv.Actor = Resolve(&r.Actor)
		if !r.Succeeded() {
			if open {
				rv.Incarnation = e.Current().ID
				e.Current().Rows = append(e.Current().Rows, i)
			}
			rv.Changes = viewsOf(r.Changed)
			continue
		}
		countActor(tel, &rv.Actor)
		switch {
		case r.Action == "create":
			e.Incarnations = append(e.Incarnations, Incarnation{ID: FormatTime(r.OccurredAt), StartKnown: true, Start: r.OccurredAt})
			states = map[string]pathState{}
			initial = pathState{known: true, from: r.SourceEventID, at: r.OccurredAt, reason: BeforeKnown}
			open = true
		case !open:
			e.Incarnations = append(e.Incarnations, Incarnation{ID: UnknownStartPrefix + FormatTime(r.OccurredAt), Start: r.OccurredAt})
			states = map[string]pathState{}
			initial = pathState{reason: BeforeLifetimeStart}
			open = true
			if tel != nil {
				tel.UnknownStart.Add(1)
			}
		}
		inc := e.Current()
		rv.Incarnation = inc.ID
		inc.Rows = append(inc.Rows, i)
		rv.Changes = viewsOf(r.Changed)
		if r.Action == "create" || r.Action == "delete" {
			for _, c := range r.Changed { // values the create sets
				states[c.Path] = pathState{known: c.AfterKnown, from: r.SourceEventID, at: r.OccurredAt, reason: reasonFor(c.AfterKnown)}
			}
			if r.Action == "delete" {
				t := r.OccurredAt
				inc.Ended = &t
				open = false
			}
			continue
		}
		for j := range rv.Changes {
			c := &rv.Changes[j]
			if c.Path == timeline.AnyPath {
				// The whole entity changed in a way the log does not show:
				// every path's value is unknown from here on.
				states = map[string]pathState{}
				initial = pathState{at: r.OccurredAt, reason: BeforeNotInLog}
				continue
			}
			st, ok := states[c.Path]
			if !ok {
				st = initial
			}
			b := &Before{Known: st.known, Reason: st.reason}
			if st.known {
				if covered(st.at, r.OccurredAt) {
					b.From, b.FromAt = st.from, st.at
				} else {
					b.Known, b.Reason = false, BeforeCoverageGap
				}
			}
			c.Before = b
			countBefore(tel, b)
			next := pathState{from: r.SourceEventID, at: r.OccurredAt}
			if c.Op == timeline.OpAdd || c.Op == timeline.OpRemove {
				next.known = b.Known && c.AfterKnown // a collection is known only if it was known before
			} else {
				next.known = c.AfterKnown
			}
			next.reason = reasonFor(next.known)
			states[c.Path] = next
		}
	}
	flagTies(e, tel)
	if tel != nil {
		tel.Entities.Add(1)
		tel.Rows.Add(uint64(len(rows)))
		tel.Incarnations.Add(uint64(len(e.Incarnations)))
	}
	return e
}

func reasonFor(known bool) string {
	if known {
		return BeforeKnown
	}
	return BeforeNotInLog
}

func viewsOf(cs []timeline.Changed) []ChangedView {
	if len(cs) == 0 {
		return nil
	}
	out := make([]ChangedView, len(cs))
	for i := range cs {
		out[i] = ChangedView{Changed: cs[i]}
	}
	return out
}

// streamsOf lists every stream that can write the entity: each event class
// its type declares, in each tenant and region its rows come from.
func streamsOf(rows []timeline.Row, rs *rules.Set) []timeline.Stream {
	var out []timeline.Stream
	for i := range rows {
		r := &rows[i]
		classes := []string{r.EventClass}
		if rs != nil {
			if s := rs.Streams(r.EntityType); len(s) > 0 {
				classes = s
			}
		}
		for _, class := range classes {
			s := timeline.Stream{Source: r.Source, Tenant: r.SourceTenant, Region: r.SourceRegion, EventClass: class}
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

// flagTies flags success rows of one source that share occurred_at but come
// from different actors.
func flagTies(e *Entity, tel *telemetry.Read) {
	for i := 0; i < len(e.Rows); {
		j := i + 1
		for j < len(e.Rows) && e.Rows[j].Row.OccurredAt.Equal(e.Rows[i].Row.OccurredAt) && e.Rows[j].Row.Source == e.Rows[i].Row.Source {
			j++
		}
		actors := map[string]bool{}
		for k := i; k < j; k++ {
			if e.Rows[k].Row.Succeeded() {
				actors[e.Rows[k].Row.Actor.SourceIdentity] = true
			}
		}
		if len(actors) > 1 {
			for k := i; k < j; k++ {
				if e.Rows[k].Row.Succeeded() {
					e.Rows[k].Flags = append(e.Rows[k].Flags, FlagOrderAmbiguous)
					if tel != nil {
						tel.OrderAmbiguous.Add(1)
					}
				}
			}
		}
		i = j
	}
}

func countBefore(tel *telemetry.Read, b *Before) {
	if tel == nil {
		return
	}
	tel.Befores.Add(1)
	switch {
	case b.Known:
		tel.BeforeKnown.Add(1)
	case b.Reason == BeforeCoverageGap:
		tel.BeforeUnknownGap.Add(1)
	default:
		tel.BeforeUnknownLog.Add(1)
	}
}

func countActor(tel *telemetry.Read, r *Resolution) {
	if tel == nil {
		return
	}
	switch r.Confidence {
	case ConfidenceHigh:
		tel.ActorHigh.Add(1)
	case ConfidenceLow:
		tel.ActorLow.Add(1)
	default:
		tel.ActorNone.Add(1)
	}
}

// Reader builds views from a store.
type Reader struct {
	Store store.Store
	Rules *rules.Set
	Tel   *telemetry.Read
}

// Entity builds one subject's timeline.
func (rd *Reader) Entity(ctx context.Context, org, subject string) (*Entity, error) {
	ivs, err := rd.Store.Coverage(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("view: coverage: %w", err)
	}
	rows, err := rd.Store.EntityRows(ctx, org, subject)
	if err != nil {
		return nil, fmt.Errorf("view: rows of %s: %w", subject, err)
	}
	return Build(org, subject, rows, NewCoverage(ivs), rd.Rules, rd.Tel), nil
}

// IncarnationOf resolves a link (subject, occurred_at of a row) to the
// incarnation that holds that row now.
func (rd *Reader) IncarnationOf(ctx context.Context, org, subject string, occurredAt time.Time) (*Incarnation, error) {
	e, err := rd.Entity(ctx, org, subject)
	if err != nil {
		return nil, err
	}
	return e.IncarnationAt(occurredAt)
}

// All builds every subject's timeline, sorted by subject.
func (rd *Reader) All(ctx context.Context, org string) ([]*Entity, error) {
	ivs, err := rd.Store.Coverage(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("view: coverage: %w", err)
	}
	cov := NewCoverage(ivs)
	subjects, err := rd.Store.Subjects(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("view: subjects: %w", err)
	}
	out := make([]*Entity, 0, len(subjects))
	for _, s := range subjects {
		rows, err := rd.Store.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("view: rows of %s: %w", s, err)
		}
		out = append(out, Build(org, s, rows, cov, rd.Rules, rd.Tel))
	}
	return out, nil
}
