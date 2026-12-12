// Package view derives the interpretations of the timeline when it is read
// (ADR-0002 v3.1): incarnations of a reused name, the before value of each
// change, the order_ambiguous flag, and who the actor is. None of these is
// stored, so a late backfill page or a later identity link corrects the
// timeline without rewriting a row.
package view

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// UnknownStartPrefix starts the id of an incarnation whose create is not in
// the stream: unknown-start:<time of its first row>.
const UnknownStartPrefix = "unknown-start:"

// CandidateUnknown stands in Before.OneOf for a value before a tie that is
// not known.
const CandidateUnknown = "unknown"

// FlagOrderAmbiguous marks successful rows of one entity and source that
// share occurred_at, by one actor or several: CloudTrail records whole
// seconds, so the log cannot order them.
const FlagOrderAmbiguous = "order_ambiguous"

// Before reasons.
const (
	BeforeKnown           = "known"
	BeforeNotInLog        = "not_in_log"      // no earlier row in this lifetime carried the value
	BeforeLifetimeStart   = "lifetime_start"  // the lifetime began before our first row of it
	BeforeCoverageGap     = "coverage_gap"    // a stream was not covered, or a trail was stopped, between the two rows
	BeforeOrderAmbiguous  = "order_ambiguous" // one of the values in OneOf; same-second writes cannot be ordered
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
	// OneOf, when Reason is order_ambiguous, is every value the before value
	// may be, as a sorted set: the value as a row left it (its
	// source_event_id, whether or not the row carried the value), or
	// CandidateUnknown for a value before the tie that is not known.
	OneOf []string `json:"one_of,omitempty"`
	// Default, for a known before that a create left as the service's
	// default, describes that documented default (the create record does
	// not show it).
	Default string `json:"default,omitempty"`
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
	ErrAmbiguousRowTime = errors.New("view: rows at that time belong to different incarnations; name the row's source_event_id")
	ErrOutsideLifetime  = errors.New("view: the row at that time is a failed call outside any lifetime")
)

// IncarnationAt resolves a link to the incarnation that holds the row at
// occurredAt. Links point at (subject, occurred_at of a row), never at an
// incarnation id, because an unknown-start id moves when a backfill brings an
// earlier row (ADR-0002 v3.1). eventID, when not empty, picks the row by its
// source_event_id; it is needed only when rows of one second fall into
// different lifetimes (a delete and a create of the name in one second).
func (e *Entity) IncarnationAt(occurredAt time.Time, eventID string) (*Incarnation, error) {
	var id string
	found := false
	for i := range e.Rows {
		rv := &e.Rows[i]
		if !rv.Row.OccurredAt.Equal(occurredAt) || (eventID != "" && rv.Row.SourceEventID != eventID) {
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
	// stops are the windows a trail of an account was stopped, by source and
	// account (AddTrailStops).
	stops map[[2]string][]stopWindow
}

// stopWindow is a trail's StopLogging to its next StartLogging.
type stopWindow struct{ from, to time.Time }

// Trail rows whose actions open and close a stop window (StopLogging and
// StartLogging in the CloudTrail rule set).
const (
	trailEntityType = "cloudtrail_trail"
	trailStop       = "disable"
	trailStart      = "enable"
)

// isTrailSubject reports whether a subject names a CloudTrail trail, to find
// the trails' rows without reading every entity.
func isTrailSubject(s string) bool {
	return strings.HasPrefix(s, "arn:") && strings.Contains(s, ":cloudtrail:") && strings.Contains(s, ":trail/")
}

// AddTrailStops records, from one trail's rows, each window from a
// successful StopLogging to the trail's next successful StartLogging. While a
// trail of an account is stopped, a change of any entity in that account may
// be missing from the log, so a before across the window is a coverage gap.
// The account's other trails may have kept logging, but the log does not say
// which trail feeds this store, so every trail counts. A stop the log never
// sees ended is not a window: such a trail is usually one that is no longer
// used, and the rows that keep arriving from the account show that another
// trail still logs. It returns the number of windows added.
func (c *Coverage) AddTrailStops(rows []timeline.Row) int {
	if c.stops == nil {
		c.stops = map[[2]string][]stopWindow{}
	}
	rows = slices.Clone(rows)
	// In one second the log cannot order a stop and a start; a stop first
	// is the reading that does not hide a gap.
	slices.SortStableFunc(rows, func(a, b timeline.Row) int {
		if c := a.OccurredAt.Compare(b.OccurredAt); c != 0 {
			return c
		}
		return cmp.Compare(stopRank(a.Action), stopRank(b.Action))
	})
	n := 0
	var open *timeline.Row
	for i := range rows {
		r := &rows[i]
		if r.EntityType != trailEntityType || !r.Succeeded() {
			continue
		}
		switch {
		case r.Action == trailStop && open == nil:
			open = r
		case r.Action == trailStart && open != nil:
			k := [2]string{open.Source, open.SourceTenant}
			c.stops[k] = append(c.stops[k], stopWindow{open.OccurredAt, r.OccurredAt})
			open = nil
			n++
		}
	}
	return n
}

// stopRank orders a stop before a start of the same second.
func stopRank(action string) int {
	if action == trailStop {
		return 0
	}
	return 1
}

// stopped reports whether a stop window of the stream's account ended in
// (from, to] or overlaps it: a change in the window may be missing. A window
// that ended at from does not count, since its effect is already in the
// value that row left.
func (c *Coverage) stopped(s timeline.Stream, from, to time.Time) bool {
	for _, w := range c.stops[[2]string{s.Source, s.Tenant}] {
		if w.to.After(from) && !w.from.After(to) {
			return true
		}
	}
	return false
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
	oneOf  []string // after a same-second tie on the path: the tie's rows
	dflt   string   // a create's documented default for the path (rules.CreateDefault)
}

// builder carries the state of one Build.
type builder struct {
	e       *Entity
	tel     *telemetry.Read
	covered func(from, to time.Time) bool // every stream read, and no trail stopped, over the span
	states  map[string]pathState
	initial pathState
	// createDefault is the documented default a create gives a path it
	// does not set, when that is not empty.
	createDefault func(path string) string
	open          bool
	// tiePaths are the paths whose value after the current same-second
	// group depends on the order of its rows; tiePre is each one's state
	// before the group's first update, captured once (tieSeen).
	tiePaths map[string]tiePath
	tiePre   map[string]pathState
	tieSeen  bool
}

// tiePath is one path written by several rows of a same-second group.
type tiePath struct {
	// ids are the rows the path is ordered against: each may have run last.
	ids []string
}

// Build derives one subject's timeline from its stored rows, which must be
// in timeline order (store.EntityRows returns them so).
//
// Rows that share a second are ordered first (orderTie), because CloudTrail
// records whole seconds and the stored tie-break (source_event_id) is
// arbitrary. The derived order, not the stored one, is what Rows holds.
func Build(org, subject string, rows []timeline.Row, cov *Coverage, rs *rules.Set, tel *telemetry.Read) *Entity {
	e := &Entity{Org: org, Subject: subject, Rows: make([]RowView, 0, len(rows))}
	if len(rows) > 0 {
		e.EntityKey, e.EntityType = rows[0].EntityKey, rows[0].EntityType
	}
	streams := streamsOf(rows, rs)
	for _, s := range streams {
		if t, ok := cov.earliest(s); ok && (e.CoveredFrom == nil || t.Before(*e.CoveredFrom)) {
			e.CoveredFrom = &t
		}
	}
	b := &builder{e: e, tel: tel, createDefault: func(p string) string {
		if rs == nil {
			return ""
		}
		return rs.CreateDefault(e.EntityType, p)
	}, covered: func(from, to time.Time) bool {
		for _, s := range streams {
			if !cov.Covered(s, from, to) || cov.stopped(s, from, to) {
				return false
			}
		}
		return true
	}}
	for i := 0; i < len(rows); {
		j := i + 1
		for j < len(rows) && rows[j].OccurredAt.Equal(rows[i].OccurredAt) && rows[j].Source == rows[i].Source {
			j++
		}
		grp := rows[i:j]
		b.tiePaths, b.tiePre, b.tieSeen = nil, nil, false
		if len(grp) > 1 {
			grp = orderTie(grp, b.open)
			b.tiePaths, b.tiePre = sharedPaths(grp), map[string]pathState{}
		}
		first := len(e.Rows)
		for k := range grp {
			b.add(&grp[k])
		}
		b.settleTie(grp[0].OccurredAt)
		b.flag(first, len(grp) > 1)
		i = j
	}
	if tel != nil {
		tel.Entities.Add(1)
		tel.Rows.Add(uint64(len(rows)))
		tel.Incarnations.Add(uint64(len(e.Incarnations)))
	}
	return e
}

// orderTie orders rows of one entity and source that share a second.
//
// Creates and deletes alternate, starting with a delete when a lifetime is
// open and with a create otherwise. That is the only order that is possible
// for one name: it cannot be created while it exists or deleted while it
// does not. So a same-second replace (delete then create, as Terraform does)
// ends the old lifetime and starts the new one, whatever the event ids say.
// Updates go after the lifecycle rows, or just before a final delete, since
// a name cannot be changed after it is deleted. Failed rows change nothing
// and go last. The order inside each kind stays the stored one, and the
// rows are flagged order_ambiguous (see flag), because which update came
// first is still unknown.
func orderTie(grp []timeline.Row, open bool) []timeline.Row {
	var creates, deletes, updates, failed []timeline.Row
	for _, r := range grp {
		switch {
		case !r.Succeeded():
			failed = append(failed, r)
		case r.Action == "create":
			creates = append(creates, r)
		case r.Action == "delete":
			deletes = append(deletes, r)
		default:
			updates = append(updates, r)
		}
	}
	out := make([]timeline.Row, 0, len(grp))
	wantDelete := open
	for len(creates)+len(deletes) > 0 {
		if (wantDelete && len(deletes) > 0) || len(creates) == 0 {
			out, deletes = append(out, deletes[0]), deletes[1:]
			wantDelete = false
		} else {
			out, creates = append(out, creates[0]), creates[1:]
			wantDelete = true
		}
	}
	if n := len(out); n > 0 && out[n-1].Action == "delete" {
		last := out[n-1]
		out = append(append(out[:n-1], updates...), last)
	} else {
		out = append(out, updates...)
	}
	return append(out, failed...)
}

// sharedPaths returns the paths whose value after a same-second group
// depends on the order of its successful updates, each with the rows it is
// ordered against:
//
//   - a path two rows write, unless they only add, or only remove, members
//     of one collection: those commute (named, unnamed or the same member),
//     and each keeps the before of the row order;
//   - with a whole-entity write ("*") in the group, every path another row
//     writes, against those rows and the "*" rows (the record does not say
//     which paths "*" touched), and "*" itself against every row of the
//     group.
func sharedPaths(grp []timeline.Row) map[string]tiePath {
	type write struct {
		id string
		c  timeline.Changed
	}
	by := map[string][]write{}
	var order []string
	for _, r := range grp {
		if !r.Succeeded() || r.Action == "create" || r.Action == "delete" {
			continue
		}
		for _, c := range r.Changed {
			if len(by[c.Path]) == 0 {
				order = append(order, c.Path)
			}
			by[c.Path] = append(by[c.Path], write{r.SourceEventID, c})
		}
	}
	idsOf := func(ws []write) []string {
		var ids []string
		for _, w := range ws {
			if !slices.Contains(ids, w.id) {
				ids = append(ids, w.id)
			}
		}
		return ids
	}
	// commute reports whether the writes only add, or only remove: a set
	// add (or remove) is idempotent, so the same member twice, or a member
	// the log does not name, gives the same collection in any order.
	commute := func(ws []write) bool {
		for _, w := range ws {
			if (w.c.Op != timeline.OpAdd && w.c.Op != timeline.OpRemove) || w.c.Op != ws[0].c.Op {
				return false
			}
		}
		return true
	}
	stars := by[timeline.AnyPath]
	out := map[string]tiePath{}
	for _, p := range order {
		g := by[p]
		switch p {
		case timeline.AnyPath:
			for _, q := range order {
				if q != timeline.AnyPath {
					g = append(g, by[q]...)
				}
			}
		default:
			g = append(slices.Clone(g), stars...)
		}
		ids := idsOf(g)
		if len(ids) < 2 || (len(stars) == 0 && commute(g)) {
			continue
		}
		out[p] = tiePath{ids: ids}
	}
	return out
}

// newIncarnation starts a lifetime. Ids are unique within the entity: a
// second lifetime that starts in the same second as an earlier one gets the
// starting row's source_event_id as a suffix.
func (b *builder) newIncarnation(id string, r *timeline.Row, startKnown bool) {
	for _, inc := range b.e.Incarnations {
		if inc.ID == id {
			id += "#" + r.SourceEventID
			break
		}
	}
	b.e.Incarnations = append(b.e.Incarnations, Incarnation{ID: id, StartKnown: startKnown, Start: r.OccurredAt})
	b.states = map[string]pathState{}
	b.open = true
}

func (b *builder) add(r *timeline.Row) {
	e, tel := b.e, b.tel
	e.Rows = append(e.Rows, RowView{Row: *r, Actor: Resolve(&r.Actor), Changes: viewsOf(r.Changed)})
	idx := len(e.Rows) - 1
	rv := &e.Rows[idx]
	if !r.Succeeded() {
		if b.open {
			rv.Incarnation = e.Current().ID
			e.Current().Rows = append(e.Current().Rows, idx)
		}
		return
	}
	countActor(tel, &rv.Actor)
	switch {
	case r.Action == "create":
		b.newIncarnation(FormatTime(r.OccurredAt), r, true)
		b.initial = pathState{known: true, from: r.SourceEventID, at: r.OccurredAt, reason: BeforeKnown}
	case !b.open:
		b.newIncarnation(UnknownStartPrefix+FormatTime(r.OccurredAt), r, false)
		b.initial = pathState{reason: BeforeLifetimeStart}
		if tel != nil {
			tel.UnknownStart.Add(1)
		}
	}
	inc := e.Current()
	rv.Incarnation = inc.ID
	inc.Rows = append(inc.Rows, idx)
	if r.Action == "create" || r.Action == "delete" {
		for _, c := range r.Changed { // values the create sets
			b.states[c.Path] = pathState{known: c.AfterKnown, from: r.SourceEventID, at: r.OccurredAt, reason: reasonFor(c.AfterKnown)}
		}
		if r.Action == "delete" {
			t := r.OccurredAt
			inc.Ended = &t
			b.open = false
		}
		return
	}
	if b.tiePaths != nil && !b.tieSeen {
		// The group's first update: every tie path's value before the
		// group is its state now, whichever row of the tie touches it first.
		b.tieSeen = true
		for p := range b.tiePaths {
			b.tiePre[p] = b.state(p)
		}
	}
	for j := range rv.Changes {
		c := &rv.Changes[j]
		st := b.state(c.Path)
		tp, tie := b.tiePaths[c.Path]
		if tie {
			c.Before = b.tieBefore(r, c.Path, tp)
		} else {
			c.Before = b.before(st, r.OccurredAt)
		}
		countBefore(tel, c.Before)
		// The before of the next write is this row: the previous row that
		// wrote the path (ADR-0002, "What changed"), for a collection add or
		// remove too. Known when this row carries its value.
		next := pathState{from: r.SourceEventID, at: r.OccurredAt, known: c.AfterKnown, reason: reasonFor(c.AfterKnown)}
		if c.Path == timeline.AnyPath {
			// The whole entity changed in a way the log does not show:
			// every path's value is unknown from here on.
			b.states = map[string]pathState{}
			b.initial = pathState{at: r.OccurredAt, reason: BeforeNotInLog}
		}
		b.states[c.Path] = next // a tie path is settled after the group (settleTie)
	}
}

// state is a path's state now: what the last row that wrote it left, else
// the lifetime's initial state. A path a create did not set holds the
// service's default, which is empty unless the rule set documents another
// (a new bucket's owner ACL).
func (b *builder) state(path string) pathState {
	if st, ok := b.states[path]; ok {
		return st
	}
	st := b.initial
	if st.known {
		st.dflt = b.createDefault(path)
	}
	return st
}

// settleTie sets the state of every tie path after a same-second group:
// whichever write came last, so one of the tie's values. It does not depend
// on the order the rows were applied in.
func (b *builder) settleTie(at time.Time) {
	if !b.tieSeen || !b.open {
		return
	}
	for p, tp := range b.tiePaths {
		b.states[p] = pathState{at: at, reason: BeforeOrderAmbiguous, oneOf: candidates(tp.ids)}
	}
}

// before derives a before value from a path's state at time t. A coverage
// gap since the state was set takes precedence over everything else.
func (b *builder) before(st pathState, t time.Time) *Before {
	if st.oneOf != nil || st.reason == BeforeOrderAmbiguous {
		if !b.covered(st.at, t) {
			return &Before{Reason: BeforeCoverageGap}
		}
		return &Before{Reason: BeforeOrderAmbiguous, OneOf: st.oneOf}
	}
	bf := &Before{Known: st.known, Reason: st.reason}
	if !st.known && !st.at.IsZero() && !b.covered(st.at, t) {
		// A row set the path without its value, and a later change may be
		// missing too: the gap is the more useful reason. A lifetime that
		// began before the log keeps lifetime_start: a gap before its first
		// row changes nothing about what is unknown.
		bf.Reason = BeforeCoverageGap
	}
	if st.known {
		if b.covered(st.at, t) {
			bf.From, bf.FromAt, bf.Default = st.from, st.at, st.dflt
		} else {
			bf.Known, bf.Reason = false, BeforeCoverageGap
		}
	}
	return bf
}

// tieBefore is the before of one write of a path that other rows of the
// same second also write: the value before the tie (a row, the previous
// tie's set, or unknown), or what any other row of the tie left. It is never
// a single known row, because the log cannot order the writes. A coverage
// gap before the tie takes precedence.
func (b *builder) tieBefore(r *timeline.Row, path string, tp tiePath) *Before {
	prior := b.before(b.tiePre[path], r.OccurredAt)
	var vals []string
	switch {
	case prior.Reason == BeforeCoverageGap:
		return prior
	case prior.Known:
		vals = []string{prior.From}
	case len(prior.OneOf) > 0:
		vals = slices.Clone(prior.OneOf)
	default:
		vals = []string{CandidateUnknown}
	}
	for _, id := range tp.ids {
		if id != r.SourceEventID {
			vals = append(vals, id)
		}
	}
	return &Before{Reason: BeforeOrderAmbiguous, OneOf: candidates(vals)}
}

// candidates is vals as a sorted set.
func candidates(vals []string) []string {
	out := slices.Clone(vals)
	slices.Sort(out)
	return slices.Compact(out)
}

// flag marks the successful rows of a same-second group of one entity and
// source, whenever there are two or more: the log cannot order them, whoever
// made them and whatever they wrote. Failed calls changed nothing and are
// not flagged.
func (b *builder) flag(first int, isTie bool) {
	if !isTie {
		return
	}
	rows := b.e.Rows[first:]
	n := 0
	for _, rv := range rows {
		if rv.Row.Succeeded() {
			n++
		}
	}
	if n < 2 {
		return
	}
	for i := range rows {
		if rows[i].Row.Succeeded() {
			rows[i].Flags = append(rows[i].Flags, FlagOrderAmbiguous)
			if b.tel != nil {
				b.tel.OrderAmbiguous.Add(1)
			}
		}
	}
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

func countBefore(tel *telemetry.Read, b *Before) {
	if tel == nil {
		return
	}
	tel.Befores.Add(1)
	switch {
	case b.Known:
		tel.BeforeKnown.Add(1)
	case b.Reason == BeforeOrderAmbiguous:
		tel.BeforeAmbiguous.Add(1)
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

// coverage reads the coverage intervals and the trails' stop windows, and
// returns the subjects it listed.
func (rd *Reader) coverage(ctx context.Context, org string) (*Coverage, []string, error) {
	ivs, err := rd.Store.Coverage(ctx, org)
	if err != nil {
		return nil, nil, fmt.Errorf("view: coverage: %w", err)
	}
	cov := NewCoverage(ivs)
	subjects, err := rd.Store.Subjects(ctx, org)
	if err != nil {
		return nil, nil, fmt.Errorf("view: subjects: %w", err)
	}
	for _, s := range subjects {
		if !isTrailSubject(s) {
			continue
		}
		rows, err := rd.Store.EntityRows(ctx, org, s)
		if err != nil {
			return nil, nil, fmt.Errorf("view: rows of %s: %w", s, err)
		}
		if n := cov.AddTrailStops(rows); n > 0 && rd.Tel != nil {
			rd.Tel.TrailStops.Add(uint64(n))
		}
	}
	return cov, subjects, nil
}

// Entity builds one subject's timeline.
func (rd *Reader) Entity(ctx context.Context, org, subject string) (*Entity, error) {
	cov, _, err := rd.coverage(ctx, org)
	if err != nil {
		return nil, err
	}
	rows, err := rd.Store.EntityRows(ctx, org, subject)
	if err != nil {
		return nil, fmt.Errorf("view: rows of %s: %w", subject, err)
	}
	return Build(org, subject, rows, cov, rd.Rules, rd.Tel), nil
}

// IncarnationOf resolves a link (subject, occurred_at of a row, and the
// row's source_event_id when one second holds several lifetimes) to the
// incarnation that holds that row now.
func (rd *Reader) IncarnationOf(ctx context.Context, org, subject string, occurredAt time.Time, eventID string) (*Incarnation, error) {
	e, err := rd.Entity(ctx, org, subject)
	if err != nil {
		return nil, err
	}
	return e.IncarnationAt(occurredAt, eventID)
}

// All builds every subject's timeline, sorted by subject.
func (rd *Reader) All(ctx context.Context, org string) ([]*Entity, error) {
	cov, subjects, err := rd.coverage(ctx, org)
	if err != nil {
		return nil, err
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
