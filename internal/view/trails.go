package view

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The trail rows that change whether a trail logs. StopLogging and
// StartLogging are updates that set the trail's logging path to false and
// true; DeleteTrail ends the trail; CreateTrail starts it (the CloudTrail
// rule set).
const (
	trailEntityType  = "cloudtrail_trail"
	trailLoggingPath = "logging"
)

// trailEvent is what one trail row does to the trail's logging.
type trailEvent int

const (
	trailOther  trailEvent = iota
	trailStop              // StopLogging (logging set to false) or DeleteTrail
	trailStart             // StartLogging (logging set to true)
	trailCreate            // CreateTrail
)

// trailEventOf reads what a trail row does to the trail's logging: a delete
// stops it, a create starts the trail's lifetime, and an update that sets
// the logging path to a known false or true stops or starts it.
func trailEventOf(r *timeline.Row) trailEvent {
	switch r.Action {
	case "delete":
		return trailStop
	case "create":
		return trailCreate
	}
	for _, c := range r.Changed {
		if c.Path != trailLoggingPath || !c.AfterKnown || (c.Op != "" && c.Op != timeline.OpSet) {
			continue
		}
		switch string(c.After) {
		case "false":
			return trailStop
		case "true":
			return trailStart
		}
	}
	return trailOther
}

// isTrailSubject reports whether a subject names a CloudTrail trail, to find
// the trails' rows without reading every entity.
func isTrailSubject(s string) bool {
	return strings.HasPrefix(s, "arn:") && strings.Contains(s, ":cloudtrail:") && strings.Contains(s, ":trail/")
}

// StopWindow is a span one trail was not logging: from its StopLogging or
// DeleteTrail to its next StartLogging. Open says the log shows no restart;
// To is then zero. Created is the trail's last CreateTrail before the stop,
// zero when the log does not show it.
type StopWindow struct {
	Source, Tenant, Trail string
	From, To, Created     time.Time
	Open                  bool
}

// Inside reports whether t lies strictly inside the window, in whole
// seconds: an event in the stop's or the start's own second may have run
// before the stop or after the start.
func (w StopWindow) Inside(t time.Time) bool {
	return t.After(w.From) && (w.Open || t.Before(w.To))
}

// span is a span a trail was logging, from a StartLogging to its next stop
// or delete; open when the log shows none.
type span struct {
	from, to time.Time
	open     bool
}

// trailHistory reads one trail's successful rows: the windows it was stopped
// and the spans it was logging. Rows of one second are taken stop first,
// then start: the log cannot order them, and that reading does not hide a
// stop.
func trailHistory(rows []timeline.Row) ([]StopWindow, []span) {
	rows = slices.Clone(rows)
	rank := func(r *timeline.Row) int {
		switch trailEventOf(r) {
		case trailStop:
			return 0
		case trailStart:
			return 1
		}
		return 2
	}
	slices.SortStableFunc(rows, func(a, b timeline.Row) int {
		if c := a.OccurredAt.Compare(b.OccurredAt); c != 0 {
			return c
		}
		return cmp.Compare(rank(&a), rank(&b))
	})
	var stops []StopWindow
	var logging []span
	var stopped, on, created *timeline.Row
	created0 := func() time.Time {
		if created == nil {
			return time.Time{}
		}
		return created.OccurredAt
	}
	for i := range rows {
		r := &rows[i]
		if r.EntityType != trailEntityType || !r.Succeeded() {
			continue
		}
		switch trailEventOf(r) {
		case trailOther:
		case trailCreate:
			if stopped == nil {
				created = r
			}
		case trailStop:
			if on != nil {
				logging = append(logging, span{from: on.OccurredAt, to: r.OccurredAt})
				on = nil
			}
			if stopped == nil {
				stopped = r
			}
		case trailStart:
			if stopped != nil {
				stops = append(stops, StopWindow{Source: stopped.Source, Tenant: stopped.SourceTenant, Trail: stopped.Subject,
					From: stopped.OccurredAt, To: r.OccurredAt, Created: created0()})
				stopped = nil
			}
			if on == nil {
				on = r
			}
		}
	}
	if stopped != nil {
		stops = append(stops, StopWindow{Source: stopped.Source, Tenant: stopped.SourceTenant, Trail: stopped.Subject,
			From: stopped.OccurredAt, Open: true, Created: created0()})
	}
	if on != nil {
		logging = append(logging, span{from: on.OccurredAt, open: true})
	}
	return stops, logging
}

// covers reports whether a logging span holds over the whole window.
func (s span) covers(w StopWindow) bool {
	if s.from.After(w.From) {
		return false
	}
	switch {
	case s.open:
		return true
	case w.Open:
		return false
	}
	return !s.to.Before(w.To)
}

// StopWindows reads every trail's rows in the store and returns its stop
// windows, sorted by account and time.
func StopWindows(ctx context.Context, st store.Timeline, org string) ([]StopWindow, error) {
	trails, err := trailRows(ctx, st, org, nil)
	if err != nil {
		return nil, err
	}
	var out []StopWindow
	for _, rows := range trails {
		w, _ := trailHistory(rows)
		out = append(out, w...)
	}
	slices.SortFunc(out, func(a, b StopWindow) int {
		return cmp.Or(cmp.Compare(a.Tenant, b.Tenant), a.From.Compare(b.From), cmp.Compare(a.Trail, b.Trail))
	})
	return out, nil
}

// trailRows returns the rows of each trail subject, listing the subjects
// unless given.
func trailRows(ctx context.Context, st store.Timeline, org string, subjects []string) ([][]timeline.Row, error) {
	if subjects == nil {
		var err error
		if subjects, err = st.Subjects(ctx, org); err != nil {
			return nil, fmt.Errorf("view: subjects: %w", err)
		}
	}
	var out [][]timeline.Row
	for _, s := range subjects {
		if !isTrailSubject(s) {
			continue
		}
		rows, err := st.EntityRows(ctx, org, s)
		if err != nil {
			return nil, fmt.Errorf("view: rows of %s: %w", s, err)
		}
		out = append(out, rows)
	}
	return out, nil
}

// farFuture ends a gap the log never sees closed.
var farFuture = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

// AddTrails takes the rows of every trail (one slice per trail) and records
// as coverage gaps the stop windows in which nothing shows that the account
// was still recorded. While a trail is stopped, a change may be missing from
// the log only if that trail is the one this store reads; the log does not
// say which trail that is, so a stop is a gap unless there is evidence
// another trail kept recording:
//
//   - another trail of the account was logging over the whole window (it
//     was started before the window and not stopped or deleted until after
//     it), or
//   - the stream this store reads delivered events of the account strictly
//     inside the window (CoverageEventsSeen intervals, which ingest records):
//     the trail it reads was not the one stopped, or
//   - the stream delivered events of the account before the stopped trail
//     was created (its CreateTrail is in the log), so another trail fed the
//     stream, and the log shows no other trail of the account stopped or
//     deleted between that event and the window's end.
//
// Without either, the window stays a gap. It returns the number of windows
// and of gaps.
func (c *Coverage) AddTrails(trails [][]timeline.Row) (windows, gaps int) {
	if c.stops == nil {
		c.stops = map[[2]string][]stopWindow{}
	}
	byTenant := map[[2]string][]trailHist{}
	for _, rows := range trails {
		s, l := trailHistory(rows)
		if len(rows) > 0 {
			k := [2]string{rows[0].Source, rows[0].SourceTenant}
			byTenant[k] = append(byTenant[k], trailHist{s, l})
		}
	}
	for k, hs := range byTenant {
		for i, h := range hs {
			for _, w := range h.stops {
				windows++
				if c.recorded(k, w, hs, i) {
					continue
				}
				to := w.To
				if w.Open {
					to = farFuture
				}
				c.stops[k] = append(c.stops[k], stopWindow{w.From, to})
				gaps++
			}
		}
	}
	return windows, gaps
}

// recorded reports evidence that the account was recorded during w, the
// window of trail self among the account's trails.
func (c *Coverage) recorded(k [2]string, w StopWindow, trails []trailHist, self int) bool {
	for j, h := range trails {
		if j != self && slices.ContainsFunc(h.logging, func(s span) bool { return s.covers(w) }) {
			return true
		}
	}
	if slices.ContainsFunc(c.seen[k], func(iv timeline.Interval) bool {
		return w.Inside(iv.From) || w.Inside(iv.To) || (!w.Open && !iv.From.After(w.From) && !iv.To.Before(w.To))
	}) {
		return true
	}
	if w.Created.IsZero() {
		return false
	}
	// The latest event the stream delivered before the trail existed.
	var fed time.Time
	for _, iv := range c.seen[k] {
		if iv.To.Before(w.Created) && iv.To.After(fed) {
			fed = iv.To
		}
	}
	if fed.IsZero() {
		return false
	}
	for j, h := range trails {
		if j != self && slices.ContainsFunc(h.stops, func(o StopWindow) bool { return o.From.After(fed) && (w.Open || !o.From.After(w.To)) }) {
			return false
		}
	}
	return true
}

// trailHist is one trail's stop windows and logging spans.
type trailHist struct {
	stops   []StopWindow
	logging []span
}

// stopWindow is a gap: a trail's stop window with no evidence that the
// account was still recorded.
type stopWindow struct{ from, to time.Time }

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
