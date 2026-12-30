// Package export writes timeline rows in the SimpleEvents timeline
// predictions format (timeline schema version 1, SimpleEvents
// docs/timeline.schema.json), so `simple-events score-timeline` can grade
// SimpleChange against planted ground truth.
//
// The format is an external contract read by another tool; this package
// only maps the derived views onto it. It imports nothing from SimpleEvents.
package export

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// Row is one predictions line.
type Row struct {
	Source        string    `json:"source"`
	SourceEventID string    `json:"source_event_id"`
	Subject       string    `json:"subject"`
	EntityKey     string    `json:"entity_key"`
	OccurredAt    string    `json:"occurred_at"`
	Action        string    `json:"action"`
	SourceAction  string    `json:"source_action"`
	Incarnation   string    `json:"incarnation,omitempty"`
	Changed       []Changed `json:"changed,omitempty"`
	Actor         Actor     `json:"actor"`
	Flags         []string  `json:"flags,omitempty"`
}

// Changed is one changed path.
type Changed struct {
	Path        string `json:"path"`
	Known       bool   `json:"known"`
	Op          string `json:"op,omitempty"`
	BeforeKnown *bool  `json:"before_known,omitempty"`
	BeforeFrom  string `json:"before_from,omitempty"`
	// BeforeCandidates is the ambiguous before (before_known false): the
	// sorted set of values it may be, as row ids or "unknown".
	BeforeCandidates []string `json:"before_candidates,omitempty"`
	// BeforeReason says why an unknown before is unknown, when the format
	// has a value for it: "coverage_gap" only.
	BeforeReason string `json:"before_reason,omitempty"`
}

// Actor is who made the change. EntityKey is the person or the Kubernetes
// service account the records prove made it, and is absent otherwise: the
// format's "absent when no automatic link is possible".
type Actor struct {
	RawIdentity string `json:"raw_identity"`
	EntityKey   string `json:"entity_key,omitempty"`
}

// Links names the service account that made a call, or "" when the records
// do not prove one (attrib.Engine.ServiceAccount). A nil Links names none.
type Links func(a *timeline.Actor, at time.Time) string

// Rows maps entities to predictions rows, in (occurred_at, source,
// source_event_id, subject) order. Failed calls are left out: the format
// states that a call with an errorCode changed nothing and makes no row.
func Rows(entities []*view.Entity, links Links, tel *telemetry.Read) []Row {
	var out []Row
	for _, e := range entities {
		out = Append(out, e, links, tel)
	}
	return Sort(out, tel)
}

// Append adds one entity's rows to out, unsorted, so a caller can read
// entities one at a time and keep only their rows (Sort orders them).
func Append(out []Row, e *view.Entity, links Links, tel *telemetry.Read) []Row {
	for i := range e.Rows {
		rv := &e.Rows[i]
		r := &rv.Row
		if !r.Succeeded() {
			if tel != nil {
				tel.ExportSkippedFail.Add(1)
			}
			continue
		}
		// Incarnation ids are derived as docs/adr/0003 says: the create's
		// occurred_at, or unknown-start:<first row occurred_at> when the
		// create is not in the log (before the oldest log, or after a
		// delete with no create seen).
		inc := rv.Incarnation
		who := rv.Actor.PersonKey
		if who == "" && links != nil {
			if who = links(&r.Actor, r.OccurredAt); who != "" && tel != nil {
				tel.ExportServiceAccounts.Add(1)
			}
		}
		// The subject is the lifetime's full ARN: an IAM role, user or
		// group is keyed by name, but its ARN carries the path its
		// create gave, and a role re-created under another path is
		// another ARN (timeline show prints the same).
		out = append(out, Row{
			Source: r.Source, SourceEventID: r.SourceEventID, Subject: e.ARNOf(inc), EntityKey: r.EntityKey,
			OccurredAt: view.FormatTime(r.OccurredAt), Action: r.Action, SourceAction: r.SourceAction,
			Incarnation: inc, Changed: changed(rv), Flags: rv.Flags,
			Actor: Actor{RawIdentity: r.Actor.SourceIdentity, EntityKey: who},
		})
	}
	return out
}

// Sort orders rows as Rows returns them and counts them in tel.
func Sort(out []Row, tel *telemetry.Read) []Row {
	slices.SortFunc(out, func(a, b Row) int {
		for _, c := range [][2]string{{a.OccurredAt, b.OccurredAt}, {a.Source, b.Source}, {a.SourceEventID, b.SourceEventID}, {a.Subject, b.Subject}} {
			if c[0] != c[1] {
				if c[0] < c[1] {
					return -1
				}
				return 1
			}
		}
		return 0
	})
	if tel != nil {
		tel.ExportedRows.Add(uint64(len(out)))
	}
	return out
}

func changed(rv *view.RowView) []Changed {
	if len(rv.Changes) == 0 {
		return nil
	}
	out := make([]Changed, 0, len(rv.Changes))
	for _, c := range rv.Changes {
		ec := Changed{Path: c.Path, Known: c.AfterKnown}
		if c.Op != "" && c.Op != timeline.OpSet {
			ec.Op = c.Op
		}
		if c.Before != nil {
			k := c.Before.Known
			ec.BeforeKnown = &k
			if k {
				// The format names a before row only for a known value.
				ec.BeforeFrom = c.Before.From
			}
			switch c.Before.Reason {
			case view.BeforeCoverageGap:
				ec.BeforeReason = view.BeforeCoverageGap
			case view.BeforeOrderAmbiguous:
				// view.CandidateUnknown is the format's "unknown" too.
				ec.BeforeCandidates = c.Before.OneOf
			}
		}
		out = append(out, ec)
	}
	return out
}

// Write writes rows as JSONL.
func Write(w io.Writer, rows []Row) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	for i := range rows {
		if err := enc.Encode(&rows[i]); err != nil {
			return fmt.Errorf("export: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("export: %w", err)
	}
	return nil
}

// Line is one row already encoded as its JSON line, with the fields it is
// sorted by. Holding lines instead of rows keeps an export of hundreds of
// thousands of rows to about the size of its output.
type Line struct {
	key  [4]string // occurred_at, source, source_event_id, subject
	json []byte
}

// AppendLines encodes rows (one entity's, from Append) and adds them to
// out, unsorted.
func AppendLines(out []Line, rows []Row) ([]Line, error) {
	for i := range rows {
		b, err := json.Marshal(&rows[i])
		if err != nil {
			return out, fmt.Errorf("export: %w", err)
		}
		r := &rows[i]
		out = append(out, Line{key: [4]string{r.OccurredAt, r.Source, r.SourceEventID, r.Subject}, json: append(b, '\n')})
	}
	return out, nil
}

// WriteLines sorts lines as Rows sorts rows, counts them in tel, and
// writes them: the same bytes Write writes for the same rows.
func WriteLines(w io.Writer, lines []Line, tel *telemetry.Read) error {
	slices.SortFunc(lines, func(a, b Line) int {
		for i := range a.key {
			if c := strings.Compare(a.key[i], b.key[i]); c != 0 {
				return c
			}
		}
		return 0
	})
	if tel != nil {
		tel.ExportedRows.Add(uint64(len(lines)))
	}
	bw := bufio.NewWriter(w)
	for i := range lines {
		if _, err := bw.Write(lines[i].json); err != nil {
			return fmt.Errorf("export: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("export: %w", err)
	}
	return nil
}
