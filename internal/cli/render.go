package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

func writeJSON(w io.Writer, e *view.Entity, only *view.Incarnation) error {
	out := *e
	if only != nil {
		out.Incarnations = []view.Incarnation{*only}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// render prints a timeline for people. It states what is not known in words:
// a lifetime whose create we never saw, a before value lost to a coverage
// gap, a value the log does not carry, a self-asserted name.
func render(w io.Writer, e *view.Entity, only *view.Incarnation) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  (%s, %s)\n", e.Subject, e.EntityType, e.EntityKey)
	if e.CoveredFrom != nil {
		fmt.Fprintf(&b, "coverage from %s\n", view.FormatTime(*e.CoveredFrom))
	}
	if len(e.Incarnations) > 1 {
		fmt.Fprintf(&b, "%d lifetimes of this name\n", len(e.Incarnations))
	}
	for i := range e.Incarnations {
		inc := &e.Incarnations[i]
		if only != nil && inc.ID != only.ID {
			continue
		}
		b.WriteString("\n")
		switch {
		case inc.StartKnown:
			fmt.Fprintf(&b, "lifetime %d of %d: created %s", i+1, len(e.Incarnations), view.FormatTime(inc.Start))
		case i == 0:
			fmt.Fprintf(&b, "lifetime %d of %d: existed before %s, no earlier history", i+1, len(e.Incarnations), view.FormatTime(inc.Start))
		default:
			fmt.Fprintf(&b, "lifetime %d of %d: first seen %s after a delete; its create is not in the log", i+1, len(e.Incarnations), view.FormatTime(inc.Start))
		}
		if inc.Ended != nil {
			fmt.Fprintf(&b, ", deleted %s", view.FormatTime(*inc.Ended))
		}
		b.WriteString("\n")
		for _, idx := range inc.Rows {
			renderRow(&b, &e.Rows[idx])
		}
	}
	if only == nil {
		for i := range e.Rows {
			if e.Rows[i].Incarnation == "" {
				b.WriteString("\noutside any lifetime\n")
				renderRow(&b, &e.Rows[i])
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func renderRow(b *strings.Builder, rv *view.RowView) {
	r := &rv.Row
	status := ""
	if !r.Succeeded() {
		status = "  FAILED " + r.ErrorCode + " (no change)"
	}
	fmt.Fprintf(b, "  %s  %-8s %s%s\n", view.FormatTime(r.OccurredAt), r.Action, r.SourceAction, status)
	fmt.Fprintf(b, "      by %s  [%s]\n", r.Actor.SourceIdentity, actorText(&rv.Actor))
	for _, c := range rv.Changes {
		op := ""
		if c.Op != "" && c.Op != timeline.OpSet {
			op = " (" + c.Op + ")"
		}
		if c.Path == timeline.AnyPath {
			fmt.Fprintf(b, "      changed, details not in the log\n")
			continue
		}
		after := "new value not in the log"
		if c.AfterKnown {
			after = "new value in the log"
		}
		fmt.Fprintf(b, "      %s%s: %s; before: %s\n", c.Path, op, after, beforeText(c.Before))
	}
	for _, rel := range r.Related {
		fmt.Fprintf(b, "      related: %s\n", rel)
	}
	for _, f := range rv.Flags {
		if f == view.FlagOrderAmbiguous {
			fmt.Fprintf(b, "      order unknown: other changes to this entity share its second, and the log cannot show their order (one actor or several)\n")
		}
	}
}

func actorText(r *view.Resolution) string {
	switch r.Confidence {
	case view.ConfidenceHigh:
		return "person " + r.PersonKey + ", high: " + r.Reason
	case view.ConfidenceLow:
		return "suggestion " + r.Suggestion + ", low, " + r.Reason
	}
	return r.Kind + ": " + r.Reason
}

func beforeText(b *view.Before) string {
	switch {
	case b == nil:
		return "n/a"
	case b.Known && b.Default != "":
		return "the default when " + b.From + " created it at " + view.FormatTime(b.FromAt) + ": " + b.Default
	case b.Known:
		return "from " + b.From + " at " + view.FormatTime(b.FromAt)
	case b.Reason == view.BeforeCoverageGap:
		return "unknown (coverage gap)"
	case b.Reason == view.BeforeLifetimeStart:
		return "unknown (lifetime began before our first row)"
	case b.Reason == view.BeforeOrderAmbiguous && len(b.OneOf) > 0:
		return "one of the values from " + strings.Join(b.OneOf, ", ") + " (same-second writes cannot be ordered)"
	case b.Reason == view.BeforeOrderAmbiguous:
		return "unknown (same-second writes cannot be ordered)"
	}
	return "unknown (not in the log)"
}
