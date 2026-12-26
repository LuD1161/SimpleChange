package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/identity"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

func writeJSON(w io.Writer, e *view.Entity, only *view.Incarnation, who map[string]attrib.Result) error {
	out := struct {
		view.Entity
		// Attribution is each row's event attribution, by source_event_id.
		Attribution map[string]attrib.Result `json:"attribution,omitempty"`
	}{*e, who}
	if only != nil {
		out.Incarnations = []view.Incarnation{*only}
		out.RelatedRows = nil
		for _, rr := range e.RelatedRows {
			if rr.Lifetime == only.ID {
				out.RelatedRows = append(out.RelatedRows, rr)
			}
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// valueWidth is how many bytes of a value the default view prints on one
// line; the rest is counted, not shown. --verbose prints values whole.
const valueWidth = 120

// renderOpts are the choices of one text rendering.
type renderOpts struct {
	// verbose prints every row in full: actor and identity on each row,
	// event ids, raw record reference, flags and untruncated values.
	verbose bool
	// secret reports whether a path names a secret field. Rows never hold
	// secrets (the rule set stores a hint in place of one); this is a second
	// guard, so a value under such a path is printed only as a hint.
	secret func(path string) bool
	// who is the attribution of each row's event, by source_event_id; a
	// row without one prints its actor resolution instead.
	who map[string]attrib.Result
	// request is the source IP, user agent and main request fields of an
	// event, for verbose rows; nil shows none.
	request func(eventID string) []rules.Request
}

// renderer prints one entity's timeline.
type renderer struct {
	b    strings.Builder
	o    renderOpts
	byID map[string]*view.RowView // the entity's rows by source_event_id
	// lastActor is the actor line printed last in the current lifetime: the
	// default view prints it again only when it changes.
	lastActor string
}

// render prints a timeline for people. It states what is not known in words:
// a lifetime whose create we never saw, a before value lost to a coverage
// gap, a value the log does not carry, a self-asserted name. Before values
// are printed as the value the earlier row left, not as that row's id.
func render(w io.Writer, e *view.Entity, only *view.Incarnation, o renderOpts) error {
	if o.secret == nil {
		o.secret = func(string) bool { return false }
	}
	r := &renderer{o: o, byID: make(map[string]*view.RowView, len(e.Rows))}
	for i := range e.Rows {
		r.byID[e.Rows[i].Row.SourceEventID] = &e.Rows[i]
	}
	for i := range e.RelatedRows {
		if id := e.RelatedRows[i].Row.Row.SourceEventID; r.byID[id] == nil {
			r.byID[id] = &e.RelatedRows[i].Row
		}
	}
	b := &r.b
	if len(e.Rows) == 0 {
		fmt.Fprintf(b, "%s  (no rows of its own)\n", safe(e.Subject))
	} else {
		fmt.Fprintf(b, "%s  (%s, %s)\n", e.Subject, e.EntityType, e.EntityKey)
	}
	if e.CoveredFrom != nil {
		fmt.Fprintf(b, "coverage from %s\n", view.FormatTime(*e.CoveredFrom))
	}
	if len(e.Incarnations) > 1 {
		fmt.Fprintf(b, "%d lifetimes of this name\n", len(e.Incarnations))
	}
	for i := range e.Incarnations {
		inc := &e.Incarnations[i]
		if only != nil && inc.ID != only.ID {
			continue
		}
		b.WriteString("\n")
		switch {
		case inc.StartKnown:
			fmt.Fprintf(b, "lifetime %d of %d: created %s", i+1, len(e.Incarnations), view.FormatTime(inc.Start))
		case i == 0:
			fmt.Fprintf(b, "lifetime %d of %d: existed before %s, no earlier history", i+1, len(e.Incarnations), view.FormatTime(inc.Start))
		default:
			fmt.Fprintf(b, "lifetime %d of %d: first seen %s after a delete; its create is not in the log", i+1, len(e.Incarnations), view.FormatTime(inc.Start))
		}
		if inc.Ended != nil {
			fmt.Fprintf(b, ", deleted %s", view.FormatTime(*inc.Ended))
		}
		b.WriteString("\n")
		switch {
		case inc.PathUnknown:
			b.WriteString("  IAM path not known: no create of this lifetime was read, so its ARN is shown without a path\n")
		case inc.ARN != e.Subject:
			fmt.Fprintf(b, "  arn %s\n", safe(inc.ARN))
		}
		if o.verbose {
			fmt.Fprintf(b, "  incarnation id %s\n", inc.ID)
		}
		r.rows(e, inc.Rows)
		r.related(e, inc.ID)
	}
	if only == nil {
		var outside []int
		for i := range e.Rows {
			if e.Rows[i].Incarnation == "" {
				outside = append(outside, i)
			}
		}
		if len(outside) > 0 {
			b.WriteString("\noutside any lifetime\n")
			r.rows(e, outside)
		}
		r.related(e, "")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// related prints the rows of other entities that name this one in related
// and fall in the lifetime id ("" for none open), each marked with the
// entity it is on. They are not this entity's changes.
func (r *renderer) related(e *view.Entity, id string) {
	first := true
	for i := range e.RelatedRows {
		rr := &e.RelatedRows[i]
		if rr.Lifetime != id {
			continue
		}
		if first {
			if id == "" {
				r.b.WriteString("\nrelated rows outside any lifetime\n")
			}
			r.b.WriteString("  related: rows on other entities that name this one (not changes of this entity)\n")
			first = false
		}
		r.lastActor = ""
		fmt.Fprintf(&r.b, "  %s  via %s %s\n", view.FormatTime(rr.Row.Row.OccurredAt), rr.ViaType, safe(rr.ViaSubject))
		r.row(&rr.Row, "      ", "        ", true)
	}
}

func ambiguous(rv *view.RowView) bool { return slices.Contains(rv.Flags, view.FlagOrderAmbiguous) }

// rows prints rows of one lifetime (or of the failed calls outside any).
// The default view puts consecutive rows that share a second the log cannot
// order under one heading; --verbose prints each row with its own note.
func (r *renderer) rows(e *view.Entity, idxs []int) {
	r.lastActor = ""
	for i := 0; i < len(idxs); {
		rv := &e.Rows[idxs[i]]
		j := i + 1
		if !r.o.verbose && ambiguous(rv) {
			for j < len(idxs) && ambiguous(&e.Rows[idxs[j]]) && e.Rows[idxs[j]].Row.OccurredAt.Equal(rv.Row.OccurredAt) {
				j++
			}
		}
		if j-i > 1 {
			fmt.Fprintf(&r.b, "  %s  %d changes in the same second (order unknown):\n", view.FormatTime(rv.Row.OccurredAt), j-i)
			for k := i; k < j; k++ {
				r.row(&e.Rows[idxs[k]], "    ", "        ", false)
			}
		} else {
			r.row(rv, "  "+view.FormatTime(rv.Row.OccurredAt)+"  ", "      ", true)
		}
		i = j
	}
}

// orderNote explains a lone order_ambiguous row. It must not claim another
// actor: one actor's same-second calls (a Terraform replace) are flagged too.
const orderNote = "order unknown: other changes to this entity share its second, and the log cannot show their order (one actor or several)"

// failedOrderNote explains a failed row flagged order_ambiguous: it shares
// the second of a create or delete of its entity.
const failedOrderNote = "order unknown: a create or delete of this entity shares its second, so whether this call ran inside this lifetime is not known"

func (r *renderer) row(rv *view.RowView, head, ind string, alone bool) {
	row, b := &rv.Row, &r.b
	status := ""
	if !row.Succeeded() {
		status = "  FAILED " + row.ErrorCode + " (no change)"
	}
	fmt.Fprintf(b, "%s%-8s %s%s\n", head, row.Action, row.SourceAction, status)
	if row.SubjectFrom == timeline.SubjectFromErrorMessage {
		fmt.Fprintf(b, "%starget from the error message: the record has no request parameters\n", ind)
	}
	// The identity the record states comes first; the bracket is the
	// reading of it (resolution or attribution).
	by := "by " + safe(callerText(&row.Actor, row.SourceTenant))
	actor := by + "  [" + actorText(&rv.Actor) + "]"
	who, attributed := r.o.who[row.SourceEventID]
	if attributed {
		actor = by + "  [" + attribText(&who) + "]"
	}
	if r.o.verbose || actor != r.lastActor {
		fmt.Fprintf(b, "%s%s\n", ind, actor)
		r.lastActor = actor
	}
	if r.o.verbose {
		if attributed {
			fmt.Fprintf(b, "%sattribution: rule %s, path %s, managed in code %s, planned in code %s\n", ind, who.Rule, who.Path, who.ManagedInCode, who.PlannedInCode)
			if len(who.Via) > 0 {
				fmt.Fprintf(b, "%svia: %s\n", ind, safe(strings.Join(who.Via, " -> ")))
			}
			for _, ev := range who.Evidence {
				fmt.Fprintf(b, "%s  - %s\n", ind, safe(ev))
			}
		}
		r.identity(rv, ind)
		if r.o.request != nil {
			for _, q := range r.o.request(rv.Row.SourceEventID) {
				requestDetail(b, ind, &q)
			}
		}
	}
	shown := map[string]bool{}
	for i := range rv.Changes {
		r.change(row, &rv.Changes[i], ind, shown)
	}
	for _, rel := range row.Related {
		if r.o.verbose || !shown[rel] {
			fmt.Fprintf(b, "%srelated: %s\n", ind, safe(rel))
		}
	}
	if r.o.verbose && len(rv.Flags) > 0 {
		fmt.Fprintf(b, "%sflags: %s\n", ind, strings.Join(rv.Flags, ", "))
	}
	if ambiguous(rv) && (alone || r.o.verbose) {
		note := orderNote
		if !row.Succeeded() {
			note = failedOrderNote
		}
		fmt.Fprintf(b, "%s%s\n", ind, note)
	}
}

// callerText is the caller as the record states it: its ARN, then, for a
// role session, the role the session came from (marked when the record did
// not give the role's path), or the account an AWSAccount caller names.
func callerText(a *timeline.Actor, tenant string) string {
	id := identity.Of(a, "", tenant) // the key, the only use of the partition, is not printed
	switch {
	case id.RoleARN != "" && id.RolePathKnown:
		return a.SourceIdentity + " (role " + id.RoleARN + ")"
	case id.RoleARN != "":
		return a.SourceIdentity + " (role " + id.RoleARN + ", path not in the record)"
	case id.Kind == identity.KindAWSAccount && a.AccountID != "":
		through := a.InvokedBy
		if through == "" {
			through = a.SourceIdentity
		}
		if through == "" || through == a.AccountID {
			return "account " + a.AccountID
		}
		return "account " + a.AccountID + " (through " + through + ")"
	}
	return a.SourceIdentity
}

// identity prints what --verbose adds about a row: the record's identity
// fields behind the resolution, and where the row came from.
func (r *renderer) identity(rv *view.RowView, ind string) {
	a, row, b := &rv.Row.Actor, &rv.Row, &r.b
	var parts []string
	for _, f := range [][2]string{
		{"type", a.Type}, {"issuer", a.IssuerARN}, {"session name (self-asserted)", a.AssertedIdentity},
		{"on behalf of user", a.OnBehalfOfUserID}, {"identity store", a.IdentityStoreARN},
	} {
		if f[1] != "" {
			parts = append(parts, f[0]+" "+safe(f[1]))
		}
	}
	if len(a.Evidence) > 0 {
		parts = append(parts, "evidence "+strings.Join(a.Evidence, ", "))
	}
	if len(parts) > 0 {
		fmt.Fprintf(b, "%sidentity: %s\n", ind, strings.Join(parts, "; "))
	}
	res := &rv.Actor
	fmt.Fprintf(b, "%sresolution: kind %s, confidence %s: %s\n", ind, res.Kind, res.Confidence, res.Reason)
	fmt.Fprintf(b, "%sevent %s  account %s  region %s  class %s  observed %s  ingest %s  rules %s\n", ind,
		row.SourceEventID, row.SourceTenant, row.SourceRegion, row.EventClass, view.FormatTime(row.ObservedAt), row.IngestMode, row.NormalizerVersion)
	if row.RawRef != "" {
		fmt.Fprintf(b, "%sraw %s\n", ind, safe(row.RawRef))
	}
	if row.CausationID != "" {
		fmt.Fprintf(b, "%scaused by %s\n", ind, safe(row.CausationID))
	}
}

// requestDetail prints who sent a call, from where, and what it asked for.
func requestDetail(b *strings.Builder, ind string, q *rules.Request) {
	if q.SourceIP != "" || q.UserAgent != "" {
		fmt.Fprintf(b, "%sfrom %s  user agent %s\n", ind, safe(cmp.Or(q.SourceIP, "not recorded")), safe(cmp.Or(q.UserAgent, "not recorded")))
	}
	if q.Parameters != nil {
		fmt.Fprintf(b, "%srequest %s\n", ind, safe(string(q.Parameters)))
	}
	if len(q.LeftOut) > 0 {
		fmt.Fprintf(b, "%srequest fields only in the full record (timeline raw): %s\n", ind, safe(strings.Join(q.LeftOut, ", ")))
	}
}

// change prints one changed path: `path: before -> after` for a set,
// `path + member` or `path - member` for a collection, `path = value` for a
// value a create or delete states. It records the values it printed in
// shown, so a related entity that only repeats one is not printed again.
func (r *renderer) change(row *timeline.Row, c *view.ChangedView, ind string, shown map[string]bool) {
	b := &r.b
	if c.Path == timeline.AnyPath {
		if !row.Succeeded() {
			fmt.Fprintf(b, "%sattempted a change, details not in the log\n", ind)
			return
		}
		fmt.Fprintf(b, "%schanged, details not in the log\n", ind)
		return
	}
	secret := c.Secret || (!row.Unredacted && r.o.secret(c.Path))
	after := r.value(c.After, c.AfterKnown, secret)
	if c.AfterKnown && !secret {
		shown[plain(c.After)] = true
	}
	path := safe(c.Path)
	if !row.Succeeded() {
		path = "attempted " + path
	}
	switch {
	case c.Op == timeline.OpAdd || c.Op == timeline.OpRemove:
		sign := "+"
		if c.Op == timeline.OpRemove {
			sign = "-"
		}
		fmt.Fprintf(b, "%s%s %s %s\n", ind, path, sign, after)
	case c.Before == nil:
		fmt.Fprintf(b, "%s%s = %s\n", ind, path, after)
	default:
		before, raw := r.before(c.Path, c.Before, secret)
		diff := ""
		if raw != nil && c.AfterKnown && !secret {
			diff = statementDiff(raw, c.After)
		}
		fmt.Fprintf(b, "%s%s: %s -> %s%s\n", ind, path, before, after, diff)
	}
	if r.o.verbose && c.Before != nil {
		if c.Op == timeline.OpAdd || c.Op == timeline.OpRemove {
			v, _ := r.before(c.Path, c.Before, secret)
			fmt.Fprintf(b, "%s    before: %s\n", ind, v)
		}
		fmt.Fprintf(b, "%s    before source: %s (reason %s)\n", ind, beforeText(c.Before), c.Before.Reason)
	}
}

// before is the value before a change, resolved from the row it names, and
// that value's raw JSON when it is one known value.
func (r *renderer) before(path string, bf *view.Before, secret bool) (string, json.RawMessage) {
	switch {
	case bf.Known && bf.Default != "":
		return "the create's default: " + bf.Default, nil
	case bf.Known:
		return r.valueAt(bf.From, path, secret)
	case bf.Reason == view.BeforeCoverageGap:
		return "unknown (coverage gap)", nil
	case bf.Reason == view.BeforeLifetimeStart:
		return "unknown (before our first record of it)", nil
	case bf.Reason == view.BeforeOrderAmbiguous && len(bf.OneOf) > 0:
		var vals []string
		for _, id := range bf.OneOf {
			v := "unknown"
			if id != view.CandidateUnknown {
				v, _ = r.valueAt(id, path, secret)
			}
			vals = append(vals, v)
		}
		slices.Sort(vals)
		vals = slices.Compact(vals)
		if len(vals) == 1 {
			return vals[0], nil
		}
		return "one of " + strings.Join(vals, " | "), nil
	case bf.Reason == view.BeforeOrderAmbiguous:
		return "unknown (same-second writes cannot be ordered)", nil
	}
	return "value not in the log", nil
}

// valueAt is the value of path as the row with that event id left it.
func (r *renderer) valueAt(id, path string, secret bool) (string, json.RawMessage) {
	rv := r.byID[id]
	if rv == nil {
		return "value not in the log", nil
	}
	for _, c := range rv.Row.Changed {
		if c.Path != path {
			continue
		}
		secret := secret || c.Secret
		v := r.value(c.After, c.AfterKnown, secret)
		switch c.Op {
		case timeline.OpAdd:
			return "after + " + v, nil
		case timeline.OpRemove:
			return "after - " + v, nil
		}
		if !c.AfterKnown || secret {
			return v, nil
		}
		return v, c.After
	}
	if rv.Row.Action == "create" {
		return "none (not set at create)", nil
	}
	return "value not in the log", nil
}

// value is one stored value as text: compact, on one line, truncated in the
// default view.
func (r *renderer) value(raw json.RawMessage, known, secret bool) string {
	switch {
	case !known || len(raw) == 0:
		return "value not in the log"
	case secret:
		if h, ok := hintOf(raw, known, true); ok {
			return hintText(h, r.o.verbose)
		}
		return "value withheld (secret field)"
	}
	if string(raw) == "null" {
		return "(none)"
	}
	s := plain(raw)
	if s == "" {
		return "(empty)"
	}
	if r.o.verbose || len(s) <= valueWidth {
		return s
	}
	cut := valueWidth
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…(" + strconv.Itoa(len(s)) + " bytes)"
}

// hintOf decodes the hint a row stores for a secret value.
func hintOf(raw json.RawMessage, known, isSecret bool) (secret.Hint, bool) {
	var h secret.Hint
	if !isSecret || !known || json.Unmarshal(raw, &h) != nil || !h.Secret || !strings.HasPrefix(h.FP, secret.FPPrefix) {
		return h, false
	}
	return h, true
}

// hintText prints a hint: <secret: 24 chars, ghp_…a1b2, fp:3f9c…>. The
// default view shortens the fingerprint; --verbose prints all of it, for
// `timeline find --fp`. A short fingerprint is a valid search prefix too.
func hintText(h secret.Hint, full bool) string {
	parts := []string{fmt.Sprintf("%d %s", h.Len, plural(h.Len, "char"))}
	if h.Hint != "" {
		parts = append(parts, safe(h.Hint))
	}
	fp := safe(h.FP)
	if n := len(secret.FPPrefix) + 4; !full && len(fp) > n {
		fp = fp[:n] + "…"
	}
	return "<secret: " + strings.Join(append(parts, fp), ", ") + ">"
}

// plain is a value as one line of text: a JSON string unquoted (or, when it
// holds a JSON document, as AWS sends policies, that document compacted),
// anything else compacted JSON. Control and format characters are escaped,
// so a value from a record cannot move the terminal's cursor.
func plain(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		t := strings.TrimSpace(s)
		if (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
			raw = json.RawMessage(t)
		} else {
			return safe(s)
		}
	}
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return safe(string(raw))
	}
	return buf.String()
}

// safe quotes a string that holds anything but printable characters.
func safe(s string) string {
	if strings.ContainsFunc(s, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return strconv.QuoteToGraphic(s)
	}
	return s
}

// statementDiff summarizes a policy change as statements added and
// removed, when both values are policy documents.
func statementDiff(before, after json.RawMessage) string {
	bs, ok1 := statements(before)
	as, ok2 := statements(after)
	if !ok1 || !ok2 {
		return ""
	}
	added, removed := 0, 0
	for k := range as {
		if !bs[k] {
			added++
		}
	}
	for k := range bs {
		if !as[k] {
			removed++
		}
	}
	var parts []string
	if added > 0 {
		parts = append(parts, fmt.Sprintf("+%d %s", added, plural(added, "statement")))
	}
	if removed > 0 {
		parts = append(parts, fmt.Sprintf("-%d %s", removed, plural(removed, "statement")))
	}
	if len(parts) == 0 {
		return "  (statements unchanged)"
	}
	return "  (" + strings.Join(parts, ", ") + ")"
}

func plural(n int, s string) string {
	if n == 1 {
		return s
	}
	return s + "s"
}

// statements is the set of a policy document's statements, each in a
// canonical form (encoding/json sorts object keys).
func statements(raw json.RawMessage) (map[string]bool, bool) {
	var doc struct {
		Statement json.RawMessage
	}
	if json.Unmarshal([]byte(plain(raw)), &doc) != nil || len(doc.Statement) == 0 {
		return nil, false
	}
	var list []any
	if json.Unmarshal(doc.Statement, &list) != nil {
		var one map[string]any
		if json.Unmarshal(doc.Statement, &one) != nil {
			return nil, false
		}
		list = []any{one}
	}
	out := map[string]bool{}
	for _, st := range list {
		b, _ := json.Marshal(st)
		out[string(b)] = true
	}
	return out, true
}

// attribText is the one-line form of an attribution.
func attribText(a *attrib.Result) string {
	var s string
	if a.Attributed() {
		s = string(a.ActorKind) + " " + safe(a.Actor()) + ", " + string(a.Confidence)
	} else {
		s = "unattributed: " + a.Unattributed
	}
	if a.ClickOps {
		s += ", ClickOps"
	}
	return s
}

func actorText(r *view.Resolution) string {
	switch r.Confidence {
	case view.ConfidenceHigh:
		return "person " + r.PersonKey + ", high: " + r.Reason
	case view.ConfidenceLow:
		return "suggestion " + safe(r.Suggestion) + ", low, " + r.Reason
	}
	return r.Kind + ": " + r.Reason
}

// beforeText names where a before value comes from, by event id: the
// --verbose detail behind the value the row prints.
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
	case b.From != "":
		return "set by " + b.From + " at " + view.FormatTime(b.FromAt) + ", value not in the log"
	}
	return "unknown (not in the log)"
}
