package harness

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
)

// Truth formats the harness knows. SimpleEvents writes no version into the
// truth file, so the harness tells them apart by what the rows say.
const (
	// formatRelease020 is the truth of SimpleEvents v0.2.0 (d80d8c2) and the
	// builds before it. It differs from docs/adr/0003 in three ways, each a
	// truth defect rather than a SimpleChange one (see legacyExplain):
	//   - an AWS actor links to a person from an AWSReservedSSO_ role name
	//     and session name alone, though the record carries no
	//     userIdentity.onBehalfOf, which anyone who can name a role can fake;
	//   - a lifetime whose create is not in the stream has the fixed id
	//     "pre-window" instead of "unknown-start:<its first row>";
	//   - rows that write one path in the same CloudTrail second get a known
	//     before value, picked by sorting random event ids, although the log
	//     cannot order them.
	formatRelease020 = "simple-events-v0.2.0"
	// formatIdentityContext is the truth docs/adr/0003 is written against: links
	// only from Identity Center user context, unknown-start incarnations, and
	// before_candidates on same-second ties. No SimpleEvents release writes
	// it yet; unreleased builds do.
	formatIdentityContext = "identity-context"
	// formatUnknownPrefix starts the format of a truth file whose
	// truth_format value the harness does not know.
	formatUnknownPrefix = "unknown truth_format "
)

// declaredFormats maps the truth_format a SimpleEvents build writes on each
// truth row (from timeline-truth/2 on) to the format the harness checks. A
// file without the field is told apart by its rows, as before.
var declaredFormats = map[string]string{
	"timeline-truth/2": formatIdentityContext,
}

// knownRowFields and friends are every field of a truth row the harness
// knows. A field outside them means SimpleEvents changed the format, and the
// harness says so instead of failing on counts it can no longer interpret.
var (
	knownRowFields     = []string{"source", "source_event_id", "subject", "entity_key", "occurred_at", "action", "source_action", "incarnation", "changed", "actor", "flags", "scenario", "incident", "truth_format", "cause", "pre_window", "fact", "related", "kind"}
	knownChangedFields = []string{"path", "known", "op", "after", "before_known", "before_from", "before_candidates", "before_reason"}
	knownActorFields   = []string{"raw_identity", "entity_key", "must_not_link"}
)

type truthChange struct {
	Path             string   `json:"path"`
	Op               string   `json:"op"`
	BeforeKnown      *bool    `json:"before_known"`
	BeforeFrom       string   `json:"before_from"`
	BeforeCandidates []string `json:"before_candidates"`
}

type truthActor struct {
	EntityKey string `json:"entity_key"`
}

// timelineRow is the part of a truth or prediction row the format checks read.
type timelineRow struct {
	SourceEventID string        `json:"source_event_id"`
	Subject       string        `json:"subject"`
	EntityKey     string        `json:"entity_key"`
	OccurredAt    time.Time     `json:"occurred_at"`
	Incarnation   string        `json:"incarnation"`
	Changed       []truthChange `json:"changed"`
	Actor         *truthActor   `json:"actor"`
	Flags         []string      `json:"flags"`
	TruthFormat   string        `json:"truth_format"`
}

func (r timelineRow) key() string { return r.SourceEventID + "\x00" + r.Subject }

// readRows reads a JSONL file of timeline rows, keeping each raw line too.
func readRows(path string) ([]timelineRow, [][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var rows []timelineRow
	var raws [][]byte
	for i, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r timelineRow
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		rows = append(rows, r)
		raws = append(raws, line)
	}
	return rows, raws, nil
}

// checkKnownFields returns a description of the first field of a truth row
// the harness does not know, or "".
func checkKnownFields(raws [][]byte) string {
	for i, raw := range raws {
		var row map[string]json.RawMessage
		if err := json.Unmarshal(raw, &row); err != nil {
			return fmt.Sprintf("row %d is not a JSON object: %v", i+1, err)
		}
		if f := unknownKey(row, knownRowFields); f != "" {
			return fmt.Sprintf("row %d has field %q", i+1, f)
		}
		var changed []map[string]json.RawMessage
		if c, ok := row["changed"]; ok && json.Unmarshal(c, &changed) == nil {
			for _, ch := range changed {
				if f := unknownKey(ch, knownChangedFields); f != "" {
					return fmt.Sprintf("row %d has changed[].%s", i+1, f)
				}
			}
		}
		var actor map[string]json.RawMessage
		if a, ok := row["actor"]; ok && json.Unmarshal(a, &actor) == nil {
			if f := unknownKey(actor, knownActorFields); f != "" {
				return fmt.Sprintf("row %d has actor.%s", i+1, f)
			}
		}
		var inc string
		if v, ok := row["incarnation"]; ok && json.Unmarshal(v, &inc) == nil && !knownIncarnationID(inc) {
			return fmt.Sprintf("row %d has incarnation %q", i+1, inc)
		}
	}
	return ""
}

func unknownKey(m map[string]json.RawMessage, known []string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !slices.Contains(known, k) {
			return k
		}
	}
	return ""
}

// knownIncarnationID: a create time, "pre-window" or "unknown-start:<time>".
func knownIncarnationID(s string) bool {
	if s == "" || s == "pre-window" {
		return true
	}
	s = strings.TrimPrefix(s, "unknown-start:")
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// detectFormat names the truth format: v0.2.0 truth is the only one that
// uses "pre-window", or gives a known before to a set tied with another set
// of the same path in its second. (Tied adds and removes commute, so a known
// before on them is right in every format.)
func detectFormat(truth []timelineRow) string {
	for _, r := range truth {
		if r.TruthFormat == "" {
			continue
		}
		if f, ok := declaredFormats[r.TruthFormat]; ok {
			return f
		}
		return formatUnknownPrefix + r.TruthFormat
	}
	for _, r := range truth {
		if r.Incarnation == "pre-window" {
			return formatRelease020
		}
		if slices.Contains(r.Flags, "order_ambiguous") {
			for _, c := range r.Changed {
				if isSet(c) && c.BeforeKnown != nil && *c.BeforeKnown && tiedSet(truth, r, c.Path) {
					return formatRelease020
				}
			}
		}
	}
	return formatIdentityContext
}

func isSet(c truthChange) bool { return c.Op == "" || c.Op == "set" }

// tiedSet reports whether another row of r's entity sets path in r's second.
func tiedSet(truth []timelineRow, r timelineRow, path string) bool {
	for _, o := range truth {
		if o.key() == r.key() || o.EntityKey != r.EntityKey || !o.OccurredAt.Equal(r.OccurredAt) {
			continue
		}
		for _, c := range o.Changed {
			if c.Path == path && isSet(c) {
				return true
			}
		}
	}
	return false
}

// explained counts the differences between v0.2.0 truth and the predictions
// that the three v0.2.0 truth defects account for, per scorer metric.
type explained struct {
	Incarnation   int `json:"incarnation_errors"`
	Before        int `json:"before_errors"`
	ActorsMissing int `json:"actor_links_missing"`
}

// legacyExplain counts, for v0.2.0 truth, the rows the scorer marks wrong
// only because of the known truth defects:
//   - incarnation: truth "pre-window", prediction "unknown-start:" at the
//     first truth row of that pre-window lifetime;
//   - before: an order_ambiguous row that sets a path another row sets in
//     the same second, whose before truth calls known, while the
//     prediction calls it ambiguous with truth's before_from among its
//     candidates;
//   - missing actor link: truth links a person, the prediction links no one,
//     and the record has no userIdentity.onBehalfOf.userId, so nothing in it
//     proves who acted.
//
// onBehalf says whether a record (by event id) carries Identity Center user
// context.
func legacyExplain(truth, preds []timelineRow, onBehalf map[string]bool) explained {
	pred := map[string]timelineRow{}
	for _, p := range preds {
		pred[p.key()] = p
	}
	firstPreWindow := map[string]time.Time{}
	for _, r := range truth {
		if r.Incarnation != "pre-window" {
			continue
		}
		if t, ok := firstPreWindow[r.EntityKey]; !ok || r.OccurredAt.Before(t) {
			firstPreWindow[r.EntityKey] = r.OccurredAt
		}
	}
	var e explained
	for _, r := range truth {
		p, ok := pred[r.key()]
		if !ok {
			continue
		}
		if r.Incarnation == "pre-window" && strings.HasPrefix(p.Incarnation, "unknown-start:") {
			if t, err := time.Parse(time.RFC3339Nano, strings.TrimPrefix(p.Incarnation, "unknown-start:")); err == nil && t.Equal(firstPreWindow[r.EntityKey]) {
				e.Incarnation++
			}
		}
		if slices.Contains(r.Flags, "order_ambiguous") {
			for _, c := range r.Changed {
				if !isSet(c) || c.BeforeKnown == nil || !*c.BeforeKnown || !tiedSet(truth, r, c.Path) {
					continue
				}
				for _, pc := range p.Changed {
					if pc.Path == c.Path && pc.BeforeKnown != nil && !*pc.BeforeKnown && slices.Contains(pc.BeforeCandidates, c.BeforeFrom) {
						e.Before++
					}
				}
			}
		}
		if r.Actor != nil && r.Actor.EntityKey != "" && (p.Actor == nil || p.Actor.EntityKey == "") && !onBehalf[r.SourceEventID] {
			e.ActorsMissing++
		}
	}
	return e
}

// identityContext reads the CloudTrail records of the given event ids from a
// generated events file and reports which carry
// userIdentity.onBehalfOf.userId. Lines that are not CloudTrail records
// (other sources, poison) are skipped.
func identityContext(events string, want map[string]bool) (map[string]bool, error) {
	f, err := os.Open(events)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.Contains(line, []byte(`"eventID"`)) {
			continue
		}
		var rec struct {
			EventID      string `json:"eventID"`
			UserIdentity struct {
				OnBehalfOf struct {
					UserID string `json:"userId"`
				} `json:"onBehalfOf"`
			} `json:"userIdentity"`
		}
		if json.Unmarshal(line, &rec) != nil || !want[rec.EventID] {
			continue
		}
		out[rec.EventID] = out[rec.EventID] || rec.UserIdentity.OnBehalfOf.UserID != ""
	}
	return out, sc.Err()
}

// legacyVerdict decides a v0.2.0 truth run: the gates pass when every failed
// gate is one of the three the truth defects touch and the scorer's count for
// each equals the count those defects explain. It returns the failures that
// remain, empty when the run passes.
func legacyVerdict(failures []string, metrics map[string]float64, e explained) []string {
	want := map[string]int{"incarnation_errors": e.Incarnation, "before_errors": e.Before, "actor_links_missing": e.ActorsMissing}
	var left []string
	for _, f := range failures {
		metric, _, _ := strings.Cut(f, " ")
		if _, ok := want[metric]; !ok {
			left = append(left, f)
		}
	}
	for _, m := range sortedKeys(want) {
		if got := int(metrics[m]); got != want[m] {
			left = append(left, fmt.Sprintf("%s = %d but the v0.2.0 truth defects explain %d", m, got, want[m]))
		}
	}
	return left
}
