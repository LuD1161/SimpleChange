package harness

// The per-event sweep. TestDeclaredChangeEffects compares what SimpleEvents
// declares per call; this compares what both tools actually write. Every
// scored AWS truth row is matched with SimpleChange's row for the same
// event and entity, and their verb and changed paths and ops are compared.
// The result is a per-call table (truth rows, matched, mismatched, missing
// on either side), so a disagreement names the call it comes from rather
// than showing up only as a scorer total. scripts/harness-all.sh runs it on
// every build and prints the table.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/rules"
)

// DefaultSweepOut is where each sweep run's record is appended, relative to
// the module root. Override with SWEEP_OUT.
const DefaultSweepOut = "out/truth-sweep.jsonl"

// sweepAllArgs is the second sweep corpus: every scenario the build ships,
// so calls the change stories do not plant (access keys, trails, users) are
// swept too.
var sweepAllArgs = []string{"generate", "-n", "20000", "--seed", "3", "--end", "2026-11-01T00:00:00Z", "--scenarios", "all"}

// sweepRow is the part of a truth or prediction row the sweep compares.
type sweepRow struct {
	Source        string `json:"source"`
	SourceEventID string `json:"source_event_id"`
	EntityKey     string `json:"entity_key"`
	Action        string `json:"action"`
	SourceAction  string `json:"source_action"`
	Changed       []struct {
		Path string `json:"path"`
		Op   string `json:"op"`
	} `json:"changed"`
	PreWindow bool `json:"pre_window"`
	// Fact names a lifecycle fact (a string) on rows that stand for no
	// event; any value but null or false marks one.
	Fact json.RawMessage `json:"fact"`
}

// isFact reports whether the row is a lifecycle fact row.
func (r sweepRow) isFact() bool {
	f := string(bytes.TrimSpace(r.Fact))
	return f != "" && f != "null" && f != "false"
}

// pathOps is a row's changed paths with their ops, sorted.
func (r sweepRow) pathOps() string {
	var p []string
	for _, c := range r.Changed {
		p = append(p, c.Path+"/"+normOp(c.Op))
	}
	sort.Strings(p)
	return strings.Join(p, ",")
}

// sweepCall is one call's line in the sweep table.
type sweepCall struct {
	Call        string `json:"call"`
	TruthRows   int    `json:"truth_rows"`
	Matched     int    `json:"matched"`
	ActionDiff  int    `json:"action_mismatched"`
	PathOpDiff  int    `json:"path_op_mismatched"`
	MissingInSC int    `json:"missing_in_simplechange"` // truth row, no SimpleChange row for the event and entity
	ExtraInSC   int    `json:"extra_in_simplechange"`   // SimpleChange row for a scored event, no truth row for its entity
	// Examples are up to three differences, to start debugging from.
	Examples []string `json:"examples,omitempty"`
}

func (c *sweepCall) bad() int { return c.ActionDiff + c.PathOpDiff + c.MissingInSC + c.ExtraInSC }

func (c *sweepCall) example(s string) {
	if len(c.Examples) < 3 {
		c.Examples = append(c.Examples, s)
	}
}

// sweepTotals are the sweep's counts over all calls.
type sweepTotals struct {
	Calls       int `json:"calls"`
	TruthRows   int `json:"truth_rows"`
	Matched     int `json:"matched"`
	Mismatched  int `json:"mismatched"`
	MissingInSC int `json:"missing_in_simplechange"`
	ExtraInSC   int `json:"extra_in_simplechange"`
}

// sweep compares the scored truth rows with the predictions, per call.
// Scored truth rows are those of the source SimpleChange reads that stand
// for an event in the stream (not pre_window or fact rows).
func sweep(truth, preds []sweepRow) []*sweepCall {
	byCall := map[string]*sweepCall{}
	call := func(name string) *sweepCall {
		if name == "" {
			name = "(no source_action)"
		}
		c := byCall[name]
		if c == nil {
			c = &sweepCall{Call: name}
			byCall[name] = c
		}
		return c
	}
	type key struct{ event, entity string }
	pred := map[key]sweepRow{}
	predEvents := map[string][]sweepRow{}
	for _, p := range preds {
		pred[key{p.SourceEventID, p.EntityKey}] = p
		predEvents[p.SourceEventID] = append(predEvents[p.SourceEventID], p)
	}
	truthKeys := map[key]bool{}
	scoredEvents := map[string]bool{}
	for _, r := range truth {
		if r.Source != m1Source || r.PreWindow || r.isFact() {
			continue
		}
		truthKeys[key{r.SourceEventID, r.EntityKey}] = true
		scoredEvents[r.SourceEventID] = true
		c := call(r.SourceAction)
		c.TruthRows++
		p, ok := pred[key{r.SourceEventID, r.EntityKey}]
		switch {
		case !ok:
			c.MissingInSC++
			c.example(fmt.Sprintf("event %s %s: no SimpleChange row", r.SourceEventID, r.EntityKey))
		case p.Action != r.Action:
			c.ActionDiff++
			c.example(fmt.Sprintf("event %s %s: action truth %s, SimpleChange %s", r.SourceEventID, r.EntityKey, r.Action, p.Action))
		case p.pathOps() != r.pathOps():
			c.PathOpDiff++
			c.example(fmt.Sprintf("event %s %s: changed truth [%s], SimpleChange [%s]", r.SourceEventID, r.EntityKey, r.pathOps(), p.pathOps()))
		default:
			c.Matched++
		}
	}
	for ev := range scoredEvents {
		for _, p := range predEvents[ev] {
			if !truthKeys[key{ev, p.EntityKey}] {
				c := call(p.SourceAction)
				c.ExtraInSC++
				c.example(fmt.Sprintf("event %s %s: SimpleChange row, no truth row", ev, p.EntityKey))
			}
		}
	}
	out := make([]*sweepCall, 0, len(byCall))
	for _, c := range byCall {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Call < out[j].Call })
	return out
}

func sweepSum(calls []*sweepCall) sweepTotals {
	t := sweepTotals{Calls: len(calls)}
	for _, c := range calls {
		t.TruthRows += c.TruthRows
		t.Matched += c.Matched
		t.Mismatched += c.ActionDiff + c.PathOpDiff
		t.MissingInSC += c.MissingInSC
		t.ExtraInSC += c.ExtraInSC
	}
	return t
}

// sweepTable renders the per-call table, one string per line.
func sweepTable(calls []*sweepCall) []string {
	lines := []string{fmt.Sprintf("%-28s %6s %7s %7s %7s %8s %6s", "call", "truth", "matched", "action", "path/op", "missing", "extra")}
	for _, c := range calls {
		lines = append(lines, fmt.Sprintf("%-28s %6d %7d %7d %7d %8d %6d", c.Call, c.TruthRows, c.Matched, c.ActionDiff, c.PathOpDiff, c.MissingInSC, c.ExtraInSC))
	}
	return lines
}

// mergeCalls adds b's counts into a, by call.
func mergeCalls(a, b []*sweepCall) []*sweepCall {
	by := map[string]*sweepCall{}
	for _, c := range a {
		by[c.Call] = c
	}
	for _, c := range b {
		m := by[c.Call]
		if m == nil {
			cp := *c
			cp.Examples = slices.Clone(c.Examples)
			by[c.Call] = &cp
			continue
		}
		m.TruthRows += c.TruthRows
		m.Matched += c.Matched
		m.ActionDiff += c.ActionDiff
		m.PathOpDiff += c.PathOpDiff
		m.MissingInSC += c.MissingInSC
		m.ExtraInSC += c.ExtraInSC
		for _, e := range c.Examples {
			m.example(e)
		}
	}
	out := make([]*sweepCall, 0, len(by))
	for _, c := range by {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Call < out[j].Call })
	return out
}

// sweepCorpus is one generated corpus of a sweep run.
type sweepCorpus struct {
	Name         string       `json:"name"`
	GenerateArgs []string     `json:"generate_args"`
	Totals       sweepTotals  `json:"totals"`
	Calls        []*sweepCall `json:"calls"`
}

// SweepLine is one sweep run's record in the output file.
type SweepLine struct {
	Schema       string         `json:"schema"`
	RunID        string         `json:"run_id"`
	At           time.Time      `json:"at"`
	Commit       string         `json:"commit"`
	SimpleEvents string         `json:"simple_events_version"`
	Normalizer   string         `json:"normalizer_version"`
	Machine      map[string]any `json:"machine"`
	StoreBackend string         `json:"store_backend"`
	Passed       bool           `json:"passed"`
	Totals       sweepTotals    `json:"totals"`
	Calls        []*sweepCall   `json:"calls"` // over every corpus
	Corpora      []sweepCorpus  `json:"corpora"`
	Seconds      float64        `json:"seconds"`
}

// runSweepCorpus generates one corpus, runs SimpleChange on it and sweeps it.
func runSweepCorpus(t *testing.T, bin, dir, name string, genArgs []string) sweepCorpus {
	t.Helper()
	events, truth, preds := filepath.Join(dir, name+"-events.jsonl"), filepath.Join(dir, name+"-truth.jsonl"), filepath.Join(dir, name+"-pred.jsonl")
	if out, err := exec.Command(bin, append(slices.Clone(genArgs), "-o", events, "--timeline-truth", truth)...).CombinedOutput(); err != nil {
		t.Fatalf("generate (%s): %v\n%s", name, err, out)
	}
	run := newRun(dir, "sweep-"+name)
	runCLI(t, append([]string{"timeline", "ingest", "--telemetry", "off", "--in", events}, run.args()...)...)
	runCLI(t, append([]string{"timeline", "export", "--telemetry", "off", "--out", preds}, run.args()...)...)
	tr, err := readJSONL[sweepRow](truth)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := readJSONL[sweepRow](preds)
	if err != nil {
		t.Fatal(err)
	}
	calls := sweep(tr, pr)
	return sweepCorpus{Name: name, GenerateArgs: genArgs, Totals: sweepSum(calls), Calls: calls}
}

func TestTruthSweep(t *testing.T) {
	bin := binary(t)
	start := time.Now()
	dir := t.TempDir()
	corpora := []sweepCorpus{runSweepCorpus(t, bin, dir, "stories", withScenarios(t, bin, generateArgs, optionalStories))}
	if out, err := exec.Command(bin, "generate", "-n", "1", "--scenarios", "all", "-o", filepath.Join(dir, "probe.jsonl")).CombinedOutput(); err == nil {
		corpora = append(corpora, runSweepCorpus(t, bin, dir, "all", sweepAllArgs))
	} else {
		t.Logf("corpus all: this simple-events build has no --scenarios all, left out (%s)", strings.TrimSpace(string(out)))
	}
	var calls []*sweepCall
	for _, c := range corpora {
		calls = mergeCalls(calls, c.Calls)
	}
	totals := sweepSum(calls)
	seVersion, _ := exec.Command(bin, "version").Output()
	line := SweepLine{
		Schema: "simple-change.truth-sweep.v1", RunID: ids.New(), At: time.Now().UTC(),
		Commit: gitDescribe(moduleRoot(t)), SimpleEvents: strings.TrimSpace(string(seVersion)),
		Normalizer:   rules.MustDefault().NormalizerVersion,
		Machine:      map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()},
		StoreBackend: backendName(),
		Passed:       totals.Mismatched+totals.MissingInSC+totals.ExtraInSC == 0,
		Totals:       totals, Calls: calls, Corpora: corpora, Seconds: time.Since(start).Seconds(),
	}
	out := os.Getenv("SWEEP_OUT")
	if out == "" {
		out = filepath.Join(moduleRoot(t), DefaultSweepOut)
	}
	if err := appendJSON(out, line); err != nil {
		t.Fatal(err)
	}
	t.Logf("sweep record appended to %s", out)
	for _, l := range sweepTable(calls) {
		t.Logf("sweep| %s", l)
	}
	t.Logf("sweep| calls=%d truth_rows=%d matched=%d mismatched=%d missing_in_simplechange=%d extra_in_simplechange=%d",
		totals.Calls, totals.TruthRows, totals.Matched, totals.Mismatched, totals.MissingInSC, totals.ExtraInSC)
	if !line.Passed {
		var bad []string
		for _, c := range calls {
			if c.bad() > 0 {
				bad = append(bad, fmt.Sprintf("%s: %s", c.Call, strings.Join(c.Examples, "; ")))
			}
		}
		t.Errorf("sweep: truth and SimpleChange rows disagree on %d of %d calls:\n  %s", len(bad), len(calls), strings.Join(bad, "\n  "))
	}
	if totals.TruthRows == 0 {
		t.Error("sweep: no scored AWS truth rows; the corpus plants no AWS change")
	}
}

// readJSONL reads a JSONL file into values of T, skipping blank lines.
func readJSONL[T any](path string) ([]T, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []T
	for i, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var v T
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		out = append(out, v)
	}
	return out, nil
}
