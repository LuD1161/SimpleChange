// Package harness scores SimpleChange's timeline against SimpleEvents'
// planted ground truth (the rules in docs/adr/0003-entity-change-timeline.md).
//
// It needs a simple-events binary with `generate --timeline-truth` and
// `score-timeline` (SimpleEvents v0.2.0 or later). Point SIMPLE_EVENTS_BIN at
// it (or put simple-events on PATH); without one the test is skipped, with a
// message that says how to run it. A SIMPLE_EVENTS_BIN that does not run is
// an error, not a skip. `make harness` runs it; `make harness-all` runs it on
// every build listed in scripts/harness-all.sh.
//
// SimpleEvents writes no format version into its truth, so the harness
// detects it (truthformat_test.go). Truth from v0.2.0 carries three known
// defects; their differences are counted and must match the scorer exactly,
// and everything else is gated as usual. A truth field the harness does not
// know fails the run with a message naming it.
package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

	"github.com/LuD1161/SimpleChange/internal/cli"
	"github.com/LuD1161/SimpleChange/internal/rules"
)

// generateArgs is the fixed corpus: every change story SimpleEvents plants,
// over the full source mix, with re-deliveries, late events and poison
// records so the run also exercises dedupe and bad input.
var generateArgs = []string{
	"generate", "-n", "20000", "--seed", "3", "--end", "2026-11-01T00:00:00Z",
	"--sources", "aws=0.5,gcp=0.2,okta=0.2,github=0.05,workspace=0.05",
	"--scenarios", "change.okta_group_rule,change.s3_bucket_recreated,change.same_second_policy,change.failed_and_interleaved," +
		"change.self_asserted_session,change.recycled_email,change.recycled_unseen_offboarding,change.person_connected_later",
	"--duplicates", "0.01", "--late", "0.02", "--poison", "0.002",
}

// optionalStories are change stories added to the corpus only when the
// simple-events build has them, so the harness still runs on the releases
// scripts/harness-all.sh checks (v0.2.0, v0.3.1), which predate them.
var optionalStories = []string{"change.iam_role_path_recreated"}

// withScenarios returns args with each of extra that bin lists in
// `simple-events scenarios` appended to the --scenarios value.
func withScenarios(t *testing.T, bin string, args []string, extra []string) []string {
	t.Helper()
	out, err := exec.Command(bin, "scenarios").Output()
	if err != nil {
		t.Fatalf("%s scenarios: %v", bin, err)
	}
	have := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			have[f[0]] = true
		}
	}
	args = slices.Clone(args)
	for i := 0; i+1 < len(args); i++ {
		if args[i] != "--scenarios" {
			continue
		}
		for _, s := range extra {
			if have[s] {
				args[i+1] += "," + s
			} else {
				t.Logf("scenario %s: not in this simple-events build, left out", s)
			}
		}
	}
	return args
}

// m1Source is the one source SimpleChange reads. Truth rows of other sources are out
// of scope: reported per story as not covered, never scored as misses.
const m1Source = "aws.cloudtrail"

// The run is scored once, against AWS truth with its actor links, and every
// gate is exact: the corpus is fixed-seed and the rule set covers every
// AWS call the stories plant, so any miss, extra row, wrong merge or split,
// wrong lifetime or wrong before value is a regression, not noise. That is
// why recall and precision are gated at 1.0 rather than at a softer
// threshold.
//
// Actor links are gated exactly too: no wrong link, no self-asserted link
// and no missing link. From SimpleEvents 70b2a5f the truth derives every AWS
// actor link from the record's Identity Center user context
// (onBehalfOf.userId and identityStoreArn), the evidence docs/adr/0003 requires
// for a high-confidence link, so every truth link is one SimpleChange must make, and a
// role merely named AWSReservedSSO_ must link to no one.
var (
	structuralOver = []string{
		"wrong_merges=0", "wrong_splits=0", "incarnation_errors=0", "before_errors=0", "before_from_errors=0",
		"action_errors=0", "op_errors=0", "flag_errors=0", "extra=0", "missed=0", "self_asserted_links=0",
	}
	structuralUnder = []string{"row_recall=1", "row_precision=1"}
	actorOver       = []string{"actor_links_wrong=0", "self_asserted_links=0", "actor_links_missing=0"}
)

// DefaultOut is where each run's score line is appended, relative to the
// module root. Override with TIMELINE_SCORE_OUT.
const DefaultOut = "out/timeline-score.jsonl"

func binary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("SIMPLE_EVENTS_BIN")
	if bin != "" {
		// Set on purpose: a path that does not run is a mistake to report,
		// not a reason to skip. go test runs in this package's directory,
		// so a relative path resolves against internal/harness.
		if err := exec.Command(bin, "version").Run(); err != nil {
			t.Fatalf("SIMPLE_EVENTS_BIN=%s does not run (%v); relative paths resolve against internal/harness, so pass an absolute path (make harness does)", bin, err)
		}
	} else {
		bin, _ = exec.LookPath("simple-events")
	}
	if bin == "" {
		t.Skip("timeline harness skipped: no simple-events binary. Build one with `generate --timeline-truth` and " +
			"`score-timeline` (SimpleEvents v0.2.0 or later) and run: SIMPLE_EVENTS_BIN=/path/to/simple-events make harness")
	}
	if err := exec.Command(bin, "score-timeline", "-h").Run(); err != nil {
		t.Skipf("timeline harness skipped: %s has no score-timeline command (%v); it needs SimpleEvents v0.2.0 or later", bin, err)
	}
	return bin
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// scoreReport is the part of `score-timeline --json` the harness reads.
type scoreReport struct {
	Gates struct {
		Failures []string `json:"failures"`
		Passed   bool     `json:"passed"`
	} `json:"gates"`
	Report struct {
		Metrics    map[string]float64         `json:"metrics"`
		MetricsNA  []string                   `json:"metrics_na"`
		Merges     []string                   `json:"merges"`
		Splits     []string                   `json:"splits"`
		ByScenario map[string]json.RawMessage `json:"by_scenario"`
	} `json:"report"`
}

// Line is one run's record in the score file.
type Line struct {
	Schema         string                     `json:"schema"`
	RunID          string                     `json:"run_id"`
	At             time.Time                  `json:"at"`
	Commit         string                     `json:"commit"`
	SimpleEvents   string                     `json:"simple_events_version"`
	Normalizer     string                     `json:"normalizer_version"`
	GenerateArgs   []string                   `json:"generate_args"`
	Machine        map[string]any             `json:"machine"`
	Scope          string                     `json:"scope"`
	Gates          map[string][]string        `json:"gates"`
	Passed         bool                       `json:"passed"`
	Failures       []string                   `json:"failures"`
	Metrics        map[string]float64         `json:"metrics"`
	MetricsNA      []string                   `json:"metrics_na"`
	ByStory        map[string]json.RawMessage `json:"by_story"` // errors include actor link errors
	AWSTruthRows   int                        `json:"aws_truth_rows"`
	NotCovered     map[string]int             `json:"not_covered"` // story -> truth rows of other sources
	OrderAgnostic  bool                       `json:"arrival_order_independent"`
	IngestDuration float64                    `json:"ingest_seconds"`
	TruthFormat    string                     `json:"truth_format"`
	// Explained counts the scorer's errors that known SimpleEvents truth
	// defects account for (v0.2.0 truth only; nil otherwise).
	Explained *explained `json:"explained_by_truth_defects,omitempty"`
	// StoreBackend is the store the timeline was read from: sqlite (the
	// default store, or a sqlite: URL), jsonl (SIMPLE_CHANGE_DATABASE_URL=
	// jsonl) or postgres.
	StoreBackend string `json:"store_backend"`
}

func runCLI(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := cli.Run(context.Background(), args, &out, &errb); code != 0 {
		t.Fatalf("simple-change %v: exit %d\n%s", args, code, errb.String())
	}
	return errb.String()
}

func TestTimelineTruth(t *testing.T) {
	bin := binary(t)
	dir := t.TempDir()
	events, truth := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "truth.jsonl")
	genArgs := withScenarios(t, bin, generateArgs, optionalStories)
	gen := exec.Command(bin, append(slices.Clone(genArgs), "-o", events, "--timeline-truth", truth)...)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("generate: %v\n%s", err, out)
	}

	// Ingest and export, once in file order and once in reverse order:
	// nothing may depend on arrival order.
	start := time.Now()
	preds := filepath.Join(dir, "pred.jsonl")
	tel := filepath.Join(dir, "telemetry.jsonl")
	runA, runB := newRun(dir, "a"), newRun(dir, "b")
	t.Log(runCLI(t, append([]string{"timeline", "ingest", "--telemetry", tel, "--in", events}, runA.args()...)...))
	ingestSecs := time.Since(start).Seconds()
	runCLI(t, append([]string{"timeline", "export", "--telemetry", tel, "--out", preds}, runA.args()...)...)
	reversed := filepath.Join(dir, "reversed.jsonl")
	reverseLines(t, events, reversed)
	runCLI(t, append([]string{"timeline", "ingest", "--telemetry", "off", "--in", reversed}, runB.args()...)...)
	predsB := filepath.Join(dir, "pred-b.jsonl")
	runCLI(t, append([]string{"timeline", "export", "--telemetry", "off", "--out", predsB}, runB.args()...)...)
	a, _ := os.ReadFile(preds)
	b, _ := os.ReadFile(predsB)
	orderAgnostic := bytes.Equal(a, b)
	if !orderAgnostic {
		t.Error("reversed input gave different predictions: the timeline depends on arrival order")
	}

	// Scope the truth to the source SimpleChange reads.
	scoped := filepath.Join(dir, "truth-aws.jsonl")
	awsRows, notCovered := splitTruth(t, truth, scoped)
	truthRows, truthRaw, err := readRows(scoped)
	if err != nil {
		t.Fatal(err)
	}
	if f := checkKnownFields(truthRaw); f != "" {
		t.Fatalf("SimpleEvents truth format changed: %s, which this harness does not know. "+
			"Read the SimpleEvents docs/timeline-truth.md of this build, then teach truthformat_test.go the new format", f)
	}
	format := detectFormat(truthRows)
	if strings.HasPrefix(format, formatUnknownPrefix) {
		t.Fatalf("SimpleEvents truth format changed: %s, which this harness does not know. "+
			"Read the SimpleEvents docs/timeline-truth.md of this build, then add it to declaredFormats in truthformat_test.go", format)
	}
	res, stderr := score(t, bin, scoped, preds, append(slices.Clone(structuralOver), actorOver...), structuralUnder)
	passed, failures := res.Gates.Passed, res.Gates.Failures
	var expl *explained
	if format == formatRelease020 {
		predRows, _, err := readRows(preds)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{}
		for _, r := range truthRows {
			want[r.SourceEventID] = true
		}
		onBehalf, err := identityContext(events, want)
		if err != nil {
			t.Fatal(err)
		}
		e := legacyExplain(truthRows, predRows, onBehalf)
		expl = &e
		failures = legacyVerdict(res.Gates.Failures, res.Report.Metrics, e)
		passed = len(failures) == 0
		t.Logf("truth format %s: SimpleEvents v0.2.0 truth defects explain incarnation_errors=%d (pre-window ids), "+
			"before_errors=%d (same-second ties given a known before), actor_links_missing=%d (links from an AWSReservedSSO_ "+
			"name with no onBehalfOf in the record); these gates are checked against those counts, all others as usual",
			format, e.Incarnation, e.Before, e.ActorsMissing)
	}

	if !orderAgnostic {
		failures = append(failures, "reversed input gave different predictions")
	}
	seVersion, _ := exec.Command(bin, "version").Output()
	line := Line{
		Schema: "simple-change.timeline-score.v1", RunID: ids.New(), At: time.Now().UTC(),
		Commit: gitDescribe(moduleRoot(t)), SimpleEvents: strings.TrimSpace(string(seVersion)),
		Normalizer: rules.MustDefault().NormalizerVersion, GenerateArgs: genArgs,
		Machine:  map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()},
		Scope:    "truth rows with source " + m1Source,
		Gates:    map[string][]string{"fail_over": append(slices.Clone(structuralOver), actorOver...), "fail_under": structuralUnder},
		Passed:   passed && orderAgnostic,
		Failures: failures,
		Metrics:  res.Report.Metrics, MetricsNA: res.Report.MetricsNA, ByStory: res.Report.ByScenario,
		AWSTruthRows: awsRows, NotCovered: notCovered, OrderAgnostic: orderAgnostic, IngestDuration: ingestSecs,
		TruthFormat: format, Explained: expl, StoreBackend: backendName(),
	}
	out := os.Getenv("TIMELINE_SCORE_OUT")
	if out == "" {
		out = filepath.Join(moduleRoot(t), DefaultOut)
	}
	if err := appendLine(out, line); err != nil {
		t.Fatal(err)
	}
	t.Logf("score line appended to %s", out)
	t.Logf("AWS truth rows: %d", awsRows)
	t.Logf("metrics: %s", metricsText(res.Report.Metrics))
	t.Logf("actors:  %s", metricsText(pick(res.Report.Metrics, "actor_")))
	for _, st := range sortedKeys(res.Report.ByScenario) {
		t.Logf("  %-36s %s", st, compact(res.Report.ByScenario[st]))
	}
	for _, st := range sortedKeys(notCovered) {
		t.Logf("  %-36s not read by SimpleChange: %d truth rows from other sources", st, notCovered[st])
	}
	for _, m := range append(res.Report.Merges, res.Report.Splits...) {
		t.Log("  ", m)
	}
	if !passed || !orderAgnostic {
		t.Errorf("gates failed (truth format %s): %s\n%s", format, strings.Join(line.Failures, "; "), stderr)
	}
}

// score runs score-timeline with gates and returns its JSON report and stderr.
func score(t *testing.T, bin, truth, preds string, over, under []string) (scoreReport, string) {
	t.Helper()
	args := []string{"score-timeline", "--truth", truth, "--predictions", preds, "--json"}
	for _, g := range over {
		args = append(args, "--fail-over", g)
	}
	for _, g := range under {
		args = append(args, "--fail-under", g)
	}
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		t.Fatalf("score-timeline: %v", runErr)
	}
	var rep scoreReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("score-timeline output: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	return rep, stderr.String()
}

func pick(m map[string]float64, prefix string) map[string]float64 {
	out := map[string]float64{}
	for k, v := range m {
		if strings.HasPrefix(k, prefix) || k == "self_asserted_links" {
			out[k] = v
		}
	}
	return out
}

func compact(raw json.RawMessage) string {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return string(raw)
	}
	return b.String()
}

// splitTruth keeps the truth rows of the source SimpleChange reads and counts the others per
// story.
func splitTruth(t *testing.T, truth, scoped string) (int, map[string]int) {
	t.Helper()
	in, err := os.Open(truth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	var keep bytes.Buffer
	n, other := 0, map[string]int{}
	sc := bufio.NewScanner(in)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var r struct {
			Source   string `json:"source"`
			Scenario string `json:"scenario"`
		}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Source == m1Source {
			n++
			keep.Write(sc.Bytes())
			keep.WriteByte('\n')
		} else {
			other[r.Scenario]++
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scoped, keep.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return n, other
}

func reverseLines(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	slices.Reverse(lines)
	if err := os.WriteFile(to, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendLine(path string, l Line) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// gitDescribe is the module's commit, with +dirty for a modified tree, or
// "unknown" outside a git checkout.
func gitDescribe(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	rev := strings.TrimSpace(string(out))
	if st, err := exec.Command("git", "-C", dir, "status", "--porcelain", "--untracked-files=no").Output(); err == nil && len(bytes.TrimSpace(st)) > 0 {
		rev += "+dirty"
	}
	return rev
}

func metricsText(m map[string]float64) string {
	var parts []string
	for _, k := range sortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%s=%g", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
